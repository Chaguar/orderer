/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/common/policies"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/orderer/common/configack"
	"github.com/Chaguar/orderer/common/operations"
	"github.com/Chaguar/orderer/common/policy"
	"github.com/Chaguar/orderer/common/requestfilter"
	arma_types "github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
	ord_config "github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/config/verify"
	"github.com/Chaguar/orderer/node/comm"
	node_config "github.com/Chaguar/orderer/node/config"
	"github.com/Chaguar/orderer/node/consensus/badb"
	"github.com/Chaguar/orderer/node/consensus/batchpruning"
	"github.com/Chaguar/orderer/node/consensus/configrequest"
	"github.com/Chaguar/orderer/node/consensus/state"
	bft_synch "github.com/Chaguar/orderer/node/consensus/synchronizer"
	"github.com/Chaguar/orderer/node/crypto"
	"github.com/Chaguar/orderer/node/delivery"
	"github.com/Chaguar/orderer/node/ledger"
	node_utils "github.com/Chaguar/orderer/node/utils"
	smartbft_consensus "github.com/hyperledger/SmartBFT/pkg/consensus"
	smartbft_types "github.com/hyperledger/SmartBFT/pkg/types"
	"github.com/hyperledger/SmartBFT/pkg/wal"
	"github.com/hyperledger/SmartBFT/smartbftprotos"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"google.golang.org/protobuf/proto"
)

func CreateConsensus(nodeConfig *node_config.ConsenterNodeConfig, config *ord_config.Configuration, lastConfigBlock *common.Block, logger *flogging.FabricLogger, mainExitChan chan struct{}, signer Signer, configUpdateProposer policy.ConfigUpdateProposer) *Consensus {
	c := &Consensus{
		MainExitChan:  mainExitChan,
		ReconfigAbort: make(chan struct{}),
		status: node_utils.NodeStatus{
			State:                node_utils.StateInitializing,
			ConfigSequenceNumber: nodeConfig.Bundle.ConfigtxValidator().Sequence(),
		},
		Logger:  logger,
		Signer:  signer,
		PartyID: nodeConfig.PartyId,
	}

	c.configureConsensus(nodeConfig, config, lastConfigBlock, configUpdateProposer, true)

	return c
}

// configureConsensus wires up the consensus node's runtime state from the given config:
// the ledger, batch-attestation DB, verifiers, metrics, config appliers, comm layer and BFT
// synchronizer. It is used both for initial node creation and for dynamic reconfiguration.
//
// createNewBFT selects between those two modes:
//   - true  (initial creation): build a fresh BFT instance and set up the comm layer.
//   - false (dynamic reconfig): the existing BFT instance keeps running, so only reconfigure
//     the comm layer rather than recreating the BFT.
func (c *Consensus) configureConsensus(nodeConfig *node_config.ConsenterNodeConfig, config *ord_config.Configuration, lastConfigBlock *common.Block, configUpdateProposer policy.ConfigUpdateProposer, createNewBFT bool) {
	if lastConfigBlock == nil {
		c.Logger.Panicf("Error creating Consensus%d, last config block is nil", nodeConfig.PartyId)
	}

	if lastConfigBlock.Header == nil {
		c.Logger.Panicf("Error creating Consensus%d, last config block header is nil", nodeConfig.PartyId)
	}

	c.Logger.Infof("Creating consensus, party: %d, address: %s, with last config block number: %d", nodeConfig.PartyId, nodeConfig.ListenAddress, lastConfigBlock.Header.Number)

	var currentNodes []uint64
	for _, node := range nodeConfig.Consenters {
		currentNodes = append(currentNodes, uint64(node.PartyID))
	}

	consLedger, err := ledger.NewConsensusLedger(nodeConfig.Directory)
	if err != nil {
		c.Logger.Panicf("Failed creating consensus ledger: %s", err)
	}

	initialState, metadata, lastProposal, lastSigs, decisionNumOfLastConfigBlock, prevHash := getInitialStateAndMetadata(c.Logger, nodeConfig, lastConfigBlock, consLedger)
	txCount := getTxCount(consLedger)
	// Indicate that a sync is required on startup when the node is behind the cluster: either a
	// brand-new node joining an established cluster, or a node rejoining from a join config block
	// that is more advanced than its own ledger.
	if shouldSyncOnStart(c.Logger, lastConfigBlock, consLedger.Height()) {
		nodeConfig.BFTConfig.SyncOnStart = true
	}

	dbDir := filepath.Join(nodeConfig.Directory, "batchDB")
	os.MkdirAll(dbDir, 0o755)

	badb, err := badb.NewBatchAttestationDB(dbDir, c.Logger)
	if err != nil {
		c.Logger.Panicf("Failed creating Batch attestation DB: %v", err)
	}

	channelID := nodeConfig.Bundle.ConfigtxValidator().ChannelID()
	deliverService, err := delivery.NewDeliverService(channelID, consLedger, nodeConfig.Bundle)
	if err != nil {
		c.Logger.Panicf("Failed creating the consensus deliver service: %v", err)
	}
	c.DeliverService = deliverService
	c.Config = nodeConfig
	age, err := holeAge(config.SharedConfig.GetBatchingConfig().GetBatchTimeouts(), len(nodeConfig.Consenters))
	if err != nil {
		c.Logger.Panicf("Failed computing the hole age of batch pruning: %v", err)
	}
	consenter := &Consenter{
		DB:      badb,
		Logger:  c.Logger,
		HoleAge: age,
	}
	// A dynamic reconfiguration also rebuilds the tracker, from the same ledger. Keeping the tracker of the
	// previous configuration would avoid that replay.
	batchpruning.Rebuild(c.Logger, &consenter.BatchPruning, consLedger, initialState)
	c.Arma = consenter
	c.BADB = badb
	c.State = initialState
	c.lastConfigBlockNum = lastConfigBlock.Header.Number
	c.decisionNumOfLastConfigBlock = decisionNumOfLastConfigBlock
	c.CurrentNodes = currentNodes
	c.Storage = consLedger
	c.SigVerifier = buildVerifier(nodeConfig, c.Logger)
	c.synchronizerFactory = &bft_synch.SynchronizerCreator{}
	c.Metrics = NewConsensusMetrics(nodeConfig, consLedger.Height(), txCount, c.Logger)
	c.InitOperationSystem()
	c.RequestVerifier = CreateConsensusRulesVerifier(nodeConfig)
	c.ConfigUpdateProposer = configUpdateProposer
	c.ConfigApplier = &DefaultConfigApplier{bccsp: nodeConfig.BCCSP}
	c.ConfigRequestValidator = &configrequest.DefaultValidateConfigRequest{
		ConfigUpdateProposer: configUpdateProposer,
		Bundle:               nodeConfig.Bundle,
		BCCSP:                nodeConfig.BCCSP,
		RequestVerifier:      c.RequestVerifier,
	}
	c.ConfigRulesVerifier = &verify.DefaultOrdererRules{}
	c.txCount = txCount
	c.PrevHash = prevHash
	c.fullConfig = config

	var shards []arma_types.ShardID
	for _, shardInfo := range c.Config.Shards {
		shards = append(shards, shardInfo.ShardId)
	}
	// a dynamic reconfiguration replaces the receiver; stop the previous one so that an AckConfig still
	// waiting on it returns (Unavailable) and the party member retries against the new receiver.
	if c.ConfigAckReceiver != nil {
		c.ConfigAckReceiver.Stop()
	}
	c.ConfigAckReceiver = configack.NewReceiver(c.Logger, shards, nodeConfig.Bundle.ConfigtxValidator().Sequence())
	c.publishConfigSnapshot()

	if createNewBFT {
		c.BFT = createBFT(c, metadata, lastProposal, lastSigs, nodeConfig.WALDir)
		setupComm(c)
	} else {
		configureComm(c)
	}

	bftSynch := c.synchronizerFactory.CreateSynchronizer(
		c.Logger,
		uint64(nodeConfig.PartyId),
		*c.fullConfig.LocalConfig.ClusterConfig,
		c,                                      // implements synchronizer.BFTConfigGetter,
		state.ConsenterBlockToDecision,         // func(block *cb.Block) *types.Decision
		c.PruneRequestsFromMemPool,             // pruneCommittedRequests func(block *cb.Block),
		c.UpdateStateAndRuntimeConfig,          // updateRuntimeConfig func(block *cb.Block) types.Reconfig,
		&ConsenterSupportAdapter{consensus: c}, // support ConsenterSupport,
		nodeConfig.BCCSP,
		&comm.PredicateDialer{Config: c.clientConfig()},
		lastConfigBlock, // lastConfigBlock is the config block that was used to join the cluster
	)
	c.Logger.Info("Created a BFT Synchronizer")

	if createNewBFT {
		// Initial creation: build the holder once and hand it to SmartBFT (and keep it as
		// c.Synchronizer). It is never reassigned afterwards.
		c.synchronizerHolder = bft_synch.NewHolder(bftSynch)
		c.BFT.Synchronizer = c.synchronizerHolder
		c.Synchronizer = c.synchronizerHolder
	} else {
		// Dynamic reconfig: the existing BFT keeps running and still holds the same holder, so we
		// only swap the inner synchronizer under the holder's lock rather than reassigning the
		// BFT.Synchronizer field (which SmartBFT reads without a lock).
		// Note that the synchronizerHolder is initialized only when `createNewBFT == true` at startup.
		c.synchronizerHolder.Swap(bftSynch)
	}
}

// holeAge returns the hole age of batch pruning: how old a decision must be for a hole below it to no longer
// stop the prune decision. It is the worst-case time for a request to be resubmitted through every primary in
// turn, the number of parties times the sum of the two strike thresholds. Config validation rejects thresholds
// that do not parse, so an error means the config skipped it.
func holeAge(timeouts *ordererpb.BatchTimeouts, parties int) (time.Duration, error) {
	first, err := time.ParseDuration(timeouts.GetFirstStrikeThreshold())
	if err != nil {
		return 0, fmt.Errorf("bad FirstStrikeThreshold: %w", err)
	}
	second, err := time.ParseDuration(timeouts.GetSecondStrikeThreshold())
	if err != nil {
		return 0, fmt.Errorf("bad SecondStrikeThreshold: %w", err)
	}
	return time.Duration(parties) * (first + second), nil
}

func (c *Consensus) InitOperationSystem() {
	if c.Config == nil {
		c.Logger.Panic("Consenter node config is nil")
	}
	if c.Config.Operations == nil || c.Config.Metrics == nil {
		c.Logger.Panic("Operations or Metrics config is nil")
	}
	c.opsSystem = operations.NewOperationsSystem(*c.Config.Operations, *c.Config.Metrics)
}

func createBFT(c *Consensus, m *smartbftprotos.ViewMetadata, lastProposal *smartbft_types.Proposal, lastSigs []smartbft_types.Signature, walPath string) *smartbft_consensus.Consensus {
	walDir := walPath
	if walDir == "" {
		walDir = filepath.Join(c.Config.Directory, "wal")
	}

	bftWAL, walInitState, err := wal.InitializeAndReadAll(c.Logger, walDir, wal.DefaultOptions())
	if err != nil {
		c.Logger.Panicf("Failed creating BFT WAL: %v", err)
	}

	bft := &smartbft_consensus.Consensus{
		Config:            c.Config.BFTConfig,
		Application:       c,
		Assembler:         c,
		WAL:               bftWAL,
		WALInitialContent: walInitState,
		Signer:            c,
		Verifier:          c,
		RequestInspector:  c,
		Logger:            c.Logger,
		Metadata:          m,
		Scheduler:         time.NewTicker(time.Second).C,
		ViewChangerTicker: time.NewTicker(time.Second).C,
	}
	if lastProposal != nil {
		bft.LastProposal = *lastProposal
		bft.LastSignatures = lastSigs
	}
	return bft
}

// buildVerifier builds the verifier of the signatures of the consenters, batchers and assemblers of the node's config.
// It verifies a node's signatures through the MSP of the node's party in the config bundle, with the node's signing
// certificate, so it supports every signature scheme the MSP supports.
//
// It panics on an invalid config, as for other invalid configs: a config without an orderer section, with an invalid
// consenter mapping, or with a node whose identity does not validate. Config validation must not commit such a
// config, so the consenter does not run with one.
func buildVerifier(nodeConfig *node_config.ConsenterNodeConfig, logger *flogging.FabricLogger) *crypto.NodeSigVerifier {
	verifier := crypto.NewNodeSigVerifier(nodeConfig.Bundle.MSPManager(), partyMSPIDsOf(nodeConfig, logger))

	addNode := func(id arma_types.NodeIdentity, signCert []byte) {
		if err := verifier.AddNode(id, signCert); err != nil {
			logger.Panicf("Failed building the node signature verifier: %v", err)
		}
	}
	for _, ci := range nodeConfig.Consenters {
		addNode(arma_types.NewConsenterIdentity(ci.PartyID), ci.SignCert)
	}
	for _, shard := range nodeConfig.Shards {
		for _, bi := range shard.Batchers {
			addNode(arma_types.NewBatcherIdentity(bi.PartyID, shard.ShardId), bi.SignCert)
		}
	}
	// Assemblers are not part of a shard, so like consenters they carry shard 0 and are disambiguated by their role.
	for _, ai := range nodeConfig.Assemblers {
		addNode(arma_types.NewAssemblerIdentity(ai.PartyID), ai.SignCert)
	}

	return verifier
}

// partyMSPIDsOf maps each party of the node's config to the MSP ID of its organization, from the consenter mapping of
// the config bundle. A config without an orderer section, or with an invalid consenter mapping, panics, as for other
// invalid configs; config validation does not commit such a config.
func partyMSPIDsOf(nodeConfig *node_config.ConsenterNodeConfig, logger *flogging.FabricLogger) map[arma_types.PartyID]string {
	ordererConfig, exists := nodeConfig.Bundle.OrdererConfig()
	if !exists {
		logger.Panicf("Failed mapping the parties to their MSP IDs: no orderer section in the config")
	}
	partyMSPIDs, err := verify.PartyMSPIDs(ordererConfig.Consenters())
	if err != nil {
		logger.Panicf("Failed mapping the parties to their MSP IDs: %v", err)
	}
	return partyMSPIDs
}

// shouldSyncOnStart reports whether the node must synchronize with the cluster before it starts
// participating in consensus, given the join config block it booted from and its current ledger
// height. The ledger height equals the last committed decision number plus one, so the node has
// committed every decision below height. It returns true when the join config block's decision
// number is at or beyond height (i.e. a decision the node has not yet committed), which covers:
//   - a brand-new node joining with an empty ledger from a non-genesis config block, and
//   - a node rejoining with a stale, non-empty ledger from a more-advanced config block.
//
// The genesis block (decision number 0) with an empty ledger yields false, as does a node whose
// ledger already contains the join config block's decision.
func shouldSyncOnStart(logger *flogging.FabricLogger, lastConfigBlock *common.Block, height uint64) bool {
	if lastConfigBlock.Header.Number == 0 {
		// Genesis config block: only a fresh node (empty ledger) could be here, and it starts
		// from genesis rather than syncing.
		return false
	}

	return uint64(decisionNumOfConfigBlock(logger, lastConfigBlock)) >= height
}

// decisionNumOfConfigBlock returns the number of the decision that holds the given non-genesis
// config block, read from the block's ordering info. It panics if the ordering info cannot be read,
// because a non-genesis config block always carries it.
func decisionNumOfConfigBlock(logger *flogging.FabricLogger, configBlock *common.Block) arma_types.DecisionNum {
	_, ordInfo, _, err := ledger.AssemblerBatchIdOrderingInfoAndTxCountFromBlock(configBlock)
	if err != nil {
		logger.Panicf("Failed to extract ordering info from config block number %d: %v", configBlock.Header.Number, err)
	}
	return ordInfo.DecisionNum
}

func getInitialStateAndMetadata(logger *flogging.FabricLogger, config *node_config.ConsenterNodeConfig, lastConfigBlock *common.Block, consLedger *ledger.ConsensusLedger) (*state.State, *smartbftprotos.ViewMetadata, *smartbft_types.Proposal, []smartbft_types.Signature, arma_types.DecisionNum, []byte) {
	height := consLedger.Height()
	logger.Infof("Initial consenter ledger height is: %d", height)
	if height == 0 {
		initState := initialStateFromConfig(config)
		if lastConfigBlock.Header.Number == 0 {
			logger.Info("Starting from genesis block")
			prevHash := appendGenesisBlock(lastConfigBlock, initState, consLedger)
			return initState, &smartbftprotos.ViewMetadata{}, nil, nil, 0, prevHash
		}
		logger.Infof("Starting from join config block number %d", lastConfigBlock.Header.Number)
		return initState, &smartbftprotos.ViewMetadata{}, nil, nil, decisionNumOfConfigBlock(logger, lastConfigBlock), nil
	}

	block, err := consLedger.RetrieveBlockByNumber(height - 1)
	if err != nil {
		panic(fmt.Sprintf("couldn't retrieve last block from ledger: %v", err))
	}

	decision, err := state.ConsenterBlockToDecision(block)
	if err != nil {
		panic(fmt.Sprintf("couldn't read decision from last block: %v", err))
	}

	md := &smartbftprotos.ViewMetadata{}
	if err := proto.Unmarshal(decision.Proposal.Metadata, md); err != nil {
		panic(err)
	}

	header := &state.Header{}
	if err := header.Deserialize(decision.Proposal.Header); err != nil {
		panic(err)
	}

	decisionNumOfLastConfigBlock := header.DecisionNumOfLastConfigBlock
	// A node that was down across a config change restarts from the new config block, whose decision
	// is not in its ledger yet. The last decision in the ledger then points to the config before the
	// change, so take the decision number from the config block instead. The synchronizer does not
	// correct it when it reaches that decision, because the config block is not newer than the one the
	// node started from.
	if lastConfigBlock.Header.Number > 0 {
		if num := decisionNumOfConfigBlock(logger, lastConfigBlock); uint64(num) >= height {
			logger.Infof("Config block number %d is in decision %d, ahead of the ledger height %d; the last decision in the ledger points to config decision %d",
				lastConfigBlock.Header.Number, num, height, decisionNumOfLastConfigBlock)
			decisionNumOfLastConfigBlock = num
		}
	}

	return header.State, md, &decision.Proposal, decision.Signatures, decisionNumOfLastConfigBlock, protoutil.BlockHeaderHash(block.Header)
}

func initialStateFromConfig(config *node_config.ConsenterNodeConfig) *state.State {
	var initState state.State
	for _, shard := range config.Shards {
		initState.Shards = append(initState.Shards, state.ShardTerm{
			Shard: arma_types.ShardID(shard.ShardId),
			Term:  0,
		})
	}

	sort.Slice(initState.Shards, func(i, j int) bool {
		return int(initState.Shards[i].Shard) < int(initState.Shards[j].Shard)
	})

	initialAppContext := &common.BlockHeader{
		Number:       0, // We want the first block to start with 0, this is how we signal bootstrap
		PreviousHash: nil,
		DataHash:     nil,
	}
	initState.AppContext = protoutil.MarshalOrPanic(initialAppContext)

	return &initState
}

func appendGenesisBlock(genesisBlock *common.Block, initState *state.State, consensusLedger *ledger.ConsensusLedger) []byte {
	genesisDigest := protoutil.ComputeBlockDataHash(genesisBlock.GetData())

	lastCommonBlockHeader := &common.BlockHeader{}
	if err := proto.Unmarshal(initState.AppContext, lastCommonBlockHeader); err != nil {
		panic(fmt.Sprintf("Failed unmarshaling app context to BlockHeader from initial state: %v", err))
	}

	lastCommonBlockHeader.DataHash = genesisDigest

	initState.AppContext = protoutil.MarshalOrPanic(lastCommonBlockHeader)

	availableCommonBlocks := []*common.Block{genesisBlock}

	availableCommonBlocks[0].Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = utils.GenesisBlockMetadataBytes()

	genesisProposal := smartbft_types.Proposal{
		Payload: protoutil.MarshalOrPanic(genesisBlock),
		Header: (&state.Header{
			AvailableCommonBlocks: availableCommonBlocks,
			State:                 initState,
			Num:                   0,
		}).Serialize(),
		Metadata: nil,
	}

	block := state.CreateBlockToAppendFromDecision(0, genesisProposal, nil, nil, 0)

	consensusLedger.Append(block)

	return protoutil.BlockHeaderHash(block.Header)
}

func getTxCount(consensusLedger *ledger.ConsensusLedger) uint64 {
	height := consensusLedger.Height()
	if height == 0 {
		return 0
	}
	if height == 1 {
		return 1 // the genesis block has 1 tx
	}
	txCount := uint64(1)
	for height > 0 {
		block, err := consensusLedger.RetrieveBlockByNumber(height - 1)
		if err != nil {
			panic("couldn't retrieve last block from ledger")
		}
		proposal, err := state.BytesToProposal(block.Data.Data[0])
		if err != nil {
			panic("couldn't read proposal from last block")
		}
		header := &state.Header{}
		if err := header.Deserialize(proposal.Header); err != nil {
			panic(err)
		}
		availableBlocksLen := len(header.AvailableCommonBlocks)
		if availableBlocksLen == 0 {
			height--
			continue
		}
		lastAvailableBlock := header.AvailableCommonBlocks[availableBlocksLen-1]
		_, _, txCount, err = ledger.AssemblerBatchIdOrderingInfoAndTxCountFromBlock(lastAvailableBlock)
		if err != nil {
			panic("couldn't retrieve tx count from last available block")
		}
		return txCount
	}
	return txCount
}

func (c *Consensus) clientConfig() comm.ClientConfig {
	var tlsCAs [][]byte

	for _, ci := range c.Config.Consenters {
		for _, tlsCACert := range ci.TLSCACerts {
			tlsCAs = append(tlsCAs, tlsCACert)
		}
	}

	cert := c.Config.TLSCertificateFile

	tlsKey := c.Config.TLSPrivateKeyFile

	cc := comm.ClientConfig{
		AsyncConnect: true,
		KaOpts:       comm.DefaultKeepaliveOptions,
		SecOpts: comm.SecureOptions{
			Key:               tlsKey,
			Certificate:       cert,
			RequireClientCert: true,
			UseTLS:            true,
			ServerRootCAs:     tlsCAs,
			TimeShift:         c.fullConfig.LocalConfig.ClusterConfig.TLSHandshakeTimeShift,
		},
		DialTimeout: time.Second * 5,
		BaOpts:      comm.DefaultBackoffOptions,
	}
	return cc
}

// configureComm configures the cluster members from the consenters of the node's config. The identity of each
// consenter in the cluster is its serialized MSP identity, so the cluster service verifies its auth requests through
// the MSP of its party, whatever its signature scheme.
//
// It panics if a consenter's party has no MSP ID or a consenter's identity does not validate, as buildVerifier does:
// config validation must not commit such a config, so the consenter does not run with one.
func configureComm(c *Consensus) {
	partyMSPIDs := partyMSPIDsOf(c.Config, c.Logger)
	var consenterConfigs []*common.Consenter
	var remotesNodes []comm.RemoteNode
	for _, node := range c.Config.Consenters {
		var tlsCAs [][]byte
		for _, caCert := range node.TLSCACerts {
			tlsCAs = append(tlsCAs, caCert)
		}

		mspID, exists := partyMSPIDs[node.PartyID]
		if !exists {
			c.Logger.Panicf("Failed configuring the cluster members: no MSP ID for the party of consenter %d in the consenter mapping", node.PartyID)
		}
		identity := comm.NewMemberIdentity(mspID, node.SignCert)

		remotesNodes = append(remotesNodes, comm.RemoteNode{
			NodeCerts: comm.NodeCerts{
				Identity:     identity,
				ServerRootCA: tlsCAs,
			},
			NodeAddress: comm.NodeAddress{
				ID:       uint64(node.PartyID),
				Endpoint: node.Endpoint,
			},
		})
		consenterConfigs = append(consenterConfigs, &common.Consenter{
			Identity: identity,
			Id:       uint32(node.PartyID),
		})
	}
	if err := c.ClusterService.ConfigureNodeCerts(consenterConfigs, c.Config.Bundle.MSPManager()); err != nil {
		c.Logger.Panicf("Failed configuring the cluster members: %v", err)
	}
	c.Egress.Reconfigure(remotesNodes)
}

func setupComm(c *Consensus) {
	selfID := getSelfID(c.Config.Consenters, c.PartyID, partyMSPIDsOf(c.Config, c.Logger))
	c.ClusterService = &comm.ClusterService{
		Logger:                           c.Logger,
		CertExpWarningThreshold:          c.fullConfig.LocalConfig.ClusterConfig.CertExpirationWarningThreshold,
		NodeIdentity:                     selfID,
		StepLogger:                       c.Logger,
		MinimumExpirationWarningInterval: time.Hour,
		RequestHandler:                   c,
	}

	authCommMgr := &comm.AuthCommMgr{
		Logger:         c.Logger,
		Signer:         c.Signer,
		SendBufferSize: c.fullConfig.LocalConfig.ClusterConfig.SendBufferSize,
		NodeIdentity:   selfID,
		Connections:    comm.NewConnectionMgr(c.clientConfig()),
	}

	c.Egress = &comm.Egress{
		Logger: c.Logger,
		RPC: &comm.RPC{
			StreamsByType: comm.NewStreamsByType(),
			Timeout:       c.fullConfig.LocalConfig.ClusterConfig.RPCTimeout,
			Logger:        c.Logger,
			Comm:          authCommMgr,
		},
	}

	configureComm(c)

	c.BFT.Comm = c.Egress
}

// getSelfID returns the cluster identity of the consenter of partyID, built as configureComm builds the identities of
// the cluster members.
//
// The self identity is set once, when the communication is set up, and a dynamic reconfiguration does not refresh it.
// It stays valid: the identity is made of the party's MSP ID and the consenter's signing certificate. A party's MSP ID
// never changes, since an organization cannot change its MSP ID and a party cannot move to another organization under
// the same party ID; and a change of the consenter's own signing certificate requires a restart
// (config.IsNodeConfigChangeRestartRequired), which sets the communication up again.
func getSelfID(consenterInfos []node_config.ConsenterInfo, partyID arma_types.PartyID, partyMSPIDs map[arma_types.PartyID]string) []byte {
	for _, ci := range consenterInfos {
		if ci.PartyID == partyID {
			return comm.NewMemberIdentity(partyMSPIDs[partyID], ci.SignCert)
		}
	}
	return nil
}

func CreateConsensusRulesVerifier(config *node_config.ConsenterNodeConfig) *requestfilter.RulesVerifier {
	rv := requestfilter.NewRulesVerifier(nil)
	rv.AddRule(requestfilter.PayloadNotEmptyRule{})
	rv.AddRule(requestfilter.NewMaxSizeFilter(config))
	rv.AddStructureRule(requestfilter.NewSigFilter(config, policies.ChannelWriters))
	return rv
}
