/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package assembler

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/protoutil/identity"
	"github.com/Chaguar/orderer/common/configack"
	"github.com/Chaguar/orderer/common/controlevent"
	"github.com/Chaguar/orderer/common/operations"
	commonsync "github.com/Chaguar/orderer/common/synchronizer"
	"github.com/Chaguar/orderer/common/types"
	common_utils "github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/node/assembler/synchronizer"
	node_config "github.com/Chaguar/orderer/node/config"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/delivery"
	node_ledger "github.com/Chaguar/orderer/node/ledger"
	protos "github.com/Chaguar/orderer/node/protos/comm"
	"github.com/Chaguar/orderer/node/utils"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
)

// decisionsPerReport is how far the committed decision must advance before the assembler reports it to the
// consenters again.
const decisionsPerReport = 100

type Net interface {
	Stop()
	Address() string
}

type Assembler struct {
	logger       *flogging.FabricLogger
	ledger       node_ledger.AssemblerLedgerReaderWriter
	mainExitChan chan struct{}

	lock                  sync.RWMutex
	collator              Collator
	prefetcher            PrefetcherController
	status                utils.NodeStatus
	net                   Net
	signer                identity.SignerSerializer
	assemblerNodeConfig   *node_config.AssemblerNodeConfig
	configuration         *config.Configuration
	lastConfigBlockNumber uint64
	metrics               *Metrics
	ds                    *AssemblerDeliverService
	reporter              *DecisionReporter
	opsSystem             *operations.System
	configAcker           configack.Sender
	// componentsRunning is set when initFromConfig starts the prefetcher, collator and reporter, and cleared when
	// SoftStop or Stop stops them.
	componentsRunning bool

	// ctx is cancelled by Stop. It stops a sync in progress, and once it is cancelled no work that uses the ledger
	// begins, and the assembler does not start its components or its service.
	ctx    context.Context
	cancel context.CancelFunc
	// inProgress counts the Start and syncs in progress; Stop waits for them before it closes the ledger.
	inProgress sync.WaitGroup

	// Set by NewDefaultAssembler, for Start and for applying a new config.
	configBlock             *common.Block
	prefetchIndexFactory    PrefetchIndexerFactory
	prefetcherFactory       PrefetcherFactory
	batchBringerFactory     BatchBringerFactory
	consensusBringerFactory delivery.ConsensusBringerFactory
	synchronizerFactory     synchronizer.SynchronizerFactory
	verifierFactory         commonsync.VerifierFactory
}

func (a *Assembler) Broadcast(server orderer.AtomicBroadcast_BroadcastServer) error {
	return errors.New("should not be used")
}

func (a *Assembler) Deliver(server orderer.AtomicBroadcast_DeliverServer) error {
	return a.ds.Deliver(server)
}

// GetTxCount returns the number of transactions the assembler stored in the ledger. This method is used only in testing.
func (a *Assembler) GetTxCount() uint64 {
	a.lock.RLock()
	defer a.lock.RUnlock()
	return a.collator.Ledger.(node_ledger.AssemblerLedgerReaderWriter).GetTxCount()
}

// LedgerHeight returns the current height of the assembler's ledger (number of committed blocks).
func (a *Assembler) LedgerHeight() uint64 {
	a.lock.RLock()
	defer a.lock.RUnlock()
	return a.ledger.LedgerReader().Height()
}

// Stop stops the assembler and all its components. It may be called at any time after NewDefaultAssembler: before
// Start, or while Start syncs the ledger, which it then ends.
func (a *Assembler) Stop() {
	// Cancel under the lock, so that no work begins after the wait below.
	a.lock.Lock()
	a.cancel()
	a.lock.Unlock()
	a.inProgress.Wait()

	a.lock.Lock()
	defer a.lock.Unlock()

	state := a.status.GetState()
	if state == utils.StateStopped {
		return
	}

	a.logger.Infof("Stopping assembler")

	a.stopComponents()
	if a.configAcker != nil {
		a.configAcker.Stop()
	}
	a.metrics.StopMetricsTracker()
	a.opsSystem.Stop()
	if a.net != nil {
		a.net.Stop()
	}
	a.ledger.Close()

	a.status.SetState(utils.StateStopped)
	a.logger.Info("Assembler has been stopped")
	// close the whole process.
	close(a.mainExitChan)
}

func (a *Assembler) SoftStop() {
	a.lock.Lock()
	defer a.lock.Unlock()

	if !a.componentsRunning {
		return
	}

	a.logger.Infof("Initiating soft stop of assembler")
	a.stopComponents()

	a.status.SetState(utils.StateSoftStopped)
	a.logger.Warnf("Assembler has been partially stopped, delivery service is available. Pending restart")
}

// stopComponents stops the prefetcher, collator and reporter, if they run. It must be called with a.lock held.
func (a *Assembler) stopComponents() {
	if !a.componentsRunning {
		return
	}
	a.prefetcher.Stop()
	a.collator.Stop()
	a.reporter.Stop()
	a.componentsRunning = false
}

func (a *Assembler) ConfigBlockNumber() uint64 {
	return a.lastConfigBlockNumber
}

func NewDefaultAssembler(
	logger *flogging.FabricLogger,
	net Net,
	nodeConfig *node_config.AssemblerNodeConfig,
	configuration *config.Configuration,
	configBlock *common.Block,
	mainExitChan chan struct{},
	assemblerLedgerFactory node_ledger.AssemblerLedgerFactory,
	prefetchIndexFactory PrefetchIndexerFactory,
	prefetcherFactory PrefetcherFactory,
	batchBringerFactory BatchBringerFactory,
	consensusBringerFactory delivery.ConsensusBringerFactory,
	signer identity.SignerSerializer,
	synchronizerFactory synchronizer.SynchronizerFactory,
	verifierFactory commonsync.VerifierFactory,
) *Assembler {
	logger.Infof("Creating assembler, party: %d, address: %s", nodeConfig.PartyId, nodeConfig.ListenAddress)
	if configBlock == nil {
		logger.Panicf("Error creating Assembler%d, config block is nil", nodeConfig.PartyId)
		return nil
	}
	if configBlock.Header == nil {
		logger.Panicf("Error creating Assembler%d, config block header is nil", nodeConfig.PartyId)
		return nil
	}
	if verifierFactory == nil {
		logger.Panicf("Error creating Assembler%d, verifier factory is nil", nodeConfig.PartyId)
		return nil
	}

	ledger, err := assemblerLedgerFactory.Create(logger, nodeConfig.Directory)
	if err != nil {
		logger.Panicf("Failed creating assembler: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	assembler := &Assembler{
		logger:                  logger,
		ledger:                  ledger,
		mainExitChan:            mainExitChan,
		status:                  utils.NodeStatus{},
		metrics:                 NewMetrics(nodeConfig, ledger.Metrics(), logger),
		signer:                  signer,
		assemblerNodeConfig:     nodeConfig,
		configuration:           configuration,
		ctx:                     ctx,
		cancel:                  cancel,
		net:                     net,
		configBlock:             configBlock,
		prefetchIndexFactory:    prefetchIndexFactory,
		prefetcherFactory:       prefetcherFactory,
		batchBringerFactory:     batchBringerFactory,
		consensusBringerFactory: consensusBringerFactory,
		synchronizerFactory:     synchronizerFactory,
		verifierFactory:         verifierFactory,
	}

	assembler.opsSystem = operations.NewOperationsSystem(*assembler.assemblerNodeConfig.Operations, *assembler.assemblerNodeConfig.Metrics)
	if err := assembler.opsSystem.Start(); err != nil {
		assembler.logger.Panicf("failed to start operations subsystem: %s", err)
	}
	RegisterHealthCheckers(assembler)

	assembler.logger.Infof("Prometheus serving on URL: %s", operations.PrometheusMetricsServiceURL(assembler.opsSystem, assembler.logger))
	assembler.logger.Infof("Health check serving on URL: %s", operations.HealthCheckServiceURL(assembler.opsSystem, assembler.logger))
	assembler.logger.Infof("Logging spec service serving on URL: %s", operations.LogSpecServiceURL(assembler.opsSystem, assembler.logger))
	assembler.logger.Infof("Version info serving on URL: %s", operations.VersionInfoServiceURL(assembler.opsSystem, assembler.logger))
	assembler.metrics.StartMetricsTracker()

	return assembler
}

// Start syncs the ledger up to the config block, if it is behind it, then builds and starts the assembler's
// components. It returns early, without starting them, if Stop is called. Call it once, before StartAssemblerService.
func (a *Assembler) Start() {
	if !a.begin() {
		a.logger.Infof("Assembler is stopping, not starting it")
		return
	}
	defer a.inProgress.Done()

	if !a.initLedger(a.configBlock, a.assemblerNodeConfig) {
		a.logger.Infof("Assembler was stopped while initializing its ledger")
		return
	}

	// todo - take last config block from ledger and bootstrap the assembler with it

	a.initFromConfig(a.assemblerNodeConfig, a.configuration, a.configBlock)
}

// begin counts work that uses the ledger in inProgress, unless Stop was called; it returns whether it did. The caller
// must call a.inProgress.Done when the work ends.
func (a *Assembler) begin() bool {
	a.lock.Lock()
	defer a.lock.Unlock()

	if a.ctx.Err() != nil {
		return false
	}
	a.inProgress.Add(1)
	return true
}

func (a *Assembler) initFromConfig(nodeConfig *node_config.AssemblerNodeConfig, configuration *config.Configuration, configBlock *common.Block) {
	a.lock.Lock()
	defer a.lock.Unlock()

	if a.ctx.Err() != nil {
		a.logger.Infof("Assembler is stopping, not initializing it")
		return
	}

	configSequence := nodeConfig.Bundle.ConfigtxValidator().Sequence()

	a.logger.Infof("Initializing assembler with config sequence number: %d, assembler ledger height: %d", configSequence, a.ledger.LedgerReader().Height())
	a.status.Set(utils.StateInitializing, configSequence)

	a.assemblerNodeConfig = nodeConfig
	a.configuration = configuration

	consenter, err := nodeConfig.OwnConsenter()
	if err != nil {
		a.logger.Panicf("Failed finding the consenter of the assembler's party: %v", err)
	}

	var tlsCAsOfConsenter [][]byte
	for _, rawTLSCert := range consenter.TLSCACerts {
		tlsCAsOfConsenter = append(tlsCAsOfConsenter, rawTLSCert)
	}
	connInfo := &configack.ConnectionInfo{
		TLSCert:           a.assemblerNodeConfig.TLSCertificateFile,
		TLSKey:            a.assemblerNodeConfig.TLSPrivateKeyFile,
		ConsensusEndpoint: consenter.Endpoint,
		ConsensusRootCAs:  tlsCAsOfConsenter,
		PartyID:           a.assemblerNodeConfig.PartyId,
		NodeType:          protos.NodeType_ASSEMBLER,
		Shard:             0,
	}
	a.configAcker = configack.NewSender(connInfo, a.logger)

	shardIds := shardsFromAssemblerConfig(nodeConfig)
	partyIds := partiesFromAssemblerConfig(nodeConfig)
	batchFrontier, err := a.ledger.BatchFrontier(shardIds, partyIds, nodeConfig.RestartLedgerScanTimeout)
	if err != nil {
		a.logger.Panicf("Failed fetching batch frontier: %v", err)
	}
	a.logger.Infof("Starting with BatchFrontier: %s", node_ledger.BatchFrontierToString(batchFrontier))

	index := a.prefetchIndexFactory.Create(shardIds, partyIds, a.logger, nodeConfig.PrefetchEvictionTtl, nodeConfig.PrefetchBufferMemoryBytes, nodeConfig.BatchRequestsChannelSize, &DefaultTimerFactory{}, &DefaultBatchCacheFactory{}, &DefaultPartitionPrefetchIndexerFactory{}, nodeConfig.PopWaitMonitorTimeout, a.metrics)
	br := a.batchBringerFactory.Create(batchFrontier, nodeConfig, a.signer, a.logger)

	a.prefetcher = a.prefetcherFactory.Create(shardIds, partyIds, index, br, a.metrics, a.logger)

	channelID := nodeConfig.Bundle.ConfigtxValidator().ChannelID()
	baReplicator := a.consensusBringerFactory.Create(channelID, consenter.TLSCACerts, nodeConfig.TLSPrivateKeyFile, nodeConfig.TLSCertificateFile, consenter.Endpoint, a.ledger, a.signer, a.logger)
	lastOrderingInfo, err := a.ledger.LastOrderingInfo()
	if err != nil {
		a.logger.Panicf("Failed reading the ordering info of the last block: %v", err)
	}
	senderFactory := &controlevent.SenderFactory{}
	senders := make([]controlevent.Sender, 0, len(nodeConfig.Consenters))
	for _, c := range nodeConfig.Consenters {
		senders = append(senders, senderFactory.CreateSender(nodeConfig.TLSPrivateKeyFile, nodeConfig.TLSCertificateFile, c))
	}
	a.reporter = NewDecisionReporter(a.logger, nodeConfig.PartyId, types.ConfigSequence(configSequence), a.signer, senders, decisionsPerReport, lastOrderingInfo)

	a.collator = Collator{
		Shards:                            shardIds,
		OrderedBatchAttestationReplicator: baReplicator,
		Index:                             index,
		Logger:                            a.logger,
		Ledger:                            a.ledger,
		ShardCount:                        len(nodeConfig.Shards),
		ConfigProcessor:                   a,
		Metrics:                           a.metrics,
		DecisionReporter:                  a.reporter,
	}

	a.ds = NewAssemblerDeliverService(a.ledger.LedgerReader(), a.logger, nodeConfig, a.metrics.deliverMetrics)
	a.lastConfigBlockNumber = configBlock.GetHeader().GetNumber()

	a.reporter.Start()
	a.prefetcher.Start()
	a.collator.Run()
	a.componentsRunning = true

	a.logger.Infof("Assembler initialized successfully with config sequence number: %d", configSequence)
}

// initLedger brings the ledger up to the config block. It returns false if Stop was called before the ledger got
// there.
func (a *Assembler) initLedger(configBlock *common.Block, nodeConfig *node_config.AssemblerNodeConfig) bool {
	ledgerHeight := a.ledger.LedgerReader().Height()
	configBlockNumber := configBlock.GetHeader().GetNumber()
	a.logger.Infof("Initializing assembler ledger, current height: %d, config block number: %d", ledgerHeight, configBlockNumber)

	// update metrics with current ledger state before syncing
	// (genesis and synced blocks are updated in AppendConfig/AppendBlock)
	if ledgerHeight > 0 {
		var transactionCount uint64
		block, err := a.ledger.LedgerReader().RetrieveBlockByNumber(ledgerHeight - 1)
		if err != nil {
			a.logger.Panicf("error while fetching last block from ledger %v", err)
		}
		_, _, transactionCount, err = node_ledger.AssemblerBatchIdOrderingInfoAndTxCountFromBlock(block)
		if err != nil {
			a.logger.Panicf("error while fetching last block ordering info %v", err)
		}
		a.ledger.Metrics().TransactionCount.Add(float64(transactionCount))
		a.ledger.Metrics().BlocksCount.Add(float64(ledgerHeight))
	}

	if configBlockNumber == 0 && ledgerHeight == 0 {
		// append config block only if it is the genesis block and the ledger is empty.
		configBlock.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = common_utils.GenesisBlockMetadataBytes()
		ordInfo := &state.OrderingInformation{
			CommonBlock: configBlock,
			DecisionNum: 0,
			BatchIndex:  0,
			BatchCount:  1,
		}
		a.ledger.AppendConfig(ordInfo)
		a.logger.Infof("Appended genesis block, header digest: %s", hex.EncodeToString(protoutil.BlockHeaderHash(configBlock.GetHeader())))
	} else if configBlockNumber >= ledgerHeight {
		a.logger.Infof("Creating assembler synchronizer to sync to config block number %d, current ledger height is %d", configBlockNumber, ledgerHeight)
		if err := a.sync(configBlockNumber+1, configBlock, nodeConfig); err != nil {
			if a.ctx.Err() != nil {
				return false // Stop was called
			}
			a.logger.Panicf("error while syncing to config block %v", err)
		}
	} else {
		a.logger.Infof("Assembler is starting with config block already in the ledger, config block number: %d, current ledger height: %d", configBlockNumber, ledgerHeight)
	}

	ledgerHeight = a.ledger.LedgerReader().Height()
	if ledgerHeight == 0 {
		a.logger.Panicf("Assembler ledger is empty after initialization, this should not happen")
	}

	a.logger.Infof("Ledger was initialized, current ledger height: %d", ledgerHeight)
	return true
}

// sync pulls blocks from the other assemblers until the ledger reaches targetHeight. Stop ends it with an error that
// wraps context.Canceled, and waits for it to return. It must be called without a.lock held.
func (a *Assembler) sync(targetHeight uint64, configBlock *common.Block, nodeConfig *node_config.AssemblerNodeConfig) error {
	if !a.begin() {
		return a.ctx.Err()
	}
	defer a.inProgress.Done()

	synchronizer := a.synchronizerFactory.CreateSynchronizer(
		a.logger,
		uint64(nodeConfig.PartyId),
		*a.configuration.LocalConfig.ClusterConfig,
		&AssemblerSupportAdapter{assembler: a},
		factory.GetDefault(),
		targetHeight,
		configBlock,
		a.verifierFactory,
	)
	return synchronizer.Sync(a.ctx)
}

func NewAssembler(nodeConfig *node_config.AssemblerNodeConfig, configuration *config.Configuration, configBlock *common.Block, mainExitChan chan struct{}, logger *flogging.FabricLogger, signer identity.SignerSerializer) *Assembler {
	return NewDefaultAssembler(
		logger,
		nil,
		nodeConfig,
		configuration,
		configBlock,
		mainExitChan,
		&node_ledger.DefaultAssemblerLedgerFactory{},
		&DefaultPrefetchIndexerFactory{},
		&DefaultPrefetcherFactory{},
		&DefaultBatchBringerFactory{},
		&delivery.DefaultConsensusBringerFactory{},
		signer,
		&synchronizer.SynchronizerCreator{},
		&synchronizer.AssemblerBlockVerifierCreator{},
	)
}

func (a *Assembler) Address() string {
	a.lock.RLock()
	defer a.lock.RUnlock()
	if a.net == nil {
		return ""
	}

	return a.net.Address()
}

func (a *Assembler) StartAssemblerService() {
	a.lock.Lock()
	defer a.lock.Unlock()

	if a.ctx.Err() != nil {
		a.logger.Infof("Assembler is stopping, not starting its service")
		return
	}
	srv := utils.CreateGRPCAssembler(a.assemblerNodeConfig)
	a.net = srv
	orderer.RegisterAtomicBroadcastServer(srv.Server(), a)
	go func() {
		address := srv.Address()
		a.logger.Infof("Assembler network service is starting on %s", address)
		err := srv.Start()
		if err != nil {
			panic(err)
		}
		a.logger.Infof("Assembler network service on %s has been stopped", address)
	}()

	a.status.SetState(utils.StateRunning)
}

func (a *Assembler) GetStatus() utils.NodeStatus {
	a.lock.RLock()
	defer a.lock.RUnlock()
	return a.status
}

func (a *Assembler) ProcessNewConfigBlock(configBlock *common.Block) {
	a.logger.Infof("Processing new config block number %d", configBlock.Header.Number)

	a.SoftStop()

	// extract new configuration and check if it can be applied.
	if a.configuration == nil {
		a.logger.Panicf("Current configuration is nil, cannot process new config block")
	}

	newConfiguration, configSeq, err := a.configuration.NewUpdatedConfigurationFromBlock(configBlock)
	if err != nil {
		a.logger.Panicf("Failed to apply last config: %v", err)
	}

	// send ack to the consensus node, and wait for its response before applying the new config
	if err := a.configAcker.SubmitConfigAck(configSeq); err != nil {
		// the assembler is being stopped; applying the new config would start it up again.
		if errors.Is(err, configack.ErrSenderStopped) {
			a.logger.Infof("assembler is stopping, aborting reconfiguration on config sequence %d", configSeq)
			return
		}
		a.logger.Warnf("did not receive the consenter's response to the ConfigAck for config sequence %d, proceeding with the new config: %v", configSeq, err)
	}

	// check if config can be applied
	adminRequired, err := a.checkNewConfiguration(newConfiguration)
	if err != nil {
		a.logger.Panicf("Failed to check if new configuration can be applied: %v", err)
	}
	if adminRequired {
		a.logger.Warnf("Pending admin action to apply new config. Assembler's deliver service remains available.")
		a.lock.Lock()
		a.status.SetState(utils.StatePendingAdmin)
		a.lock.Unlock()
		return
	}

	// apply new config and restart assembler
	newAssemblerNodeConfig := newConfiguration.ExtractAssemblerConfig(configBlock)

	newConfigSeq := newAssemblerNodeConfig.Bundle.ConfigtxValidator().Sequence()
	currentConfigSeq := a.assemblerNodeConfig.Bundle.ConfigtxValidator().Sequence()
	a.logger.Infof("Applying new config with sequence %d (current: %d), assembler will be restarted dynamically", newConfigSeq, currentConfigSeq)

	a.lock.Lock()
	a.net.Stop()
	a.lock.Unlock()

	a.initFromConfig(newAssemblerNodeConfig, newConfiguration, configBlock)
	a.StartAssemblerService()

	a.logger.Infof("Assembler started with new config sequence %d, listening on %s", newConfigSeq, a.Address())
}

func (a *Assembler) checkNewConfiguration(newConfiguration *config.Configuration) (bool, error) {
	//  check if party is evicted in the new configuration. If yes, an admin action is required.
	evicted, err := config.IsPartyEvicted(a.assemblerNodeConfig.PartyId, newConfiguration)
	if err != nil {
		return false, fmt.Errorf("failed to check if assembler's party was evicted in the new configuration: %w", err)
	}
	if evicted {
		a.logger.Warnf("Assembler's party %d was evicted in the new configuration", a.assemblerNodeConfig.PartyId)
		return true, nil
	}

	// check if there is a change that requires admin's action.
	currPartyConfig, err := config.FindParty(a.assemblerNodeConfig.PartyId, a.configuration)
	if err != nil {
		return false, fmt.Errorf("failed to find party %d in current configuration: %w", a.assemblerNodeConfig.PartyId, err)
	}
	if currPartyConfig == nil {
		return false, fmt.Errorf("current configuration does not contain party %d", a.assemblerNodeConfig.PartyId)
	}

	newPartyConfig, err := config.FindParty(a.assemblerNodeConfig.PartyId, newConfiguration)
	if err != nil {
		return false, fmt.Errorf("failed to find party %d in new configuration: %w", a.assemblerNodeConfig.PartyId, err)
	}
	if newPartyConfig == nil {
		return false, fmt.Errorf("new configuration does not contain party %d", a.assemblerNodeConfig.PartyId)
	}

	requireRestart, err := config.IsNodeConfigChangeRestartRequired(currPartyConfig.AssemblerConfig, newPartyConfig.AssemblerConfig, a.logger)
	if err != nil {
		return false, fmt.Errorf("failed to check if node config change requires restart: %w", err)
	}
	if requireRestart {
		a.logger.Warnf("Assembler's identity was changed in the new configuration")
		return true, nil
	}

	return false, nil
}
