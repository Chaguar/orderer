/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/tools/configtxgen"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/config/generate"
	test_utils "github.com/Chaguar/orderer/test/utils"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/client"
	"github.com/Chaguar/orderer/testutil/configutil"
	"github.com/Chaguar/orderer/testutil/signutil"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/onsi/gomega/gexec"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// txsPerSubmit is the number of transactions that each submitAndPull submits.
const txsPerSubmit = 10

// pullCancelledErr is the error with which a pull of submitAndPull ends: it cancels the pull once every transaction
// arrived.
const pullCancelledErr = "cancelled pull from assembler: %d; pull ended: failed to receive a deliver response: " +
	"rpc error: code = Canceled desc = grpc: the client connection is closing"

// allNodeTypes are the types of all the nodes of a party.
var allNodeTypes = []testutil.NodeType{testutil.Consensus, testutil.Assembler, testutil.Batcher, testutil.Router}

// reconfigNetwork is a running network of one shard that a test reconfigures with config transactions. Its client is
// the client user of submittingParty, which also submits the config transactions, signed by the admins of all the
// parties. It follows the network's config: its sequence, and its last config block, on which the next config update
// builds.
type reconfigNetwork struct {
	dir             string
	netInfo         testutil.ArmaNodesInfoMap
	armaNetwork     *testutil.ArmaNetwork
	readyChan       chan string
	parties         []types.PartyID
	numOfShards     int
	submittingParty types.PartyID
	// uc is the user config of the client of submittingParty. Its TLS CA certificates accumulate the TLS CAs that
	// the reconfigurations add.
	uc *armageddon.UserConfig
	// totalTxNumber counts the transactions submitted so far, config transactions included.
	totalTxNumber int
	// configSeq is the sequence of the network's last config.
	configSeq uint64
	// lastConfigBlockPath holds the network's last config block.
	lastConfigBlockPath string
}

// startReconfigNetwork generates a network of numOfParties parties and one shard with mutual TLS, whose crypto
// material is ECDSA and whose routers all verify client signatures, and starts it.
func startReconfigNetwork(t *testing.T, numOfParties int, submittingParty types.PartyID) *reconfigNetwork {
	return startReconfigNetworkWithKeyAlgorithm(t, numOfParties, submittingParty, cryptogen.ECDSA)
}

// startReconfigNetworkWithKeyAlgorithm is startReconfigNetwork, with crypto material whose keys, CAs and TLS keys
// included, use keyAlgorithm.
func startReconfigNetworkWithKeyAlgorithm(
	t *testing.T, numOfParties int, submittingParty types.PartyID, keyAlgorithm string,
) *reconfigNetwork {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	numOfShards := 1
	netInfo := testutil.CreateNetwork(t, configPath, numOfParties, numOfShards, "mTLS", "mTLS")
	t.Cleanup(netInfo.CleanUp)
	armageddon.NewCLI().Run([]string{
		"generate", "--config", configPath, "--output", dir, "--clientSignatureVerificationRequired",
		"--keyAlgorithm", keyAlgorithm,
	})

	armaBinaryPath, err := gexec.BuildWithEnvironment("github.com/Chaguar/orderer/cmd/arma",
		[]string{"GOPRIVATE=" + os.Getenv("GOPRIVATE")})
	require.NoError(t, err)
	t.Cleanup(gexec.CleanupBuildArtifacts)

	readyChan := make(chan string, len(netInfo))
	armaNetwork := testutil.RunArmaNodes(t, dir, armaBinaryPath, readyChan, netInfo)
	t.Cleanup(armaNetwork.Stop)
	testutil.WaitReady(t, readyChan, len(netInfo), 10)

	parties := make([]types.PartyID, 0, numOfParties)
	for i := 1; i <= numOfParties; i++ {
		parties = append(parties, types.PartyID(i))
	}
	uc, err := testutil.GetUserConfig(dir, submittingParty)
	require.NoError(t, err)

	return &reconfigNetwork{
		dir:                 dir,
		netInfo:             netInfo,
		armaNetwork:         armaNetwork,
		readyChan:           readyChan,
		parties:             parties,
		numOfShards:         numOfShards,
		submittingParty:     submittingParty,
		uc:                  uc,
		lastConfigBlockPath: filepath.Join(dir, "bootstrap", "bootstrap.block"),
	}
}

// raiseRequestMaxBytes raises the batching and the SmartBFT RequestMaxBytes to maxBytes, unless the batching
// RequestMaxBytes is already at least that. The batching RequestMaxBytes is an option of the batchers' memory pool,
// so every batcher enters pending admin and is restarted, while the other nodes restart dynamically.
func (n *reconfigNetwork) raiseRequestMaxBytes(t *testing.T, maxBytes int) {
	start := time.Now()
	current := int(n.reloadLastConfig(t).GetBatchingConfig().GetRequestMaxBytes())
	if maxBytes <= current {
		t.Logf("RequestMaxBytes is already %d, at least %d", current, maxBytes)
		return
	}
	n.submitConfigUpdate(t, func(builder *configutil.ConfigUpdateBuilder) {
		builder.UpdateSmartBFTConfig(t,
			configutil.NewSmartBFTConfig(configutil.SmartBFTConfigName.RequestMaxBytes, strconv.Itoa(maxBytes)))
		builder.UpdateBatchRequestMaxBytes(t, maxBytes)
	})
	n.adminRestart(t, []testutil.NodeType{testutil.Batcher}, n.parties)
	n.waitForDynamicRestart(t,
		[]testutil.NodeType{testutil.Consensus, testutil.Assembler, testutil.Router}, n.parties)
	require.EqualValues(t, maxBytes, n.reloadLastConfig(t).GetBatchingConfig().GetRequestMaxBytes())
	t.Logf("raising RequestMaxBytes from %d to %d took %s", current, maxBytes, time.Since(start))
}

// configTxSizeBound bounds the size of a config transaction of the network while its parties move to
// keyAlgorithm. A config transaction holds the new config and the config update, whose write set is at most the
// config, so it is at most twice the largest config plus the admins' signatures. The largest config holds the
// certificates of keyAlgorithm of every party, and the old ones of the party in transition, so it is at most the
// network's config with keyAlgorithm plus its last one. Both are measured, the first by generating the same
// network with keyAlgorithm, and a quarter is added for the signatures and the envelopes.
func (n *reconfigNetwork) configTxSizeBound(t *testing.T, keyAlgorithm string) int {
	fileSize := func(path string) int {
		info, err := os.Stat(path)
		require.NoError(t, err)
		return int(info.Size())
	}
	otherDir := t.TempDir()
	armageddon.NewCLI().Run([]string{
		"generate", "--config", filepath.Join(n.dir, "config.yaml"), "--output", otherDir, "--keyAlgorithm", keyAlgorithm,
	})
	otherConfig := fileSize(filepath.Join(otherDir, "bootstrap", "bootstrap.block"))
	lastConfig := fileSize(n.lastConfigBlockPath)
	bound := 2 * (otherConfig + lastConfig) * 5 / 4
	t.Logf("config sizes: %s %d bytes, last %d bytes; RequestMaxBytes bound %d",
		keyAlgorithm, otherConfig, lastConfig, bound)
	return bound
}

// submitAndPull submits txsPerSubmit transactions signed by the client, and pulls all the blocks from the assembler
// of every party, verifying each against the consenters of the config it was ordered under.
func (n *reconfigNetwork) submitAndPull(t *testing.T, label string) {
	start := time.Now()
	n.reloadClientTLS(t)
	signer, certBytes, err := testutil.LoadCryptoMaterialsFromDir(t, n.uc.MSPDir)
	require.NoError(t, err)

	broadcastClient := client.NewBroadcastTxClient(n.uc, 10*time.Second)
	defer broadcastClient.Stop()
	for range txsPerSubmit {
		txContent := tx.PrepareTxWithTimestamp(n.totalTxNumber, 64, []byte("sessionNumber"))
		env := tx.CreateSignedStructuredEnvelope(txContent, signer, certBytes, n.submittingOrg())
		require.NotNil(t, env)
		require.NoError(t, broadcastClient.SendTx(env))
		n.totalTxNumber++
	}

	statusUnknown := common.Status_UNKNOWN
	test_utils.PullFromAssemblers(t, &test_utils.BlockPullerOptions{
		UserConfig:        n.uc,
		Parties:           n.parties,
		Transactions:      n.totalTxNumber,
		Timeout:           120,
		ErrString:         pullCancelledErr,
		Status:            &statusUnknown,
		Signer:            signutil.CreateTestSigner(t, n.submittingOrg(), n.dir),
		Verifier:          test_utils.BuildNodeSigVerifier(t, n.dir),
		UpdatableVerifier: true,
	})
	t.Logf("submit and pull %s took %s", label, time.Since(start))
}

// reloadClientTLS loads the client's TLS certificate and key from its crypto material on disk, which a reconfiguration
// of submittingParty may replace.
func (n *reconfigNetwork) reloadClientTLS(t *testing.T) {
	tlsDir := filepath.Join(n.orgDir(n.submittingParty), "users", fmt.Sprintf("client@%s", n.submittingOrg()), "tls")
	var err error
	n.uc.TLSPrivateKey, err = utils.ReadPem(filepath.Join(tlsDir, "client.key"))
	require.NoError(t, err)
	n.uc.TLSCertificate, err = utils.ReadPem(filepath.Join(tlsDir, "client.crt"))
	require.NoError(t, err)
}

// submitConfigUpdate builds a config update on the network's last config block with update, has the admins of all
// the parties sign it, submits it, and raises configSeq to the config it creates.
func (n *reconfigNetwork) submitConfigUpdate(t *testing.T, update func(*configutil.ConfigUpdateBuilder)) {
	builder := configutil.NewConfigUpdateBuilder(t, n.dir, n.lastConfigBlockPath)
	update(builder)
	env := configutil.CreateConfigTX(t, n.dir, n.parties, int(n.submittingParty), builder.ConfigUpdatePBData(t))
	require.NotNil(t, env)
	broadcastClient := client.NewBroadcastTxClient(n.uc, 10*time.Second)
	defer broadcastClient.Stop()
	require.NoError(t, broadcastClient.SendTxTo(env, n.submittingParty))
	n.totalTxNumber++
	n.configSeq++
}

// adminRestart waits for the nodes of nodeTypes of parties to enter pending admin, and restarts them, as
// their admin does.
func (n *reconfigNetwork) adminRestart(t *testing.T, nodeTypes []testutil.NodeType, parties []types.PartyID) {
	testutil.WaitForPendingAdminByTypeAndParty(t, n.netInfo, nodeTypes, parties)
	var restarted int
	for _, node := range n.netInfo {
		if slices.Contains(nodeTypes, node.NodeType) && slices.Contains(parties, node.PartyId) {
			node.StopArmaNode()
			node.RestartArmaNode(t, n.readyChan)
			restarted++
		}
	}
	testutil.WaitReady(t, n.readyChan, restarted, 10)
}

// waitForDynamicRestart waits for the nodes of nodeTypes of parties to restart dynamically with the network's last
// config, and saves that config's block.
func (n *reconfigNetwork) waitForDynamicRestart(t *testing.T, nodeTypes []testutil.NodeType, parties []types.PartyID) {
	testutil.WaitForRelaunchByTypeAndParty(t, n.netInfo, nodeTypes, parties, n.configSeq)
	n.reloadLastConfig(t)
}

// partyConfig returns the config of party in the network's last config.
func (n *reconfigNetwork) partyConfig(t *testing.T, party types.PartyID) *ordererpb.PartyConfig {
	for _, partyConfig := range n.reloadLastConfig(t).GetPartiesConfig() {
		if partyConfig.PartyID == uint32(party) {
			return partyConfig
		}
	}
	require.Failf(t, "party not found", "party %d is not in the last config", party)
	return nil
}

// reloadLastConfig reads the network's last config from the router of submittingParty, saves its block as the one
// the next config update builds on, and returns its shared config.
func (n *reconfigNetwork) reloadLastConfig(t *testing.T) *ordererpb.SharedConfig {
	logger := testutil.CreateLoggerForModule(t, "ReadConfigRouter", zap.DebugLevel)
	routerConfig, lastConfigBlock, err := config.ReadConfig(routerLocalConfigPath(n.dir, n.submittingParty), logger)
	require.NoError(t, err)
	n.lastConfigBlockPath = filepath.Join(n.dir, fmt.Sprintf("config%d.block", n.configSeq))
	require.NoError(t, configtxgen.WriteOutputBlock(lastConfigBlock, n.lastConfigBlockPath))

	ordererConfig, exists := routerConfig.ExtractRouterConfig(lastConfigBlock).Bundle.OrdererConfig()
	require.True(t, exists)
	sharedConfig := &ordererpb.SharedConfig{}
	require.NoError(t, proto.Unmarshal(ordererConfig.ConsensusMetadata(), sharedConfig))
	return sharedConfig
}

// partyNetworkConfig returns the network config of party alone, with the endpoints of its nodes, from which
// GenerateCryptoConfigWithProfile generates new crypto material for it.
func (n *reconfigNetwork) partyNetworkConfig(party types.PartyID) *generate.Network {
	endpoint := func(nodeType testutil.NodeType, shard types.ShardID) string {
		return n.netInfo[testutil.NodeName{PartyID: party, NodeType: nodeType, ShardID: shard}].Listener.Addr().String()
	}
	var batchersEndpoints []string
	for shard := types.ShardID(1); int(shard) <= n.numOfShards; shard++ {
		batchersEndpoints = append(batchersEndpoints, endpoint(testutil.Batcher, shard))
	}
	return &generate.Network{Parties: []generate.Party{{
		ID:                party,
		RouterEndpoint:    endpoint(testutil.Router, 0),
		ConsenterEndpoint: endpoint(testutil.Consensus, 0),
		BatchersEndpoints: batchersEndpoints,
		AssemblerEndpoint: endpoint(testutil.Assembler, 0),
	}}}
}

// otherParties returns the parties of the network but party.
func (n *reconfigNetwork) otherParties(party types.PartyID) []types.PartyID {
	return slices.DeleteFunc(slices.Clone(n.parties), func(p types.PartyID) bool { return p == party })
}

func (n *reconfigNetwork) orgDir(party types.PartyID) string {
	return filepath.Join(n.dir, "crypto", "ordererOrganizations", fmt.Sprintf("org%d", party))
}

func (n *reconfigNetwork) submittingOrg() string {
	return fmt.Sprintf("org%d", n.submittingParty)
}

// routerLocalConfigPath returns the path of the local config of the router of party, in dir.
func routerLocalConfigPath(dir string, party types.PartyID) string {
	return filepath.Join(dir, "config", fmt.Sprintf("party%d", party), "local_config_router.yaml")
}
