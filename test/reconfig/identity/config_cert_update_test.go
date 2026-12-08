/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config"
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
)

var caFolders = map[string]struct{}{
	"ca":         {},
	"tlsca":      {},
	"cacerts":    {},
	"tlscacerts": {},
}

// TestChangePartyCertificates verifies that updating a party's certificates via a config update succeeds,
// and that the party can continue processing transactions after the config update with the new certificates.
func TestChangePartyCertificates(t *testing.T) {
	// Prepare Arma config and crypto and get the genesis block
	dir, err := os.MkdirTemp("", t.Name())
	require.NoError(t, err)
	defer os.RemoveAll(dir)

	configPath := filepath.Join(dir, "config.yaml")
	numOfParties := 4
	numOfShards := 2
	submittingParty := types.PartyID(2)
	submittingOrg := fmt.Sprintf("org%d", submittingParty)
	partyToUpdate := types.PartyID(1)
	updateOrg := fmt.Sprintf("org%d", partyToUpdate)

	netInfo := testutil.CreateNetwork(t, configPath, numOfParties, numOfShards, "mTLS", "mTLS")
	defer netInfo.CleanUp()
	require.NotNil(t, netInfo)

	armageddon.NewCLI().Run([]string{"generate", "--config", configPath, "--output", dir})

	configFilePath := filepath.Join(dir, fmt.Sprintf("config/party%d/local_config_router.yaml", types.PartyID(submittingParty)))
	conf, _, err := config.LoadLocalConfig(configFilePath, testutil.CreateLoggerForModule(t, "LoadLocalConfigRouter", zap.DebugLevel))
	require.NoError(t, err)

	// Modify the router configuration to require client signature verification.
	conf.NodeLocalConfig.GeneralConfig.ClientSignatureVerificationRequired = true
	utils.WriteToYAML(conf.NodeLocalConfig, configFilePath)

	armaBinaryPath, err := gexec.BuildWithEnvironment("github.com/Chaguar/orderer/cmd/arma", []string{"GOPRIVATE=" + os.Getenv("GOPRIVATE")})
	defer gexec.CleanupBuildArtifacts()
	require.NoError(t, err)
	require.NotNil(t, armaBinaryPath)

	// Start Arma nodes
	numOfArmaNodes := len(netInfo)
	readyChan := make(chan string, numOfArmaNodes)
	armaNetwork := testutil.RunArmaNodes(t, dir, armaBinaryPath, readyChan, netInfo)
	defer armaNetwork.Stop()

	testutil.WaitReady(t, readyChan, numOfArmaNodes, 10)

	parties := make([]types.PartyID, 0, numOfParties)
	for i := 1; i <= numOfParties; i++ {
		parties = append(parties, types.PartyID(i))
	}

	nonUpdatedParties := make([]types.PartyID, 0, len(parties)-1)
	for _, party := range parties {
		if party != partyToUpdate {
			nonUpdatedParties = append(nonUpdatedParties, party)
		}
	}

	uc, err := testutil.GetUserConfig(dir, submittingParty)
	require.NoError(t, err)

	totalTxNumber := 10
	// Send transactions to all parties to ensure network is operational before config update
	signer, certBytes, err := testutil.LoadCryptoMaterialsFromDir(t, uc.MSPDir)
	require.NoError(t, err)
	broadcastClient := client.NewBroadcastTxClient(uc, 10*time.Second)

	for i := range totalTxNumber {
		txContent := tx.PrepareTxWithTimestamp(i+totalTxNumber, 64, []byte("sessionNumber"))
		env := tx.CreateSignedStructuredEnvelope(txContent, signer, certBytes, submittingOrg)
		err = broadcastClient.SendTx(env)
		require.NoError(t, err)
	}
	pullRequestSigner := signutil.CreateTestSigner(t, submittingOrg, dir)
	statusUnknown := common.Status_UNKNOWN
	// Pull blocks to verify all transactions are included
	test_utils.PullFromAssemblers(t, &test_utils.BlockPullerOptions{
		UserConfig:   uc,
		Parties:      parties,
		Transactions: totalTxNumber,
		ErrString:    "cancelled pull from assembler: %d; pull ended: failed to receive a deliver response: rpc error: code = Canceled desc = grpc: the client connection is closing",
		Timeout:      120,
		Status:       &statusUnknown,
		Signer:       pullRequestSigner,
	})

	// Create config update to change a party's certificates
	configUpdateBuilder := configutil.NewConfigUpdateBuilder(t, dir, filepath.Join(dir, "bootstrap", "bootstrap.block"))

	nodesIPs := testutil.GetNodesIPsFromNetInfo(netInfo)
	require.NotNil(t, nodesIPs)

	tlsCACertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "tlsca", fmt.Sprintf("tls%s-CA-cert.pem", updateOrg))
	tlsCAPrivKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "tlsca", "priv_sk")

	signCACertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "ca", fmt.Sprintf("%s-CA-cert.pem", updateOrg))
	signCAPrivKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "ca", "priv_sk")

	// Update the router TLS certs in the config
	newRouterTlsCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "router", "tls", "server.crt")
	newRouterTlsKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "router", "tls", "server.key")
	newRouterTlsCertBytes, err := armageddon.CreateNewCertificateFromCA(tlsCACertPath, tlsCAPrivKeyPath, "tls", "router",
		newRouterTlsCertPath, newRouterTlsKeyPath, nodesIPs)
	require.NoError(t, err)
	configUpdateBuilder.UpdateRouterTLSCert(t, partyToUpdate, newRouterTlsCertBytes)

	// Update the router signing certs in the config
	newRouterSignCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "router", "msp", "signcerts", "router-cert.pem")
	newRouterSignKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "router", "msp", "keystore", "priv_sk")
	newRouterSignCertBytes, err := armageddon.CreateNewCertificateFromCA(
		signCACertPath, signCAPrivKeyPath, "sign", "router",
		newRouterSignCertPath, newRouterSignKeyPath, nodesIPs,
	)
	require.NoError(t, err)
	configUpdateBuilder.UpdateRouterSignCert(t, partyToUpdate, newRouterSignCertBytes)

	// Update the batchers TLS certs and signing certs in the config
	for shardToUpdate := types.ShardID(1); int(shardToUpdate) <= numOfShards; shardToUpdate++ {
		newBatcherTlsCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), fmt.Sprintf("batcher%d", shardToUpdate), "tls", "server.crt")
		newBatcherTlsKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), fmt.Sprintf("batcher%d", shardToUpdate), "tls", "server.key")
		newBatcherTlsCertBytes, err := armageddon.CreateNewCertificateFromCA(
			tlsCACertPath, tlsCAPrivKeyPath, "tls", fmt.Sprintf("batcher%d", shardToUpdate),
			newBatcherTlsCertPath, newBatcherTlsKeyPath, nodesIPs,
		)
		require.NoError(t, err)
		configUpdateBuilder.UpdateBatcherTLSCert(t, partyToUpdate, shardToUpdate, newBatcherTlsCertBytes)

		newBatcherSignCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), fmt.Sprintf("batcher%d", shardToUpdate), "msp", "signcerts", fmt.Sprintf("batcher%d-cert.pem", shardToUpdate))
		newBatcherSignKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), fmt.Sprintf("batcher%d", shardToUpdate), "msp", "keystore", "priv_sk")
		newBatcherSignCertBytes, err := armageddon.CreateNewCertificateFromCA(
			signCACertPath, signCAPrivKeyPath, "sign", fmt.Sprintf("batcher%d", shardToUpdate),
			newBatcherSignCertPath, newBatcherSignKeyPath, nodesIPs,
		)
		require.NoError(t, err)
		configUpdateBuilder.UpdateBatcherSignCert(t, partyToUpdate, shardToUpdate, newBatcherSignCertBytes)
	}

	// Update the assembler TLS certs in the config
	newAssemblerTlsCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "assembler", "tls", "server.crt")
	newAssemblerTlsKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "assembler", "tls", "server.key")
	newAssemblerTlsCertBytes, err := armageddon.CreateNewCertificateFromCA(
		tlsCACertPath, tlsCAPrivKeyPath, "tls", "assembler",
		newAssemblerTlsCertPath, newAssemblerTlsKeyPath, nodesIPs,
	)
	require.NoError(t, err)
	configUpdateBuilder.UpdateAssemblerTLSCert(t, partyToUpdate, newAssemblerTlsCertBytes)

	// Update the assembler signing certs in the config
	newAssemblerSignCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "assembler", "msp", "signcerts", "assembler-cert.pem")
	newAssemblerSignKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "assembler", "msp", "keystore", "priv_sk")
	newAssemblerSignCertBytes, err := armageddon.CreateNewCertificateFromCA(
		signCACertPath, signCAPrivKeyPath, "sign", "assembler",
		newAssemblerSignCertPath, newAssemblerSignKeyPath, nodesIPs,
	)
	require.NoError(t, err)
	configUpdateBuilder.UpdateAssemblerSignCert(t, partyToUpdate, newAssemblerSignCertBytes)

	// Update the consenter TLS certs in the config
	newConsenterTlsCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "consenter", "tls", "server.crt")
	newConsenterTlsKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "consenter", "tls", "server.key")
	newConsenterTlsCertBytes, err := armageddon.CreateNewCertificateFromCA(
		tlsCACertPath, tlsCAPrivKeyPath, "tls", "consenter",
		newConsenterTlsCertPath, newConsenterTlsKeyPath, nodesIPs,
	)
	require.NoError(t, err)
	configUpdateBuilder.UpdateConsensusTLSCert(t, partyToUpdate, newConsenterTlsCertBytes)

	// Update the consenter signing certs in the config
	newConsenterSignCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "consenter", "msp", "signcerts", "consenter-cert.pem")
	newConsenterSignKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "consenter", "msp", "keystore", "priv_sk")
	newConsenterSignCertBytes, err := armageddon.CreateNewCertificateFromCA(
		signCACertPath, signCAPrivKeyPath, "sign", "consenter",
		newConsenterSignCertPath, newConsenterSignKeyPath, nodesIPs,
	)
	require.NoError(t, err)
	configUpdateBuilder.UpdateConsenterSignCert(t, partyToUpdate, newConsenterSignCertBytes)

	// Submit config update
	env := configutil.CreateConfigTX(t, dir, parties, int(submittingParty), configUpdateBuilder.ConfigUpdatePBData(t))
	require.NotNil(t, env)

	// Send the config tx
	err = broadcastClient.SendTxTo(env, submittingParty)
	require.NoError(t, err)

	broadcastClient.Stop()

	t.Logf("Wait for the party %d nodes to enter pending admin state and then stop it", partyToUpdate)
	testutil.WaitForPendingAdminByTypeAndParty(t, netInfo, []testutil.NodeType{testutil.Consensus, testutil.Assembler, testutil.Batcher, testutil.Router}, []types.PartyID{partyToUpdate})
	armaNetwork.StopParties([]types.PartyID{partyToUpdate})

	t.Log("Wait for arma nodes to restart dynamically")
	testutil.WaitForRelaunchByTypeAndParty(t, netInfo, []testutil.NodeType{testutil.Consensus, testutil.Assembler, testutil.Batcher, testutil.Router}, nonUpdatedParties, 1)

	t.Logf("Restart party %d", partyToUpdate)
	armaNetwork.RestartParties(t, []types.PartyID{partyToUpdate}, readyChan)
	testutil.WaitReady(t, readyChan, 3+numOfShards, 10)

	// Verify that the party's certificates are updated by checking the router's shared config
	routerNodeConfigPath := filepath.Join(dir, "config", fmt.Sprintf("party%d", partyToUpdate), "local_config_router.yaml")
	routerConfig, _, err := config.ReadConfig(routerNodeConfigPath, testutil.CreateLoggerForModule(t, "ReadConfigRouter", zap.DebugLevel))
	require.NoError(t, err)

	var updatedPartyConfig *ordererpb.PartyConfig
	for _, partyConfig := range routerConfig.SharedConfig.GetPartiesConfig() {
		if partyConfig.PartyID == uint32(partyToUpdate) {
			updatedPartyConfig = partyConfig
			break
		}
	}
	require.NotNil(t, updatedPartyConfig, "Updated party config not found in the config")

	newTlsCertBytes, err := os.ReadFile(filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "router", "tls", "server.crt"))
	require.NoError(t, err)
	newRouterSignCertBytes, err = os.ReadFile(filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "router", "msp", "signcerts", "router-cert.pem"))
	require.NoError(t, err)
	// Verify that the router TLS and signing cert paths are updated in the config
	require.Equal(t, newTlsCertBytes, updatedPartyConfig.RouterConfig.GetNodeConfig().GetServerTlsCert(), "Certificate path was not updated in the config")
	require.Equal(t, newRouterSignCertBytes, updatedPartyConfig.RouterConfig.GetNodeConfig().GetSignCert(), "Router signing certificate path was not updated in the config")

	// Verify that the batcher TLS certs path are updated in the config
	for _, shardConfig := range updatedPartyConfig.BatchersConfig {
		newBatcherTlsCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), fmt.Sprintf("batcher%d", shardConfig.ShardId), "tls")
		newTlsCertBytes, err = os.ReadFile(filepath.Join(newBatcherTlsCertPath, "server.crt"))
		require.NoError(t, err)
		newBatcherSignCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), fmt.Sprintf("batcher%d", shardConfig.ShardId), "msp", "signcerts")
		newSignCertBytes, err := os.ReadFile(filepath.Join(newBatcherSignCertPath, fmt.Sprintf("batcher%d-cert.pem", shardConfig.ShardId)))
		require.NoError(t, err)
		require.Equal(t, newTlsCertBytes, shardConfig.GetNodeConfig().GetServerTlsCert(), "Batcher certificate path was not updated in the config")
		require.Equal(t, newSignCertBytes, shardConfig.GetNodeConfig().GetSignCert(), "Batcher signing certificate path was not updated in the config")
	}

	newTlsCertBytes, err = os.ReadFile(filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "assembler", "tls", "server.crt"))
	require.NoError(t, err)
	newAssemblerSignCertBytes, err = os.ReadFile(filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "assembler", "msp", "signcerts", "assembler-cert.pem"))
	require.NoError(t, err)
	// Verify that the assembler TLS and signing cert paths are updated in the config
	require.Equal(t, newTlsCertBytes, updatedPartyConfig.AssemblerConfig.GetNodeConfig().GetServerTlsCert(), "Certificate path was not updated in the config")
	require.Equal(t, newAssemblerSignCertBytes, updatedPartyConfig.AssemblerConfig.GetNodeConfig().GetSignCert(), "Assembler signing certificate path was not updated in the config")

	newTlsCertBytes, err = os.ReadFile(filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "consenter", "tls", "server.crt"))
	require.NoError(t, err)
	newSignCertBytes, err := os.ReadFile(filepath.Join(dir, "crypto", "ordererOrganizations", updateOrg, "orderers", fmt.Sprintf("party%d", partyToUpdate), "consenter", "msp", "signcerts", "consenter-cert.pem"))
	require.NoError(t, err)
	// Verify that the consenter TLS and signing cert paths are updated in the config
	require.Equal(t, newTlsCertBytes, updatedPartyConfig.ConsenterConfig.GetNodeConfig().GetServerTlsCert(), "Consenter certificate path was not updated in the config")
	require.Equal(t, newSignCertBytes, updatedPartyConfig.ConsenterConfig.GetNodeConfig().GetSignCert(), "Consenter signing certificate path was not updated in the config")

	updatedRouterInfo := armaNetwork.GetRouter(t, partyToUpdate)
	// Verify that the updated router TLS connection to a consenter node is successful by checking for successful pulls,
	// if the TLS cert was not updated correctly, the router would fail to establish connections to the batchers and the pull would fail with TLS errors
	updatedRouterInfo.RunInfo.Session.Err.Detect("pullAndProcessDecisions -> Pulled config block number")

	for shardToUpdate := types.ShardID(1); int(shardToUpdate) <= numOfShards; shardToUpdate++ {
		updatedBatcherInfo := armaNetwork.GetBatcher(t, partyToUpdate, shardToUpdate)
		// Verify that the updated batcher TLS connection to a consenter is successful by checking for successful pulls,
		// if the TLS cert was not updated correctly, the batcher would fail to establish connections to the consenter and the pull would fail with TLS errors
		updatedBatcherInfo.RunInfo.Session.Err.Detect("replicateDecision -> Got config block number")

		assemblerInfo := armaNetwork.GetAssembler(t, partyToUpdate)
		// Verify that the assembler can pull blocks successfully with the updated certificates
		assemblerInfo.RunInfo.Session.Err.Detect("pullBlocks -> Started pulling blocks from: shard%dparty%d", shardToUpdate, partyToUpdate)
	}

	broadcastClient = client.NewBroadcastTxClient(uc, 10*time.Second)
	signer, certBytes, err = testutil.LoadCryptoMaterialsFromDir(t, uc.MSPDir)
	require.NoError(t, err)

	for i := range totalTxNumber {
		txContent := tx.PrepareTxWithTimestamp(i+totalTxNumber, 64, []byte("sessionNumber"))
		env := tx.CreateSignedStructuredEnvelope(txContent, signer, certBytes, submittingOrg)
		err = broadcastClient.SendTx(env)
		require.NoError(t, err)
	}

	broadcastClient.Stop()

	pullRequestSigner = signutil.CreateTestSigner(t, submittingOrg, dir)
	statusUnknown = common.Status_UNKNOWN
	// Pull blocks to verify all transactions are included
	test_utils.PullFromAssemblers(t, &test_utils.BlockPullerOptions{
		UserConfig:   uc,
		Parties:      parties,
		Transactions: totalTxNumber*2 + 1, // including config update tx
		Timeout:      120,
		ErrString:    "cancelled pull from assembler: %d; pull ended: failed to receive a deliver response: rpc error: code = Canceled desc = grpc: the client connection is closing",
		Status:       &statusUnknown,
		Signer:       pullRequestSigner,
	})
}

// TestChangePartyCACertificates tests a party's CA change.
// Scenario:
//  1. Run an arma network of 4 parties and one shard, with ECDSA crypto material, and submit transactions as the
//     client of party 2.
//  2. Send txs and pull blocks to ensure the network is operational.
//  3. Rotate the signing and TLS CAs of party 1 to new ECDSA CAs, with three config txs, sending txs and pulling
//     blocks after each:
//     - append the new CAs to party 1's CA lists, and wait for the dynamic restart of all nodes;
//     - update the TLS and signing certificates of party 1's nodes to ones issued by the new CAs, and point party
//     1's MSP node OUs at the new signing CA; wait for party 1 to enter pending admin, restart it with its new
//     crypto material, and wait for the dynamic restart of the other parties;
//     - set party 1's CA lists to the new CAs only, and its org's known certificates to the ones of the new CA, and
//     wait for the dynamic restart of all nodes.
//  4. Expect a tx signed by party 1's identity of its old CA to be rejected.
func TestChangePartyCACertificates(t *testing.T) {
	n := startReconfigNetwork(t, 4, 2)
	n.submitAndPull(t, "before the rotation")
	rotation := newPartyCARotation(t, n, 1, cryptogen.ECDSA)
	rotation.trustNewCAs(t, n)
	n.submitAndPull(t, "after trusting the new CAs")
	rotation.replaceNodeCerts(t, n)
	n.submitAndPull(t, "after replacing the node certificates")
	rotation.removeOldCAs(t, n)
	n.submitAndPull(t, "after removing the old CAs")
	rotation.requireOldIdentityRejected(t, n)
}

func copyAllPredicate(_ string, d os.DirEntry) bool {
	return true
}

func copyDir(src, dst string, pred copyPredicate, backUpOriginal bool) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if pred != nil && !pred(path, d) {
			return nil
		}

		relPath, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}

		target := filepath.Join(dst, relPath)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if backUpOriginal {
			target = uniqueFileName(target)
		}

		err = armageddon.CopyFile(path, target)
		return err
	})
}

func uniqueFileName(path string) string {
	base := path
	ext := filepath.Ext(base)
	name := base[:len(base)-len(ext)]
	for i := 1; ; i++ {
		if _, err := os.Stat(base); os.IsNotExist(err) {
			return base
		}
		base = name + "-bak" + strconv.Itoa(i) + ext
	}
}

type copyPredicate func(path string, d os.DirEntry) bool

func copyNonCAFilesPredicate(path string, d os.DirEntry) bool {
	slash := filepath.ToSlash(path)
	if strings.Contains(slash, "/users/Admin@") || strings.HasSuffix(slash, "/users/Admin@") {
		return false
	}
	if d.IsDir() {
		return false
	}

	dir := filepath.Dir(path)

	if _, ok := caFolders[filepath.Base(dir)]; ok {
		return false
	}
	return true
}

func copyCAFilesPredicate(path string, d os.DirEntry) bool {
	if d.IsDir() {
		return false
	}

	dir := filepath.Dir(path)

	if _, ok := caFolders[filepath.Base(dir)]; ok {
		return true
	}
	return false
}
