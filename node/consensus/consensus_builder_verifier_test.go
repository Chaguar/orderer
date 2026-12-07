/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/config"
	node_config "github.com/Chaguar/orderer/node/config"
	syncmocks "github.com/Chaguar/orderer/node/consensus/synchronizer/mocks"
	"github.com/Chaguar/orderer/test/mocks"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/cryptogenutil"
	"github.com/Chaguar/orderer/testutil/fabric"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// verifierTestParties is the number of parties of the networks the verifier tests generate, each with one batcher.
const verifierTestParties = 2

// TestBuildVerifierVerifiesEveryNode verifies that the verifier a consenter builds from its config verifies the
// signature of every consenter, batcher and assembler, made with the node's local MSP, for each scheme the node
// identities may use.
func TestBuildVerifierVerifiesEveryNode(t *testing.T) {
	for _, keyAlg := range []string{cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA65} {
		t.Run(keyAlg, func(t *testing.T) {
			dir := generateNetwork(t, keyAlg)
			verifier := buildVerifier(readConsenterConfig(t, dir), testutil.CreateLogger(t, 1))

			msg := []byte("batch attestation fragment")
			for _, n := range networkNodes() {
				require.NoError(t, verifier.VerifySignature(n.id, msg, n.sign(t, dir, msg)), n.id.String())
			}

			// A node's signature does not verify as the signature of another node.
			sig := consenterNode(1).sign(t, dir, msg)
			err := verifier.VerifySignature(types.NewConsenterIdentity(2), msg, sig)
			require.ErrorContains(t, err, "invalid signature of consenter of party 2")
		})
	}
}

// TestBuildVerifierLeavesOutAnInvalidIdentity verifies that a node whose identity does not validate is left out of
// the verifier with an error log, so its signatures are rejected, and that the other nodes still verify.
func TestBuildVerifierLeavesOutAnInvalidIdentity(t *testing.T) {
	dir := generateNetwork(t, cryptogen.ECDSA)
	nodeConfig := readConsenterConfig(t, dir)

	// The batcher of party 2 gets a signing certificate of a CA that no MSP of the config trusts.
	batcher2 := types.NewBatcherIdentity(2, 1)
	for i := range nodeConfig.Shards[0].Batchers {
		if nodeConfig.Shards[0].Batchers[i].PartyID == batcher2.PartyID {
			nodeConfig.Shards[0].Batchers[i].SignCert = cryptogenutil.SignCerts(t, cryptogen.ECDSA, 1)[0]
		}
	}

	var errorLogs []string
	logger := testutil.CreateLogger(t, 1).WithOptions(zap.Hooks(func(entry zapcore.Entry) error {
		if entry.Level == zapcore.ErrorLevel {
			errorLogs = append(errorLogs, entry.Message)
		}
		return nil
	}))
	verifier := buildVerifier(nodeConfig, logger)

	require.Len(t, errorLogs, 1)
	require.Contains(t, errorLogs[0], "Leaving the batcher of party 2 in shard 1 out of the signature verifier")
	require.Contains(t, errorLogs[0], "certificate signed by unknown authority")

	msg := []byte("batch attestation fragment")
	err := verifier.VerifySignature(batcher2, msg, batcherNode(2).sign(t, dir, msg))
	require.ErrorContains(t, err, "identity does not exist: batcher of party 2 in shard 1")
	for _, n := range networkNodes() {
		if n.id != batcher2 {
			require.NoError(t, verifier.VerifySignature(n.id, msg, n.sign(t, dir, msg)), n.id.String())
		}
	}
}

// TestBuildVerifierPanicsOnAnInvalidConsenterMapping verifies that a config whose node MSP IDs cannot be found stops
// the consenter, as for other invalid configs: config validation does not commit such a config.
func TestBuildVerifierPanicsOnAnInvalidConsenterMapping(t *testing.T) {
	for _, tc := range []struct {
		name       string
		consenters []*common.Consenter
		noOrderer  bool
		panicMsg   string
	}{
		{
			name:      "no orderer section",
			noOrderer: true,
			panicMsg:  "Failed building the node signature verifier: no orderer section in the config",
		},
		{
			name:       "duplicate consenter ID",
			consenters: []*common.Consenter{{Id: 1, MspId: "org1"}, {Id: 1, MspId: "org2"}},
			panicMsg:   "Failed building the node signature verifier: duplicate consenter ID 1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle := &mocks.FakeConfigResources{}
			if !tc.noOrderer {
				ordererConfig := &syncmocks.OrdererConfig{}
				ordererConfig.ConsentersReturns(tc.consenters)
				bundle.OrdererConfigReturns(ordererConfig, true)
			}

			require.PanicsWithValue(t, tc.panicMsg, func() {
				buildVerifier(&node_config.ConsenterNodeConfig{Bundle: bundle}, testutil.CreateLogger(t, 1))
			})
		})
	}
}

// generateNetwork generates with armageddon the config and the crypto material of a network whose keys all use
// keyAlg, and returns its directory.
func generateNetwork(t *testing.T, keyAlg string) string {
	t.Helper()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	netInfo := testutil.CreateNetwork(t, configPath, verifierTestParties, 1, "TLS", "TLS")
	netInfo.CleanUp()
	armageddon.NewCLI().Run([]string{
		"generate", "--config", configPath, "--output", dir,
		"--sampleConfigPath", fabric.GetDevConfigDir(), "--keyAlgorithm", keyAlg,
	})
	return dir
}

// readConsenterConfig reads the config of the consenter of party 1, as the node reads it at startup.
func readConsenterConfig(t *testing.T, dir string) *node_config.ConsenterNodeConfig {
	t.Helper()
	path := consenterNode(1).configPath(dir)
	testutil.EditDirectoryInNodeConfigYAML(t, path, t.TempDir(), "", 0)
	configContent, lastConfigBlock, err := config.ReadConfig(path, testutil.CreateLogger(t, 1))
	require.NoError(t, err)
	return configContent.ExtractConsenterConfig(lastConfigBlock)
}

// networkNode is a node of a generated network that a consenter verifies the signatures of.
type networkNode struct {
	id types.NodeIdentity
	// localConfig is the name of the node's local config file in the directory of its party.
	localConfig string
}

// networkNodes returns the consenter, the batcher and the assembler of every party of a generated network.
func networkNodes() []networkNode {
	nodes := make([]networkNode, 0, 3*verifierTestParties)
	for partyID := types.PartyID(1); partyID <= verifierTestParties; partyID++ {
		nodes = append(nodes, consenterNode(partyID), batcherNode(partyID), assemblerNode(partyID))
	}
	return nodes
}

func consenterNode(partyID types.PartyID) networkNode {
	return networkNode{id: types.NewConsenterIdentity(partyID), localConfig: "local_config_consenter.yaml"}
}

func batcherNode(partyID types.PartyID) networkNode {
	return networkNode{id: types.NewBatcherIdentity(partyID, 1), localConfig: "local_config_batcher1.yaml"}
}

func assemblerNode(partyID types.PartyID) networkNode {
	return networkNode{id: types.NewAssemblerIdentity(partyID), localConfig: "local_config_assembler.yaml"}
}

// sign signs msg with the node's local MSP.
func (n networkNode) sign(t *testing.T, dir string, msg []byte) []byte {
	t.Helper()
	localConfig := testutil.ReadNodeConfigFromYaml(t, n.configPath(dir))
	_, signer, err := testutil.BuildTestLocalMSP(localConfig.GeneralConfig.LocalMSPDir, localConfig.GeneralConfig.LocalMSPID)
	require.NoError(t, err)
	sig, err := signer.Sign(msg)
	require.NoError(t, err)
	return sig
}

func (n networkNode) configPath(dir string) string {
	return filepath.Join(dir, "config", fmt.Sprintf("party%d", n.id.PartyID), n.localConfig)
}
