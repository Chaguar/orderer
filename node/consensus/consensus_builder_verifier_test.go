/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/types"
	node_config "github.com/Chaguar/orderer/node/config"
	"github.com/Chaguar/orderer/test/mocks"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/cryptogenutil"
	"github.com/Chaguar/orderer/testutil/signutil"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
)

// verifierTestMSPID is the MSP ID of the organization of every node of a verifierTestNetwork.
const verifierTestMSPID = "org1"

// The parties and shards of a verifierTestNetwork. Each party has a consenter, an assembler, and a batcher in each
// shard.
var (
	verifierTestParties = []types.PartyID{1, 2}
	verifierTestShards  = []types.ShardID{1, 2}
)

// TestBuildVerifier verifies, for each signature scheme of the node identities, that the verifier a consenter builds
// from its config verifies the signature of every consenter, batcher and assembler, made with the node's local MSP, and
// that the signature of one node does not verify as the signature of any other node. Consenters and assemblers carry
// no shard, so the verifier tells them apart only by their role. It also verifies that the verifier holds only the
// nodes of the config: a node of another role, shard or party does not exist in it.
func TestBuildVerifier(t *testing.T) {
	for _, keyAlg := range []string{cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA65} {
		t.Run(keyAlg, func(t *testing.T) {
			network := newVerifierTestNetwork(t, keyAlg)
			verifier := buildVerifier(network.nodeConfig(t), testutil.CreateLogger(t, 1))

			msg := []byte("batch attestation fragment")
			for _, signingNode := range network.nodes {
				sig, err := signingNode.signer.Sign(msg)
				require.NoError(t, err)
				for _, node := range network.nodes {
					err := verifier.VerifySignature(node.id, msg, sig)
					if node.id == signingNode.id {
						require.NoErrorf(t, err, "signature of %s", signingNode.id)
					} else {
						require.ErrorContainsf(t, err, "invalid signature of "+node.id.String(), "signature of %s", signingNode.id)
					}
				}
			}

			sig, err := network.nodes[0].signer.Sign(msg)
			require.NoError(t, err)
			for _, id := range []types.NodeIdentity{
				types.NewRouterIdentity(1),
				types.NewBatcherIdentity(1, 0),
				types.NewBatcherIdentity(1, 3),
				types.NewConsenterIdentity(3),
				types.NewAssemblerIdentity(3),
			} {
				require.ErrorContains(t, verifier.VerifySignature(id, msg, sig), "identity does not exist: "+id.String())
			}
		})
	}
}

// TestBuildVerifierPanicsOnAnInvalidIdentity verifies, for each signature scheme and each role, that a node whose
// signing certificate is not a valid identity of the MSP of its party stops the consenter. Its certificate is issued
// by a CA that the MSP does not trust.
func TestBuildVerifierPanicsOnAnInvalidIdentity(t *testing.T) {
	for _, keyAlg := range []string{cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA65} {
		t.Run(keyAlg, func(t *testing.T) {
			network := newVerifierTestNetwork(t, keyAlg)
			untrustedCert := cryptogenutil.SignCerts(t, keyAlg, 1)[0]

			for _, id := range []types.NodeIdentity{
				types.NewConsenterIdentity(2),
				types.NewBatcherIdentity(2, 2),
				types.NewAssemblerIdentity(2),
			} {
				t.Run(id.Role.String(), func(t *testing.T) {
					nodeConfig := network.withSignCert(t, id, untrustedCert).nodeConfig(t)
					panicMsg := recoverPanic(func() { buildVerifier(nodeConfig, testutil.CreateLogger(t, 1)) })

					require.IsType(t, "", panicMsg)
					require.Contains(t, panicMsg, "Failed building the node signature verifier")
					require.Contains(t, panicMsg, id.String()+": ")
					require.Contains(t, panicMsg, "x509: certificate signed by unknown authority")
				})
			}
		})
	}
}

// TestBuildVerifierPanicsOnAnInvalidConsenterMapping verifies that a config with no orderer section, a duplicate
// consenter ID, or a party without an MSP ID stops the consenter, as for other invalid configs: config validation does
// not commit such a config.
func TestBuildVerifierPanicsOnAnInvalidConsenterMapping(t *testing.T) {
	network := newVerifierTestNetwork(t, cryptogen.ECDSA)

	for _, tc := range []struct {
		name   string
		bundle *mocks.FakeConfigResources
		// panicMsgParts are the parts of the panic message. The node without an MSP ID is any node of party 2,
		// whichever buildVerifier adds first.
		panicMsgParts []string
	}{
		{
			name:          "no orderer section",
			bundle:        &mocks.FakeConfigResources{},
			panicMsgParts: []string{"Failed mapping the parties to their MSP IDs: no orderer section in the config"},
		},
		{
			name:          "duplicate consenter ID",
			bundle:        newVerifierTestBundle(network.configMSPs, 1, 1, 2),
			panicMsgParts: []string{"Failed mapping the parties to their MSP IDs: duplicate consenter ID 1"},
		},
		{
			name:   "party without an MSP ID",
			bundle: newVerifierTestBundle(network.configMSPs, 1),
			panicMsgParts: []string{
				"Failed building the node signature verifier: no MSP ID for the party of ",
				" of party 2",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodeConfig := network.nodeConfig(t)
			nodeConfig.Bundle = tc.bundle
			panicMsg := recoverPanic(func() { buildVerifier(nodeConfig, testutil.CreateLogger(t, 1)) })

			require.IsType(t, "", panicMsg)
			for _, part := range tc.panicMsgParts {
				require.Contains(t, panicMsg, part)
			}
		})
	}
}

// verifierTestNetwork is a network of verifierTestParties, whose nodes are the orderer nodes of one organization
// generated with cryptogen, and whose config bundle holds the MSP of that organization.
type verifierTestNetwork struct {
	// configMSPs is the MSP manager of the network's config, which holds the MSP of the organization.
	configMSPs msp.MSPManager
	// bundle is the network's config bundle, with configMSPs and a consenter mapping of every party to the
	// organization.
	bundle *mocks.FakeConfigResources
	// nodes are the consenters, batchers and assemblers of every party.
	nodes []verifierTestNode
}

// verifierTestNode is a node of a verifierTestNetwork.
type verifierTestNode struct {
	id types.NodeIdentity
	// signCert is the node's PEM-encoded signing certificate, as the config holds it.
	signCert []byte
	// signer signs with the node's local MSP.
	signer *signutil.TestSigner
}

// newVerifierTestNetwork generates, with cryptogen, an organization whose CA and node keys use keyAlg, and makes a
// network of its orderer nodes.
func newVerifierTestNetwork(t *testing.T, keyAlg string) *verifierTestNetwork {
	t.Helper()

	ids := make([]types.NodeIdentity, 0, len(verifierTestParties)*(2+len(verifierTestShards)))
	for _, partyID := range verifierTestParties {
		ids = append(ids, types.NewConsenterIdentity(partyID), types.NewAssemblerIdentity(partyID))
		for _, shardID := range verifierTestShards {
			ids = append(ids, types.NewBatcherIdentity(partyID, shardID))
		}
	}

	// The domain names the organization's directory, from which LoadCryptoMaterialForSigner takes the MSP ID of the
	// signers, so it is the MSP ID the bundle maps the parties to.
	root := t.TempDir()
	require.NoError(t, cryptogen.Generate(root, &cryptogen.Config{
		OrdererOrgs: []cryptogen.OrgSpec{{
			Name:          verifierTestMSPID,
			Domain:        verifierTestMSPID,
			EnableNodeOUs: true,
			CA:            cryptogen.NodeSpec{PublicKeyAlgorithm: keyAlg},
			Template:      cryptogen.NodeTemplate{Count: len(ids), PublicKeyAlgorithm: keyAlg},
		}},
	}))
	orgDir := filepath.Join(root, "ordererOrganizations", verifierTestMSPID)

	orgMSP, err := msp.LoadVerifyingMspDir(msp.DirLoadParameters{
		MspDir:  filepath.Join(orgDir, "msp"),
		MspName: verifierTestMSPID,
	})
	require.NoError(t, err)
	configMSPs := msp.NewMSPManager()
	require.NoError(t, configMSPs.Setup([]msp.MSP{orgMSP}))

	nodeMSPDirs, err := filepath.Glob(filepath.Join(orgDir, "orderers", "*", "msp"))
	require.NoError(t, err)
	require.Len(t, nodeMSPDirs, len(ids))

	network := &verifierTestNetwork{
		configMSPs: configMSPs,
		bundle:     newVerifierTestBundle(configMSPs, verifierTestParties...),
	}
	for i, id := range ids {
		signer, signCert, err := signutil.LoadCryptoMaterialForSigner(nodeMSPDirs[i])
		require.NoError(t, err)
		network.nodes = append(network.nodes, verifierTestNode{id: id, signCert: signCert, signer: signer})
	}
	return network
}

// newVerifierTestBundle returns a config bundle whose MSP manager is configMSPs, and whose consenter mapping maps each
// of the parties, in order, to verifierTestMSPID.
func newVerifierTestBundle(configMSPs msp.MSPManager, parties ...types.PartyID) *mocks.FakeConfigResources {
	consenters := make([]*common.Consenter, 0, len(parties))
	for _, partyID := range parties {
		consenters = append(consenters, &common.Consenter{Id: uint32(partyID), MspId: verifierTestMSPID})
	}
	ordererConfig := &mocks.FakeOrdererConfig{}
	ordererConfig.ConsentersReturns(consenters)

	bundle := &mocks.FakeConfigResources{}
	bundle.MSPManagerReturns(configMSPs)
	bundle.OrdererConfigReturns(ordererConfig, true)
	return bundle
}

// withSignCert returns a copy of the network in which the node id has the signing certificate signCert.
func (n *verifierTestNetwork) withSignCert(t *testing.T, id types.NodeIdentity, signCert []byte) *verifierTestNetwork {
	t.Helper()
	nodes := slices.Clone(n.nodes)
	i := slices.IndexFunc(nodes, func(node verifierTestNode) bool { return node.id == id })
	if i < 0 {
		t.Fatalf("no node %s in the network", id)
	}
	nodes[i].signCert = signCert
	return &verifierTestNetwork{configMSPs: n.configMSPs, bundle: n.bundle, nodes: nodes}
}

// nodeConfig returns a new config of a consenter of the network, which holds the signing certificate of every node.
func (n *verifierTestNetwork) nodeConfig(t *testing.T) *node_config.ConsenterNodeConfig {
	t.Helper()
	nodeConfig := &node_config.ConsenterNodeConfig{Bundle: n.bundle, PartyId: verifierTestParties[0]}
	for _, shardID := range verifierTestShards {
		nodeConfig.Shards = append(nodeConfig.Shards, node_config.ShardInfo{ShardId: shardID})
	}
	for _, node := range n.nodes {
		partyID, signCert := node.id.PartyID, node.signCert
		switch node.id.Role {
		case types.RoleConsenter:
			consenter := node_config.ConsenterInfo{PartyID: partyID, SignCert: signCert}
			nodeConfig.Consenters = append(nodeConfig.Consenters, consenter)
		case types.RoleAssembler:
			assembler := node_config.AssemblerInfo{PartyID: partyID, SignCert: signCert}
			nodeConfig.Assemblers = append(nodeConfig.Assemblers, assembler)
		case types.RoleBatcher:
			i := slices.Index(verifierTestShards, node.id.ShardID)
			if i < 0 {
				t.Fatalf("unexpected shard of %s in the network", node.id)
			}
			shard := &nodeConfig.Shards[i]
			shard.Batchers = append(shard.Batchers, node_config.BatcherInfo{PartyID: partyID, SignCert: signCert})
		default:
			t.Fatalf("unexpected node %s in the network", node.id)
		}
	}
	return nodeConfig
}

// recoverPanic runs f, and returns the value it panics with, or nil if it does not panic.
func recoverPanic(f func()) (value any) {
	defer func() { value = recover() }()
	f()
	return nil
}
