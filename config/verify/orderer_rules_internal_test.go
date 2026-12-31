/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package verify

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/common/policies"
	"github.com/Chaguar/common/common/policydsl"
	fabmsp "github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	mspmock "github.com/Chaguar/orderer/common/msputils/mock"
	arma_types "github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/crypto"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestValidatePartyModification(t *testing.T) {
	curr := &ordererpb.PartyConfig{
		PartyID: 1,
		CACerts: [][]byte{[]byte("cert")},
		BatchersConfig: []*ordererpb.BatcherNodeConfig{
			{ShardId: 1},
			{ShardId: 2},
		},
	}

	t.Run("batcher shard count changed", func(t *testing.T) {
		next := &ordererpb.PartyConfig{
			PartyID: 1,
			CACerts: [][]byte{[]byte("cert")},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{ShardId: 1},
			},
		}

		modified, err := validatePartyModification(curr, next)
		require.Error(t, err)
		require.Contains(t, err.Error(), "batcher shards cannot change")
		require.False(t, modified)
	})

	t.Run("batcher shard id changed", func(t *testing.T) {
		next := &ordererpb.PartyConfig{
			PartyID: 1,
			CACerts: [][]byte{[]byte("cert")},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{ShardId: 1},
				{ShardId: 3},
			},
		}

		modified, err := validatePartyModification(curr, next)
		require.Error(t, err)
		require.Contains(t, err.Error(), "batcher shard IDs cannot change")
		require.False(t, modified)
	})

	t.Run("next batcher config is nil", func(t *testing.T) {
		next := &ordererpb.PartyConfig{
			PartyID: 1,
			CACerts: [][]byte{[]byte("cert")},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{ShardId: 1},
				nil,
			},
		}

		_, err := validatePartyModification(curr, next)
		require.Error(t, err)
		require.Contains(t, err.Error(), "batcher config is nil")
	})

	t.Run("certificate changed", func(t *testing.T) {
		next := &ordererpb.PartyConfig{
			PartyID: 1,
			CACerts: [][]byte{[]byte("new-cert")},
			BatchersConfig: []*ordererpb.BatcherNodeConfig{
				{ShardId: 1},
				{ShardId: 2},
			},
		}

		modified, err := validatePartyModification(curr, next)
		require.NoError(t, err)
		require.True(t, modified)
	})
}

func TestValidateBlockValidationPolicy(t *testing.T) {
	consenters := []*common.Consenter{
		{MspId: "org1", Identity: []byte("identity1")},
		{MspId: "org2", Identity: []byte("identity2")},
		{MspId: "org3", Identity: []byte("identity3")},
		{MspId: "org4", Identity: []byte("identity4")},
	}

	t.Run("block validation policy is nil", func(t *testing.T) {
		err := validateBlockValidationPolicy(nil, consenters)
		require.ErrorContains(t, err, "block validation policy is missing from orderer group")
	})

	t.Run("valid block validation policy", func(t *testing.T) {
		err := validateBlockValidationPolicy(buildBlockValidationPolicy(consenters), consenters)
		require.NoError(t, err)
	})

	t.Run("block validation policy does not match consenters", func(t *testing.T) {
		wrongConsenters := []*common.Consenter{
			{MspId: "org1", Identity: []byte("wrong-identity")},
			{MspId: "org2", Identity: []byte("identity2")},
			{MspId: "org3", Identity: []byte("identity3")},
			{MspId: "org4", Identity: []byte("identity4")},
		}

		err := validateBlockValidationPolicy(buildBlockValidationPolicy(wrongConsenters), consenters)
		require.ErrorContains(t, err, "unexpected identity in policy")
	})

	t.Run("nested NOutOf is rejected", func(t *testing.T) {
		policy := buildBlockValidationPolicy(
			consenters,
			policydsl.SignedBy(0),
			policydsl.SignedBy(1),
			policydsl.SignedBy(2),
			policydsl.NOutOf(0, nil),
		)
		err := validateBlockValidationPolicy(policy, consenters)
		require.ErrorContains(t, err, "policy rule 3 is not SignedBy")
	})

	t.Run("duplicate SignedBy is rejected", func(t *testing.T) {
		policy := buildBlockValidationPolicy(
			consenters,
			policydsl.SignedBy(0),
			policydsl.SignedBy(1),
			policydsl.SignedBy(2),
			policydsl.SignedBy(2),
		)
		err := validateBlockValidationPolicy(policy, consenters)
		require.ErrorContains(t, err, "duplicate SignedBy index 2")
	})

	t.Run("short rule list is rejected", func(t *testing.T) {
		policy := buildBlockValidationPolicy(
			consenters,
			policydsl.SignedBy(0),
			policydsl.SignedBy(1),
			policydsl.SignedBy(2),
		)
		err := validateBlockValidationPolicy(policy, consenters)
		require.ErrorContains(t, err, "unexpected number of policy rules: expected 4 got 3")
	})

	t.Run("out-of-range SignedBy index is rejected", func(t *testing.T) {
		policy := buildBlockValidationPolicy(
			consenters,
			policydsl.SignedBy(0),
			policydsl.SignedBy(1),
			policydsl.SignedBy(2),
			policydsl.SignedBy(4),
		)
		err := validateBlockValidationPolicy(policy, consenters)
		require.ErrorContains(t, err, "invalid SignedBy index 4")
	})

	t.Run("nil policy rule is rejected", func(t *testing.T) {
		policy := buildBlockValidationPolicy(
			consenters,
			policydsl.SignedBy(0),
			policydsl.SignedBy(1),
			policydsl.SignedBy(2),
			nil,
		)

		err := validateBlockValidationPolicy(policy, consenters)
		require.ErrorContains(t, err, "policy rule 3 is not SignedBy")
	})

	t.Run("root rule not NOutOf is rejected", func(t *testing.T) {
		policy := buildBlockValidationPolicy(consenters)

		envelope := &common.SignaturePolicyEnvelope{}
		require.NoError(t, proto.Unmarshal(policy.Policy.Value, envelope))

		envelope.Rule = policydsl.SignedBy(0)
		policy.Policy.Value = protoutil.MarshalOrPanic(envelope)

		err := validateBlockValidationPolicy(policy, consenters)
		require.ErrorContains(t, err, "block validation policy rule is not NOutOf")
	})
}

func TestValidateTLSCACertsConsistency(t *testing.T) {
	tlsRoot := []byte("tls-root")

	fakeMSP := &mspmock.MSP{}
	fakeMSP.GetTLSRootCertsStub = func() [][]byte {
		return [][]byte{tlsRoot}
	}
	fakeMSP.GetTLSIntermediateCertsStub = func() [][]byte {
		return nil
	}

	partyOrgMap := map[uint32]channelconfig.OrdererOrg{
		1: &testOrdererOrg{mspImpl: fakeMSP},
	}

	require.NoError(t, validateTLSCACertsConsistency([]*ordererpb.PartyConfig{{PartyID: 1, TLSCACerts: [][]byte{tlsRoot}}}, partyOrgMap))

	err := validateTLSCACertsConsistency([]*ordererpb.PartyConfig{{PartyID: 1, TLSCACerts: [][]byte{[]byte("other-cert")}}}, partyOrgMap)
	require.ErrorContains(t, err, "TLS CA certificates mismatch for party 1")
	require.ErrorContains(t, err, `certificate exists in orderer organization MSP but is missing from shared config: "tls-root"`)

	// verify error for empty org TLS CA list
	emptyMSP := &mspmock.MSP{}
	emptyMSP.GetTLSRootCertsStub = func() [][]byte {
		return nil
	}
	emptyMSP.GetTLSIntermediateCertsStub = func() [][]byte {
		return nil
	}

	err = validateTLSCACertsConsistency([]*ordererpb.PartyConfig{{PartyID: 1, TLSCACerts: [][]byte{tlsRoot}}}, map[uint32]channelconfig.OrdererOrg{1: &testOrdererOrg{mspImpl: emptyMSP}})
	require.ErrorContains(t, err, "orderer organization for party 1 has no TLS root or intermediate CA certificates")
}

func TestCertificateSetsEqual(t *testing.T) {
	t.Run("same certificates in different order", func(t *testing.T) {
		err := certificateSetsEqual(
			[][]byte{[]byte("cert1"), []byte("cert2")},
			[][]byte{[]byte("cert2"), []byte("cert1")},
		)
		require.NoError(t, err)
	})

	t.Run("certificate missing from shared config", func(t *testing.T) {
		err := certificateSetsEqual(
			[][]byte{[]byte("cert1")},
			[][]byte{[]byte("cert1"), []byte("cert2")},
		)
		require.ErrorContains(t, err, `certificate exists in orderer organization MSP but is missing from shared config: "cert2"`)
	})

	t.Run("certificate missing from orderer organization MSP", func(t *testing.T) {
		err := certificateSetsEqual(
			[][]byte{[]byte("cert1"), []byte("cert2")},
			[][]byte{[]byte("cert1")},
		)
		require.ErrorContains(t, err, `certificate exists in shared config but is missing from orderer organization MSP: "cert2"`)
	})
}

func TestValidatePartyAndShardIDs(t *testing.T) {
	partyWithShard := func(partyID, shardID uint32) []*ordererpb.PartyConfig {
		return []*ordererpb.PartyConfig{{
			PartyID:        partyID,
			BatchersConfig: []*ordererpb.BatcherNodeConfig{{ShardId: shardID}},
		}}
	}

	t.Run("boundary IDs are valid", func(t *testing.T) {
		require.NoError(t, validatePartyAndShardIDs(partyWithShard(1, 1), 1))
		require.NoError(t, validatePartyAndShardIDs(partyWithShard(math.MaxUint16, math.MaxUint16-1), math.MaxUint16))
	})

	t.Run("party ID out of range", func(t *testing.T) {
		for _, partyID := range []uint32{0, math.MaxUint16 + 1, math.MaxUint16 + 2} {
			err := validatePartyAndShardIDs(partyWithShard(partyID, 1), math.MaxUint16)
			require.EqualError(t, err, fmt.Sprintf("party ID %d out of range [1, %d]", partyID, math.MaxUint16))
		}
	})

	t.Run("shard ID out of range", func(t *testing.T) {
		for _, shardID := range []uint32{0, math.MaxUint16, math.MaxUint16 + 1, math.MaxUint16 + 2} {
			err := validatePartyAndShardIDs(partyWithShard(1, shardID), 1)
			require.EqualError(t, err, fmt.Sprintf("shard ID %d of party 1 out of range [1, %d]", shardID, math.MaxUint16-1))
		}
	})

	t.Run("party ID exceeds MaxPartyID", func(t *testing.T) {
		err := validatePartyAndShardIDs(partyWithShard(2, 1), 1)
		require.EqualError(t, err, "party ID 2 exceeds MaxPartyID 1")
	})

	t.Run("party config is nil", func(t *testing.T) {
		err := validatePartyAndShardIDs([]*ordererpb.PartyConfig{nil}, 1)
		require.EqualError(t, err, "party config is nil")
	})

	t.Run("batcher config is nil", func(t *testing.T) {
		err := validatePartyAndShardIDs([]*ordererpb.PartyConfig{{PartyID: 1, BatchersConfig: []*ordererpb.BatcherNodeConfig{nil}}}, 1)
		require.EqualError(t, err, "nil batcher config for party 1")
	})
}

func TestValidatePartyNodes(t *testing.T) {
	nextPort := uint32(7050)
	node := func() *ordererpb.NodeConfig {
		nextPort++
		return &ordererpb.NodeConfig{Host: "127.0.0.1", Port: nextPort}
	}
	party := func(partyID uint32, shardIDs ...uint32) *ordererpb.PartyConfig {
		p := &ordererpb.PartyConfig{
			PartyID:         partyID,
			RouterConfig:    &ordererpb.RouterNodeConfig{NodeConfig: node()},
			ConsenterConfig: &ordererpb.ConsenterNodeConfig{NodeConfig: node()},
			AssemblerConfig: &ordererpb.AssemblerNodeConfig{NodeConfig: node()},
		}
		for _, shardID := range shardIDs {
			p.BatchersConfig = append(p.BatchersConfig, &ordererpb.BatcherNodeConfig{NodeConfig: node(), ShardId: shardID})
		}
		return p
	}

	t.Run("valid", func(t *testing.T) {
		require.NoError(t, validatePartyNodes([]*ordererpb.PartyConfig{party(1, 1, 2), party(2, 2, 1)}))
	})

	t.Run("no parties", func(t *testing.T) {
		require.EqualError(t, validatePartyNodes(nil), "PartiesConfig is empty")
	})

	t.Run("party config is nil", func(t *testing.T) {
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{nil}), "party config is nil")
	})

	t.Run("batcher config is nil", func(t *testing.T) {
		p := party(1, 1)
		p.BatchersConfig[0] = nil
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{p}), "nil batcher config for party 1")
	})

	t.Run("missing node config", func(t *testing.T) {
		p := party(1, 1)
		p.RouterConfig = nil
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{p}), "router of party 1: missing node config")

		p = party(1, 1)
		p.ConsenterConfig.NodeConfig = nil
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{p}), "consenter of party 1: missing node config")

		p = party(1, 1)
		p.BatchersConfig[0].NodeConfig = nil
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{p}),
			"batcher of party 1 in shard 1: missing node config")
	})

	t.Run("empty host", func(t *testing.T) {
		p := party(1, 1)
		p.AssemblerConfig.NodeConfig.Host = ""
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{p}), "assembler of party 1: empty host")
	})

	t.Run("valid host", func(t *testing.T) {
		for _, host := range []string{
			"10.0.0.1", "::1", "2001:db8::1", "localhost", "router1.org1.example.com",
			strings.Repeat("a", 63) + ".example.com", strings.Repeat("a.", 126) + "a",
		} {
			p := party(1, 1)
			p.RouterConfig.NodeConfig.Host = host
			require.NoError(t, validatePartyNodes([]*ordererpb.PartyConfig{p}), host)
		}
	})

	t.Run("invalid host", func(t *testing.T) {
		for _, host := range []string{
			"host:7050", "[::1]", "300.1.1.1", "0.0.0.0", "::", "224.0.0.1", "a_b", "-router",
			strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 127) + "a",
		} {
			p := party(1, 1)
			p.RouterConfig.NodeConfig.Host = host
			require.ErrorContains(t, validatePartyNodes([]*ordererpb.PartyConfig{p}),
				fmt.Sprintf("router of party 1: invalid host %q", host))
		}
	})

	t.Run("invalid port", func(t *testing.T) {
		for _, port := range []uint32{0, math.MaxUint16 + 1} {
			p := party(1, 1)
			p.BatchersConfig[0].NodeConfig.Port = port
			require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{p}),
				fmt.Sprintf("batcher of party 1 in shard 1: invalid port %d", port))
		}
	})

	t.Run("no batchers", func(t *testing.T) {
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{party(1)}), "party 1 has no batchers")
	})

	t.Run("two batchers in the same shard", func(t *testing.T) {
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{party(1, 1, 1)}),
			"party 1 has more than one batcher in shard 1")
	})

	t.Run("different shards", func(t *testing.T) {
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{party(1, 1, 2), party(2, 1)}),
			"party 2 has batchers in shards [1], but party 1 has batchers in shards [1 2]")
	})

	t.Run("same endpoint", func(t *testing.T) {
		p1, p2 := party(1, 1), party(2, 1)
		p2.RouterConfig.NodeConfig.Port = p1.RouterConfig.NodeConfig.Port
		require.EqualError(t, validatePartyNodes([]*ordererpb.PartyConfig{p1, p2}),
			fmt.Sprintf("router of party 2: endpoint 127.0.0.1:%d is also used by router of party 1",
				p1.RouterConfig.NodeConfig.Port))
	})
}

func TestValidateSigningCAConsistency(t *testing.T) {
	now := time.Now()
	from, until := now.Add(-time.Hour), now.Add(time.Hour)

	oldCA, oldKey, oldCAPEM := generateTestCAWithKey(t, from, until)
	newCA, newKey, newCAPEM := generateTestCAWithKey(t, from, until)
	oldNode := generateTestSigningCert(t, oldCA, oldKey, from, until, "orderer")
	newNode := generateTestSigningCert(t, newCA, newKey, from, until, "orderer")
	nodeWithoutOU := generateTestSigningCert(t, oldCA, oldKey, from, until)
	bothCAs := [][]byte{oldCAPEM, newCAPEM}

	tests := []struct {
		name           string
		trustedCAs     [][]byte
		partyCAs       [][]byte
		pinnedCA       []byte
		adminPinnedCA  []byte
		nodeCert       []byte
		batcherCert    []byte
		disableNodeOUs bool
		revoked        bool
		wantErrors     []string
	}{
		{
			name:       "add new CA",
			trustedCAs: bothCAs,
			pinnedCA:   oldCAPEM,
			nodeCert:   oldNode,
		},
		{
			name:       "switch nodes and OU pin to new CA",
			trustedCAs: bothCAs,
			pinnedCA:   newCAPEM,
			nodeCert:   newNode,
		},
		{
			name:       "remove old CA",
			trustedCAs: [][]byte{newCAPEM},
			pinnedCA:   newCAPEM,
			nodeCert:   newNode,
		},
		{
			name:          "admin CA only trusted by MSP",
			trustedCAs:    bothCAs,
			partyCAs:      [][]byte{newCAPEM},
			pinnedCA:      newCAPEM,
			adminPinnedCA: oldCAPEM,
			nodeCert:      newNode,
			wantErrors:    []string{`the certificate of node OU "admin" is not one of the party's signing CA certificates`},
		},
		{
			name:          "admin and orderer OUs pin different party CAs",
			trustedCAs:    bothCAs,
			pinnedCA:      newCAPEM,
			adminPinnedCA: oldCAPEM,
			nodeCert:      newNode,
		},
		{
			name:           "node OUs disabled: admin OU pin not checked",
			trustedCAs:     bothCAs,
			partyCAs:       [][]byte{newCAPEM},
			pinnedCA:       newCAPEM,
			adminPinnedCA:  oldCAPEM,
			nodeCert:       newNode,
			disableNodeOUs: true,
		},
		{
			name:          "orderer OU pin missing from party CAs",
			trustedCAs:    bothCAs,
			partyCAs:      [][]byte{newCAPEM},
			pinnedCA:      oldCAPEM,
			adminPinnedCA: newCAPEM,
			nodeCert:      oldNode,
			wantErrors:    []string{`the certificate of node OU "orderer" is not one of the party's signing CA certificates`},
		},
		{
			name:       "same CA with different PEM line endings",
			trustedCAs: [][]byte{oldCAPEM},
			partyCAs:   [][]byte{bytes.ReplaceAll(oldCAPEM, []byte("\n"), []byte("\r\n"))},
			pinnedCA:   oldCAPEM,
			nodeCert:   oldNode,
		},
		{
			name:       "missing node OU",
			trustedCAs: [][]byte{oldCAPEM},
			pinnedCA:   oldCAPEM,
			nodeCert:   nodeWithoutOU,
			wantErrors: []string{"does not have an OU that resolves"},
		},
		{
			name:        "batcher does not match OU pin",
			trustedCAs:  bothCAs,
			pinnedCA:    oldCAPEM,
			nodeCert:    oldNode,
			batcherCert: newNode,
			wantErrors: []string{
				"invalid signing certificate of batcher",
				"certifiersIdentifier does not match",
			},
		},
		{
			name:           "node OUs disabled: MSP rejects batcher certificate",
			trustedCAs:     [][]byte{oldCAPEM},
			partyCAs:       bothCAs,
			nodeCert:       oldNode,
			batcherCert:    newNode,
			disableNodeOUs: true,
			wantErrors:     []string{"signing certificate of batcher"},
		},
		{
			name:       "node certificate revoked",
			trustedCAs: [][]byte{oldCAPEM},
			pinnedCA:   oldCAPEM,
			nodeCert:   oldNode,
			revoked:    true,
			wantErrors: []string{"invalid signing certificate of", "revoked"},
		},
		{
			// All nodes still use oldCA. Only the new CA is missing from the MSP.
			name:       "new party CA missing from MSP",
			trustedCAs: [][]byte{oldCAPEM},
			partyCAs:   bothCAs,
			pinnedCA:   oldCAPEM,
			nodeCert:   oldNode,
			wantErrors: []string{
				"party 1",
				"is not among the orderer organization MSP root or intermediate certificates",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mspConfig := &msppb.FabricMSPConfig{
				Name:      "Org1MSP",
				RootCerts: tc.trustedCAs,
			}
			if tc.disableNodeOUs {
				mspConfig.Admins = [][]byte{tc.nodeCert}
			}
			if tc.revoked {
				node, err := parseCertificateFromBytes(tc.nodeCert)
				require.NoError(t, err)
				crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
					Number:                    big.NewInt(1),
					RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: node.SerialNumber, RevocationTime: now}},
					ThisUpdate:                from,
					NextUpdate:                until,
				}, oldCA, oldKey)
				require.NoError(t, err)
				mspConfig.RevocationList = [][]byte{pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl})}
			}
			nodeOU := func(role string) *msp.FabricOUIdentifier {
				pin := tc.pinnedCA
				if role == "admin" && tc.adminPinnedCA != nil {
					pin = tc.adminPinnedCA
				}
				return &msp.FabricOUIdentifier{
					OrganizationalUnitIdentifier: role,
					Certificate:                  pin,
				}
			}
			mspConfig.FabricNodeOus = &msp.FabricNodeOUs{
				Enable:              !tc.disableNodeOUs,
				ClientOuIdentifier:  nodeOU("client"),
				PeerOuIdentifier:    nodeOU("peer"),
				AdminOuIdentifier:   nodeOU("admin"),
				OrdererOuIdentifier: nodeOU("orderer"),
			}

			rawMSP := &msp.MSPConfig{
				Type:   int32(fabmsp.FABRIC),
				Config: protoutil.MarshalOrPanic(mspConfig),
			}
			fabMSP, err := channelconfig.NewMSPConfigHandler(
				fabmsp.MSPv3_0, factory.GetDefault(),
			).ProposeMSP(rawMSP)
			require.NoError(t, err)

			partyCAs := tc.partyCAs
			if partyCAs == nil {
				partyCAs = tc.trustedCAs
			}
			batcherCert := tc.batcherCert
			if batcherCert == nil {
				batcherCert = tc.nodeCert
			}

			nodeConfig := &ordererpb.NodeConfig{SignCert: tc.nodeCert}
			party := &ordererpb.PartyConfig{
				PartyID:         1,
				CACerts:         partyCAs,
				RouterConfig:    &ordererpb.RouterNodeConfig{NodeConfig: nodeConfig},
				AssemblerConfig: &ordererpb.AssemblerNodeConfig{NodeConfig: nodeConfig},
				ConsenterConfig: &ordererpb.ConsenterNodeConfig{NodeConfig: nodeConfig},
				BatchersConfig: []*ordererpb.BatcherNodeConfig{{
					ShardId:    1,
					NodeConfig: &ordererpb.NodeConfig{SignCert: batcherCert},
				}},
			}

			org := &testOrdererOrg{
				mspImpl: fabMSP,
				name:    "org1",
				mspID:   mspConfig.Name,
			}
			ordererGroup := &common.ConfigGroup{
				Groups: map[string]*common.ConfigGroup{
					org.Name(): {
						Values: map[string]*common.ConfigValue{
							channelconfig.MSPKey: {Value: protoutil.MarshalOrPanic(rawMSP)},
						},
					},
				},
			}

			err = validateSigningCAConsistency(
				[]*ordererpb.PartyConfig{party},
				map[uint32]channelconfig.OrdererOrg{party.PartyID: org},
				ordererGroup,
				crypto.NewNodeSigVerifier(fabMSP, map[arma_types.PartyID]string{1: mspConfig.Name}),
			)
			if len(tc.wantErrors) == 0 {
				require.NoError(t, err)
				return
			}
			for _, msg := range tc.wantErrors {
				require.ErrorContains(t, err, msg)
			}
		})
	}
}

type testOrdererOrg struct {
	mspImpl fabmsp.MSP
	name    string
	mspID   string
}

func (o *testOrdererOrg) Name() string        { return o.name }
func (o *testOrdererOrg) MSPID() string       { return o.mspID }
func (o *testOrdererOrg) MSP() fabmsp.MSP     { return o.mspImpl }
func (o *testOrdererOrg) Endpoints() []string { return nil }

func buildBlockValidationPolicy(consenters []*common.Consenter, rules ...*common.SignaturePolicy) *common.ConfigPolicy {
	n := len(consenters)
	f := (n - 1) / 3

	identities := make([]*msp.MSPPrincipal, 0, n)
	for _, consenter := range consenters {
		identities = append(identities, &msp.MSPPrincipal{
			PrincipalClassification: msp.MSPPrincipal_IDENTITY,
			Principal: protoutil.MarshalOrPanic(
				msppb.NewIdentity(consenter.MspId, consenter.Identity),
			),
		})
	}

	if len(rules) == 0 {
		rules = make([]*common.SignaturePolicy, n)
		for i := range consenters {
			rules[i] = policydsl.SignedBy(int32(i))
		}
	}

	return &common.ConfigPolicy{
		Policy: &common.Policy{
			Type: int32(common.Policy_SIGNATURE),
			Value: protoutil.MarshalOrPanic(&common.SignaturePolicyEnvelope{
				Rule:       policydsl.NOutOf(int32(policies.ComputeBFTQuorum(n, f)), rules),
				Identities: identities,
			}),
		},
	}
}
