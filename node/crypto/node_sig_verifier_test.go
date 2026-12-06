/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package crypto_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/node/crypto"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	mspproto "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNodeSigVerifier(t *testing.T) {
	for _, keyAlg := range []string{cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA65} {
		t.Run(keyAlg, func(t *testing.T) {
			org := newTestOrg(t, "org1", keyAlg, bccsp.SHA2, true)
			id := types.NewBatcherIdentity(1, 1)

			verifier := crypto.NewNodeSigVerifier(org.verifyingMSP, party1InOrg1())
			require.NoError(t, verifier.AddNode(id, org.signCert))

			msg := []byte("batch attestation fragment")
			sig := org.sign(t, msg)
			require.NoError(t, verifier.VerifySignature(id, msg, sig))
			require.ErrorContains(t, verifier.VerifySignature(id, []byte("another message"), sig), "invalid signature of")
			unknownNode := types.NewBatcherIdentity(2, 1)
			require.ErrorContains(t, verifier.VerifySignature(unknownNode, msg, sig), "identity does not exist")
		})
	}
}

// TestNodeSigVerifierUsesTheMSPHashFamily verifies that the verifier hashes with the hash family of the MSP: an ECDSA
// signature made with the SHA3 hash family verifies through an MSP that uses SHA3, and not through one that uses
// SHA-256.
func TestNodeSigVerifierUsesTheMSPHashFamily(t *testing.T) {
	org := newTestOrg(t, "org1", cryptogen.ECDSA, bccsp.SHA3, true)
	id := types.NewBatcherIdentity(1, 1)
	msg := []byte("batch attestation fragment")
	sig := org.sign(t, msg)

	verifier := crypto.NewNodeSigVerifier(org.verifyingMSP, party1InOrg1())
	require.NoError(t, verifier.AddNode(id, org.signCert))
	require.NoError(t, verifier.VerifySignature(id, msg, sig))

	sha2Verifier := crypto.NewNodeSigVerifier(newVerifyingMSP(t, org.dir, "org1", bccsp.SHA2), party1InOrg1())
	require.NoError(t, sha2Verifier.AddNode(id, org.signCert))
	require.ErrorContains(t, sha2Verifier.VerifySignature(id, msg, sig), "invalid signature of")
}

// TestNodeSigVerifierRejectsInvalidIdentities verifies that AddNode fails for a signing certificate that is not a valid
// identity of the MSP, whatever the signature scheme of the certificate.
func TestNodeSigVerifierRejectsInvalidIdentities(t *testing.T) {
	id := types.NewBatcherIdentity(1, 1)

	for _, keyAlg := range []string{cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA65} {
		t.Run("certificate of another CA/"+keyAlg, func(t *testing.T) {
			org1 := newTestOrg(t, "org1", keyAlg, bccsp.SHA2, true)
			org2 := newTestOrg(t, "org2", keyAlg, bccsp.SHA2, true)

			// Deserialization rejects the ECDSA-signed certificate, Validate the other two, for the same reason.
			err := crypto.NewNodeSigVerifier(org1.verifyingMSP, party1InOrg1()).AddNode(id, org2.signCert)
			require.ErrorContains(t, err, "x509: certificate signed by unknown authority")
		})
	}

	// With node OUs enabled, a node must be a client, a peer, an admin or an orderer of its organization. Without
	// them, the MSP does not classify identities by OU, so a certificate without any OU is valid.
	t.Run("certificate without a node OU", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			enableNodeOUs bool
			errMsg        string
		}{
			{name: "node OUs enabled", enableNodeOUs: true, errMsg: "could not validate identity's OUs"},
			{name: "node OUs disabled", enableNodeOUs: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				org := newTestOrg(t, "org1", cryptogen.ECDSA, bccsp.SHA2, tc.enableNodeOUs)
				signCert := org.issueCertWithoutOU(t)

				err := crypto.NewNodeSigVerifier(org.verifyingMSP, party1InOrg1()).AddNode(id, signCert)
				if tc.errMsg == "" {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, tc.errMsg)
				}
			})
		}
	})
}

// TestNodeSigVerifierRejectsAPartyWithoutMSPID verifies that AddNode fails for a node whose party has no MSP ID.
func TestNodeSigVerifierRejectsAPartyWithoutMSPID(t *testing.T) {
	org := newTestOrg(t, "org1", cryptogen.ECDSA, bccsp.SHA2, true)

	verifier := crypto.NewNodeSigVerifier(org.verifyingMSP, party1InOrg1())
	err := verifier.AddNode(types.NewBatcherIdentity(2, 1), org.signCert)
	require.ErrorContains(t, err, "no MSP ID for the party of")
}

// party1InOrg1 maps party 1, the party of the nodes the tests add, to the MSP ID of the organization org1.
func party1InOrg1() map[types.PartyID]string {
	return map[types.PartyID]string{1: "org1"}
}

// testOrg is an orderer organization generated with cryptogen, with one node.
type testOrg struct {
	// dir is the organization's directory.
	dir string
	// verifyingMSP is the organization's MSP, as the channel config holds it.
	verifyingMSP msp.MSP
	// nodeMSP is the local MSP of the node, which signs.
	nodeMSP msp.MSP
	// signCert is the node's signing certificate.
	signCert []byte
}

// newTestOrg generates an organization whose CA and node keys use keyAlg, whose MSPs use hashFamily, and whose MSP
// classifies identities by node OUs if enableNodeOUs is set.
func newTestOrg(t *testing.T, name, keyAlg, hashFamily string, enableNodeOUs bool) *testOrg {
	t.Helper()
	root := t.TempDir()
	domain := name + ".example.com"
	require.NoError(t, cryptogen.Generate(root, &cryptogen.Config{
		OrdererOrgs: []cryptogen.OrgSpec{{
			Name:          name,
			Domain:        domain,
			EnableNodeOUs: enableNodeOUs,
			CA:            cryptogen.NodeSpec{PublicKeyAlgorithm: keyAlg},
			Template:      cryptogen.NodeTemplate{Count: 1, PublicKeyAlgorithm: keyAlg},
		}},
	}))
	orgDir := filepath.Join(root, "ordererOrganizations", domain)

	nodeMSPDir := globOne(t, filepath.Join(orgDir, "orderers", "*", "msp"))
	cspConf := factory.GetDefaultOpts()
	nodeConf, err := msp.GetLocalMspConfig(nodeMSPDir, cspConf, name)
	require.NoError(t, err)
	nodeCSP, err := factory.GetBCCSPFromOpts(cspConf)
	require.NoError(t, err)

	signCert, err := os.ReadFile(globOne(t, filepath.Join(nodeMSPDir, "signcerts", "*.pem")))
	require.NoError(t, err)

	return &testOrg{
		dir:          orgDir,
		verifyingMSP: newVerifyingMSP(t, orgDir, name, hashFamily),
		nodeMSP:      setupMSP(t, nodeConf, nodeCSP, hashFamily),
		signCert:     signCert,
	}
}

// newVerifyingMSP sets up the MSP of the organization in orgDir, as the channel config holds it, with hashFamily
// as its signature hash family.
func newVerifyingMSP(t *testing.T, orgDir, name, hashFamily string) msp.MSP {
	t.Helper()
	conf, err := msp.GetVerifyingMspConfig(filepath.Join(orgDir, "msp"), name, msp.ProviderTypeToString(msp.FABRIC))
	require.NoError(t, err)
	return setupMSP(t, conf, factory.GetDefault(), hashFamily)
}

// sign signs msg with the node's signing identity.
func (o *testOrg) sign(t *testing.T, msg []byte) []byte {
	t.Helper()
	signer, err := o.nodeMSP.GetDefaultSigningIdentity()
	require.NoError(t, err)
	sig, err := signer.Sign(msg)
	require.NoError(t, err)
	return sig
}

// issueCertWithoutOU issues, with the organization's ECDSA CA, a signing certificate that carries no OU, so it is
// neither a client, a peer, an orderer nor an admin of the organization.
func (o *testOrg) issueCertWithoutOU(t *testing.T) []byte {
	t.Helper()
	caDir := filepath.Join(o.dir, "ca")
	caCert, err := utils.Parsex509Cert(readFile(t, globOne(t, filepath.Join(caDir, "*-cert.pem"))))
	require.NoError(t, err)
	caKeyBlock, _ := pem.Decode(readFile(t, filepath.Join(caDir, cryptogen.PrivateKeyFile)))
	require.NotNil(t, caKeyBlock)
	caKey, err := x509.ParsePKCS8PrivateKey(caKeyBlock.Bytes)
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "node-without-ou"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// setupMSP sets up an MSP from conf, with hashFamily as its signature hash family.
func setupMSP(t *testing.T, conf *mspproto.MSPConfig, csp bccsp.BCCSP, hashFamily string) msp.MSP {
	t.Helper()
	fabricConf := &msppb.FabricMSPConfig{}
	require.NoError(t, proto.Unmarshal(conf.Config, fabricConf))
	fabricConf.CryptoConfig.SignatureHashFamily = hashFamily
	var err error
	conf.Config, err = proto.Marshal(fabricConf)
	require.NoError(t, err)

	m, err := msp.New(&msp.BCCSPNewOpts{NewBaseOpts: msp.NewBaseOpts{Version: msp.MSPv3_0}}, csp)
	require.NoError(t, err)
	require.NoError(t, m.Setup(conf))
	return m
}

func globOne(t *testing.T, pattern string) string {
	t.Helper()
	matches, err := filepath.Glob(pattern)
	require.NoError(t, err)
	require.Len(t, matches, 1, pattern)
	return matches[0]
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}
