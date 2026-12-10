/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package armageddon_test

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/testutil"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	mspa "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/stretchr/testify/require"
)

func TestGenerateCryptoConfig(t *testing.T) {
	dir, err := os.MkdirTemp("", t.Name())
	require.NoError(t, err)
	defer os.RemoveAll(dir)

	networkConfig := testutil.GenerateNetworkConfig(t, "none", "none")
	_, err = armageddon.GenerateCryptoConfigWithProfile(&networkConfig, dir, true, cryptogen.ECDSA)
	require.NoError(t, err)
}

// TestCreateNewSignCertificateFromCAIsValidOrgIdentity verifies that a signing certificate issued by
// CreateNewCertificateFromCA is a valid identity of its org MSP, both when the MSP classifies identities
// by node OUs (the default) and when it conveys admin authority by admincerts, and for networks whose
// crypto material, CAs included, has Ed25519 or ML-DSA keys. The new key has the algorithm of the CA's key.
func TestCreateNewSignCertificateFromCAIsValidOrgIdentity(t *testing.T) {
	for _, tc := range []struct {
		name          string
		enableNodeOUs bool
		keyAlgorithm  string
	}{
		{name: "node OUs", enableNodeOUs: true, keyAlgorithm: cryptogen.ECDSA},
		{name: "admincerts", enableNodeOUs: false, keyAlgorithm: cryptogen.ECDSA},
		{name: "node OUs, Ed25519 CA", enableNodeOUs: true, keyAlgorithm: cryptogen.ED25519},
		{name: "node OUs, ML-DSA-65 CA", enableNodeOUs: true, keyAlgorithm: cryptogen.MLDSA65},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			networkConfig := testutil.GenerateNetworkConfig(t, "none", "none")
			_, err := armageddon.GenerateCryptoConfigWithProfile(&networkConfig, dir, tc.enableNodeOUs, tc.keyAlgorithm)
			require.NoError(t, err)

			orgDir := filepath.Join(dir, "crypto", "ordererOrganizations", "org1")
			orgMSP := setupOrgMSP(t, orgDir, "org1")

			certDir := t.TempDir()
			newSignCert, err := armageddon.CreateNewCertificateFromCA(
				filepath.Join(orgDir, "ca", "org1-CA-cert.pem"), filepath.Join(orgDir, "ca", "priv_sk"), "sign", "router",
				filepath.Join(certDir, "sign-cert.pem"), filepath.Join(certDir, "priv_sk"), []string{"127.0.0.1"},
			)
			require.NoError(t, err)
			cert, err := utils.Parsex509Cert(newSignCert)
			require.NoError(t, err)
			require.Equal(t, tc.keyAlgorithm, keyAlgorithm(t, cert.PublicKey))

			id, err := orgMSP.DeserializeIdentity(msppb.NewIdentity("org1", newSignCert))
			require.NoError(t, err)
			require.NoError(t, id.Validate())
			if tc.enableNodeOUs {
				requireRoleOU(t, orgMSP, "org1", newSignCert, "orderer", mspa.MSPRole_ORDERER)
			}
		})
	}
}

// TestCreateNewTLSCertificateFromCAKeyUsages checks the extended key usages of the TLS certificates issued by
// CreateNewCertificateFromCA: a "tls" certificate serves both as a client and as a server certificate, a "tls-server"
// one only as a server certificate and a "tls-client" one only as a client certificate.
func TestCreateNewTLSCertificateFromCAKeyUsages(t *testing.T) {
	dir := t.TempDir()
	networkConfig := testutil.GenerateNetworkConfig(t, "none", "none")
	_, err := armageddon.GenerateCryptoConfigWithProfile(&networkConfig, dir, true, cryptogen.ECDSA)
	require.NoError(t, err)
	tlsCACertPath := filepath.Join(dir, "crypto", "ordererOrganizations", "org1", "tlsca", "tlsorg1-CA-cert.pem")
	tlsCAKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", "org1", "tlsca", "priv_sk")
	tlsCACertPEM, err := os.ReadFile(tlsCACertPath)
	require.NoError(t, err)
	tlsCACert, err := utils.Parsex509Cert(tlsCACertPEM)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(tlsCACert)

	for _, tc := range []struct {
		certType     string
		extKeyUsages []x509.ExtKeyUsage
	}{
		{certType: "tls", extKeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}},
		{certType: "tls-server", extKeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{certType: "tls-client", extKeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
	} {
		t.Run(tc.certType, func(t *testing.T) {
			certDir := t.TempDir()
			certPEM, err := armageddon.CreateNewCertificateFromCA(tlsCACertPath, tlsCAKeyPath, tc.certType, "router",
				filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "key.pem"), []string{"127.0.0.1"})
			require.NoError(t, err)

			cert, err := utils.Parsex509Cert(certPEM)
			require.NoError(t, err)
			require.Equal(t, tc.extKeyUsages, cert.ExtKeyUsage)
			require.Equal(t, "router", cert.Subject.CommonName)
			require.Equal(t, x509.KeyUsageKeyEncipherment|x509.KeyUsageDigitalSignature, cert.KeyUsage)
			require.Len(t, cert.IPAddresses, 1)
			require.Equal(t, "127.0.0.1", cert.IPAddresses[0].String())
			_, err = cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: tc.extKeyUsages})
			require.NoError(t, err)
		})
	}
}

// TestCreateNewCertificateFromEd25519CA verifies that CreateNewCertificateFromCA issues certificates from a CA
// whose key is not an ECDSA key.
func TestCreateNewCertificateFromEd25519CA(t *testing.T) {
	caDir := t.TempDir()
	ca := &cryptogen.CAParams{Name: "ca", Organization: "org1", KeyAlgorithm: cryptogen.ED25519}
	require.NoError(t, cryptogen.BuildCA(caDir, ca))

	for _, certType := range []string{"tls", "sign"} {
		t.Run(certType, func(t *testing.T) {
			certDir := t.TempDir()
			certPEM, err := armageddon.CreateNewCertificateFromCA(
				filepath.Join(caDir, "ca"+cryptogen.CertSuffix), filepath.Join(caDir, cryptogen.PrivateKeyFile), certType, "router",
				filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "priv_sk"), []string{"127.0.0.1"},
			)
			require.NoError(t, err)

			cert, err := utils.Parsex509Cert(certPEM)
			require.NoError(t, err)
			require.NoError(t, cert.CheckSignatureFrom(ca.SignCert))
		})
	}
}

// TestCreateNewCertificateFromCAFiles verifies that CreateNewCertificateFromCA loads the CA from the two files it is
// given, whatever their names and whatever else their directories hold, rejects a private key that is not the key of
// the CA certificate, and writes the new private key readable only by its owner.
func TestCreateNewCertificateFromCAFiles(t *testing.T) {
	caDir := t.TempDir()
	ca := &cryptogen.CAParams{Name: "ca", Organization: "org1", KeyAlgorithm: cryptogen.ECDSA}
	require.NoError(t, cryptogen.BuildCA(caDir, ca))
	otherCADir := t.TempDir()
	require.NoError(t, cryptogen.BuildCA(otherCADir, &cryptogen.CAParams{
		Name: "a-other-ca", Organization: "org2", KeyAlgorithm: cryptogen.ECDSA,
	}))

	// The CA key under another name, in another directory, and another CA's certificate that sorts first.
	keyDir := t.TempDir()
	key, err := os.ReadFile(filepath.Join(caDir, cryptogen.PrivateKeyFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(keyDir, "ca.key"), key, 0o600))
	otherCACert := "a-other-ca" + cryptogen.CertSuffix
	require.NoError(t, os.Rename(filepath.Join(otherCADir, otherCACert), filepath.Join(caDir, otherCACert)))

	caCertPath := filepath.Join(caDir, "ca"+cryptogen.CertSuffix)
	certDir := t.TempDir()
	keyPath := filepath.Join(certDir, "priv_sk")
	certPEM, err := armageddon.CreateNewCertificateFromCA(caCertPath, filepath.Join(keyDir, "ca.key"), "tls", "router",
		filepath.Join(certDir, "cert.pem"), keyPath, []string{"127.0.0.1"})
	require.NoError(t, err)
	cert, err := utils.Parsex509Cert(certPEM)
	require.NoError(t, err)
	require.NoError(t, cert.CheckSignatureFrom(ca.SignCert))
	keyInfo, err := os.Stat(keyPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), keyInfo.Mode().Perm())

	_, err = armageddon.CreateNewCertificateFromCA(caCertPath, filepath.Join(otherCADir, cryptogen.PrivateKeyFile),
		"tls", "router", filepath.Join(certDir, "cert2.pem"), filepath.Join(certDir, "priv_sk2"), []string{"127.0.0.1"})
	require.ErrorContains(t, err, "is not the key of the certificate")
}

// TestGenerateCryptoConfigAssignsRoleOUs verifies that, with node OUs enabled, every certificate generated for an
// orderer org carries the OU of its role and is classified by the org MSP accordingly: the signing certificates of
// the Arma nodes carry the orderer OU, the client user carries the client OU and the admin user carries the admin
// OU. Only the admin user is an admin of the org.
func TestGenerateCryptoConfigAssignsRoleOUs(t *testing.T) {
	dir := t.TempDir()
	networkConfig := testutil.GenerateNetworkConfig(t, "none", "none")
	_, err := armageddon.GenerateCryptoConfigWithProfile(&networkConfig, dir, true, cryptogen.ECDSA)
	require.NoError(t, err)

	for _, party := range networkConfig.Parties {
		org := fmt.Sprintf("org%d", party.ID)
		orgDir := filepath.Join(dir, "crypto", "ordererOrganizations", org)
		orgMSP := setupOrgMSP(t, orgDir, org)

		nodes := []string{"router", "consenter", "assembler"}
		for i := range party.BatchersEndpoints {
			nodes = append(nodes, fmt.Sprintf("batcher%d", i+1))
		}
		partyDir := filepath.Join(orgDir, "orderers", fmt.Sprintf("party%d", party.ID))
		for _, node := range nodes {
			t.Run(fmt.Sprintf("%s %s", org, node), func(t *testing.T) {
				cert := readCert(t, filepath.Join(partyDir, node, "msp", "signcerts"), node)
				requireRoleOU(t, orgMSP, org, cert, "orderer", mspa.MSPRole_ORDERER)
			})
		}

		for _, user := range []struct {
			name string
			ou   string
			role mspa.MSPRole_MSPRoleType
		}{
			{name: "client@" + org, ou: "client", role: mspa.MSPRole_CLIENT},
			{name: "Admin@" + org, ou: "admin", role: mspa.MSPRole_ADMIN},
		} {
			t.Run(user.name, func(t *testing.T) {
				cert := readCert(t, filepath.Join(orgDir, "users", user.name, "msp", "signcerts"), user.name)
				requireRoleOU(t, orgMSP, org, cert, user.ou, user.role)
			})
		}
	}
}

// setupOrgMSP sets up the verifying MSP of an org from its generated MSP folder.
func setupOrgMSP(t *testing.T, orgDir, org string) msp.MSP {
	t.Helper()
	mspConfig, err := msp.GetVerifyingMspConfig(filepath.Join(orgDir, "msp"), org, msp.ProviderTypeToString(msp.FABRIC))
	require.NoError(t, err)
	orgMSP, err := msp.New(&msp.BCCSPNewOpts{NewBaseOpts: msp.NewBaseOpts{Version: msp.MSPv3_0}}, factory.GetDefault())
	require.NoError(t, err)
	require.NoError(t, orgMSP.Setup(mspConfig))
	return orgMSP
}

// readCert reads the PEM certificate <name>-cert.pem from dir.
func readCert(t *testing.T, dir, name string) []byte {
	t.Helper()
	cert, err := os.ReadFile(filepath.Join(dir, name+"-cert.pem"))
	require.NoError(t, err)
	return cert
}

// requireRoleOU asserts that the PEM certificate carries the given OU, that the org MSP classifies it with the given
// role, and that it is not an admin of the org unless that role is the admin role.
func requireRoleOU(t *testing.T, orgMSP msp.MSP, org string, certPEM []byte, ou string, role mspa.MSPRole_MSPRoleType) {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	require.NotNil(t, block, "certificate is not PEM encoded")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.Contains(t, cert.Subject.OrganizationalUnit, ou)

	id, err := orgMSP.DeserializeIdentity(msppb.NewIdentity(org, certPEM))
	require.NoError(t, err)
	require.NoError(t, id.SatisfiesPrincipal(rolePrincipal(org, role)), "expected role %s", role)
	if role != mspa.MSPRole_ADMIN {
		require.Error(t, id.SatisfiesPrincipal(rolePrincipal(org, mspa.MSPRole_ADMIN)), "must not be an admin")
	}
}

func rolePrincipal(org string, role mspa.MSPRole_MSPRoleType) *mspa.MSPPrincipal {
	return &mspa.MSPPrincipal{
		PrincipalClassification: mspa.MSPPrincipal_ROLE,
		Principal:               protoutil.MarshalOrPanic(&mspa.MSPRole{MspIdentifier: org, Role: role}),
	}
}
