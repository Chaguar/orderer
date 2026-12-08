/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package signutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	mspi "github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/protoutil/identity"
	"github.com/Chaguar/common/utils/certificate"
	"github.com/Chaguar/orderer/testutil/ecdsautil"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/stretchr/testify/require"
)

type TestSigner struct {
	signer  identity.Signer
	creator *msp.SerializedIdentity
}

func NewTestSigner(keyPath, certPath, mspID string) (*TestSigner, error) {
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key, err: %v", err)
	}

	// Create an ECDSA Signer
	privateKey, err := tx.CreateECDSAPrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to create ECDSA Signer, err: %v", err)
	}

	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate, err: %v", err)
	}
	sid := &msp.SerializedIdentity{
		Mspid:   mspID,
		IdBytes: certBytes,
	}

	return &TestSigner{signer: ecdsautil.ECDSASigner(*privateKey), creator: sid}, nil
}

func (s TestSigner) Sign(message []byte) ([]byte, error) {
	return s.signer.Sign(message)
}

func (s TestSigner) Serialize() ([]byte, error) {
	return protoutil.MarshalOrPanic(s.creator), nil
}

// CreateTestSigner returns a signer with the signing identity of the client user of the orderer org mspID, of the
// network generated in dir.
func CreateTestSigner(t *testing.T, mspID, dir string) *TestSigner {
	clientName := fmt.Sprintf("client@%s", mspID)
	mspDir := filepath.Join(dir, "crypto", "ordererOrganizations", mspID, "users", clientName, "msp")
	signer, _, err := LoadCryptoMaterialForSigner(mspDir)
	require.NoError(t, err)
	return signer
}

// CreateSignerForUser returns a signer with the signing identity of the local MSP in userMspDir.
func CreateSignerForUser(userMspDir string) (*TestSigner, error) {
	signer, _, err := LoadCryptoMaterialForSigner(userMspDir)
	if err != nil {
		return nil, fmt.Errorf("failed to get default signing identity: %w", err)
	}
	return signer, nil
}

// LoadCryptoMaterialForSigner returns a signer with the signing identity of the local MSP in mspDir, which signs with
// a key of any type the MSP supports, together with its PEM signing certificate.
func LoadCryptoMaterialForSigner(mspDir string) (*TestSigner, []byte, error) {
	mspID, err := GetMspIDfromDir(mspDir)
	if err != nil {
		return nil, nil, err
	}
	localMSP, err := mspi.LoadLocalMspDir(mspi.DirLoadParameters{MspDir: mspDir, MspName: mspID})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load the local MSP: %w", err)
	}
	signer, err := localMSP.GetDefaultSigningIdentity()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get the signing identity: %w", err)
	}
	certBytes, err := signer.GetCertificatePEM()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get the signing certificate: %w", err)
	}
	creator := &msp.SerializedIdentity{Mspid: mspID, IdBytes: certBytes}
	return &TestSigner{signer: signer, creator: creator}, certBytes, nil
}

func GetMspIDfromDir(mspDir string) (string, error) {
	mspDir = filepath.ToSlash(mspDir)
	re := regexp.MustCompile(`/(orderer|peer)Organizations/([^/]+)(/|$)`)
	matches := re.FindStringSubmatch(mspDir)
	if len(matches) < 4 {
		return "", fmt.Errorf("failed to extract mspID from path: %s", mspDir)
	}
	return matches[2], nil
}

// NewSelfSignedSigner returns a signer over a freshly generated signing key, together with the
// self-signed certificate that carries its public key.
func NewSelfSignedSigner(t *testing.T, mspID string) (*TestSigner, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return NewSignerOfKey(t, key, mspID)
}

// NewSignerOfKey returns a signer over key, together with the self-signed certificate that carries
// its public key.
func NewSignerOfKey(t *testing.T, key *ecdsa.PrivateKey, mspID string) (*TestSigner, []byte) {
	t.Helper()

	return newSignerOfKey(t, key, mspID, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

// NewSignerOfCert returns a signer over key whose identity is signCert, the PEM-encoded certificate of the key, in the
// MSP mspID. Unlike the self-signed certificate of NewSignerOfKey, signCert can be one that an MSP trusts. It fails
// the test if signCert does not hold the public key of key.
func NewSignerOfCert(t *testing.T, key *ecdsa.PrivateKey, signCert []byte, mspID string) *TestSigner {
	t.Helper()

	block, _ := pem.Decode(signCert)
	require.NotNil(t, block, "signCert is not PEM-encoded")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.True(t, key.PublicKey.Equal(cert.PublicKey), "signCert does not hold the public key of key")

	return &TestSigner{
		signer:  ecdsautil.ECDSASigner(*key),
		creator: &msp.SerializedIdentity{Mspid: mspID, IdBytes: signCert},
	}
}

// NewExpiredSigner returns a signer over a freshly generated signing key, together with the
// self-signed certificate that carries its public key and expired an hour ago.
func NewExpiredSigner(t *testing.T, mspID string) (*TestSigner, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return newSignerOfKey(t, key, mspID, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
}

func newSignerOfKey(t *testing.T, key *ecdsa.PrivateKey, mspID string, notBefore, notAfter time.Time) (*TestSigner, []byte) {
	t.Helper()

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "arma node"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NotNil(t, certPEM)

	return &TestSigner{
		signer:  ecdsautil.ECDSASigner(*key),
		creator: &msp.SerializedIdentity{Mspid: mspID, IdBytes: certPEM},
	}, certPEM
}

// ByCertID returns a signer that signs with the key of s, and sends its identity by the ID of its
// certificate, the hex SHA-256 of the certificate, instead of the certificate itself.
func (s *TestSigner) ByCertID(t *testing.T) identity.SignerSerializer {
	t.Helper()

	digest, err := certificate.DigestPemContent(s.creator.IdBytes, bccsp.SHA256)
	require.NoError(t, err)

	return &certIDSigner{signer: s, mspID: s.creator.Mspid, certID: hex.EncodeToString(digest)}
}

// certIDSigner signs with the key of a TestSigner, and serializes its identity by certificate ID.
type certIDSigner struct {
	signer *TestSigner
	mspID  string
	certID string
}

func (s *certIDSigner) Sign(message []byte) ([]byte, error) {
	return s.signer.Sign(message)
}

func (s *certIDSigner) Serialize() ([]byte, error) {
	return mspi.NewSerializedIdentityWithIDOfCert(s.mspID, s.certID)
}
