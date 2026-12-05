/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package utils

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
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

	"github.com/Chaguar/orderer/testutil/tlsgen"

	"github.com/stretchr/testify/require"
)

func TestReadPemFile(t *testing.T) {
	// reading a file with an empty path
	_, err := ReadPem("")
	require.Error(t, err)

	// reading an existing file which is not a PEM file
	data, err := ReadPem("/dev/null")
	require.NoError(t, err)
	pbl, _ := pem.Decode(data)
	require.Nil(t, pbl)

	// reading a valid pem
	dir := t.TempDir()

	serverCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	serverKeyPair, err := serverCA.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)

	err = os.WriteFile(filepath.Join(dir, "cert.pem"), serverKeyPair.Cert, 0o640)
	require.NoError(t, err)
	cert, err := ReadPem(filepath.Join(dir, "cert.pem"))
	require.NoError(t, err)
	require.NotNil(t, cert)
}

func TestGetPublicKeyFromCertificate(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		key  crypto.Signer
	}{
		{name: "ECDSA", key: ecdsaKey},
		{name: "Ed25519", key: ed25519Key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pemPublicKey := GetPublicKeyFromCertificate(selfSignedCertPEM(t, tc.key))

			block, _ := pem.Decode(pemPublicKey)
			require.NotNil(t, block)
			require.Equal(t, "PUBLIC KEY", block.Type)
			publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
			require.NoError(t, err)
			require.Equal(t, tc.key.Public(), publicKey)
		})
	}
}

// selfSignedCertPEM returns a PEM-encoded certificate of key, signed by key itself.
func selfSignedCertPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "node"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
