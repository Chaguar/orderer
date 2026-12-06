/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package utils

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/testutil/cryptogenutil"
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
	for _, keyAlg := range []string{cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA65} {
		t.Run(keyAlg, func(t *testing.T) {
			signCert := cryptogenutil.SignCerts(t, keyAlg, 1)[0]
			cert, err := Parsex509Cert(signCert)
			require.NoError(t, err)

			pemPublicKey, err := GetPublicKeyFromCertificate(signCert)
			require.NoError(t, err)

			block, _ := pem.Decode(pemPublicKey)
			require.NotNil(t, block)
			require.Equal(t, "PUBLIC KEY", block.Type)
			publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
			require.NoError(t, err)
			require.Equal(t, cert.PublicKey, publicKey)

			// A PEM public key is returned as is.
			samePublicKey, err := GetPublicKeyFromCertificate(pemPublicKey)
			require.NoError(t, err)
			require.Equal(t, pemPublicKey, samePublicKey)
		})
	}
}

func TestGetPublicKeyFromCertificateErrors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		signCert []byte
		errMsg   string
	}{
		{
			name:     "not PEM-encoded",
			signCert: []byte("not a PEM block"),
			errMsg:   "the signing certificate is not PEM-encoded",
		},
		{
			name:     "unexpected PEM block",
			signCert: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
			errMsg:   `unexpected PEM block "PRIVATE KEY" in the signing certificate`,
		},
		{
			name:     "certificate that does not parse",
			signCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
			errMsg:   "failed parsing the signing certificate",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := GetPublicKeyFromCertificate(tc.signCert)
			require.ErrorContains(t, err, tc.errMsg)
		})
	}
}
