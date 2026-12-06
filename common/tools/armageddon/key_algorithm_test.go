/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package armageddon_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/config/verify"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/fabric"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/onsi/gomega/gexec"
	"github.com/stretchr/testify/require"
)

// Scenario:
//  1. Generate a network of 4 parties and 2 shards with no --keyAlgorithm, and with --keyAlgorithm=ed25519, mldsa44,
//     mldsa65, and mldsa87.
//  2. Expect every certificate and private key under crypto to be of the selected algorithm, including the ML-DSA
//     parameter set, and ECDSA without the flag.
//  3. Expect the bootstrap block to pass the orderer's config validation.
func TestGenerateKeyAlgorithm(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	netInfo := testutil.CreateNetwork(t, configPath, 4, 2, "TLS", "TLS")
	defer netInfo.CleanUp()

	for _, tc := range []struct {
		name     string
		flags    []string
		expected string
	}{
		{name: "default", expected: cryptogen.ECDSA},
		{name: cryptogen.ED25519, flags: []string{"--keyAlgorithm", cryptogen.ED25519}, expected: cryptogen.ED25519},
		{name: cryptogen.MLDSA44, flags: []string{"--keyAlgorithm", cryptogen.MLDSA44}, expected: cryptogen.MLDSA44},
		{name: cryptogen.MLDSA65, flags: []string{"--keyAlgorithm", cryptogen.MLDSA65}, expected: cryptogen.MLDSA65},
		{name: cryptogen.MLDSA87, flags: []string{"--keyAlgorithm", cryptogen.MLDSA87}, expected: cryptogen.MLDSA87},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := generateConfig(t, configPath, tc.flags...)

			certs, keys := readCryptoMaterial(t, filepath.Join(dir, "crypto"))
			require.NotEmpty(t, certs)
			require.NotEmpty(t, keys)
			for certPath, cert := range certs {
				require.Equalf(t, tc.expected, keyAlgorithm(t, cert.PublicKey), "certificate %s", certPath)
			}
			for keyPath, key := range keys {
				signer, ok := key.(crypto.Signer)
				require.Truef(t, ok, "private key %s", keyPath)
				require.Equalf(t, tc.expected, keyAlgorithm(t, signer.Public()), "private key %s", keyPath)
			}

			block, _ := readBootstrapBlock(t, dir)
			env, err := protoutil.ExtractEnvelope(block, 0)
			require.NoError(t, err)
			require.NoError(t, (&verify.DefaultOrdererRules{}).ValidateNewConfig(env, factory.GetDefault(), 1))
		})
	}
}

// Scenario:
//  1. Run armageddon generate with --keyAlgorithm=rsa, and with --keyAlgorithm=mldsa44 and --separateClientTLSCerts.
//  2. Expect each to fail with an error that names the rejected value.
//  3. Expect no file to be generated in the output directory.
func TestGenerateRejectsKeyAlgorithm(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	netInfo := testutil.CreateNetwork(t, configPath, 4, 2, "TLS", "TLS")
	defer netInfo.CleanUp()
	armageddonBinary, err := gexec.BuildWithEnvironment("github.com/Chaguar/orderer/cmd/armageddon",
		[]string{"GOPRIVATE=" + os.Getenv("GOPRIVATE")})
	require.NoError(t, err)
	defer gexec.CleanupBuildArtifacts()

	for _, tc := range []struct {
		name        string
		flags       []string
		expectedErr string
	}{
		{
			name:        "unsupported algorithm",
			flags:       []string{"--keyAlgorithm", "rsa"},
			expectedErr: `unsupported key algorithm "rsa"`,
		},
		{
			name:        "separate client TLS certificates",
			flags:       []string{"--keyAlgorithm", cryptogen.MLDSA44, "--separateClientTLSCerts"},
			expectedErr: `--separateClientTLSCerts supports only --keyAlgorithm=ecdsa, got "mldsa44"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outputDir := t.TempDir()
			args := []string{
				"generate", "--config", configPath, "--output", outputDir,
				"--sampleConfigPath", fabric.GetDevConfigDir(),
			}
			output, err := exec.Command(armageddonBinary, append(args, tc.flags...)...).CombinedOutput()

			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr)
			require.Contains(t, string(output), tc.expectedErr)
			require.Empty(t, regularFiles(t, outputDir))
		})
	}
}

// regularFiles returns the paths of the regular files under dir.
func regularFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			files = append(files, path)
		}
		return err
	})
	require.NoError(t, err)
	return files
}

// readCryptoMaterial parses every PEM certificate and private key under dir, keyed by their paths.
func readCryptoMaterial(t *testing.T, dir string) (certs map[string]*x509.Certificate, keys map[string]any) {
	t.Helper()
	certs = make(map[string]*x509.Certificate)
	keys = make(map[string]any)
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := root.ReadFile(path)
		if err != nil {
			return err
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return nil
		}
		switch block.Type {
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			require.NoErrorf(t, err, "certificate %s", path)
			certs[path] = cert
		case "PRIVATE KEY":
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			require.NoErrorf(t, err, "private key %s", path)
			keys[path] = key
		}
		return nil
	})
	require.NoError(t, err)
	return certs, keys
}

// keyAlgorithm returns the cryptogen name of the algorithm of a public key, for example cryptogen.MLDSA65.
func keyAlgorithm(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return cryptogen.ECDSA
	case ed25519.PublicKey:
		return cryptogen.ED25519
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return cryptogen.MLDSA44
		case mldsa.MLDSA65():
			return cryptogen.MLDSA65
		case mldsa.MLDSA87():
			return cryptogen.MLDSA87
		}
	}
	require.Failf(t, "unexpected public key", "%T", pub)
	return ""
}
