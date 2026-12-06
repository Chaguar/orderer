/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package cryptogenutil generates crypto material for tests with cryptogen. It imports nothing from the orderer, so
// the tests of any package can use it.
package cryptogenutil

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/stretchr/testify/require"
)

// SignCerts generates, with cryptogen, an orderer organization whose CA and nodes have keyAlg keys (cryptogen.ECDSA,
// cryptogen.ED25519, cryptogen.MLDSA65, ...), and returns the PEM-encoded signing certificates of its count nodes.
// Each certificate is issued by the organization's CA, like the node certificates of a generated network.
func SignCerts(t *testing.T, keyAlg string, count int) [][]byte {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, cryptogen.Generate(dir, &cryptogen.Config{
		OrdererOrgs: []cryptogen.OrgSpec{{
			Name:     "org1",
			Domain:   "org1.example.com",
			CA:       cryptogen.NodeSpec{PublicKeyAlgorithm: keyAlg},
			Template: cryptogen.NodeTemplate{Count: count, PublicKeyAlgorithm: keyAlg},
		}},
	}))

	paths, err := filepath.Glob(filepath.Join(dir, "ordererOrganizations", "org1.example.com", "orderers", "*", "msp", "signcerts", "*.pem"))
	require.NoError(t, err)
	require.Len(t, paths, count)

	signCerts := make([][]byte, 0, count)
	for _, path := range paths {
		signCert, err := os.ReadFile(path)
		require.NoError(t, err)
		signCerts = append(signCerts, signCert)
	}
	return signCerts
}
