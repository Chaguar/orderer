/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package basic

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
	test_utils "github.com/Chaguar/orderer/test/utils"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/client"
	"github.com/Chaguar/orderer/testutil/signutil"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/onsi/gomega/gexec"
	"github.com/stretchr/testify/require"
)

// Scenario, for each key algorithm (Ed25519 and ML-DSA-65):
//  1. Generate a network of 4 parties and one shard with mutual TLS and client signature verification, whose crypto
//     material is all of the key algorithm: the CAs, the signing and TLS keys of every node, and the users. Expect the
//     signing and TLS certificates of a consenter to carry keys of the key algorithm.
//  2. Run the Arma nodes, and wait for all of them to start.
//  3. Submit transactions signed by the client user of party 1 to the router of every party.
//  4. Expect every transaction to be accepted.
//  5. Pull the blocks from the assembler of every party, with a request signed by the client user of party 1, and
//     expect every transaction in them, and every block to carry the signatures of at least 2f+1 consenters.
func TestNetworkWithKeyAlgorithm(t *testing.T) {
	armaBinaryPath, err := gexec.BuildWithEnvironment("github.com/Chaguar/orderer/cmd/arma",
		[]string{"GOPRIVATE=" + os.Getenv("GOPRIVATE")})
	require.NoError(t, err)
	t.Cleanup(gexec.CleanupBuildArtifacts)

	for _, tc := range []struct {
		name         string
		keyAlgorithm string
		// requireKey requires publicKey, a certificate's public key, to be of keyAlgorithm.
		requireKey func(t *testing.T, publicKey any)
	}{
		{
			name:         "Ed25519",
			keyAlgorithm: cryptogen.ED25519,
			requireKey: func(t *testing.T, publicKey any) {
				_, ok := publicKey.(ed25519.PublicKey)
				require.Truef(t, ok, "a %T key", publicKey)
			},
		},
		{
			name:         "ML-DSA-65",
			keyAlgorithm: cryptogen.MLDSA65,
			requireKey: func(t *testing.T, publicKey any) {
				mldsaKey, ok := publicKey.(*mldsa.PublicKey)
				require.Truef(t, ok, "a %T key", publicKey)
				require.Equal(t, mldsa.MLDSA65(), mldsaKey.Parameters())
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runNetworkWithKeyAlgorithm(t, armaBinaryPath, tc.keyAlgorithm, tc.requireKey)
		})
	}
}

func runNetworkWithKeyAlgorithm(t *testing.T, armaBinaryPath, keyAlgorithm string, requireKey func(*testing.T, any)) {
	numOfParties := 4
	numOfShards := 1
	parties := make([]types.PartyID, 0, numOfParties)
	for partyID := 1; partyID <= numOfParties; partyID++ {
		parties = append(parties, types.PartyID(partyID))
	}

	// 1.
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	netInfo := testutil.CreateNetwork(t, configPath, numOfParties, numOfShards, "mTLS", "mTLS")
	t.Cleanup(netInfo.CleanUp)
	armageddon.NewCLI().Run([]string{
		"generate", "--config", configPath, "--output", dir, "--clientSignatureVerificationRequired",
		"--keyAlgorithm", keyAlgorithm,
	})
	consenterDir := filepath.Join(dir, "crypto", "ordererOrganizations", "org1", "orderers", "party1", "consenter")
	for _, certPath := range []string{
		filepath.Join(consenterDir, "msp", "signcerts", "consenter-cert.pem"),
		filepath.Join(consenterDir, "tls", "server.crt"),
	} {
		certPEM, err := os.ReadFile(certPath)
		require.NoError(t, err)
		cert, err := utils.Parsex509Cert(certPEM)
		require.NoError(t, err)
		requireKey(t, cert.PublicKey)
	}

	// 2.
	readyChan := make(chan string, len(netInfo))
	armaNetwork := testutil.RunArmaNodes(t, dir, armaBinaryPath, readyChan, netInfo)
	t.Cleanup(armaNetwork.Stop)
	testutil.WaitReady(t, readyChan, len(netInfo), 10)

	// 3. and 4.
	submittingParty := types.PartyID(1)
	uc, err := testutil.GetUserConfig(dir, submittingParty)
	require.NoError(t, err)
	signer, certBytes, err := testutil.LoadCryptoMaterialsFromDir(t, uc.MSPDir)
	require.NoError(t, err)

	broadcastClient := client.NewBroadcastTxClient(uc, 10*time.Second)
	defer broadcastClient.Stop()

	const numOfTxs = 20
	for i := range numOfTxs {
		txContent := tx.PrepareTxWithTimestamp(i, 64, []byte(keyAlgorithm))
		env := tx.CreateSignedStructuredEnvelope(txContent, signer, certBytes, fmt.Sprintf("org%d", submittingParty))
		require.NotNil(t, env)
		require.NoError(t, broadcastClient.SendTx(env))
	}

	// 5.
	test_utils.PullFromAssemblers(t, &test_utils.BlockPullerOptions{
		UserConfig:       uc,
		Parties:          parties,
		Transactions:     numOfTxs,
		NeedVerification: true,
		ErrString:        "cancelled pull from assembler: %d",
		Signer:           signutil.CreateTestSigner(t, fmt.Sprintf("org%d", submittingParty), dir),
		Verifier:         test_utils.BuildNodeSigVerifier(t, dir),
		Timeout:          90,
	})
}
