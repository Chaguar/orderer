/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package basic

import (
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

// Scenario:
//  1. Generate a network of 4 parties and one shard with mutual TLS and client signature verification, whose crypto
//     material is all ML-DSA-65: the CAs, the signing and TLS keys of every node, and the users. Expect the signing
//     and TLS certificates of a consenter to carry ML-DSA-65 keys.
//  2. Run the Arma nodes, and wait for all of them to start.
//  3. Submit transactions signed by the client user of party 1 to the router of every party.
//  4. Expect every transaction to be accepted.
//  5. Pull the blocks from the assembler of every party, with a request signed by the client user of party 1, and
//     expect every transaction in them, and every block to carry the ML-DSA signatures of at least 2f+1 consenters.
func TestNetworkWithMLDSA(t *testing.T) {
	armaBinaryPath, err := gexec.BuildWithEnvironment("github.com/Chaguar/orderer/cmd/arma", []string{"GOPRIVATE=" + os.Getenv("GOPRIVATE")})
	require.NoError(t, err)
	defer gexec.CleanupBuildArtifacts()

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
	defer netInfo.CleanUp()
	armageddon.NewCLI().Run([]string{
		"generate", "--config", configPath, "--output", dir, "--clientSignatureVerificationRequired",
		"--keyAlgorithm", cryptogen.MLDSA65,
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
		publicKey, ok := cert.PublicKey.(*mldsa.PublicKey)
		require.Truef(t, ok, "%s has a %T key", certPath, cert.PublicKey)
		require.Equal(t, mldsa.MLDSA65(), publicKey.Parameters(), certPath)
	}

	// 2.
	readyChan := make(chan string, len(netInfo))
	armaNetwork := testutil.RunArmaNodes(t, dir, armaBinaryPath, readyChan, netInfo)
	defer armaNetwork.Stop()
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
		txContent := tx.PrepareTxWithTimestamp(i, 64, []byte("mldsa"))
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
