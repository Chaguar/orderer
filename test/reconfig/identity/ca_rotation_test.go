/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/client"
	"github.com/Chaguar/orderer/testutil/configutil"
	"github.com/Chaguar/orderer/testutil/signutil"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/stretchr/testify/require"
)

// partyCARotation rotates the CAs of one party with the three config transactions of the CA rotation flow: trustNewCAs,
// replaceNodeCerts and removeOldCAs. A test runs them in order, and checks the network between them as it needs.
type partyCARotation struct {
	party types.PartyID
	org   string
	// newOrgDir is the party's new crypto material, as GenerateCryptoConfigWithProfile generated it.
	newOrgDir string
	newSignCA []byte
	newTLSCA  []byte
	// oldSigner and oldCert are the party's client identity of its old CA, which the rotation makes invalid.
	oldSigner *signutil.TestSigner
	oldCert   []byte
}

// newPartyCARotation generates new crypto material for party, whose CAs and keys use keyAlgorithm, and adds its new
// CAs to the party's crypto dir, next to the old ones.
func newPartyCARotation(t *testing.T, n *reconfigNetwork, party types.PartyID, keyAlgorithm string) *partyCARotation {
	org := fmt.Sprintf("org%d", party)
	oldUC, err := testutil.GetUserConfig(n.dir, party)
	require.NoError(t, err)
	oldSigner, oldCert, err := testutil.LoadCryptoMaterialsFromDir(t, oldUC.MSPDir)
	require.NoError(t, err)

	newCryptoDir := filepath.Join(n.dir, fmt.Sprintf("new_crypto_party%d", party))
	_, err = armageddon.GenerateCryptoConfigWithProfile(n.partyNetworkConfig(party), newCryptoDir, true, keyAlgorithm)
	require.NoError(t, err)
	newOrgDir := filepath.Join(newCryptoDir, "crypto", "ordererOrganizations", org)
	require.NoError(t, copyDir(newOrgDir, n.orgDir(party), copyCAFilesPredicate, true))
	newTLSCA, err := os.ReadFile(filepath.Join(newOrgDir, "msp", "tlscacerts", fmt.Sprintf("tls%s-CA-cert.pem", org)))
	require.NoError(t, err)
	newSignCA, err := os.ReadFile(filepath.Join(newOrgDir, "msp", "cacerts", fmt.Sprintf("%s-CA-cert.pem", org)))
	require.NoError(t, err)

	return &partyCARotation{
		party:     party,
		org:       org,
		newOrgDir: newOrgDir,
		newSignCA: newSignCA,
		newTLSCA:  newTLSCA,
		oldSigner: oldSigner,
		oldCert:   oldCert,
	}
}

// trustNewCAs is step 1: trust the party's new CAs alongside its old ones. Every node restarts dynamically.
func (r *partyCARotation) trustNewCAs(t *testing.T, n *reconfigNetwork) {
	start := time.Now()
	n.submitConfigUpdate(t, func(builder *configutil.ConfigUpdateBuilder) {
		builder.AppendPartyTLSCACerts(t, r.party, [][]byte{r.newTLSCA})
		builder.AppendPartyCACerts(t, r.party, [][]byte{r.newSignCA})
	})
	n.waitForDynamicRestart(t, allNodeTypes, n.parties)
	partyConfig := n.partyConfig(t, r.party)
	require.Contains(t, partyConfig.GetCACerts(), r.newSignCA)
	require.Contains(t, partyConfig.GetTLSCACerts(), r.newTLSCA)
	n.uc.TLSCACerts = append(n.uc.TLSCACerts, r.newTLSCA)
	t.Logf("trusting the new CAs of party %d took %s", r.party, time.Since(start))
}

// replaceNodeCerts is step 2: replace the TLS and signing certificates of every node of the party with ones issued by
// the new CAs, and point the party's MSP at the new signing CA. The party's nodes enter pending admin and are restarted
// with the new crypto material, while the other nodes restart dynamically. The party's admin signs with its old
// identity, as its new one is valid only once this update is committed.
func (r *partyCARotation) replaceNodeCerts(t *testing.T, n *reconfigNetwork) {
	start := time.Now()
	require.NoError(t, copyDir(r.newOrgDir, n.orgDir(r.party), copyNonCAFilesPredicate, false))
	n.submitConfigUpdate(t, func(builder *configutil.ConfigUpdateBuilder) {
		r.updateNodeCerts(t, n, builder)
		builder.UpdateMSPNodeOUsCertificate(t, r.party, r.newSignCA)
	})
	n.adminRestart(t, allNodeTypes, []types.PartyID{r.party})
	n.waitForDynamicRestart(t, allNodeTypes, n.otherParties(r.party))
	t.Logf("replacing the node certificates of party %d took %s", r.party, time.Since(start))
}

// removeOldCAs is step 3: remove the party's old CAs, and replace its organization's known certificates with the ones
// of the new CA. Every node restarts dynamically.
func (r *partyCARotation) removeOldCAs(t *testing.T, n *reconfigNetwork) {
	start := time.Now()
	require.NoError(t, os.RemoveAll(n.orgDir(r.party)))
	require.NoError(t, copyDir(r.newOrgDir, n.orgDir(r.party), copyAllPredicate, false))
	n.submitConfigUpdate(t, func(builder *configutil.ConfigUpdateBuilder) {
		builder.UpdatePartyTLSCACerts(t, r.party, [][]byte{r.newTLSCA})
		builder.UpdatePartyCACerts(t, r.party, [][]byte{r.newSignCA})
		builder.UpdateOrdererOrgKnownCerts(t, r.org, readKnownCerts(t, filepath.Join(n.orgDir(r.party), "msp", "knowncerts")))
	})
	n.waitForDynamicRestart(t, allNodeTypes, n.parties)
	t.Logf("removing the old CAs of party %d took %s", r.party, time.Since(start))
}

// requireOldIdentityRejected requires a transaction signed by the party's client identity of its old CA to be rejected
// by the routers.
func (r *partyCARotation) requireOldIdentityRejected(t *testing.T, n *reconfigNetwork) {
	broadcastClient := client.NewBroadcastTxClient(n.uc, 10*time.Second)
	defer broadcastClient.Stop()
	txContent := tx.PrepareTxWithTimestamp(n.totalTxNumber, 64, []byte("sessionNumber"))
	env := tx.CreateSignedStructuredEnvelope(txContent, r.oldSigner, r.oldCert, r.org)
	require.NotNil(t, env)
	require.ErrorContains(t, broadcastClient.SendTx(env), "signature did not satisfy policy")
}

// updateNodeCerts sets, in builder, the TLS and signing certificates of every node of the party to the ones in the
// party's crypto dir.
func (r *partyCARotation) updateNodeCerts(t *testing.T, n *reconfigNetwork, builder *configutil.ConfigUpdateBuilder) {
	nodeDir := func(node string) string {
		return filepath.Join(n.orgDir(r.party), "orderers", fmt.Sprintf("party%d", r.party), node)
	}
	readFile := func(path string) []byte {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		return data
	}
	tlsCert := func(node string) []byte {
		return readFile(filepath.Join(nodeDir(node), "tls", "server.crt"))
	}
	signCert := func(node string) []byte {
		return readFile(filepath.Join(nodeDir(node), "msp", "signcerts", fmt.Sprintf("%s-cert.pem", node)))
	}

	builder.UpdateRouterTLSCert(t, r.party, tlsCert("router"))
	builder.UpdateRouterSignCert(t, r.party, signCert("router"))
	for shard := types.ShardID(1); int(shard) <= n.numOfShards; shard++ {
		batcher := fmt.Sprintf("batcher%d", shard)
		builder.UpdateBatcherTLSCert(t, r.party, shard, tlsCert(batcher))
		builder.UpdateBatcherSignCert(t, r.party, shard, signCert(batcher))
	}
	builder.UpdateAssemblerTLSCert(t, r.party, tlsCert("assembler"))
	builder.UpdateAssemblerSignCert(t, r.party, signCert("assembler"))
	builder.UpdateConsensusTLSCert(t, r.party, tlsCert("consenter"))
	builder.UpdateConsenterSignCert(t, r.party, signCert("consenter"))
}

// readKnownCerts returns the contents of the files in dir.
func readKnownCerts(t *testing.T, dir string) [][]byte {
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var knownCerts [][]byte
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		cert, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		require.NoError(t, err)
		knownCerts = append(knownCerts, cert)
	}
	return knownCerts
}
