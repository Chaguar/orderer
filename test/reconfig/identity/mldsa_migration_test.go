/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"crypto/mldsa"
	"fmt"
	"slices"
	"testing"

	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/stretchr/testify/require"
)

// Scenario:
//  1. Run an arma network of 4 parties and one shard, with ECDSA crypto material, and submit transactions as the
//     client of party 1.
//  2. Send txs and pull blocks to ensure the network is operational.
//  3. Raise the batching and the SmartBFT RequestMaxBytes to a bound of the network's config transactions with ML-DSA
//     certificates, with a config tx, and restart the batchers, which enter pending admin.
//  4. For each party in turn, rotate its signing and TLS CAs to new ML-DSA-87 CAs, with the three config txs of the
//     CA rotation flow, sending txs and pulling blocks after each, while some parties are on ECDSA and the others on
//     ML-DSA. Expect a tx signed by the party's identity of its old CA to be rejected after the last one.
//  5. Expect every CA certificate in the last config to have an ML-DSA-87 key.
func TestMigrateNetworkToMLDSA(t *testing.T) {
	n := startReconfigNetwork(t, 4, 1)
	n.submitAndPull(t, "before the migration")
	n.raiseRequestMaxBytes(t, n.configTxSizeBound(t, cryptogen.MLDSA87))
	n.submitAndPull(t, "after raising RequestMaxBytes")

	for _, party := range n.parties {
		rotation := newPartyCARotation(t, n, party, cryptogen.MLDSA87)
		rotation.trustNewCAs(t, n)
		n.submitAndPull(t, fmt.Sprintf("after trusting the new CAs of party %d", party))
		rotation.replaceNodeCerts(t, n)
		n.submitAndPull(t, fmt.Sprintf("after replacing the node certificates of party %d", party))
		rotation.removeOldCAs(t, n)
		n.submitAndPull(t, fmt.Sprintf("after removing the old CAs of party %d", party))
		rotation.requireOldIdentityRejected(t, n)
	}

	for _, partyConfig := range n.reloadLastConfig(t).GetPartiesConfig() {
		for _, caCert := range slices.Concat(partyConfig.GetCACerts(), partyConfig.GetTLSCACerts()) {
			cert, err := utils.Parsex509Cert(caCert)
			require.NoError(t, err)
			publicKey, ok := cert.PublicKey.(*mldsa.PublicKey)
			require.Truef(t, ok, "party %d has a CA with a %T key", partyConfig.PartyID, cert.PublicKey)
			require.Equal(t, mldsa.MLDSA87(), publicKey.Parameters())
		}
	}
}
