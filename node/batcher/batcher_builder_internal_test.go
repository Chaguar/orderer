/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package batcher

import (
	"testing"

	"github.com/Chaguar/orderer/common/types"
	node_config "github.com/Chaguar/orderer/node/config"
	configMocks "github.com/Chaguar/orderer/test/mocks"
	"github.com/Chaguar/orderer/testutil/configutil"
	"github.com/Chaguar/orderer/testutil/signutil"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/stretchr/testify/require"
)

// Scenario:
//  1. Build the verifier of a shard of three batchers, over MSPs in which only batchers 1 and 2 are valid identities.
//  2. Expect the signatures of batchers 1 and 2 to verify, and batcher 3 to be left out, so its signature is rejected.
//  3. Expect building the verifier to panic for a config with no orderer section, and for one whose consenters map
//     the same party twice.
func TestBuildVerifier(t *testing.T) {
	logger := flogging.MustGetLogger("test")
	parties := []types.PartyID{1, 2, 3}
	signers := make([]*signutil.TestSigner, 0, len(parties))
	batchers := make([]node_config.BatcherInfo, 0, len(parties))
	for _, partyID := range parties {
		signer, signCert := signutil.NewSelfSignedSigner(t, "org")
		signers = append(signers, signer)
		batchers = append(batchers, node_config.BatcherInfo{PartyID: partyID, SignCert: signCert})
	}

	bundle := &configMocks.FakeConfigResources{}
	configutil.SetPartyMSPs(bundle, "org", parties, batchers[0].SignCert, batchers[1].SignCert)
	verifier := buildVerifier(&node_config.BatcherNodeConfig{Bundle: bundle, ShardId: 1}, batchers, logger)

	msg := []byte("batch")
	for i, signer := range signers {
		sig, err := signer.Sign(msg)
		require.NoError(t, err)
		err = verifier.VerifySignature(types.NewBatcherIdentity(parties[i], 1), msg, sig)
		if parties[i] == 3 {
			require.ErrorContains(t, err, "identity does not exist")
		} else {
			require.NoError(t, err)
		}
	}

	noOrdererSection := &configMocks.FakeConfigResources{}
	require.PanicsWithValue(t, "Failed building the node signature verifier: the config has no orderer section", func() {
		buildVerifier(&node_config.BatcherNodeConfig{Bundle: noOrdererSection, ShardId: 1}, batchers, logger)
	})

	duplicateParty := &configMocks.FakeConfigResources{}
	configutil.SetPartyMSPs(duplicateParty, "org", []types.PartyID{1, 1})
	require.Panics(t, func() {
		buildVerifier(&node_config.BatcherNodeConfig{Bundle: duplicateParty, ShardId: 1}, batchers, logger)
	})
}
