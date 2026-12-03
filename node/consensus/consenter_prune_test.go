/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus_test

import (
	"testing"
	"time"

	arma_types "github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/testutil"
	"github.com/stretchr/testify/require"
)

// TestConsenterDropsIncomingBAFsBelowPrunePoint verifies that incoming BAFs below the prune point of their
// <shard, primary> are dropped before Process, also with a stale config, and that BAFs at or above it are kept.
func TestConsenterDropsIncomingBAFsBelowPrunePoint(t *testing.T) {
	const configSeq = 1
	baf := func(seq arma_types.BatchSequence, configSeq arma_types.ConfigSequence) []byte {
		baf := arma_types.NewSimpleBatchAttestationFragment(1, 1, seq, []byte{byte(seq)}, 2, configSeq, 0, []byte{1})
		baf.SetSignature([]byte{1})
		return (&state.ControlEvent{BAF: baf}).Bytes()
	}

	c := createConsenter(testutil.CreateLogger(t, 0))
	prev := &state.State{
		Shards:      []state.ShardTerm{{Shard: 1, Term: 1}},
		PrunePoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 4}},
	}
	events := [][]byte{baf(3, configSeq), baf(4, configSeq), baf(5, configSeq), baf(2, configSeq-1), baf(6, configSeq-1)}

	next, _, _ := c.SimulateStateTransition(prev, configSeq, time.Time{}, testutil.PartyIDs(4), events)
	require.Len(t, next.Pending, 2)
	require.Equal(t, arma_types.BatchSequence(4), next.Pending[0].Seq())
	require.Equal(t, arma_types.BatchSequence(5), next.Pending[1].Seq())
	require.Len(t, next.StaleConfigBAFs, 1)
	require.Equal(t, arma_types.BatchSequence(6), next.StaleConfigBAFs[0].Seq())
}
