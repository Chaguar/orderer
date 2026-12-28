/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus_test

import (
	"bytes"
	"testing"
	"time"

	arma_types "github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus"
	"github.com/Chaguar/orderer/node/consensus/mocks"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/testutil"
	"github.com/stretchr/testify/require"
)

// pruneState returns a state of one shard, whose assemblers 1 to 3 reported decision reported, and whose
// durable watermark is still durable. Simulated with four parties, Process raises the watermark to reported.
func pruneState(reported, durable arma_types.DecisionNum) *state.State {
	return &state.State{
		Shards: []state.ShardTerm{{Shard: 1, Term: 1}},
		AssemblerHeights: []state.AssemblerHeight{
			{Party: 1, DecisionNum: reported},
			{Party: 2, DecisionNum: reported},
			{Party: 3, DecisionNum: reported},
		},
		DurableWatermark: durable,
	}
}

// commitSeqs tracks, through TrackBatches, one batch of <shard 1, primary 1> per decision: decisions[i]
// commits seqs[i]. The decisions are in increasing order.
func commitSeqs(
	t *testing.T, c *consensus.Consenter, seqs []arma_types.BatchSequence, decisions []arma_types.DecisionNum,
) {
	require.Len(t, decisions, len(seqs))
	for i := range seqs {
		hdr := headerWithBatches(t, decisions[i], state.NewAvailableBatch(1, 1, seqs[i], []byte{byte(seqs[i])}))
		hdr.State = &state.State{}
		c.TrackBatches(hdr)
	}
}

// commitState tracks, through TrackBatches, decision num with state st and no batches, as committing it does.
func commitState(t *testing.T, c *consensus.Consenter, num arma_types.DecisionNum, st *state.State) {
	hdr := headerWithBatches(t, num)
	hdr.State = st
	c.TrackBatches(hdr)
}

func TestConsenterPrunePointFollowsWatermark(t *testing.T) {
	c := createConsenter(testutil.CreateLogger(t, 0))
	commitSeqs(t, c, []arma_types.BatchSequence{0, 1, 2, 3}, []arma_types.DecisionNum{1, 2, 3, 4})

	next, _, _ := c.SimulateStateTransition(pruneState(2, 0), 0, time.Time{}, testutil.PartyIDs(4), nil)
	require.Equal(t, arma_types.DecisionNum(2), next.DurableWatermark)
	require.Equal(t, arma_types.DecisionNum(2), next.PruneDecision)
	require.Equal(t, arma_types.BatchSequence(2), next.PrunePoint(1, 1))
	commitState(t, c, 5, next)

	prev := next.Clone()
	prev.AssemblerHeights = pruneState(4, 0).AssemblerHeights
	next, _, _ = c.SimulateStateTransition(prev, 0, time.Time{}, testutil.PartyIDs(4), nil)
	require.Equal(t, arma_types.DecisionNum(4), next.PruneDecision)
	require.Equal(t, arma_types.BatchSequence(4), next.PrunePoint(1, 1))
	commitState(t, c, 6, next)

	next, _, _ = c.SimulateStateTransition(next, 0, time.Time{}, testutil.PartyIDs(4), nil)
	require.Equal(t, arma_types.DecisionNum(4), next.PruneDecision)
	require.Equal(t, arma_types.BatchSequence(4), next.PrunePoint(1, 1))
}

func TestConsenterPrunePointStopsAtGap(t *testing.T) {
	c := createConsenter(testutil.CreateLogger(t, 0))
	commitSeqs(t, c, []arma_types.BatchSequence{0, 1, 3}, []arma_types.DecisionNum{1, 2, 3})

	next, _, _ := c.SimulateStateTransition(pruneState(4, 0), 0, time.Time{}, testutil.PartyIDs(4), nil)
	require.Equal(t, arma_types.DecisionNum(2), next.PruneDecision)
	require.Equal(t, arma_types.BatchSequence(2), next.PrunePoint(1, 1))
}

// TestConsenterPrunePointPassesAgedHole verifies that the prune decision passes a hole once the decision that
// skipped it is the hole age older than the decision being simulated, and that the prune point rises above it.
func TestConsenterPrunePointPassesAgedHole(t *testing.T) {
	c := createConsenter(testutil.CreateLogger(t, 0))
	c.HoleAge = 10 * time.Second
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, seq := range []arma_types.BatchSequence{0, 1, 3} {
		num := arma_types.DecisionNum(i + 1)
		hdr := headerWithBatches(t, num, state.NewAvailableBatch(1, 1, seq, []byte{byte(seq)}))
		hdr.State = &state.State{Timestamp: base.Add(time.Duration(num) * time.Second)}
		c.TrackBatches(hdr)
	}

	next, _, _ := c.SimulateStateTransition(pruneState(4, 0), 0, base.Add(12*time.Second), testutil.PartyIDs(4), nil)
	require.Equal(t, arma_types.DecisionNum(2), next.PruneDecision)
	require.Equal(t, arma_types.BatchSequence(2), next.PrunePoint(1, 1))

	// Decision 4 commits nothing, so the prune decision extends over it, up to the durable watermark.
	next, _, _ = c.SimulateStateTransition(pruneState(4, 0), 0, base.Add(13*time.Second), testutil.PartyIDs(4), nil)
	require.Equal(t, arma_types.DecisionNum(4), next.PruneDecision)
	require.Equal(t, arma_types.BatchSequence(4), next.PrunePoint(1, 1))
}

// TestConsenterPruneDecisionStopsAtAgedHoleCommittedNow verifies that the prune decision does not pass an aged
// hole whose batch reaches threshold in the decision being simulated: it commits now, and is not durable yet.
func TestConsenterPruneDecisionStopsAtAgedHoleCommittedNow(t *testing.T) {
	c := createConsenter(testutil.CreateLogger(t, 0))
	c.HoleAge = 10 * time.Second
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, seq := range []arma_types.BatchSequence{0, 1, 3} {
		num := arma_types.DecisionNum(i + 1)
		hdr := headerWithBatches(t, num, state.NewAvailableBatch(1, 1, seq, []byte{byte(seq)}))
		hdr.State = &state.State{Timestamp: base.Add(time.Duration(num) * time.Second)}
		c.TrackBatches(hdr)
	}

	var events [][]byte
	for _, signer := range []arma_types.PartyID{2, 3} {
		baf := arma_types.NewSimpleBatchAttestationFragment(1, 1, 2, []byte{2}, signer, 0, 0, []byte{1})
		baf.SetSignature([]byte{1})
		events = append(events, (&state.ControlEvent{BAF: baf}).Bytes())
	}

	next, bas, _ := c.SimulateStateTransition(pruneState(4, 0), 0, base.Add(100*time.Second), testutil.PartyIDs(4), events)
	require.Len(t, bas, 1)
	require.Equal(t, arma_types.DecisionNum(2), next.PruneDecision)
	require.Equal(t, arma_types.BatchSequence(2), next.PrunePoint(1, 1))
}

// TestConsenterPruneDecisionStopsBeforeASeqThisDecisionCommitsAgain verifies that the prune decision does not
// pass a seq that the decision being simulated commits again: a second digest of seq 1 reaches threshold in
// it, so the prune decision stops before the decision that first committed seq 1, which is kept.
func TestConsenterPruneDecisionStopsBeforeASeqThisDecisionCommitsAgain(t *testing.T) {
	c := createConsenter(testutil.CreateLogger(t, 0))
	commitSeqs(t, c, []arma_types.BatchSequence{0, 1}, []arma_types.DecisionNum{1, 2})

	var events [][]byte
	for _, signer := range []arma_types.PartyID{2, 3} {
		baf := arma_types.NewSimpleBatchAttestationFragment(1, 1, 1, []byte{0xee}, signer, 0, 0, []byte{1})
		baf.SetSignature([]byte{1})
		events = append(events, (&state.ControlEvent{BAF: baf}).Bytes())
	}

	next, bas, _ := c.SimulateStateTransition(pruneState(2, 0), 0, time.Time{}, testutil.PartyIDs(4), events)
	require.Len(t, bas, 1)
	require.Equal(t, arma_types.DecisionNum(1), next.PruneDecision)
	require.Equal(t, arma_types.BatchSequence(1), next.PrunePoint(1, 1))
}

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

// TestConsenterDropsBAFsBelowRisingPrunePoint verifies that the pending and stale-config BAFs below a prune
// point are dropped in the decision that raises it, and only then.
func TestConsenterDropsBAFsBelowRisingPrunePoint(t *testing.T) {
	baf := func(seq arma_types.BatchSequence, digest byte) arma_types.BatchAttestationFragment {
		baf := arma_types.NewSimpleBatchAttestationFragment(1, 1, seq, []byte{digest}, 2, 0, 0, []byte{1})
		baf.SetSignature([]byte{1})
		return baf
	}

	t.Run("pending", func(t *testing.T) {
		c := createConsenter(testutil.CreateLogger(t, 0))
		commitSeqs(t, c, []arma_types.BatchSequence{0, 1, 2, 3}, []arma_types.DecisionNum{1, 2, 3, 4})
		prev := pruneState(4, 0)
		prev.Pending = []arma_types.BatchAttestationFragment{baf(3, 0xee), baf(4, 0xee)}

		next, _, _ := c.SimulateStateTransition(prev, 0, time.Time{}, testutil.PartyIDs(4), nil)
		require.Equal(t, arma_types.BatchSequence(4), next.PrunePoint(1, 1))
		require.Len(t, next.Pending, 1)
		require.Equal(t, arma_types.BatchSequence(4), next.Pending[0].Seq())
	})

	// A BAF with a stale config is not dropped on arrival, as the prune point is still below it, but
	// becomes a stale-config BAF in the decision that raises the prune point past it.
	t.Run("stale config", func(t *testing.T) {
		c := createConsenter(testutil.CreateLogger(t, 0))
		commitSeqs(t, c, []arma_types.BatchSequence{0, 1, 2, 3}, []arma_types.DecisionNum{1, 2, 3, 4})
		events := [][]byte{(&state.ControlEvent{BAF: baf(3, 0xee)}).Bytes(), (&state.ControlEvent{BAF: baf(4, 0xee)}).Bytes()}

		next, _, _ := c.SimulateStateTransition(pruneState(4, 0), 1, time.Time{}, testutil.PartyIDs(4), events)
		require.Equal(t, arma_types.BatchSequence(4), next.PrunePoint(1, 1))
		require.Len(t, next.StaleConfigBAFs, 1)
		require.Equal(t, arma_types.BatchSequence(4), next.StaleConfigBAFs[0].Seq())
	})

	// Pending BAFs are scanned only when a prune point moves: incoming BAFs below the prune point are dropped
	// before Process, and pending ones when it moves, so no other decision can hold one. The pending BAF below
	// the prune point here is set up directly to show that a watermark advance alone does not scan.
	t.Run("pending kept when no prune point moves", func(t *testing.T) {
		c := createConsenter(testutil.CreateLogger(t, 0))
		prev := pruneState(4, 0)
		prev.PrunePoints = []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 4}}
		prev.Pending = []arma_types.BatchAttestationFragment{baf(2, 0xee)}

		next, _, _ := c.SimulateStateTransition(prev, 0, time.Time{}, testutil.PartyIDs(4), nil)
		require.Equal(t, arma_types.DecisionNum(4), next.DurableWatermark)
		require.Equal(t, arma_types.BatchSequence(4), next.PrunePoint(1, 1))
		require.Len(t, next.Pending, 1)
	})
}

// TestConsenterTrackBatches verifies that TrackBatches panics on a decision tracked out of order, and drops the
// decisions at or below the prune decision of the decision it tracks.
func TestConsenterTrackBatches(t *testing.T) {
	batch := state.NewAvailableBatch(1, 1, 4, []byte{1})

	t.Run("skipped decision panics", func(t *testing.T) {
		c := createConsenter(testutil.CreateLogger(t, 0))
		commitSeqs(t, c, []arma_types.BatchSequence{0}, []arma_types.DecisionNum{1})

		hdr := headerWithBatches(t, 3, batch)
		hdr.State = &state.State{}
		require.Panics(t, func() { c.TrackBatches(hdr) })
	})

	t.Run("repeated decision panics", func(t *testing.T) {
		c := createConsenter(testutil.CreateLogger(t, 0))
		commitSeqs(t, c, []arma_types.BatchSequence{0, 1}, []arma_types.DecisionNum{1, 2})

		hdr := headerWithBatches(t, 2, batch)
		hdr.State = &state.State{}
		require.Panics(t, func() { c.TrackBatches(hdr) })
	})

	t.Run("drops the decisions at or below the decision's prune decision", func(t *testing.T) {
		c := createConsenter(testutil.CreateLogger(t, 0))
		commitSeqs(t, c, []arma_types.BatchSequence{0, 1, 2, 3}, []arma_types.DecisionNum{1, 2, 3, 4})

		hdr := headerWithBatches(t, 5)
		hdr.State = &state.State{PruneDecision: 2}
		c.TrackBatches(hdr)

		require.Equal(t, 2, c.BatchPruning.Size())
	})
}

// TestConsenterPruneDecisionAfterCommit verifies that the prune decision and prune points keep advancing once
// the commit of a decision drops the decisions at or below its prune decision from the tracker.
func TestConsenterPruneDecisionAfterCommit(t *testing.T) {
	c := createConsenter(testutil.CreateLogger(t, 0))
	commitSeqs(t, c, []arma_types.BatchSequence{0, 1, 2, 3}, []arma_types.DecisionNum{1, 2, 3, 4})

	next, _, _ := c.SimulateStateTransition(pruneState(2, 0), 0, time.Time{}, testutil.PartyIDs(4), nil)
	require.Equal(t, arma_types.DecisionNum(2), next.PruneDecision)

	commitState(t, c, 5, next)
	require.Equal(t, 2, c.BatchPruning.Size())

	prev := next.Clone()
	prev.AssemblerHeights = pruneState(4, 0).AssemblerHeights
	next, _, _ = c.SimulateStateTransition(prev, 0, time.Time{}, testutil.PartyIDs(4), nil)
	require.Equal(t, arma_types.DecisionNum(4), next.PruneDecision)
	require.Equal(t, arma_types.BatchSequence(4), next.PrunePoint(1, 1))
}

// headerWithBatches returns the header of decision num whose available blocks hold the given batches.
func headerWithBatches(t *testing.T, num arma_types.DecisionNum, batches ...arma_types.BatchID) *state.Header {
	hdr := &state.Header{Num: num, DecisionNumOfLastConfigBlock: 0}
	if num == 0 {
		hdr.DecisionNumOfLastConfigBlock = 1 // not a config decision
	}
	for i, batch := range batches {
		block, err := consensus.CreateDataCommonBlock(uint64(i), nil, batch, 1, num, len(batches), i, 0)
		require.NoError(t, err)
		hdr.AvailableCommonBlocks = append(hdr.AvailableCommonBlocks, block)
	}
	return hdr
}

// TestConsenterRotatesOnCommittedEquivocation verifies that a BAF with another digest for a seq already committed
// is passed on as evidence of equivocation, and stays pending. The rules of the rotation itself are tested with
// DetectCommittedEquivocation.
func TestConsenterRotatesOnCommittedEquivocation(t *testing.T) {
	// In term 3, primary 1 is the primary of shard 1 among four parties.
	const term = 3
	baf := func(seq arma_types.BatchSequence, digest byte) []byte {
		baf := arma_types.NewSimpleBatchAttestationFragment(1, 1, seq, []byte{digest}, 2, 0, 0, []byte{1})
		baf.SetSignature([]byte{1})
		return (&state.ControlEvent{BAF: baf}).Bytes()
	}

	for _, tst := range []struct {
		name        string
		configSeq   arma_types.ConfigSequence
		event       []byte
		wantTerm    uint64
		wantPending int
	}{
		{
			name:        "another digest of a committed seq rotates, and stays pending",
			event:       baf(1, 0xee),
			wantTerm:    term + 1,
			wantPending: 1,
		},
		{name: "the committed digest is dropped, and does not rotate", event: baf(1, 1), wantTerm: term},
		{name: "a seq not committed does not rotate", event: baf(2, 0xee), wantTerm: term, wantPending: 1},
		{name: "a BAF with a stale config does not rotate", configSeq: 1, event: baf(1, 0xee), wantTerm: term},
	} {
		t.Run(tst.name, func(t *testing.T) {
			c := createConsenter(testutil.CreateLogger(t, 0))
			// commitSeqs commits seqs 0 and 1 of primary 1 with digests 0 and 1.
			c.DB.(*mocks.FakeBatchAttestationDB).ExistsStub = func(digest []byte) bool {
				return bytes.Equal(digest, []byte{0}) || bytes.Equal(digest, []byte{1})
			}
			commitSeqs(t, c, []arma_types.BatchSequence{0, 1}, []arma_types.DecisionNum{1, 2})
			prev := &state.State{Shards: []state.ShardTerm{{Shard: 1, Term: term}}}

			next, _, _ := c.SimulateStateTransition(prev, tst.configSeq, time.Time{}, testutil.PartyIDs(4), [][]byte{tst.event})
			require.Equal(t, tst.wantTerm, next.Shards[0].Term)
			require.Len(t, next.Pending, tst.wantPending)
		})
	}
}
