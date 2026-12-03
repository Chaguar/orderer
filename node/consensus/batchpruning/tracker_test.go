/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package batchpruning

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/stretchr/testify/require"
)

// commit is one batch of <shard, primary> with the given seq, committed in decision. Two commits of one seq
// stand for two digests of it.
type commit struct {
	shard    types.ShardID
	primary  types.PartyID
	seq      types.BatchSequence
	decision types.DecisionNum
}

// trackerOf adds the commits to a new tracker, one decision at a time and in decision order, as the
// consenter does.
func trackerOf(commits ...commit) *Tracker {
	x := &Tracker{}
	byDecision := make(map[types.DecisionNum][]BatchKey)
	var last types.DecisionNum
	for _, c := range commits {
		byDecision[c.decision] = append(byDecision[c.decision], BatchKey{Shard: c.shard, Primary: c.primary, Seq: c.seq})
		last = max(last, c.decision)
	}
	for d := types.DecisionNum(0); d <= last; d++ {
		if err := x.Add(d, byDecision[d]); err != nil {
			panic(err)
		}
	}
	return x
}

// prunePointFunc returns the prune points of the map, 0 for a <shard, primary> it does not hold.
func prunePointFunc(
	prunePoints map[ledgerKey]types.BatchSequence,
) func(types.ShardID, types.PartyID) types.BatchSequence {
	return func(shard types.ShardID, primary types.PartyID) types.BatchSequence {
		return prunePoints[ledgerKey{shard: shard, primary: primary}]
	}
}

func TestAdvance(t *testing.T) {
	for _, tst := range []struct {
		name        string
		commits     []commit
		pruned      types.DecisionNum
		durable     types.DecisionNum
		prunePoints map[ledgerKey]types.BatchSequence
		committing  []BatchKey
		want        types.DecisionNum
		wantPoints  []state.PrunePoint
	}{
		{
			name:       "unbroken run",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 2, 3}},
			durable:    3,
			want:       3,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 3}},
		},
		{
			name:       "two primaries, sorted",
			commits:    []commit{{1, 2, 0, 1}, {1, 1, 0, 2}, {1, 1, 1, 3}},
			durable:    3,
			want:       3,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 2}, {Shard: 1, Primary: 2, Seq: 1}},
		},
		{
			name:       "only up to the durable watermark",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 2, 3}},
			durable:    2,
			want:       2,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 2}},
		},
		{
			name:       "a gap stops the prune decision",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 3, 3}},
			durable:    3,
			want:       2,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 2}},
		},
		{
			name:    "a gap of one primary stops every primary",
			commits: []commit{{1, 1, 0, 1}, {1, 2, 1, 1}, {1, 1, 1, 2}},
			durable: 2,
			want:    0,
		},
		{
			name:       "out-of-order commits, before the run closes",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 2, 2}, {1, 1, 1, 3}, {1, 1, 3, 4}},
			durable:    2,
			want:       1,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 1}},
		},
		{
			name:       "out-of-order commits, past a broken decision",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 2, 2}, {1, 1, 1, 3}, {1, 1, 3, 4}},
			durable:    3,
			want:       3,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 3}},
		},
		{
			name:       "decisions without batches",
			commits:    []commit{{1, 1, 0, 1}},
			durable:    5,
			want:       5,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 1}},
		},
		{
			name:       "a second digest above the durable watermark",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 2, 3}, {1, 1, 1, 4}},
			durable:    3,
			want:       1,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 1}},
		},
		{
			name:       "a second digest within the durable watermark",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 2, 3}, {1, 1, 1, 4}},
			durable:    4,
			want:       4,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 3}},
		},
		{
			name:       "a second digest rules out only the decisions before it",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 1, 3}, {1, 1, 2, 4}, {1, 1, 4, 5}},
			durable:    5,
			want:       4,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 3}},
		},
		{
			name:       "two digests in one decision",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 1, 2}},
			durable:    2,
			want:       2,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 2}},
		},
		{
			name:       "a second digest in the decision being decided",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}},
			durable:    2,
			committing: []BatchKey{{1, 1, 1}},
			want:       1,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 1}},
		},
		{
			name:       "a new batch in the decision being decided",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}},
			durable:    2,
			committing: []BatchKey{{1, 1, 2}},
			want:       2,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 2}},
		},
		{
			// Seq 0 of primary 1 commits again in decision 4, so decisions 2 and 3 are ruled out. Decision 1,
			// just before its first commit, has a broken run for primary 2: the prune decision does not land
			// there, or seq 1 of primary 2 would be pruned above its prune point of 0.
			name:    "never lands where a run is broken",
			commits: []commit{{1, 2, 1, 1}, {1, 2, 0, 2}, {1, 1, 0, 2}, {1, 1, 1, 3}, {1, 1, 0, 4}},
			durable: 3,
			want:    0,
		},
		{
			name:        "seqs below the prune point count as covered",
			commits:     []commit{{1, 1, 3, 1}, {1, 1, 5, 2}},
			durable:     2,
			prunePoints: map[ledgerKey]types.BatchSequence{{1, 1}: 5},
			want:        2,
			wantPoints:  []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 6}},
		},
		{
			name:        "decisions at or below the prune decision are skipped",
			commits:     []commit{{1, 1, 0, 1}, {1, 1, 1, 2}},
			pruned:      1,
			durable:     2,
			prunePoints: map[ledgerKey]types.BatchSequence{{1, 1}: 1},
			want:        2,
			wantPoints:  []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 2}},
		},
		{
			name:        "no rise without a new seq",
			commits:     []commit{{1, 1, 3, 1}},
			durable:     1,
			prunePoints: map[ledgerKey]types.BatchSequence{{1, 1}: 5},
			want:        1,
		},
		{
			name:    "the durable watermark is not above the prune decision",
			commits: []commit{{1, 1, 0, 1}},
			pruned:  3,
			durable: 3,
			want:    3,
		},
	} {
		t.Run(tst.name, func(t *testing.T) {
			x := trackerOf(tst.commits...)
			got, points := x.Advance(tst.pruned, tst.durable, prunePointFunc(tst.prunePoints), tst.committing)
			require.Equal(t, tst.want, got)
			require.ElementsMatch(t, tst.wantPoints, points)
		})
	}
}

// TestAdvanceAfterDropThrough verifies that advancing twice, dropping the decisions at or below the first prune
// decision in between as a commit does, gives the same prune decision and prune points as advancing once.
func TestAdvanceAfterDropThrough(t *testing.T) {
	commits := []commit{{1, 1, 0, 1}, {1, 2, 0, 2}, {1, 1, 2, 3}, {1, 1, 1, 4}, {1, 2, 1, 5}}
	once, oncePoints := trackerOf(commits...).Advance(0, 5, prunePointFunc(nil), nil)
	require.Equal(t, types.DecisionNum(5), once)

	x := trackerOf(commits...)
	first, firstPoints := x.Advance(0, 3, prunePointFunc(nil), nil)
	require.Equal(t, types.DecisionNum(2), first)
	x.DropThrough(first)
	require.Equal(t, 3, x.Size())

	prunePoints := make(map[ledgerKey]types.BatchSequence)
	for _, p := range firstPoints {
		prunePoints[ledgerKey{shard: p.Shard, primary: p.Primary}] = p.Seq
	}
	second, secondPoints := x.Advance(first, 5, prunePointFunc(prunePoints), nil)
	require.Equal(t, once, second)
	require.ElementsMatch(t, oncePoints, secondPoints)
}

// TestDropThrough verifies that DropThrough removes the decisions at or below its argument, and only those.
func TestDropThrough(t *testing.T) {
	x := trackerOf(commit{1, 1, 0, 1}, commit{1, 2, 0, 1}, commit{1, 1, 1, 3}, commit{1, 1, 2, 4})
	require.Equal(t, 4, x.Size())

	x.DropThrough(0)
	require.Equal(t, 4, x.Size())

	x.DropThrough(2)
	require.Equal(t, 2, x.Size())
	require.Equal(t, []decision{
		{num: 3, batches: []BatchKey{{1, 1, 1}}},
		{num: 4, batches: []BatchKey{{1, 1, 2}}},
	}, x.decisions)

	x.DropThrough(10)
	require.Zero(t, x.Size())
	require.Empty(t, x.decisions)
}

// TestAddSkippedDecision verifies that the first decision added may be any decision, as when a restarting
// consenter replays from its last state, but that skipping a decision afterwards is reported and changes
// nothing.
func TestAddSkippedDecision(t *testing.T) {
	x := &Tracker{}
	require.NoError(t, x.Add(7, nil))
	require.NoError(t, x.Add(8, []BatchKey{{1, 1, 0}}))

	require.ErrorContains(t, x.Add(10, []BatchKey{{1, 1, 1}}), "decision 9")
	require.Equal(t, 1, x.Size())

	require.NoError(t, x.Add(9, nil))
	require.NoError(t, x.Add(8, []BatchKey{{1, 1, 5}}), "a decision already added is ignored")
	require.Equal(t, 1, x.Size())
}

// TestAdvanceMatchesDefinition compares Advance, on random commits, with a direct check of the two conditions
// on every decision from the durable watermark down.
func TestAdvanceMatchesDefinition(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	for iteration := range 3000 {
		var commits []commit
		for d := types.DecisionNum(1); d <= 12; d++ {
			for range rnd.IntN(4) {
				commits = append(commits, commit{1, types.PartyID(1 + rnd.IntN(3)), types.BatchSequence(rnd.IntN(7)), d})
			}
		}
		var committing []BatchKey
		for range rnd.IntN(3) {
			committing = append(committing, BatchKey{1, types.PartyID(1 + rnd.IntN(3)), types.BatchSequence(rnd.IntN(7))})
		}
		prunePoints := map[ledgerKey]types.BatchSequence{}
		for p := types.PartyID(1); p <= 3; p++ {
			prunePoints[ledgerKey{1, p}] = types.BatchSequence(rnd.IntN(3))
		}
		pruned := types.DecisionNum(rnd.IntN(4))
		durable := pruned + types.DecisionNum(rnd.IntN(int(13-pruned)))

		want, wantPoints := advanceByDefinition(commits, pruned, durable, prunePoints, committing)
		got, points := trackerOf(commits...).Advance(pruned, durable, prunePointFunc(prunePoints), committing)
		require.Equal(t, want, got, "iteration %d", iteration)
		require.ElementsMatch(t, wantPoints, points, "iteration %d", iteration)
	}
}

// advanceByDefinition returns the highest decision d, from pruned up to durable, at which every primary's
// seqs at or above its prune point, committed after pruned and up to d, form an unbroken run from the prune
// point, and no batch committed in those decisions commits again after d or in committing.
func advanceByDefinition(
	commits []commit,
	pruned, durable types.DecisionNum,
	prunePoints map[ledgerKey]types.BatchSequence,
	committing []BatchKey,
) (types.DecisionNum, []state.PrunePoint) {
	for d := durable; d > pruned; d-- {
		seqs := map[ledgerKey]map[types.BatchSequence]bool{}
		valid := true
		for _, c := range commits {
			if c.decision <= pruned || c.decision > d {
				continue
			}
			key := BatchKey{c.shard, c.primary, c.seq}
			for _, later := range commits {
				if later.decision > d && (BatchKey{later.shard, later.primary, later.seq}) == key {
					valid = false
				}
			}
			if slices.Contains(committing, key) {
				valid = false
			}
			ledger := ledgerKey{c.shard, c.primary}
			if c.seq >= prunePoints[ledger] {
				if seqs[ledger] == nil {
					seqs[ledger] = map[types.BatchSequence]bool{}
				}
				seqs[ledger][c.seq] = true
			}
		}
		var points []state.PrunePoint
		for ledger, s := range seqs {
			from := prunePoints[ledger]
			for seq := range s {
				if seq >= from+types.BatchSequence(len(s)) {
					valid = false
				}
			}
			end := from + types.BatchSequence(len(s))
			points = append(points, state.PrunePoint{Shard: ledger.shard, Primary: ledger.primary, Seq: end})
		}
		if valid {
			return d, points
		}
	}
	return pruned, nil
}
