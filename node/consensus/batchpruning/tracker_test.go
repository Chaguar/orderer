/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package batchpruning

import (
	"cmp"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/ledger"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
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

// noAging is a hole age under which nothing ages in the tests that use it, which have no decision times.
const noAging = time.Hour

// trackerOf adds the commits to a new tracker, one decision at a time and in decision order, as the
// consenter does. The decisions have no time.
func trackerOf(commits ...commit) *Tracker {
	return trackerAt(nil, commits...)
}

// trackerAt is trackerOf with each decision d at times[d].
func trackerAt(times map[types.DecisionNum]time.Time, commits ...commit) *Tracker {
	x := &Tracker{}
	byDecision := make(map[types.DecisionNum][]BatchKey)
	var last types.DecisionNum
	for _, c := range commits {
		byDecision[c.decision] = append(byDecision[c.decision], BatchKey{Shard: c.shard, Primary: c.primary, Seq: c.seq})
		last = max(last, c.decision)
	}
	for d := types.DecisionNum(0); d <= last; d++ {
		if err := x.add(d, times[d], byDecision[d]); err != nil {
			panic(err)
		}
	}
	return x
}

// stateOf returns a state with the given prune decision, durable watermark and prune points, 0 for a
// <shard, primary> the map does not hold.
func stateOf(pruned, durable types.DecisionNum, prunePoints map[ledgerKey]types.BatchSequence) *state.State {
	st := &state.State{PruneDecision: pruned, DurableWatermark: durable}
	for key, seq := range prunePoints {
		st.PrunePoints = append(st.PrunePoints, state.PrunePoint{Shard: key.shard, Primary: key.primary, Seq: seq})
	}
	slices.SortFunc(st.PrunePoints, func(a, b state.PrunePoint) int {
		return cmp.Or(cmp.Compare(a.Shard, b.Shard), cmp.Compare(a.Primary, b.Primary))
	})
	return st
}

func TestNextPrune(t *testing.T) {
	for _, tst := range []struct {
		name        string
		commits     []commit
		pruned      types.DecisionNum
		durable     types.DecisionNum
		prunePoints map[ledgerKey]types.BatchSequence
		deciding    []BatchKey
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
			deciding:   []BatchKey{{1, 1, 1}},
			want:       1,
			wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 1}},
		},
		{
			name:       "a new batch in the decision being decided",
			commits:    []commit{{1, 1, 0, 1}, {1, 1, 1, 2}},
			durable:    2,
			deciding:   []BatchKey{{1, 1, 2}},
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
			name:        "no rise without a new seq",
			commits:     []commit{{1, 1, 3, 1}},
			durable:     1,
			prunePoints: map[ledgerKey]types.BatchSequence{{1, 1}: 5},
			want:        1,
		},
		{
			name:    "the durable watermark is not above the prune decision",
			commits: []commit{{1, 1, 0, 4}},
			pruned:  3,
			durable: 3,
			want:    3,
		},
	} {
		t.Run(tst.name, func(t *testing.T) {
			x := trackerOf(tst.commits...)
			got, points := x.NextPrune(stateOf(tst.pruned, tst.durable, tst.prunePoints), tst.deciding, noAging)
			require.Equal(t, tst.want, got)
			require.ElementsMatch(t, tst.wantPoints, points)
		})
	}
}

// TestNextPruneAgedHoles verifies that a decision with a gap qualifies once it is at least the hole age older
// than the decision being decided, and only if no seq it commits is committed again later.
func TestNextPruneAgedHoles(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(seconds float64) time.Time { return base.Add(time.Duration(seconds * float64(time.Second))) }
	timed := map[types.DecisionNum]time.Time{1: at(1), 2: at(2), 3: at(3), 4: at(4)}
	// Seq 2 is a hole.
	holed := []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 3, 3}, {1, 1, 4, 4}}

	for _, tst := range []struct {
		name       string
		commits    []commit
		times      map[types.DecisionNum]time.Time
		durable    types.DecisionNum
		deciding   []BatchKey
		now        time.Time
		holeAge    time.Duration
		want       types.DecisionNum
		wantPoints []state.PrunePoint
	}{
		{
			name: "an aged hole lets the prune decision pass", commits: holed, times: timed, durable: 4,
			now: at(13.5), holeAge: 10 * time.Second,
			want: 3, wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 4}},
		},
		{
			name: "aged exactly at the cutoff", commits: holed, times: timed, durable: 4,
			now: at(13), holeAge: 10 * time.Second,
			want: 3, wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 4}},
		},
		{
			name: "every decision aged", commits: holed, times: timed, durable: 4,
			now: at(20), holeAge: 10 * time.Second,
			want: 4, wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 5}},
		},
		{
			name: "a hole not yet aged stops the prune decision", commits: holed, times: timed, durable: 4,
			now: at(12), holeAge: 10 * time.Second,
			want: 2, wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 2}},
		},
		{
			name:    "an aged decision still waits for later commits",
			commits: []commit{{1, 1, 0, 1}, {1, 1, 2, 2}, {1, 1, 3, 3}, {1, 1, 2, 4}}, times: timed, durable: 3,
			now: at(100), holeAge: 10 * time.Second,
			want: 1, wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 1}},
		},
		{
			name:    "an aged hole committed after the durable watermark stops the prune decision",
			commits: []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 3, 3}, {1, 1, 2, 5}}, times: timed, durable: 4,
			now: at(100), holeAge: 10 * time.Second,
			want: 2, wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 2}},
		},
		{
			name:    "an aged hole committed in the decision being decided stops the prune decision",
			commits: []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 3, 3}}, times: timed, durable: 3,
			deciding: []BatchKey{{1, 1, 2}}, now: at(100), holeAge: 10 * time.Second,
			want: 2, wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 2}},
		},
		{
			name:    "a hole committed late is a filled gap once durable",
			commits: []commit{{1, 1, 0, 1}, {1, 1, 1, 2}, {1, 1, 3, 3}, {1, 1, 2, 5}}, times: timed, durable: 5,
			now: at(5), holeAge: 10 * time.Second,
			want: 5, wantPoints: []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 4}},
		},
	} {
		t.Run(tst.name, func(t *testing.T) {
			st := stateOf(0, tst.durable, nil)
			st.Timestamp = tst.now
			got, points := trackerAt(tst.times, tst.commits...).NextPrune(st, tst.deciding, tst.holeAge)
			require.Equal(t, tst.want, got)
			require.ElementsMatch(t, tst.wantPoints, points)
		})
	}
}

// TestNextPruneAfterAgedHole verifies that once the prune decision passed an aged hole, the next advance, from the
// prune point above the hole, goes up to the durable watermark without aging.
func TestNextPruneAfterAgedHole(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	times := map[types.DecisionNum]time.Time{}
	for d := types.DecisionNum(1); d <= 5; d++ {
		times[d] = base.Add(time.Duration(d) * time.Second)
	}
	// Seq 2 is a hole.
	x := trackerAt(times,
		commit{1, 1, 0, 1}, commit{1, 1, 1, 2}, commit{1, 1, 3, 3}, commit{1, 1, 4, 4}, commit{1, 1, 5, 5})

	st := stateOf(0, 3, nil)
	st.Timestamp = base.Add(13 * time.Second)
	first, firstPoints := x.NextPrune(st, nil, 10*time.Second)
	require.Equal(t, types.DecisionNum(3), first)
	require.Equal(t, []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 4}}, firstPoints)
	x.DropThrough(first)

	st = stateOf(first, 5, map[ledgerKey]types.BatchSequence{{1, 1}: 4})
	st.Timestamp = base.Add(6 * time.Second)
	second, secondPoints := x.NextPrune(st, nil, 10*time.Second)
	require.Equal(t, types.DecisionNum(5), second)
	require.Equal(t, []state.PrunePoint{{Shard: 1, Primary: 1, Seq: 6}}, secondPoints)
}

// TestNextPruneAfterDropThrough verifies that advancing twice, dropping the decisions at or below the first prune
// decision in between as a commit does, gives the same prune decision and prune points as advancing once.
func TestNextPruneAfterDropThrough(t *testing.T) {
	commits := []commit{{1, 1, 0, 1}, {1, 2, 0, 2}, {1, 1, 2, 3}, {1, 1, 1, 4}, {1, 2, 1, 5}}
	once, oncePoints := trackerOf(commits...).NextPrune(stateOf(0, 5, nil), nil, noAging)
	require.Equal(t, types.DecisionNum(5), once)

	x := trackerOf(commits...)
	first, firstPoints := x.NextPrune(stateOf(0, 3, nil), nil, noAging)
	require.Equal(t, types.DecisionNum(2), first)
	x.DropThrough(first)
	require.Equal(t, 3, x.Size())

	prunePoints := make(map[ledgerKey]types.BatchSequence)
	for _, p := range firstPoints {
		prunePoints[ledgerKey{shard: p.Shard, primary: p.Primary}] = p.Seq
	}
	second, secondPoints := x.NextPrune(stateOf(first, 5, prunePoints), nil, noAging)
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

// TestAddOutOfOrderDecision verifies that the first decision added may be any decision, as when a restarting
// consenter replays from its last state, but that afterwards a skipped, repeated or older decision is reported
// and changes nothing.
func TestAddOutOfOrderDecision(t *testing.T) {
	x := &Tracker{}
	require.NoError(t, x.add(7, time.Time{}, nil))
	require.NoError(t, x.add(8, time.Time{}, []BatchKey{{1, 1, 0}}))

	require.ErrorContains(t, x.add(10, time.Time{}, []BatchKey{{1, 1, 1}}),
		"decision 10 added when decision 9 was expected")
	require.ErrorContains(t, x.add(8, time.Time{}, []BatchKey{{1, 1, 5}}), "decision 8 added when decision 9 was expected")
	require.ErrorContains(t, x.add(7, time.Time{}, nil), "decision 7 added when decision 9 was expected")
	require.Equal(t, 1, x.Size())

	require.NoError(t, x.add(9, time.Time{}, nil))
}

// TestNextPruneMatchesDefinition compares NextPrune, on random commits and times, with a direct check of the
// conditions on every decision from the durable watermark down.
func TestNextPruneMatchesDefinition(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for iteration := range 3000 {
		// The tracker holds only the decisions after the prune decision.
		pruned := types.DecisionNum(rnd.IntN(4))
		var commits []commit
		for d := pruned + 1; d <= 12; d++ {
			for range rnd.IntN(4) {
				commits = append(commits, commit{1, types.PartyID(1 + rnd.IntN(3)), types.BatchSequence(rnd.IntN(7)), d})
			}
		}
		var deciding []BatchKey
		for range rnd.IntN(3) {
			deciding = append(deciding, BatchKey{1, types.PartyID(1 + rnd.IntN(3)), types.BatchSequence(rnd.IntN(7))})
		}
		prunePoints := map[ledgerKey]types.BatchSequence{}
		for p := types.PartyID(1); p <= 3; p++ {
			prunePoints[ledgerKey{1, p}] = types.BatchSequence(rnd.IntN(3))
		}
		durable := pruned + types.DecisionNum(rnd.IntN(int(13-pruned)))
		times := map[types.DecisionNum]time.Time{}
		for d := types.DecisionNum(1); d <= 12; d++ {
			times[d] = base.Add(time.Duration(d) * time.Second)
		}
		now := base.Add(time.Duration(rnd.IntN(20)) * time.Second)
		holeAge := time.Duration(rnd.IntN(9)) * time.Second

		want, wantPoints := advanceByDefinition(commits, times, now, holeAge, pruned, durable, prunePoints, deciding)
		st := stateOf(pruned, durable, prunePoints)
		st.Timestamp = now
		got, points := trackerAt(times, commits...).NextPrune(st, deciding, holeAge)
		require.Equal(t, want, got, "iteration %d", iteration)
		require.ElementsMatch(t, wantPoints, points, "iteration %d", iteration)
	}
}

// advanceByDefinition returns the highest decision d, from pruned up to durable, at which every primary's
// seqs at or above its prune point, committed after pruned and up to d, form an unbroken run from the prune
// point, or d is at least holeAge older than now, and no batch committed in those decisions commits again after
// d or in deciding.
func advanceByDefinition(
	commits []commit,
	times map[types.DecisionNum]time.Time,
	now time.Time,
	holeAge time.Duration,
	pruned, durable types.DecisionNum,
	prunePoints map[ledgerKey]types.BatchSequence,
	deciding []BatchKey,
) (types.DecisionNum, []state.PrunePoint) {
	for d := durable; d > pruned; d-- {
		points, unbroken := runsAt(commits, pruned, d, prunePoints)
		// A decision that commits nothing has no time in times, so it is old enough only through the decision
		// before it that commits batches: pruning through it prunes nothing more.
		last := d
		for last > pruned && !commitsIn(commits, last) {
			last--
		}
		old := !times[last].After(now.Add(-holeAge))
		if (unbroken || old) && !committedAgain(commits, pruned, d, deciding) &&
			!holeCommittedLater(commits, pruned, d, points, prunePoints, deciding) {
			return d, points
		}
	}
	return pruned, nil
}

// runsAt returns, for each primary with a seq at or above its prune point committed after pruned and up to d,
// 1 + its highest such seq, and whether every such primary's seqs form an unbroken run from its prune point.
func runsAt(
	commits []commit, pruned, d types.DecisionNum, prunePoints map[ledgerKey]types.BatchSequence,
) ([]state.PrunePoint, bool) {
	seqs := map[ledgerKey]map[types.BatchSequence]bool{}
	for _, c := range commits {
		ledger := ledgerKey{c.shard, c.primary}
		if c.decision <= pruned || c.decision > d || c.seq < prunePoints[ledger] {
			continue
		}
		if seqs[ledger] == nil {
			seqs[ledger] = map[types.BatchSequence]bool{}
		}
		seqs[ledger][c.seq] = true
	}

	unbroken := true
	var points []state.PrunePoint
	for ledger, s := range seqs {
		end := prunePoints[ledger]
		for seq := range s {
			end = max(end, seq+1)
		}
		unbroken = unbroken && len(s) == int(end-prunePoints[ledger])
		points = append(points, state.PrunePoint{Shard: ledger.shard, Primary: ledger.primary, Seq: end})
	}
	return points, unbroken
}

// commitsIn reports whether decision d commits a batch.
func commitsIn(commits []commit, d types.DecisionNum) bool {
	for _, c := range commits {
		if c.decision == d {
			return true
		}
	}
	return false
}

// holeCommittedLater reports whether a seq of a primary at or above its prune point and below its point in points,
// not committed after pruned and up to d, commits after d or in deciding.
func holeCommittedLater(
	commits []commit,
	pruned, d types.DecisionNum,
	points []state.PrunePoint,
	prunePoints map[ledgerKey]types.BatchSequence,
	deciding []BatchKey,
) bool {
	ends := map[ledgerKey]types.BatchSequence{}
	for _, p := range points {
		ends[ledgerKey{p.Shard, p.Primary}] = p.Seq
	}
	committed := map[BatchKey]bool{}
	later := slices.Clone(deciding)
	for _, c := range commits {
		key := BatchKey{c.shard, c.primary, c.seq}
		if c.decision > pruned && c.decision <= d {
			committed[key] = true
		} else if c.decision > d {
			later = append(later, key)
		}
	}
	for _, key := range later {
		ledger := ledgerKey{key.Shard, key.Primary}
		if !committed[key] && key.Seq >= prunePoints[ledger] && key.Seq < ends[ledger] {
			return true
		}
	}
	return false
}

// committedAgain reports whether a batch committed after pruned and up to d commits again after d or in
// deciding.
func committedAgain(commits []commit, pruned, d types.DecisionNum, deciding []BatchKey) bool {
	later := map[BatchKey]bool{}
	for _, c := range commits {
		if c.decision > d {
			later[BatchKey{c.shard, c.primary, c.seq}] = true
		}
	}
	for _, key := range deciding {
		later[key] = true
	}
	for _, c := range commits {
		if c.decision > pruned && c.decision <= d && later[BatchKey{c.shard, c.primary, c.seq}] {
			return true
		}
	}
	return false
}

func TestAddDecision(t *testing.T) {
	batch := state.NewAvailableBatch(1, 1, 4, []byte{1})

	t.Run("data blocks", func(t *testing.T) {
		x := &Tracker{}
		require.NoError(t, x.AddDecision(headerWithBatches(t, 7, batch, state.NewAvailableBatch(2, 1, 0, []byte{2}))))
		require.Equal(t, []decision{{num: 7, batches: []BatchKey{{1, 1, 4}, {1, 2, 0}}}}, x.decisions)
	})

	// The config block of a config decision is not a batch: its metadata is not read, even when it would not
	// parse as a batch's.
	t.Run("config decision", func(t *testing.T) {
		x := &Tracker{}
		hdr := headerWithBatches(t, 7, batch)
		configBlock := protoutil.NewBlock(1, nil)
		configBlock.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = []byte{0xff, 0xff, 0xff}
		hdr.AvailableCommonBlocks = append(hdr.AvailableCommonBlocks, configBlock)
		hdr.DecisionNumOfLastConfigBlock = 7

		require.NoError(t, x.AddDecision(hdr))
		require.Equal(t, []decision{{num: 7, batches: []BatchKey{{1, 1, 4}}}}, x.decisions)
	})

	t.Run("genesis", func(t *testing.T) {
		x := &Tracker{}
		genesis := tx.CreateConfigBlock(0, []byte{3})
		genesis.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = utils.GenesisBlockMetadataBytes()

		require.NoError(t, x.AddDecision(&state.Header{Num: 0, AvailableCommonBlocks: []*common.Block{genesis}, State: &state.State{}}))
		require.Zero(t, x.Size())
	})

	t.Run("unverified signatures metadata is not read", func(t *testing.T) {
		x := &Tracker{}
		hdr := headerWithBatches(t, 7, batch)
		hdr.AvailableCommonBlocks[0].Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES] = []byte{0xff, 0xff, 0xff}

		require.NoError(t, x.AddDecision(hdr))
		require.Equal(t, 1, x.Size())
	})

	t.Run("malformed orderer metadata", func(t *testing.T) {
		x := &Tracker{}
		hdr := headerWithBatches(t, 7, batch)
		hdr.AvailableCommonBlocks[0].Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = []byte{0xff, 0xff, 0xff}

		require.ErrorContains(t, x.AddDecision(hdr), "failed reading the batch of block 0")
		require.Zero(t, x.Size())
		require.NoError(t, x.AddDecision(headerWithBatches(t, 7, batch)), "the failed decision changed nothing")
	})
}

// headerWithBatches returns the header of decision num, which is not a config decision and commits the given
// batches, one data block each.
func headerWithBatches(t *testing.T, num types.DecisionNum, batches ...types.BatchID) *state.Header {
	hdr := &state.Header{Num: num, DecisionNumOfLastConfigBlock: 0, State: &state.State{}}
	if num == 0 {
		hdr.DecisionNumOfLastConfigBlock = 1 // not a config decision
	}
	for i, batch := range batches {
		hdr.AvailableCommonBlocks = append(hdr.AvailableCommonBlocks, dataBlock(t, num, i, len(batches), batch))
	}
	return hdr
}

// dataBlock returns the data block of batch, the i-th of the count batches that decision num commits, with the
// ORDERER metadata that identifies the batch.
func dataBlock(t *testing.T, num types.DecisionNum, i, count int, batch types.BatchID) *common.Block {
	block := protoutil.NewBlock(uint64(i), nil)
	block.Header.DataHash = batch.Digest()
	ordering := &state.OrderingInformation{DecisionNum: num, BatchCount: count, BatchIndex: i}
	metadata, err := ledger.AssemblerBlockMetadataToBytes(batch, ordering, 1)
	require.NoError(t, err)
	block.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = metadata
	return block
}

// TestHolds verifies that the tracker holds each batch key while a decision it holds commits it, also when two
// decisions commit it.
func TestHolds(t *testing.T) {
	x := trackerOf(commit{1, 1, 0, 1}, commit{1, 1, 1, 2}, commit{1, 1, 1, 4})
	require.True(t, x.Holds(BatchKey{1, 1, 0}))
	require.True(t, x.Holds(BatchKey{1, 1, 1}))
	require.False(t, x.Holds(BatchKey{1, 1, 2}))

	x.DropThrough(2)
	require.False(t, x.Holds(BatchKey{1, 1, 0}))
	require.True(t, x.Holds(BatchKey{1, 1, 1}), "decision 4 still commits it")

	x.DropThrough(4)
	require.False(t, x.Holds(BatchKey{1, 1, 1}))
	require.Empty(t, x.held)
}
