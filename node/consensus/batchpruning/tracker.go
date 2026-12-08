/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package batchpruning keeps, in memory, the batches committed by the decisions after the prune decision,
// so that consensus can advance the prune decision and the prune points without reading its ledger.
package batchpruning

import (
	"fmt"
	"math"
	"sync"

	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/ledger"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
)

// BatchKey identifies a batch by its <shard, primary, seq>. Two digests of one seq share a BatchKey.
type BatchKey struct {
	Shard   types.ShardID
	Primary types.PartyID
	Seq     types.BatchSequence
}

// Tracker lists, in decision order, the decisions that committed batches, with the batches each one committed.
// Decisions are added as they commit, and dropped once they are at or below the prune decision. The zero value
// is an empty tracker. It is safe for concurrent use, and must not be copied.
type Tracker struct {
	lock      sync.RWMutex
	decisions []decision
	// next is the decision Add expects next. It is 0 only before the first Add, which may add any decision.
	next types.DecisionNum
}

type decision struct {
	num     types.DecisionNum
	batches []BatchKey
}

// AddDecision records the batches that the decision with the given header committed. Decisions must be added
// in order, each one once, but the first decision added may be any decision. AddDecision returns an error,
// and changes nothing, if a batch key cannot be read, or if the decision is not the next one: the tracker
// would miss the batches of a skipped decision, and track those of a repeated one twice.
func (t *Tracker) AddDecision(hdr *state.Header) error {
	batches, err := committedBatches(hdr)
	if err != nil {
		return err
	}
	return t.add(hdr.Num, batches)
}

// add records the batches committed by decision num, as AddDecision does, and keeps batches, which the caller
// must not change.
func (t *Tracker) add(num types.DecisionNum, batches []BatchKey) error {
	t.lock.Lock()
	defer t.lock.Unlock()

	if t.next != 0 && num != t.next {
		return fmt.Errorf("decision %d added when decision %d was expected", num, t.next)
	}
	t.next = num + 1
	if len(batches) > 0 {
		t.decisions = append(t.decisions, decision{num: num, batches: batches})
	}
	return nil
}

// DropThrough removes the decisions at or below num.
func (t *Tracker) DropThrough(num types.DecisionNum) {
	t.lock.Lock()
	defer t.lock.Unlock()

	i := 0
	for i < len(t.decisions) && t.decisions[i].num <= num {
		i++
	}
	clear(t.decisions[:i])
	t.decisions = t.decisions[i:]
}

// Advance returns the prune decision that follows pruned once durable is the durable watermark, and the prune
// points that rise with it. The new prune decision is the highest decision d, from pruned up to durable, at
// which both hold:
//   - for every <shard, primary>, its seqs committed in the decisions after pruned and up to d form an unbroken
//     run from its prune point; seqs below the prune point count as covered;
//   - no batch committed in those decisions is committed again, with another digest, after d: in a later
//     decision, or in the decision being decided, whose batches are committing.
//
// The second condition keeps a seq from being pruned while one of its batches is not durable yet. The prune
// point of a <shard, primary> rises to the end of its run at the new prune decision. prunePoint gives the
// current prune points. The returned prune points are those that rise, in no particular order. Advance reads
// the tracker and never changes it.
//
// The tracker must hold only decisions after pruned: dropping the decisions at or below the prune decision of
// each decision as it commits keeps it so.
//
// Advance walks every decision after pruned. A seq that is never committed (a hole) stops the prune decision,
// so from then on the tracker, and each walk, grow with every decision. This is accepted while holes are rare.
func (t *Tracker) Advance(
	pruned, durable types.DecisionNum,
	prunePoint func(types.ShardID, types.PartyID) types.BatchSequence,
	committing []BatchKey,
) (types.DecisionNum, []state.PrunePoint) {
	t.lock.RLock()
	defer t.lock.RUnlock()

	if durable <= pruned {
		return pruned, nil
	}

	next := highestPrunable(t.decisions, pruned, durable, prunePoint, committing)
	return next, prunePointsAt(t.decisions, next, prunePoint)
}

// Size returns the number of batches the tracker holds.
func (t *Tracker) Size() int {
	t.lock.RLock()
	defer t.lock.RUnlock()

	size := 0
	for _, d := range t.decisions {
		size += len(d.batches)
	}
	return size
}

// committedBatches returns the keys of the batches that the decision with the given header committed. It
// reads only what proposal verification fixes: a config decision carries its config block last, after the
// data blocks, and the key of a data block's batch is in its ORDERER metadata.
func committedBatches(hdr *state.Header) ([]BatchKey, error) {
	dataBlocks := hdr.AvailableCommonBlocks
	if hdr.Num == hdr.DecisionNumOfLastConfigBlock && len(dataBlocks) > 0 {
		dataBlocks = dataBlocks[:len(dataBlocks)-1]
	}

	batches := make([]BatchKey, 0, len(dataBlocks))
	for _, block := range dataBlocks {
		metadata := block.GetMetadata().GetMetadata()[common.BlockMetadataIndex_ORDERER]
		primary, shard, seq, _, _, _, _, err := ledger.AssemblerBlockMetadataFromBytes(metadata)
		if err != nil {
			return nil, fmt.Errorf("failed reading the batch of block %d: %w", block.GetHeader().GetNumber(), err)
		}
		batches = append(batches, BatchKey{Shard: shard, Primary: primary, Seq: seq})
	}
	return batches, nil
}

// highestPrunable returns the highest decision d, from pruned up to durable, at which every run of the decisions
// after pruned and up to d is unbroken, and no batch committed in those decisions commits again after d. The
// decisions, which are those after pruned, may go beyond durable, and the decision being decided commits the
// committing batches after all of them.
func highestPrunable(
	decisions []decision,
	pruned, durable types.DecisionNum,
	prunePoint func(types.ShardID, types.PartyID) types.BatchSequence,
	committing []BatchKey,
) types.DecisionNum {
	lastCommit := lastCommits(decisions, committing)
	runs := newRuns(prunePoint)
	// next is the index of the first decision after the highest one found to qualify so far.
	next := 0
	// reach is the last decision that commits a batch committed so far.
	reach := pruned
	for i, d := range decisions {
		// The decisions above the durable watermark are committed but not durable yet, so they cannot be
		// pruned. Their batches still count in lastCommit.
		if d.num > durable {
			break
		}
		for _, b := range d.batches {
			reach = max(reach, lastCommit[b])
			runs.add(b)
		}
		if reach <= d.num && runs.unbroken() {
			next = i + 1
		}
	}

	// The decisions after the highest one that qualifies, up to the next one that commits batches, commit none:
	// they hold the same batches, so they qualify too. reach is the number of a decision that commits batches, so
	// it cannot fall among them. When no decision qualifies, pruned is the highest that does, and the next
	// decision is the first one held.
	if next < len(decisions) {
		return min(decisions[next].num-1, durable)
	}
	return durable
}

// lastCommits returns the last decision that commits each batch of the decisions and of committing, the batches
// of the decision being decided, which counts as after all the decisions.
func lastCommits(decisions []decision, committing []BatchKey) map[BatchKey]types.DecisionNum {
	last := make(map[BatchKey]types.DecisionNum)
	for _, d := range decisions {
		for _, b := range d.batches {
			last[b] = d.num
		}
	}
	for _, b := range committing {
		last[b] = math.MaxUint64
	}
	return last
}

// prunePointsAt returns the prune points that rise once num is the prune decision: that of each <shard, primary>
// rises to 1 + its highest seq committed in the decisions up to num, when this is above its prune point. Every
// run is unbroken at the prune decision, so this is the end of the run.
func prunePointsAt(
	decisions []decision, num types.DecisionNum, prunePoint func(types.ShardID, types.PartyID) types.BatchSequence,
) []state.PrunePoint {
	ends := make(map[ledgerKey]types.BatchSequence)
	for _, d := range decisions {
		if d.num > num {
			break
		}
		for _, b := range d.batches {
			key := ledgerKey{shard: b.Shard, primary: b.Primary}
			ends[key] = max(ends[key], b.Seq+1)
		}
	}

	var points []state.PrunePoint
	for key, end := range ends {
		if end > prunePoint(key.shard, key.primary) {
			points = append(points, state.PrunePoint{Shard: key.shard, Primary: key.primary, Seq: end})
		}
	}
	return points
}

type ledgerKey struct {
	shard   types.ShardID
	primary types.PartyID
}

// runs holds, for each <shard, primary>, the distinct seqs committed at or above its prune point.
type runs struct {
	prunePoint func(types.ShardID, types.PartyID) types.BatchSequence
	added      map[BatchKey]struct{}
	byLedger   map[ledgerKey]*run
}

// run counts the distinct seqs of a <shard, primary> committed from its prune point from, up to end.
type run struct {
	from types.BatchSequence
	// end is 1 + the highest seq, or from while there is none.
	end   types.BatchSequence
	count int
}

func newRuns(prunePoint func(types.ShardID, types.PartyID) types.BatchSequence) *runs {
	return &runs{
		prunePoint: prunePoint,
		added:      make(map[BatchKey]struct{}),
		byLedger:   make(map[ledgerKey]*run),
	}
}

// add adds the seq of batch b to the run of its <shard, primary>. A seq below the prune point, or added before,
// changes nothing.
func (rs *runs) add(b BatchKey) {
	if _, added := rs.added[b]; added {
		return
	}
	rs.added[b] = struct{}{}

	key := ledgerKey{shard: b.Shard, primary: b.Primary}
	r, exists := rs.byLedger[key]
	if !exists {
		from := rs.prunePoint(b.Shard, b.Primary)
		r = &run{from: from, end: from}
		rs.byLedger[key] = r
	}
	if b.Seq < r.from {
		return
	}
	r.count++
	r.end = max(r.end, b.Seq+1)
}

// unbroken reports whether every run holds every seq from its prune point up to its highest seq.
func (rs *runs) unbroken() bool {
	for _, r := range rs.byLedger {
		if r.count < int(r.end-r.from) {
			return false
		}
	}
	return true
}
