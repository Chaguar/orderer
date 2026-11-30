/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package batchpruning keeps, in memory, the batches committed by the decisions after the prune decision,
// so that consensus can advance the prune decision and the prune points without reading its ledger.
package batchpruning

import (
	"fmt"
	"slices"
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

	// One walk over the decisions after pruned. Up to durable, it extends the runs and finds the decisions
	// ruled out. Above durable, it only looks for later commits of the batches seen up to durable.
	w := newWalk(pruned, durable, prunePoint)
	for _, d := range t.decisions {
		switch {
		case d.num <= pruned:
		case d.num <= durable:
			w.commit(d)
		default:
			w.recommit(d.batches)
		}
	}
	w.recommit(committing)

	next := w.pick()
	return next, w.prunePointsAt(next)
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

// walk holds what Advance learns walking the decisions after the prune decision.
type walk struct {
	pruned     types.DecisionNum
	prunePoint func(types.ShardID, types.PartyID) types.BatchSequence
	// highest is the highest decision the prune decision may reach.
	highest types.DecisionNum
	// firstCommit holds the first decision that committed each batch, up to durable.
	firstCommit map[BatchKey]types.DecisionNum
	runs        map[ledgerKey]*run
	// ahead holds the batches committed above the end of their run, which a gap keeps out of it. Every run is
	// unbroken when it is empty.
	ahead map[BatchKey]struct{}
	// brokenFrom is the decision from which some run is broken, while one is.
	brokenFrom types.DecisionNum
	broken     bool
	// ruledOut holds the ranges of decisions the prune decision cannot be: those where some run is broken,
	// and those after the first commit of a batch committed again.
	ruledOut []decisionRange
}

type ledgerKey struct {
	shard   types.ShardID
	primary types.PartyID
}

// decisionRange holds the decisions from from up to, but not including, to.
type decisionRange struct {
	from, to types.DecisionNum
}

func newWalk(
	pruned, durable types.DecisionNum, prunePoint func(types.ShardID, types.PartyID) types.BatchSequence,
) *walk {
	return &walk{
		pruned:      pruned,
		prunePoint:  prunePoint,
		highest:     durable,
		firstCommit: make(map[BatchKey]types.DecisionNum),
		runs:        make(map[ledgerKey]*run),
		ahead:       make(map[BatchKey]struct{}),
	}
}

// commit walks decision d, which is at or below durable.
func (w *walk) commit(d decision) {
	for _, b := range d.batches {
		if first, exists := w.firstCommit[b]; exists {
			if first < d.num {
				w.ruledOut = append(w.ruledOut, decisionRange{from: first, to: d.num})
			}
			continue
		}
		w.firstCommit[b] = d.num
		w.extend(b, d.num)
	}

	switch broken := len(w.ahead) > 0; {
	case broken && !w.broken:
		w.broken, w.brokenFrom = true, d.num
	case !broken && w.broken:
		w.broken = false
		w.ruledOut = append(w.ruledOut, decisionRange{from: w.brokenFrom, to: d.num})
	}
}

// extend adds b, first committed by decision num, to the run of its <shard, primary>.
func (w *walk) extend(b BatchKey, num types.DecisionNum) {
	key := ledgerKey{shard: b.Shard, primary: b.Primary}
	r, exists := w.runs[key]
	if !exists {
		r = &run{next: w.prunePoint(b.Shard, b.Primary)}
		w.runs[key] = r
	}

	switch {
	case b.Seq < r.next:
		// Below the prune point.
		return
	case b.Seq > r.next:
		w.ahead[b] = struct{}{}
		return
	}
	r.next++
	for {
		next := BatchKey{Shard: b.Shard, Primary: b.Primary, Seq: r.next}
		if _, exists := w.ahead[next]; !exists {
			break
		}
		delete(w.ahead, next)
		r.next++
	}
	r.grewAt(num)
}

// recommit keeps the prune decision below the first commit of each batch committed again.
func (w *walk) recommit(batches []BatchKey) {
	for _, b := range batches {
		if first, exists := w.firstCommit[b]; exists {
			w.highest = min(w.highest, first-1)
		}
	}
}

// pick returns the highest decision, from pruned up to highest, that no range rules out and where no run is
// broken. pruned itself always qualifies.
func (w *walk) pick() types.DecisionNum {
	d := w.highest
	if w.broken {
		d = min(d, w.brokenFrom-1)
	}
	for d > w.pruned {
		r, found := rangeHolding(w.ruledOut, d)
		if !found {
			return d
		}
		d = r.from - 1
	}
	return w.pruned
}

// prunePointsAt returns the ends of the runs that grew by decision num.
func (w *walk) prunePointsAt(num types.DecisionNum) []state.PrunePoint {
	var points []state.PrunePoint
	for key, r := range w.runs {
		if seq, grew := r.at(num); grew {
			points = append(points, state.PrunePoint{Shard: key.shard, Primary: key.primary, Seq: seq})
		}
	}
	return points
}

// rangeHolding returns a range that holds d, if any.
func rangeHolding(ranges []decisionRange, d types.DecisionNum) (decisionRange, bool) {
	for _, r := range ranges {
		if r.from <= d && d < r.to {
			return r, true
		}
	}
	return decisionRange{}, false
}

// run tracks the seqs of one <shard, primary> committed after the prune decision.
type run struct {
	// next is the lowest seq not in the run yet. It starts at the prune point.
	next types.BatchSequence
	// ends records next after each decision that extended the run, in decision order.
	ends []runEnd
}

type runEnd struct {
	num  types.DecisionNum
	next types.BatchSequence
}

// grewAt records that decision num extended the run to next.
func (r *run) grewAt(num types.DecisionNum) {
	if last := len(r.ends) - 1; last >= 0 && r.ends[last].num == num {
		r.ends[last].next = r.next
		return
	}
	r.ends = append(r.ends, runEnd{num: num, next: r.next})
}

// at returns the end of the run at decision num, and whether the run grew by then.
func (r *run) at(num types.DecisionNum) (types.BatchSequence, bool) {
	i := slices.IndexFunc(r.ends, func(e runEnd) bool { return e.num > num })
	if i == -1 {
		i = len(r.ends)
	}
	if i == 0 {
		return 0, false
	}
	return r.ends[i-1].next, true
}
