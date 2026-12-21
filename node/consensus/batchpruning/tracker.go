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
	// held holds, for each batch key committed by the decisions the tracker holds, the last of them. More than
	// one decision commits a key only when the primary equivocated, so that two digests of one seq committed.
	held map[BatchKey]types.DecisionNum
	// next is the decision AddDecision expects next. While it is 0, before Rebuild or the first AddDecision sets
	// it, any decision may be added.
	next types.DecisionNum
}

type decision struct {
	num     types.DecisionNum
	batches []BatchKey
}

// AddDecision adds the batches committed by the decision with the given header, which must be the next
// decision. It returns an error, and changes nothing, if the decision is another one or a batch key cannot be
// read.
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
	if len(batches) == 0 {
		return nil
	}
	t.decisions = append(t.decisions, decision{num: num, batches: batches})
	if t.held == nil {
		t.held = make(map[BatchKey]types.DecisionNum)
	}
	for _, b := range batches {
		t.held[b] = num
	}
	return nil
}

// DropThrough removes the decisions at or below num.
func (t *Tracker) DropThrough(num types.DecisionNum) {
	t.lock.Lock()
	defer t.lock.Unlock()

	i := 0
	for ; i < len(t.decisions) && t.decisions[i].num <= num; i++ {
		// Decisions are added in order, so a batch key is still held exactly when its last decision is kept.
		for _, b := range t.decisions[i].batches {
			if t.held[b] <= num {
				delete(t.held, b)
			}
		}
	}
	clear(t.decisions[:i])
	t.decisions = t.decisions[i:]
}

// Holds reports whether a decision the tracker holds commits a batch with key b.
func (t *Tracker) Holds(b BatchKey) bool {
	t.lock.RLock()
	defer t.lock.RUnlock()

	_, held := t.held[b]
	return held
}

// NextPrune returns how far pruning can go in the decision being decided, whose state is st and which commits
// the batches deciding: the new prune decision, and the prune points that rise with it. st holds the new durable
// watermark, and the prune decision and prune points before this decision.
//
// The new prune decision is the highest decision d, from st.PruneDecision up to the durable watermark, such that
// pruning every batch committed up to d prunes nothing that is still needed:
//   - no gaps: for each <shard, primary>, every seq from its prune point up to its highest seq committed up to d
//     is committed up to d;
//   - no later commits: no seq committed up to d is committed again, with another digest, after d, in a held
//     decision or in deciding. Pruning it would drop that other batch, which is not durable yet.
//
// The prune point of each <shard, primary> rises to 1 + its highest seq committed up to the new prune decision.
// The returned prune points are those that rise, in no particular order. NextPrune reads the tracker and never
// changes it.
//
// The tracker must hold only decisions after st.PruneDecision: dropping the decisions at or below the prune
// decision of each decision as it commits keeps it so. NextPrune walks the decisions it holds up to the durable
// watermark. A seq that is never committed (a hole) stops the prune decision, so from then on the tracker, and
// each walk, grow with every decision. This is accepted while holes are rare.
func (t *Tracker) NextPrune(st *state.State, deciding []BatchKey) (types.DecisionNum, []state.PrunePoint) {
	t.lock.RLock()
	defer t.lock.RUnlock()

	pruned, durable := st.PruneDecision, st.DurableWatermark
	if durable <= pruned {
		return pruned, nil
	}

	// The batches of the decision being decided count as committed after all the held decisions.
	var decidingSet map[BatchKey]struct{}
	if len(deciding) > 0 {
		decidingSet = make(map[BatchKey]struct{}, len(deciding))
		for _, b := range deciding {
			decidingSet[b] = struct{}{}
		}
	}

	seqs := newCommittedSeqs(st)
	lastCommitSoFar := pruned
	// next is the index of the first decision after the highest one found so far with no gaps and no later
	// commits, and points are the prune points that rise there.
	next := 0
	var points []state.PrunePoint
	for i, d := range t.decisions {
		// The decisions above the durable watermark are committed but not durable yet, so they cannot be
		// pruned. Their commits still count, through the last decision of each held batch key.
		if d.num > durable {
			break
		}
		for _, b := range d.batches {
			lastCommit := t.held[b]
			if _, isDeciding := decidingSet[b]; isDeciding {
				lastCommit = math.MaxUint64
			}
			lastCommitSoFar = max(lastCommitSoFar, lastCommit)
			seqs.add(b)
		}
		if seqs.gaps == 0 && lastCommitSoFar <= d.num {
			next = i + 1
			points = seqs.risen()
		}
	}

	// The decisions after the highest one found, up to the next one that commits batches, commit none: they hold
	// the same batches, so they qualify too. lastCommitSoFar is the number of a decision that commits batches, so
	// it cannot fall among them. When no decision qualifies, pruned is the highest that does, and the next
	// decision is the first one held.
	if next < len(t.decisions) {
		return min(t.decisions[next].num-1, durable), points
	}
	return durable, points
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

type ledgerKey struct {
	shard   types.ShardID
	primary types.PartyID
}

// committedSeqs holds, for each <shard, primary>, the range of seqs from its prune point up to its highest seq
// committed so far, and counts the gaps: the seqs in those ranges that are not committed.
type committedSeqs struct {
	st       *state.State
	added    map[BatchKey]struct{}
	byLedger map[ledgerKey]*seqRange
	gaps     int
}

// seqRange holds the seqs of a <shard, primary> from its prune point up to, but not including, end.
type seqRange struct {
	prunePoint, end types.BatchSequence
}

func newCommittedSeqs(st *state.State) *committedSeqs {
	return &committedSeqs{
		st:       st,
		added:    make(map[BatchKey]struct{}),
		byLedger: make(map[ledgerKey]*seqRange),
	}
}

// add adds the seq of batch b. A seq past the end of its range adds the seqs it skips as gaps, and a seq inside
// the range fills one. A seq below the prune point, or added before, changes nothing.
func (c *committedSeqs) add(b BatchKey) {
	if _, added := c.added[b]; added {
		return
	}
	c.added[b] = struct{}{}

	key := ledgerKey{shard: b.Shard, primary: b.Primary}
	r, exists := c.byLedger[key]
	if !exists {
		prunePoint := c.st.PrunePoint(b.Shard, b.Primary)
		r = &seqRange{prunePoint: prunePoint, end: prunePoint}
		c.byLedger[key] = r
	}
	switch {
	case b.Seq < r.prunePoint:
	case b.Seq >= r.end:
		c.gaps += int(b.Seq - r.end)
		r.end = b.Seq + 1
	default:
		c.gaps--
	}
}

// risen returns the prune points that rise to the end of their range.
func (c *committedSeqs) risen() []state.PrunePoint {
	var points []state.PrunePoint
	for key, r := range c.byLedger {
		if r.end > r.prunePoint {
			points = append(points, state.PrunePoint{Shard: key.shard, Primary: key.primary, Seq: r.end})
		}
	}
	return points
}
