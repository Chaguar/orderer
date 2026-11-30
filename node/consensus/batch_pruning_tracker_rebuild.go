/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"time"

	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/ledger"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
)

// rebuildBatchPruningTracker rebuilds the batch pruning tracker of a starting consenter from its ledger,
// whose last decision has state st. It replays the decisions after st.PruneDecision through
// TrackBatches, which gives what the tracker of a consenter that never stopped holds: the prune decision
// of every replayed decision is at most st.PruneDecision, so the replay drops nothing. It panics if a
// decision cannot be read.
//
// The replay normally covers the last few decisions. A seq that is never committed (a hole) stops the prune
// decision, so the decisions after it stay in the tracker, and every rebuild then replays from it.
func rebuildBatchPruningTracker(c *Consenter, l *ledger.ConsensusLedger, st *state.State) {
	height := l.Height()
	from := uint64(st.PruneDecision) + 1
	if from >= height {
		return
	}

	start := time.Now()
	it, _ := l.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: from}}})
	defer it.Close()

	for num := from; num < height; num++ {
		block, status := it.Next()
		if status != common.Status_SUCCESS {
			c.Logger.Panicf("Failed reading decision %d to rebuild the batch pruning tracker: %s", num, status)
		}
		proposal, err := state.ConsenterBlockToProposal(block)
		if err != nil {
			c.Logger.Panicf("Failed reading decision %d to rebuild the batch pruning tracker: %v", num, err)
		}
		hdr := &state.Header{}
		if err := hdr.Deserialize(proposal.Header); err != nil {
			c.Logger.Panicf("Failed reading decision %d to rebuild the batch pruning tracker: %v", num, err)
		}
		// The first decision tracked may be any decision, so a block holding another decision would go unnoticed.
		if uint64(hdr.Num) != num {
			c.Logger.Panicf("Ledger block %d holds decision %d; cannot rebuild the batch pruning tracker", num, hdr.Num)
		}
		c.TrackBatches(hdr)
	}

	c.Logger.Infof("Rebuilt the batch pruning tracker from decisions %d to %d in %s; it holds %d batches",
		from, height-1, time.Since(start).Round(time.Millisecond), c.BatchPruning.Size())
}
