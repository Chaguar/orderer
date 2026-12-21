/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package batchpruning

import (
	"time"

	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/ledger"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
)

// Rebuild fills the empty tracker t of a starting consenter from its ledger l, whose last decision has state st.
// It adds the decisions after st.PruneDecision, which is what the tracker of a consenter that never stopped
// holds: the prune decision of every added decision is at most st.PruneDecision, so none of them would be
// dropped. It panics if a decision cannot be read or added.
//
// It normally adds the last few decisions. A seq that is never committed (a hole) stops the prune decision until
// it ages, so until then the decisions after it stay in the tracker, and every rebuild replays from it.
func Rebuild(logger *flogging.FabricLogger, t *Tracker, l *ledger.ConsensusLedger, st *state.State) {
	height := l.Height()
	from := uint64(st.PruneDecision) + 1
	// Expect the decision after the prune decision, so that the first decision added after the rebuild is
	// checked too when there is nothing to replay. An empty ledger expects any decision, as genesis is still to
	// come.
	t.lock.Lock()
	t.next = types.DecisionNum(min(from, height))
	t.lock.Unlock()
	if from >= height {
		return
	}

	start := time.Now()
	it, _ := l.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: from}}})
	defer it.Close()

	for num := from; num < height; num++ {
		block, status := it.Next()
		if status != common.Status_SUCCESS {
			logger.Panicf("Failed reading ledger block %d to rebuild the batch pruning tracker: %s", num, status)
		}
		proposal, err := state.ConsenterBlockToProposal(block)
		if err != nil {
			logger.Panicf("Failed extracting the proposal of ledger block %d to rebuild the batch pruning tracker: %v", num, err)
		}
		hdr := &state.Header{}
		if err := hdr.Deserialize(proposal.Header); err != nil {
			logger.Panicf("Failed deserializing the decision header of ledger block %d to rebuild the batch pruning tracker: %v",
				num, err)
		}
		if err := t.AddDecision(hdr); err != nil {
			logger.Panicf("Failed rebuilding the batch pruning tracker at decision %d: %v", num, err)
		}
	}

	logger.Infof("Rebuilt the batch pruning tracker from decisions %d to %d in %s; it holds %d batches",
		from, height-1, time.Since(start).Round(time.Millisecond), t.Size())
}
