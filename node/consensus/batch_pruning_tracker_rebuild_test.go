/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"testing"

	"github.com/Chaguar/common/protoutil"
	arma_types "github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/ledger"
	"github.com/Chaguar/orderer/testutil"
	smartbft_types "github.com/hyperledger/SmartBFT/pkg/types"
	"github.com/hyperledger/SmartBFT/smartbftprotos"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// TestRebuildBatchPruningTracker commits decisions through a live tracker while the prune decision advances,
// writes them to a consenter ledger, and rebuilds a fresh tracker from the last state: the rebuilt tracker must
// hold the same batches and advance the same as the live one.
func TestRebuildBatchPruningTracker(t *testing.T) {
	logger := testutil.CreateLogger(t, 0)
	l, err := ledger.NewConsensusLedger(t.TempDir())
	require.NoError(t, err)
	defer l.Close()

	live := &Consenter{Logger: logger}
	var prevHash []byte
	var last *state.State
	const decisions = 50
	for n := arma_types.DecisionNum(0); n < decisions; n++ {
		st := &state.State{}
		if n > 10 {
			st.PruneDecision = n - 10
			st.PrunePoints = []state.PrunePoint{
				{Shard: 1, Primary: 1, Seq: arma_types.BatchSequence(n - 10)},
				{Shard: 1, Primary: 2, Seq: arma_types.BatchSequence(n - 10)},
			}
		}
		hdr := &state.Header{Num: n, DecisionNumOfLastConfigBlock: 0, State: st}
		if n > 0 && n%7 != 0 { // decision 0 and every 7th decision commit no batch
			for i, primary := range []arma_types.PartyID{1, 2} {
				batch := state.NewAvailableBatch(primary, 1, arma_types.BatchSequence(n), []byte{byte(n), byte(primary)})
				block, err := CreateDataCommonBlock(uint64(n)*2+uint64(i), nil, batch, 1, n, 2, i, 0)
				require.NoError(t, err)
				hdr.AvailableCommonBlocks = append(hdr.AvailableCommonBlocks, block)
			}
		}
		live.TrackBatches(hdr)

		md, err := proto.Marshal(&smartbftprotos.ViewMetadata{LatestSequence: uint64(n)})
		require.NoError(t, err)
		proposal := smartbft_types.Proposal{Header: hdr.Serialize(), Payload: []byte{1}, Metadata: md}
		block := state.CreateBlockToAppendFromDecision(uint64(n), proposal, nil, prevHash, 0)
		prevHash = protoutil.BlockHeaderHash(block.Header)
		l.Append(block)
		last = st
	}
	require.Positive(t, last.PruneDecision)

	rebuilt := &Consenter{Logger: logger}
	rebuildBatchPruningTracker(rebuilt, l, last)

	require.Positive(t, rebuilt.BatchPruning.Size())
	require.Equal(t, live.BatchPruning.Size(), rebuilt.BatchPruning.Size())
	for durable := last.PruneDecision; durable < decisions; durable++ {
		liveDecision, livePoints := live.BatchPruning.Advance(last.PruneDecision, durable, last.PrunePoint, nil)
		rebuiltDecision, rebuiltPoints := rebuilt.BatchPruning.Advance(last.PruneDecision, durable, last.PrunePoint, nil)
		require.Equal(t, liveDecision, rebuiltDecision, "durable %d", durable)
		require.ElementsMatch(t, livePoints, rebuiltPoints, "durable %d", durable)
	}
}

// TestRebuildBatchPruningTrackerPanicsOnMismatchedDecision verifies that the rebuild fails when a ledger block does
// not hold the decision of its number, instead of tracking it under the wrong decision.
func TestRebuildBatchPruningTrackerPanicsOnMismatchedDecision(t *testing.T) {
	logger := testutil.CreateLogger(t, 0)
	l, err := ledger.NewConsensusLedger(t.TempDir())
	require.NoError(t, err)
	defer l.Close()

	var prevHash []byte
	for n, num := range []arma_types.DecisionNum{1, 2, 3} { // every block holds the decision after its number
		hdr := &state.Header{Num: num, State: &state.State{}}
		md, err := proto.Marshal(&smartbftprotos.ViewMetadata{LatestSequence: uint64(num)})
		require.NoError(t, err)
		proposal := smartbft_types.Proposal{Header: hdr.Serialize(), Payload: []byte{1}, Metadata: md}
		block := state.CreateBlockToAppendFromDecision(uint64(n), proposal, nil, prevHash, 0)
		prevHash = protoutil.BlockHeaderHash(block.Header)
		l.Append(block)
	}

	require.Panics(t, func() { rebuildBatchPruningTracker(&Consenter{Logger: logger}, l, &state.State{}) })
}
