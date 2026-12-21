/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package batchpruning

import (
	"testing"
	"time"

	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/ledger"
	"github.com/Chaguar/orderer/testutil"
	smartbft_types "github.com/hyperledger/SmartBFT/pkg/types"
	"github.com/hyperledger/SmartBFT/smartbftprotos"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// TestRebuild adds decisions to a live tracker while the prune decision advances, as a consenter does at commit,
// writes them to a consenter ledger, and rebuilds a fresh tracker from the last state: the rebuilt tracker must
// hold the same batches and times, and advance the same as the live one, also past a hole as it ages.
func TestRebuild(t *testing.T) {
	logger := testutil.CreateLogger(t, 0)
	l, err := ledger.NewConsensusLedger(t.TempDir())
	require.NoError(t, err)
	defer l.Close()

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	live := &Tracker{}
	var prevHash []byte
	var last *state.State
	const decisions = 50
	for n := types.DecisionNum(0); n < decisions; n++ {
		st := &state.State{Timestamp: base.Add(time.Duration(n) * time.Second)}
		if n > 10 {
			st.PruneDecision = n - 10
			st.PrunePoints = []state.PrunePoint{
				{Shard: 1, Primary: 1, Seq: types.BatchSequence(n - 10)},
				{Shard: 1, Primary: 2, Seq: types.BatchSequence(n - 10)},
			}
		}
		var batches []types.BatchID
		if n > 0 && n%7 != 0 { // decision 0 and every 7th decision commit no batch
			for _, primary := range []types.PartyID{1, 2} {
				if primary == 2 && n == 45 { // a hole: primary 2 never commits seq 45
					continue
				}
				batches = append(batches, state.NewAvailableBatch(primary, 1, types.BatchSequence(n), []byte{byte(n), byte(primary)}))
			}
		}
		hdr := headerWithBatches(t, n, batches...)
		hdr.State = st
		require.NoError(t, live.AddDecision(hdr))
		live.DropThrough(st.PruneDecision)

		appendDecision(t, l, uint64(n), hdr, &prevHash)
		last = st
	}
	require.Positive(t, last.PruneDecision)

	rebuilt := &Tracker{}
	Rebuild(logger, rebuilt, l, last)

	require.Positive(t, rebuilt.Size())
	require.Equal(t, live.decisions, rebuilt.decisions)
	for durable := last.PruneDecision; durable < decisions; durable++ {
		st := last.Clone()
		st.DurableWatermark = durable
		st.Timestamp = base.Add(decisions * time.Second)
		liveDecision, livePoints := live.NextPrune(st, nil, 5*time.Second)
		rebuiltDecision, rebuiltPoints := rebuilt.NextPrune(st, nil, 5*time.Second)
		require.Equal(t, liveDecision, rebuiltDecision, "durable %d", durable)
		require.ElementsMatch(t, livePoints, rebuiltPoints, "durable %d", durable)
	}
}

// TestRebuildWithNothingToReplay verifies that a rebuild with no decision after the prune decision, as on the
// restart of an idle network, still expects the decision after the last one in the ledger, and that an empty
// ledger expects any decision.
func TestRebuildWithNothingToReplay(t *testing.T) {
	l, err := ledger.NewConsensusLedger(t.TempDir())
	require.NoError(t, err)
	defer l.Close()

	empty := &Tracker{}
	Rebuild(testutil.CreateLogger(t, 0), empty, l, &state.State{})
	require.NoError(t, empty.AddDecision(headerWithBatches(t, 0)))

	var prevHash []byte
	for num := types.DecisionNum(0); num < 3; num++ {
		appendDecision(t, l, uint64(num), &state.Header{Num: num, State: &state.State{PruneDecision: num}}, &prevHash)
	}
	x := &Tracker{}
	Rebuild(testutil.CreateLogger(t, 0), x, l, &state.State{PruneDecision: 2})

	require.ErrorContains(t, x.AddDecision(headerWithBatches(t, 4)), "decision 4 added when decision 3 was expected")
	require.NoError(t, x.AddDecision(headerWithBatches(t, 3)))
}

// appendDecision appends the decision with the given header to l as block number, chained to *prevHash, which it
// then sets to the new block's header hash.
func appendDecision(t *testing.T, l *ledger.ConsensusLedger, number uint64, hdr *state.Header, prevHash *[]byte) {
	md, err := proto.Marshal(&smartbftprotos.ViewMetadata{LatestSequence: uint64(hdr.Num)})
	require.NoError(t, err)
	proposal := smartbft_types.Proposal{Header: hdr.Serialize(), Payload: []byte{1}, Metadata: md}
	block := state.CreateBlockToAppendFromDecision(number, proposal, nil, *prevHash, 0)
	*prevHash = protoutil.BlockHeaderHash(block.Header)
	l.Append(block)
}
