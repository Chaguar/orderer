/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"fmt"
	"time"

	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus/batchpruning"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/ledger"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
)

type TotalOrder interface {
	SubmitRequest(req []byte) error
}

//go:generate counterfeiter -o mocks/batch_attestation_db.go . BatchAttestationDB
type BatchAttestationDB interface {
	Exists(digest []byte) bool
	Put(digest [][]byte, epoch []uint64) // TODO remove epochs from BADB
	Clean(epoch uint64)                  // TODO remove clean by epoch
}

type Consenter struct {
	Logger *flogging.FabricLogger
	DB     BatchAttestationDB
	// BatchPruning records the batches committed by the decisions after the prune decision, from which the
	// prune decision and the prune points are advanced. It is fed at commit, by TrackBatches, and only
	// read while simulating a decision.
	BatchPruning batchpruning.Tracker
}

func (c *Consenter) SimulateStateTransition(
	prevState *state.State, configSeq types.ConfigSequence, ts time.Time, parties []types.PartyID, requests [][]byte,
) (*state.State, [][]types.BatchAttestationFragment, []*state.ConfigRequest) {
	controlEvents, err := requestsToControlEvents(requests)
	if err != nil {
		panic(err)
	}

	filteredControlEvents := make([]state.ControlEvent, 0, len(controlEvents))

	// Iterate over all control events and prune those that already exist in our DB, or that attest a
	// batch below the prune point, which batchers may already have dropped.
	for _, ce := range controlEvents {
		if ce.BAF != nil {
			if prunePoint := prevState.PrunePoint(ce.BAF.Shard(), ce.BAF.Primary()); ce.BAF.Seq() < prunePoint {
				c.Logger.Debugf("Batch attestation fragment below the prune point %d; %s", prunePoint, ce.BAF.String())
				continue
			}
			if c.DB.Exists(ce.BAF.Digest()) {
				c.Logger.Debugf("Batch attestation for digest %x already exists", ce.BAF.Digest())
				continue
			}
		}
		filteredControlEvents = append(filteredControlEvents, ce)
	}

	newState, fragments, configRequests := prevState.Process(c.Logger, configSeq, ts, parties, filteredControlEvents...)
	batchAttestations := aggregateFragments(fragments)
	c.updatePrunePoints(prevState, newState, batchAttestations)

	return newState, batchAttestations, configRequests
}

// updatePrunePoints advances the prune decision of next, and with it the prune points, when the durable
// watermark advanced, over the batches the tracker holds as committed in the decisions after the prune
// decision. The batches this decision commits keep a seq they commit again from being pruned: the tracker holds
// only committed decisions, so it does not see them. It reads the tracker and never changes it, so every node
// computes the same next state.
func (c *Consenter) updatePrunePoints(prev, next *state.State, attestations [][]types.BatchAttestationFragment) {
	if next.DurableWatermark <= prev.DurableWatermark {
		return
	}

	committing := make([]batchpruning.BatchKey, len(attestations))
	for i, ba := range attestations {
		committing[i] = batchpruning.BatchKey{Shard: ba[0].Shard(), Primary: ba[0].Primary(), Seq: ba[0].Seq()}
	}
	decision, points := c.BatchPruning.Advance(next.PruneDecision, next.DurableWatermark, next.PrunePoint, committing)
	next.RaisePruneDecision(decision)
	next.RaisePrunePoints(c.Logger, points)
}

// Index indexes BAs (digests).
// Note that this must hold: Index(digests) with the same digests is idempotent.
// TODO revise the recovery from failure or shutdown, specifically the order of Index and Append.
func (c *Consenter) Index(digests [][]byte) {
	if len(digests) > 0 {
		epochs := make([]uint64, len(digests)) // TODO remove
		c.DB.Put(digests, epochs)
	}
}

// TrackBatches records, in the batch pruning tracker, the batches that the decision with the given
// header committed, and drops the decisions at or below the decision's prune decision. It panics if a batch
// key cannot be read, or if the decision is tracked after a skipped one.
func (c *Consenter) TrackBatches(hdr *state.Header) {
	batches, err := committedBatches(hdr)
	if err != nil {
		c.Logger.Panicf("Failed tracking the batches of decision %d: %v", hdr.Num, err)
	}
	if err := c.BatchPruning.Add(hdr.Num, batches); err != nil {
		c.Logger.Panicf("Failed tracking the batches of decision %d: %v", hdr.Num, err)
	}
	if hdr.State != nil {
		c.BatchPruning.DropThrough(hdr.State.PruneDecision)
	}
}

// committedBatches returns the keys of the batches that the decision with the given header committed. It
// reads only what proposal verification fixes: a config decision carries its config block last, after the
// data blocks, and the key of a data block's batch is in its ORDERER metadata.
func committedBatches(hdr *state.Header) ([]batchpruning.BatchKey, error) {
	dataBlocks := hdr.AvailableCommonBlocks
	if hdr.Num == hdr.DecisionNumOfLastConfigBlock && len(dataBlocks) > 0 {
		dataBlocks = dataBlocks[:len(dataBlocks)-1]
	}

	batches := make([]batchpruning.BatchKey, 0, len(dataBlocks))
	for _, block := range dataBlocks {
		metadata := block.GetMetadata().GetMetadata()[common.BlockMetadataIndex_ORDERER]
		primary, shard, seq, _, _, _, _, err := ledger.AssemblerBlockMetadataFromBytes(metadata)
		if err != nil {
			return nil, fmt.Errorf("failed reading the batch of block %d: %w", block.GetHeader().GetNumber(), err)
		}
		batches = append(batches, batchpruning.BatchKey{Shard: shard, Primary: primary, Seq: seq})
	}
	return batches, nil
}

// batchIDKey is the comparable form of types.BatchID (<shard, primary, seq, digest>): the
// tuple that identifies a batch. digest is a string because BatchID.Digest() ([]byte) is not
// map-key-comparable. Fragments are grouped by batch identity so that each block corresponds
// to exactly one batch. In the honest case there is one batch per <seq, shard> (unchanged
// behavior); distinct digests (an equivocating primary) or distinct primaries (e.g. the same
// batch reproduced across a rotation) are different BatchIDs and therefore different blocks.
// This guarantees every group is a single batch, so consumers that read only the first
// fragment (ba[0]) always see a threshold-attested batch rather than a stale/minority digest
// that happened to be first in Pending order.
type batchIDKey struct {
	shard   types.ShardID
	primary types.PartyID
	seq     types.BatchSequence
	digest  string
}

func batchIDKeyOf(baf types.BatchAttestationFragment) batchIDKey {
	return batchIDKey{shard: baf.Shard(), primary: baf.Primary(), seq: baf.Seq(), digest: string(baf.Digest())}
}

// aggregateFragments groups fragments by batch identity (batchIDKey), preserving the order in
// which each group's key first appears. Each returned group holds all fragments of one batch.
func aggregateFragments(batchAttestationFragments []types.BatchAttestationFragment) [][]types.BatchAttestationFragment {
	groups := make(map[batchIDKey][]types.BatchAttestationFragment)
	var order []batchIDKey // keys in first-seen order (map iteration is unordered)

	for _, baf := range batchAttestationFragments {
		key := batchIDKeyOf(baf)
		if _, seen := groups[key]; !seen {
			order = append(order, key)
		}
		groups[key] = append(groups[key], baf)
	}

	attestations := make([][]types.BatchAttestationFragment, 0, len(order))
	for _, key := range order {
		attestations = append(attestations, groups[key])
	}

	return attestations
}

func requestsToControlEvents(requests [][]byte) ([]state.ControlEvent, error) {
	events := make([]state.ControlEvent, 0, len(requests))
	for i := range requests {
		ce := state.ControlEvent{}
		if err := ce.FromBytes(requests[i]); err != nil {
			return nil, err
		}
		events = append(events, ce)
	}

	return events, nil
}
