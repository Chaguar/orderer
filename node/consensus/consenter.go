/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"time"

	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus/batchpruning"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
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
	// HoleAge is how long a hole stops the prune decision. A hole is a missing seq of a primary, below a seq of
	// the same primary that committed. Once the decision that committed past the hole is HoleAge old, the prune
	// decision can pass the hole.
	HoleAge time.Duration
}

func (c *Consenter) SimulateStateTransition(
	prevState *state.State, configSeq types.ConfigSequence, ts time.Time, parties []types.PartyID, requests [][]byte,
) (*state.State, [][]types.BatchAttestationFragment, []*state.ConfigRequest) {
	controlEvents, err := requestsToControlEvents(requests)
	if err != nil {
		panic(err)
	}

	filteredControlEvents := make([]state.ControlEvent, 0, len(controlEvents))
	var committedConflicts []types.BatchAttestationFragment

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
			// The check above dropped the BAFs of every committed digest, so a BAF for a seq the tracker holds as
			// committed attests another digest for it: the primary equivocated. The BAF is kept, as it may still
			// commit.
			if ce.BAF.ConfigSequence() == configSeq && c.BatchPruning.Holds(batchKeyOf(ce.BAF)) {
				committedConflicts = append(committedConflicts, ce.BAF)
			}
		}
		filteredControlEvents = append(filteredControlEvents, ce)
	}

	newState, fragments, configRequests := prevState.Process(
		c.Logger, configSeq, ts, parties, committedConflicts, filteredControlEvents...,
	)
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

	deciding := make([]batchpruning.BatchKey, len(attestations))
	for i, ba := range attestations {
		deciding[i] = batchKeyOf(ba[0])
	}
	decision, points := c.BatchPruning.NextPrune(next, deciding, c.HoleAge)
	next.RaisePruneDecision(decision)
	next.RaisePrunePoints(c.Logger, points)
}

// batchKeyOf returns the key of the batch that baf attests.
func batchKeyOf(baf types.BatchAttestationFragment) batchpruning.BatchKey {
	return batchpruning.BatchKey{Shard: baf.Shard(), Primary: baf.Primary(), Seq: baf.Seq()}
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
// key cannot be read, or if the decision is not the one after the last decision tracked.
func (c *Consenter) TrackBatches(hdr *state.Header) {
	if err := c.BatchPruning.AddDecision(hdr); err != nil {
		c.Logger.Panicf("Failed tracking the batches of decision %d: %v", hdr.Num, err)
	}
	c.BatchPruning.DropThrough(hdr.State.PruneDecision)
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
