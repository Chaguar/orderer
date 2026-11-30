/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/Chaguar/common/protoutil"
	policyMocks "github.com/Chaguar/orderer/common/policy/mocks"
	arma_types "github.com/Chaguar/orderer/common/types"
	nodeconfig "github.com/Chaguar/orderer/node/config"
	node_consensus "github.com/Chaguar/orderer/node/consensus"
	"github.com/Chaguar/orderer/node/consensus/mocks"
	"github.com/Chaguar/orderer/node/consensus/state"
	configMocks "github.com/Chaguar/orderer/test/mocks"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/ecdsautil"
	"github.com/hyperledger/SmartBFT/smartbftprotos"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// TestAssembleProposalAndVerifyPrunePoints verifies that a leader and a validator that tracked the same
// committed batches compute the same prune decision and prune points, so the validator accepts the leader's
// proposal, while a validator whose tracker lacks a decision computes another state and rejects it.
func TestAssembleProposalAndVerifyPrunePoints(t *testing.T) {
	logger := testutil.CreateLogger(t, 0)

	bundle := &configMocks.FakeConfigResources{}
	configtxValidator := &policyMocks.FakeConfigtxValidator{}
	configtxValidator.ChannelIDReturns("arma")
	bundle.ConfigtxValidatorReturns(configtxValidator)
	config := &nodeconfig.ConsenterNodeConfig{Bundle: bundle, RequestMaxBytes: 1000}
	for _, party := range testutil.PartyIDs(4) {
		config.Consenters = append(config.Consenters, nodeconfig.ConsenterInfo{PartyID: party})
	}

	// SmartBFT proposes only when it has requests, so the proposal carries one signed complaint.
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := ecdsautil.ECDSASigner(*sk)
	batcher := arma_types.NodeIdentity{Role: arma_types.RoleBatcher, PartyID: 1, ShardID: 1}
	verifier := ecdsautil.ECDSAVerifier{batcher: signer.PublicKey}
	complaint := &state.Complaint{ShardTerm: state.ShardTerm{Shard: 1, Term: 1}, Signer: 1}
	complaint.Signature, err = signer.Sign(complaint.ToBeSigned())
	require.NoError(t, err)
	requests := [][]byte{(&state.ControlEvent{Complaint: complaint}).Bytes()}

	newNode := func(decisions []arma_types.DecisionNum) *node_consensus.Consensus {
		consenter := &node_consensus.Consenter{DB: &mocks.FakeBatchAttestationDB{}, Logger: logger}
		commitSeqs(t, consenter, []arma_types.BatchSequence{0, 1, 2}[:len(decisions)], decisions)
		initialState := pruneState(3, 0)
		initialState.AppContext = protoutil.MarshalOrPanic(&common.BlockHeader{Number: 3})
		return &node_consensus.Consensus{
			Arma:            consenter,
			State:           initialState,
			Logger:          logger,
			Config:          config,
			SigVerifier:     verifier,
			RequestVerifier: node_consensus.CreateConsensusRulesVerifier(config),
		}
	}

	leader := newNode([]arma_types.DecisionNum{1, 2, 3})
	md, err := proto.Marshal(&smartbftprotos.ViewMetadata{LatestSequence: 4})
	require.NoError(t, err)
	proposal := leader.AssembleProposal(md, requests)

	hdr := &state.Header{}
	require.NoError(t, hdr.Deserialize(proposal.Header))
	require.Equal(t, arma_types.BatchSequence(3), hdr.State.PrunePoint(1, 1))
	require.Equal(t, arma_types.DecisionNum(3), hdr.State.PruneDecision)

	_, err = newNode([]arma_types.DecisionNum{1, 2, 3}).VerifyProposal(proposal)
	require.NoError(t, err)

	_, err = newNode([]arma_types.DecisionNum{1, 2}).VerifyProposal(proposal)
	require.ErrorContains(t, err, "proposed state")
}
