/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package batcher_test

import (
	"errors"
	"testing"

	policyMocks "github.com/Chaguar/orderer/common/policy/mocks"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/batcher"
	"github.com/Chaguar/orderer/node/batcher/mocks"
	"github.com/Chaguar/orderer/node/config"
	protos "github.com/Chaguar/orderer/node/protos/comm"
	configMocks "github.com/Chaguar/orderer/test/mocks"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRequestsInspectAndVerify(t *testing.T) {
	logger := testutil.CreateLogger(t, 1)

	bundle := &configMocks.FakeConfigResources{}
	configtxValidator := &policyMocks.FakeConfigtxValidator{}
	configtxValidator.ChannelIDReturns("arma")
	configtxValidator.SequenceReturns(0)
	bundle.ConfigtxValidatorReturns(configtxValidator)

	config := &config.BatcherNodeConfig{
		ShardId:         1,
		Shards:          []config.ShardInfo{{ShardId: types.ShardID(1)}, {ShardId: types.ShardID(2)}},
		BatchMaxSize:    3,
		BatchMaxBytes:   400,
		RequestMaxBytes: 130,
		Bundle:          bundle,
	}
	verifier := batcher.NewRequestsInspectorVerifier(logger, config, nil, batcher.DefaultRequestID, &fakeRequestPool{})

	req1, err := proto.Marshal(tx.CreateStructuredRequest([]byte{1})) // should map to shard 1
	require.NoError(t, err)
	req2, err := proto.Marshal(tx.CreateStructuredRequest([]byte{11})) // should map to shard 2
	require.NoError(t, err)
	largeReq, err := proto.Marshal(tx.CreateStructuredRequest(make([]byte, 103))) // large request, mapped to shard 1
	require.NoError(t, err)
	reqWithConfigSeq := tx.CreateStructuredRequest([]byte{1})
	reqWithConfigSeq.ConfigSeq = 1

	t.Run("empty request ID", func(t *testing.T) {
		emptyReq := []byte{}
		require.Equal(t, "", verifier.RequestID(emptyReq))
		require.Equal(t, "", verifier.RequestID(nil))
	})

	t.Run("verify empty request", func(t *testing.T) {
		// non-empty request
		require.NoError(t, verifier.VerifyRequest(req1))

		// request with nil payload
		emptyPayloadReq, err := proto.Marshal(&protos.Request{Payload: nil})
		require.NoError(t, err)
		require.ErrorContains(t, verifier.VerifyRequest(emptyPayloadReq), "empty")

		// request with empty payload
		emptyPayloadReq2, err := proto.Marshal(&protos.Request{Payload: []byte{}})
		require.NoError(t, err)
		require.ErrorContains(t, verifier.VerifyRequest(emptyPayloadReq2), "empty")
	})

	t.Run("verify request max bytes", func(t *testing.T) {
		require.ErrorContains(t, verifier.VerifyRequest(largeReq), "request's size exceeds the maximum size")
	})

	t.Run("verify request config seq", func(t *testing.T) {
		require.ErrorContains(t, verifier.VerifyRequestFromRouter(reqWithConfigSeq), "mismatch config seq")
	})

	t.Run("verify batched requests with max batch bytes", func(t *testing.T) {
		reqs := make([][]byte, 3)
		reqs[0] = largeReq
		reqs[1] = largeReq
		reqs[2] = largeReq
		_, err := verifier.VerifyBatchedRequests(reqs)
		require.ErrorContains(t, err, "too big")
	})

	t.Run("verify request with mapping", func(t *testing.T) {
		// req1 - should be mapped to shard 1
		require.NoError(t, verifier.VerifyRequest(req1))
		// req2 - should be mapped to shard 2
		require.ErrorContains(t, verifier.VerifyRequest(req2), "map")
	})

	t.Run("verify request with unmarshal", func(t *testing.T) {
		require.ErrorContains(t, verifier.VerifyRequest([]byte{1}), "unmarshal")
	})

	t.Run("verify request with sig filter", func(t *testing.T) {
		badReq, err := proto.Marshal(&protos.Request{Payload: []byte("1234")}) // should map to shard 1
		require.NoError(t, err)
		require.ErrorContains(t, verifier.VerifyRequest(badReq), "failed to convert request to signedData")
	})

	t.Run("verify batched requests with empty batch", func(t *testing.T) {
		reqs := make([][]byte, 0)
		_, err := verifier.VerifyBatchedRequests(reqs)
		require.ErrorContains(t, err, "empty batch")
	})

	t.Run("verify batched requests with empty request", func(t *testing.T) {
		rawEmptyReq, err := proto.Marshal(&protos.Request{Payload: nil})
		require.NoError(t, err)

		reqs := make([][]byte, 3)
		reqs[0] = req1
		reqs[1] = req1
		reqs[2] = rawEmptyReq
		_, err = verifier.VerifyBatchedRequests(reqs)
		require.ErrorContains(t, err, "empty")

		reqs[2] = req1
		ids, err := verifier.VerifyBatchedRequests(reqs)
		require.NoError(t, err)
		requireMatchingBatchedIDs(t, verifier, reqs, ids)
	})

	t.Run("verify batched requests with too many requests", func(t *testing.T) {
		reqs := make([][]byte, 3)
		reqs[0] = req1
		reqs[1] = req1
		reqs[2] = req1
		ids, err := verifier.VerifyBatchedRequests(reqs)
		require.NoError(t, err)
		requireMatchingBatchedIDs(t, verifier, reqs, ids)

		reqs = append(reqs, req1)
		_, err = verifier.VerifyBatchedRequests(reqs)
		require.ErrorContains(t, err, "too big")
	})
}

// requireMatchingBatchedIDs asserts that VerifyBatchedRequests returned exactly
// one id per request, and that each id is the RequestID of the request at the
// same index.
func requireMatchingBatchedIDs(t *testing.T, verifier *batcher.RequestsInspectorVerifier, reqs [][]byte, ids []string) {
	t.Helper()
	require.Len(t, ids, len(reqs), "expected one id per request")
	for i, req := range reqs {
		require.Equal(t, verifier.RequestID(req), ids[i], "id at index %d does not match its request", i)
	}
}

// Scenario:
//  1. Build a batcher verifier on channel "arma", with a single shard so that every request maps to it.
//  2. Verify data requests whose channel header names "arma", another channel, or none, singly and in a batch.
//  3. Expect the request of another channel to be rejected, alone or in a batch pulled from the primary.
func TestRequestsInspectorVerifierChecksChannelID(t *testing.T) {
	bundle := &configMocks.FakeConfigResources{}
	configtxValidator := &policyMocks.FakeConfigtxValidator{}
	configtxValidator.ChannelIDReturns("arma")
	bundle.ConfigtxValidatorReturns(configtxValidator)
	config := &config.BatcherNodeConfig{
		ShardId:         1,
		Shards:          []config.ShardInfo{{ShardId: types.ShardID(1)}},
		BatchMaxSize:    10,
		BatchMaxBytes:   1 << 20,
		RequestMaxBytes: 1 << 10,
		Bundle:          bundle,
	}
	verifier := batcher.NewRequestsInspectorVerifier(
		testutil.CreateLogger(t, 1), config, nil, batcher.DefaultRequestID, &fakeRequestPool{})

	marshal := func(channel string) []byte {
		req, err := proto.Marshal(tx.CreateStructuredRequestOfChannel(common.HeaderType_MESSAGE, channel, []byte{1}))
		require.NoError(t, err)
		return req
	}
	ofChannel, noChannel, otherChannel := marshal("arma"), marshal(""), marshal("other")

	require.NoError(t, verifier.VerifyRequest(ofChannel))
	require.NoError(t, verifier.VerifyRequest(noChannel))
	require.ErrorContains(t, verifier.VerifyRequest(otherChannel), "wrong channel id in channel header")

	_, err := verifier.VerifyBatchedRequests(types.BatchedRequests{ofChannel, noChannel})
	require.NoError(t, err)
	_, err = verifier.VerifyBatchedRequests(types.BatchedRequests{ofChannel, otherChannel})
	require.ErrorContains(t, err, "wrong channel id in channel header")
}

// 1. Build a batcher verifier on channel "arma", with a single shard and a writers policy that accepts every signer.
// 2. Verify requests of the types the router sends to batchers, and of every other type, singly and in a batch.
// 3. Expect the first to pass, and every other type to be rejected, alone or in a batch pulled from the primary.
func TestRequestsInspectorVerifierRejectsTypesTheRouterDoesNotSendToBatchers(t *testing.T) {
	policyManager := &policyMocks.FakePolicyManager{}
	policyManager.GetPolicyReturns(&policyMocks.FakePolicyEvaluator{}, true)
	bundle := &configMocks.FakeConfigResources{}
	configtxValidator := &policyMocks.FakeConfigtxValidator{}
	configtxValidator.ChannelIDReturns("arma")
	bundle.ConfigtxValidatorReturns(configtxValidator)
	bundle.PolicyManagerReturns(policyManager)
	config := &config.BatcherNodeConfig{
		ShardId:         1,
		Shards:          []config.ShardInfo{{ShardId: types.ShardID(1)}},
		BatchMaxSize:    10,
		BatchMaxBytes:   1 << 20,
		RequestMaxBytes: 1 << 10,
		Bundle:          bundle,
	}
	verifier := batcher.NewRequestsInspectorVerifier(
		testutil.CreateLogger(t, 1), config, nil, batcher.DefaultRequestID, &fakeRequestPool{},
	)

	marshal := func(reqType common.HeaderType) []byte {
		req, err := proto.Marshal(tx.CreateStructuredRequestOfChannel(reqType, "arma", []byte{1}))
		require.NoError(t, err)
		return req
	}

	accepted := []common.HeaderType{
		common.HeaderType_MESSAGE,
		common.HeaderType_ENDORSER_TRANSACTION,
		common.HeaderType_CHAINCODE_PACKAGE,
	}
	for _, reqType := range accepted {
		require.NoError(t, verifier.VerifyRequest(marshal(reqType)), reqType)
		_, err := verifier.VerifyBatchedRequests(types.BatchedRequests{marshal(common.HeaderType_MESSAGE), marshal(reqType)})
		require.NoError(t, err, reqType)
	}

	rejected := []common.HeaderType{
		common.HeaderType_CONFIG,
		common.HeaderType_CONFIG_UPDATE,
		common.HeaderType_ORDERER_TRANSACTION,
		common.HeaderType_DELIVER_SEEK_INFO,
		common.HeaderType(1000), // not a known type
		common.HeaderType(-1),   // not a known type
	}
	for _, reqType := range rejected {
		require.ErrorContains(t, verifier.VerifyRequest(marshal(reqType)), "the router does not send to batchers", reqType)
		_, err := verifier.VerifyBatchedRequests(types.BatchedRequests{marshal(common.HeaderType_MESSAGE), marshal(reqType)})
		require.ErrorContains(t, err, "the router does not send to batchers", reqType)
	}
}

// fakeRequestPool is a test double for batcher.RequestPool. A request is reported
// as present iff its id was added to present; the zero value is an empty pool.
type fakeRequestPool struct {
	present map[string]bool
}

func (f *fakeRequestPool) Contains(reqID string) bool {
	return f.present[reqID]
}

func TestVerifyBatchedRequestsSkipsPooledRequests(t *testing.T) {
	logger := testutil.CreateLogger(t, 1)

	bundle := &configMocks.FakeConfigResources{}
	configtxValidator := &policyMocks.FakeConfigtxValidator{}
	configtxValidator.ChannelIDReturns("arma")
	configtxValidator.SequenceReturns(0)
	bundle.ConfigtxValidatorReturns(configtxValidator)

	config := &config.BatcherNodeConfig{
		ShardId:         1,
		Shards:          []config.ShardInfo{{ShardId: 1}}, // single shard: skip shard mapping
		BatchMaxSize:    500,
		BatchMaxBytes:   20000,
		RequestMaxBytes: 1000,
		Bundle:          bundle,
	}

	reqs := make([][]byte, 10)
	for i := 0; i < 10; i++ {
		r, err := proto.Marshal(tx.CreateStructuredRequest([]byte{byte(i)}))
		require.NoError(t, err)
		reqs[i] = r
	}

	t.Run("only requests absent from the pool are verified", func(t *testing.T) {
		reqVerifier := &mocks.FakeRequestVerifier{}
		reqVerifier.VerifyReturns(nil)
		reqVerifier.VerifyStructureAndClassifyReturns(0, nil)

		pool := &fakeRequestPool{present: map[string]bool{}}
		for i := 0; i < 10; i += 2 { // even-indexed requests are already in the pool
			pool.present[batcher.DefaultRequestID(reqs[i])] = true
		}
		verifier := batcher.NewRequestsInspectorVerifier(logger, config, reqVerifier, batcher.DefaultRequestID, pool)

		ids, err := verifier.VerifyBatchedRequests(reqs)
		require.NoError(t, err)
		requireMatchingBatchedIDs(t, verifier, reqs, ids)
		require.Equal(t, 5, reqVerifier.VerifyCallCount())
	})

	t.Run("requests already in the pool are not re-verified even if verification would fail", func(t *testing.T) {
		reqVerifier := &mocks.FakeRequestVerifier{}
		reqVerifier.VerifyReturns(errors.New("must not be called for pooled requests"))

		allPooled := &fakeRequestPool{present: map[string]bool{}}
		for _, r := range reqs {
			allPooled.present[batcher.DefaultRequestID(r)] = true
		}
		verifier := batcher.NewRequestsInspectorVerifier(logger, config, reqVerifier, batcher.DefaultRequestID, allPooled)

		ids, err := verifier.VerifyBatchedRequests(reqs)
		require.NoError(t, err)
		requireMatchingBatchedIDs(t, verifier, reqs, ids)
		require.Zero(t, reqVerifier.VerifyCallCount())
	})
}

func TestRequestVerificationStopEarly(t *testing.T) {
	req1, err := proto.Marshal(tx.CreateStructuredRequest([]byte{1})) // should map to shard 1
	require.NoError(t, err)

	logger := testutil.CreateLogger(t, 1)

	bundle := &configMocks.FakeConfigResources{}
	configtxValidator := &policyMocks.FakeConfigtxValidator{}
	configtxValidator.ChannelIDReturns("arma")
	configtxValidator.SequenceReturns(0)
	bundle.ConfigtxValidatorReturns(configtxValidator)

	config := &config.BatcherNodeConfig{
		ShardId:         1,
		Shards:          []config.ShardInfo{{ShardId: 1}, {ShardId: 2}},
		BatchMaxSize:    500,
		BatchMaxBytes:   20000,
		RequestMaxBytes: 1000,
		Bundle:          bundle,
	}
	reqVerifier := &mocks.FakeRequestVerifier{}

	verifier := batcher.NewRequestsInspectorVerifier(logger, config, reqVerifier, batcher.DefaultRequestID, &fakeRequestPool{})

	reqs := make([][]byte, 100)
	for i := 0; i < 100; i++ {
		reqs[i] = req1
	}

	reqVerifier.VerifyReturns(nil)

	ids, err := verifier.VerifyBatchedRequests(reqs)
	require.NoError(t, err)
	requireMatchingBatchedIDs(t, verifier, reqs, ids)

	require.Equal(t, 100, reqVerifier.VerifyCallCount())

	reqVerifier.VerifyReturns(errors.New("error"))

	_, err = verifier.VerifyBatchedRequests(reqs)
	require.Error(t, err)

	require.Less(t, reqVerifier.VerifyCallCount(), 200)
	t.Log(reqVerifier.VerifyCallCount())
}
