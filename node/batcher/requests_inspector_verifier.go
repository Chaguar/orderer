/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package batcher

import (
	"context"
	"errors"
	"fmt"
	"runtime"

	"github.com/Chaguar/common/common/policies"
	"github.com/Chaguar/orderer/common/requestfilter"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/config"
	"github.com/Chaguar/orderer/node/protos/comm"
	"github.com/Chaguar/orderer/node/router"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
)

//go:generate counterfeiter -o mocks/request_verifier.go . RequestVerifier

// RequestVerifier verifies a single request (format and signatures)
type RequestVerifier interface {
	Verify(req *comm.Request) error
	VerifyStructureAndClassify(request *comm.Request) (common.HeaderType, error)
}

// PooledRequests reports whether a request is currently held in the mem pool.
// A request in the pool was already verified when it entered it, so it need not
// be re-verified when it later arrives inside a pulled batch.
type PooledRequests interface {
	Contains(reqID string) bool
}

type RequestsInspectorVerifier struct {
	requestMaxBytes uint64
	batchMaxBytes   uint32
	batchMaxSize    uint32
	shards          []types.ShardID
	shardID         types.ShardID
	logger          *flogging.FabricLogger
	mapper          router.ShardMapper
	requestVerifier RequestVerifier
	requestIDFunc   func(req []byte) string
	configSeq       uint32
	pool            PooledRequests
}

func NewRequestsInspectorVerifier(logger *flogging.FabricLogger, config *config.BatcherNodeConfig, requestVerifier RequestVerifier, requestIDFunc func(req []byte) string, pool PooledRequests) *RequestsInspectorVerifier {
	riv := &RequestsInspectorVerifier{
		logger:          logger,
		shardID:         config.ShardId,
		shards:          config.GetShardsIDs(),
		batchMaxSize:    config.BatchMaxSize,
		batchMaxBytes:   config.BatchMaxBytes,
		requestMaxBytes: config.RequestMaxBytes,
		requestIDFunc:   requestIDFunc,
		configSeq:       uint32(config.Bundle.ConfigtxValidator().Sequence()),
		pool:            pool,
	}
	if requestVerifier != nil {
		riv.requestVerifier = requestVerifier
	} else {
		riv.requestVerifier = createBatcherRulesVerifier(config)
	}
	riv.mapper = router.MapperCRC64{Logger: riv.logger, ShardCount: uint16(len(riv.shards))}
	return riv
}

func createBatcherRulesVerifier(config *config.BatcherNodeConfig) *requestfilter.RulesVerifier {
	rv := requestfilter.NewRulesVerifier(nil)
	rv.AddRule(requestfilter.PayloadNotEmptyRule{})
	rv.AddRule(requestfilter.NewMaxSizeFilter(config))
	rv.AddStructureRule(requestfilter.NewSigFilter(config, policies.ChannelWriters))
	return rv
}

// VerifyBatchedRequests verifies the batch and returns the ids of its requests, corresponding by index
func (r *RequestsInspectorVerifier) VerifyBatchedRequests(reqs types.BatchedRequests) ([]string, error) {
	if len(reqs) == 0 {
		return nil, errors.New("empty batch")
	}

	if len(reqs) > int(r.batchMaxSize) {
		return nil, fmt.Errorf("batch is too big; has %d requests", len(reqs))
	}

	size := 0
	for _, req := range reqs {
		size += len(req)
	}

	if size > int(r.batchMaxBytes) {
		return nil, fmt.Errorf("batch is too big; size in bytes is %d", size)
	}

	ids := make([]string, len(reqs))

	g, ctx := errgroup.WithContext(context.Background())
	numWorkers := runtime.NumCPU()

	for i := 0; i < numWorkers; i++ {
		workerID := i
		g.Go(func() error {
			for j := 0; j < len(reqs); j++ {
				select {
				case <-ctx.Done():
					return ctx.Err()
				default:
				}
				if workerID != j%numWorkers {
					continue
				}
				reqID := r.RequestID(reqs[j])
				ids[j] = reqID
				// A request already present in the mem pool was verified when it entered
				// the pool (by this party's router, or via VerifyRequest on the batcher
				// forward path) and remains valid under the current config (the pool is
				// pruned and re-verified on reconfiguration). Skip re-verifying it.
				// TODO: maybe add a metric counting skipped verifications to measure the hit rate.
				if r.pool.Contains(reqID) {
					continue
				}
				if err := r.VerifyRequest(reqs[j]); err != nil {
					return fmt.Errorf("failed verifying request in index %d; req ID: %s; err: %w", j, reqID, err)
				}
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, fmt.Errorf("failed verifying batch; err: %w", err)
	}

	return ids, nil
}

func (r *RequestsInspectorVerifier) VerifyRequestShard(req *comm.Request) error {
	if len(r.shards) != 1 {
		shardIndex, _ := r.mapper.Map(req.Payload)
		if r.shardID != r.shards[shardIndex] {
			rawReq, _ := proto.Marshal(req)
			return fmt.Errorf("request maps to shard %d but our shard is %d; request ID %s", r.shards[shardIndex], r.shardID, r.RequestID(rawReq))
		}
	}
	return nil
}

// VerifyRequestFromRouter verifies a request that comes from the router in the batcher's party.
func (r *RequestsInspectorVerifier) VerifyRequestFromRouter(req *comm.Request) error {
	if r.configSeq != req.ConfigSeq {
		// TODO reverify or do reconfig if needed; support dynamic reconfig
		return fmt.Errorf("mismatch config seq: request's config seq is %d while batcher's config seq is %d", req.ConfigSeq, r.configSeq)
	}
	return nil
}

// VerifyRequest verifies a request that did not come from the router in the batcher's party: one in a batch pulled
// from the primary, one forwarded by another batcher, or one re-verified under a new config. Besides its shard,
// signature and structure, the request must be of a type the router sends to batchers; a Byzantine batcher could
// otherwise get, for example, a CONFIG envelope ordered as a data block that looks like a config block.
func (r *RequestsInspectorVerifier) VerifyRequest(req []byte) error {
	var request comm.Request
	if err := proto.Unmarshal(req, &request); err != nil {
		return fmt.Errorf("failed to unmarshal req: %w", err)
	}

	if err := r.VerifyRequestShard(&request); err != nil {
		return fmt.Errorf("failed verifying request with id: %s; err: %w", r.RequestID(req), err)
	}

	if err := r.requestVerifier.Verify(&request); err != nil {
		return fmt.Errorf("failed verifying request with id: %s; err: %w", r.RequestID(req), err)
	}
	reqType, err := r.requestVerifier.VerifyStructureAndClassify(&request)
	if err != nil {
		return fmt.Errorf("failed verifying request's structure with id: %s; err: %w", r.RequestID(req), err)
	}
	if !requestfilter.IsBatchedRequestType(reqType) {
		return fmt.Errorf("request with id: %s has type %s, which the router does not send to batchers",
			r.RequestID(req), reqType)
	}

	return nil
}

func (r *RequestsInspectorVerifier) RequestID(req []byte) string {
	return r.requestIDFunc(req)
}
