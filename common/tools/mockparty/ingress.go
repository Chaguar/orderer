/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mockparty

import (
	"io"
	"sort"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric-x-orderer/common/types"
	"github.com/hyperledger/fabric-x-orderer/node/comm"
	node_config "github.com/hyperledger/fabric-x-orderer/node/config"
	"github.com/hyperledger/fabric-x-orderer/node/router"
	node_utils "github.com/hyperledger/fabric-x-orderer/node/utils"
	"github.com/pkg/errors"
	"google.golang.org/protobuf/proto"
)

// ingress is a mocked router. Clients send every transaction to all routers, so it sees the same
// transactions as the real router. It hands them to the shard when its own party is that shard's primary,
// and drops them otherwise (a mocked secondary keeps no request pool).
type ingress struct {
	conf     *node_config.RouterNodeConfig
	shards   map[types.ShardID]*shard
	shardIDs []types.ShardID // sorted, as the router maps requests by index
	toShard  func([]byte) ([]byte, uint16)
	server   *comm.GRPCServer
	logger   *flogging.FabricLogger
}

func newIngress(conf *node_config.RouterNodeConfig, shards map[types.ShardID]*shard) *ingress {
	ids := make([]types.ShardID, 0, len(conf.Shards))
	for _, sh := range conf.Shards {
		ids = append(ids, sh.ShardId)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return &ingress{
		conf:     conf,
		shards:   shards,
		shardIDs: ids,
		toShard:  router.CRC64RequestToShard(uint16(len(ids))),
		logger:   flogging.MustGetLogger("MockRouter").With("party", conf.PartyID),
	}
}

func (in *ingress) start() {
	in.server = node_utils.CreateGRPCRouter(in.conf)
	orderer.RegisterAtomicBroadcastServer(in.server.Server(), in)
	go func() {
		if err := in.server.Start(); err != nil {
			in.logger.Errorf("mock router server stopped: %v", err)
		}
	}()
	in.logger.Infof("Mock router listening on %s", in.server.Address())
}

func (in *ingress) stop() {
	if in.server != nil {
		in.server.Stop()
	}
}

func (in *ingress) Broadcast(stream orderer.AtomicBroadcast_BroadcastServer) error {
	for {
		env, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		_, idx := in.toShard(env.Payload)
		s := in.shards[in.shardIDs[idx]]
		if s.currentPrimary() == in.conf.PartyID {
			// The batcher stores exactly these bytes, so the real secondary sees identical requests.
			raw, err := proto.Marshal(&common.Envelope{Payload: env.Payload, Signature: env.Signature})
			if err != nil {
				return err
			}
			s.enqueue(stream.Context(), raw)
		}
		if err := stream.Send(&orderer.BroadcastResponse{Status: common.Status_SUCCESS}); err != nil {
			return err
		}
	}
}

func (in *ingress) Deliver(orderer.AtomicBroadcast_DeliverServer) error {
	return errors.New("not implemented")
}
