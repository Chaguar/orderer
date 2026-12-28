/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"testing"
	"time"

	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/orderer/common/monitoring"
	"github.com/Chaguar/orderer/common/operations"
	nodeconfig "github.com/Chaguar/orderer/node/config"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/ledger"
	"github.com/Chaguar/orderer/testutil"
	smartbft_types "github.com/hyperledger/SmartBFT/pkg/types"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Scenario:
// 1. create a consensus ledger holding a genesis decision
// 2. deliver one more decision through Deliver
// 3. read back the block the ledger stored for that decision
// 4. check the decisions size counter grew by exactly the size of that block
func TestDeliverCountsDecisionSize(t *testing.T) {
	logger := testutil.CreateLogger(t, 1)

	consensusLedger, err := ledger.NewConsensusLedger(t.TempDir())
	require.NoError(t, err)
	defer consensusLedger.Close()

	genesisProposal := smartbft_types.Proposal{
		Header: (&state.Header{
			AvailableCommonBlocks: []*common.Block{{Header: &common.BlockHeader{Number: 0}}},
			State:                 &state.State{},
			Num:                   0,
		}).Serialize(),
	}
	genesisBlock := state.CreateBlockToAppendFromDecision(0, genesisProposal, nil, nil, 0)
	consensusLedger.Append(genesisBlock)

	consenterNodeConfig := &nodeconfig.ConsenterNodeConfig{
		Metrics: &operations.Metrics{Provider: "prometheus"},
	}
	c := &Consensus{
		Config:   consenterNodeConfig,
		Logger:   logger,
		Storage:  consensusLedger,
		Arma:     &Consenter{Logger: logger},
		PrevHash: protoutil.BlockHeaderHash(genesisBlock.Header),
		Metrics:  NewConsensusMetrics(consenterNodeConfig, consensusLedger.Height(), 0, logger),
	}

	decisionsSize := func() uint64 {
		return uint64(monitoring.GetMetricValue(c.Metrics.decisionsBytes.(prometheus.Metric), logger))
	}
	require.Equal(t, uint64(0), decisionsSize())

	proposal := smartbft_types.Proposal{
		Header: (&state.Header{
			// A decision always has a time, so its state is not empty and survives serialization.
			State:                        &state.State{Timestamp: time.Unix(1, 0)},
			Num:                          1,
			DecisionNumOfLastConfigBlock: 0,
		}).Serialize(),
		Payload: []byte("decision payload"),
	}
	c.Deliver(proposal, nil)

	block, err := consensusLedger.RetrieveBlockByNumber(1)
	require.NoError(t, err)
	require.Equal(t, uint64(proto.Size(block)), decisionsSize())
}
