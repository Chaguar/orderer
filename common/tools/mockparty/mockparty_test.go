/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mockparty

import (
	"context"
	"testing"
	"time"

	"github.com/hyperledger/fabric-x-orderer/common/types"
	node_config "github.com/hyperledger/fabric-x-orderer/node/config"
	"github.com/stretchr/testify/require"
)

func TestParseRoles(t *testing.T) {
	roles, err := ParseRoles("1:primary, 2:secondary")
	require.NoError(t, err)
	require.Equal(t, map[types.ShardID]bool{1: true, 2: false}, roles)

	roles, err = ParseRoles("")
	require.NoError(t, err)
	require.Empty(t, roles)

	for _, bad := range []string{"1", "x:primary", "1:leader", "70000:primary"} {
		_, err = ParseRoles(bad)
		require.Error(t, err, bad)
	}
}

func TestPrimaryOf(t *testing.T) {
	s := &shard{id: 2, n: 4, batchers: []node_config.BatcherInfo{{PartyID: 1}, {PartyID: 2}, {PartyID: 3}, {PartyID: 4}}}
	// Same rule as the batcher: (shard + term) % N.
	require.Equal(t, types.PartyID(3), s.primaryOf(0).PartyID)
	require.Equal(t, types.PartyID(4), s.primaryOf(1).PartyID)
	require.Equal(t, types.PartyID(1), s.primaryOf(2).PartyID)
}

func TestNextBatch(t *testing.T) {
	s := &shard{batchMaxCount: 3, batchMaxBytes: 10, batchTimeout: 50 * time.Millisecond, queue: make(chan []byte, 10)}
	ctx := context.Background()

	// Cut by count.
	for range 4 {
		s.queue <- []byte("a")
	}
	require.Len(t, s.nextBatch(ctx), 3)

	// Cut by bytes: the request that does not fit is carried to the next batch.
	s.queue <- []byte("12345678")
	s.queue <- []byte("12345")
	b := s.nextBatch(ctx)
	require.Equal(t, types.BatchedRequests{[]byte("a"), []byte("12345678")}, b)
	require.Equal(t, []byte("12345"), s.carry)
	b = s.nextBatch(ctx)
	require.Equal(t, types.BatchedRequests{[]byte("12345")}, b)
	require.Nil(t, s.carry)

	// Cut by timeout, and an empty batch when nothing arrives.
	require.Empty(t, s.nextBatch(ctx))
}
