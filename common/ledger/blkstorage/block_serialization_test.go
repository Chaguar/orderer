/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package blkstorage

import (
	"testing"
	"time"

	"github.com/Chaguar/orderer/common/ledger/testutil"

	"github.com/Chaguar/common/protoutil"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
)

func TestBlockSerialization(t *testing.T) {
	block := testutil.ConstructTestBlock(t, 1, 10, 100)

	// malformed Payload
	block.Data.Data[1] = protoutil.MarshalOrPanic(&common.Envelope{
		Signature: []byte{1, 2, 3},
		Payload:   []byte("Malformed Payload"),
	})

	// empty TxID
	block.Data.Data[2] = protoutil.MarshalOrPanic(&common.Envelope{
		Signature: []byte{1, 2, 3},
		Payload: protoutil.MarshalOrPanic(&common.Payload{
			Header: &common.Header{
				ChannelHeader: protoutil.MarshalOrPanic(&common.ChannelHeader{
					TxId: "",
				}),
			},
		}),
	})

	bb := serializeBlock(block)
	deserializedBlock, err := deserializeBlock(bb)
	require.NoError(t, err)
	require.Equal(t, block, deserializedBlock)
}

func Test_SerializeBlockSpeed(t *testing.T) {
	nTXs := 1000
	txSize := 256
	N := int64(100)

	t.Logf("No.-TXs=%d, TX-size=%d; ", nTXs, txSize)

	t.Run("serialize", func(t *testing.T) {
		block := testutil.ConstructTestBlock(t, 0, nTXs, txSize)
		t1 := time.Now()

		for i := int64(0); i < N; i++ {
			block.Header.Number = uint64(i)
			bb := serializeBlock(block)
			require.NotNil(t, bb)
		}
		d := time.Duration(time.Since(t1).Nanoseconds() / N)
		t.Logf("Duration: %s; serializeBlock", d)
	})

	t.Run("deserialize", func(t *testing.T) {
		block := testutil.ConstructTestBlock(t, 0, nTXs, txSize)

		bb := serializeBlock(block)
		t1 := time.Now()

		for i := int64(0); i < N; i++ {
			b1, err := deserializeBlock(bb)
			require.NoError(t, err)
			require.NotNil(t, b1)
		}
		d := time.Duration(time.Since(t1).Nanoseconds() / N)
		t.Logf("Duration: %s; deserializeBlock ", d)
	})

	t.Run("extract header", func(t *testing.T) {
		block := testutil.ConstructTestBlock(t, 0, nTXs, txSize)

		bb := serializeBlock(block)
		t1 := time.Now()

		for i := int64(0); i < N; i++ {
			b1, err := extractSerializedBlockHeader(bb)
			require.NoError(t, err)
			require.NotNil(t, b1)
		}
		d := time.Duration(time.Since(t1).Nanoseconds() / N)
		t.Logf("Duration: %s; extractSerializedBlockHeader ", d)
	})
}

// Scenario:
//  1. Build blocks with no data, with data and metadata, and with nil metadata.
//  2. Serialize each.
//  3. Expect the result to be exactly serializedBlockSize bytes, and to fill the buffer it was given.
func TestSerializedBlockSizeIsExact(t *testing.T) {
	data := make([][]byte, 300)
	for i := range data {
		data[i] = make([]byte, 100+i)
	}
	for name, block := range map[string]*common.Block{
		"empty": {
			Header:   &common.BlockHeader{Number: 1},
			Data:     &common.BlockData{},
			Metadata: &common.BlockMetadata{},
		},
		"full": {
			Header:   &common.BlockHeader{Number: 1 << 40, DataHash: make([]byte, 32), PreviousHash: make([]byte, 32)},
			Data:     &common.BlockData{Data: data},
			Metadata: &common.BlockMetadata{Metadata: [][]byte{{1}, {}, make([]byte, 500)}},
		},
		"no-metadata": {
			Header: &common.BlockHeader{Number: 7},
			Data:   &common.BlockData{Data: data[:3]},
		},
	} {
		buf := serializeBlock(block)
		require.Len(t, buf, serializedBlockSize(block), name)
		require.Equal(t, len(buf), cap(buf), name)
	}
}
