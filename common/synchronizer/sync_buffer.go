/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package synchronizer

import (
	"fmt"
	"sync"

	"github.com/hyperledger/fabric-protos-go-apiv2/common"
)

type SyncBuffer struct {
	blockCh  chan *common.Block
	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewSyncBuffer(capacity uint) *SyncBuffer {
	if capacity == 0 {
		capacity = 10
	}
	return &SyncBuffer{
		blockCh: make(chan *common.Block, capacity),
		stopCh:  make(chan struct{}),
	}
}

// HandleBlock gives the block to the next stage of processing after fetching it from a remote orderer.
func (sb *SyncBuffer) HandleBlock(channelID string, block *common.Block) error {
	if block == nil || block.Header == nil {
		return fmt.Errorf("empty block or block header, channel: %s", channelID)
	}

	select {
	case sb.blockCh <- block:
		return nil
	case <-sb.stopCh:
		return fmt.Errorf("SyncBuffer stopping, channel: %s", channelID)
	}
}

// PullBlock returns block seq, skipping lower blocks. It returns nil if the next block is higher than seq, or if the
// buffer is stopped and empty: blocks handed over before Stop are still returned.
func (sb *SyncBuffer) PullBlock(seq uint64) *common.Block {
	for {
		block := sb.next()
		if block == nil || block.Header == nil {
			return nil
		}
		if block.GetHeader().GetNumber() == seq {
			return block
		}
		if block.GetHeader().GetNumber() > seq {
			return nil
		}
	}
}

// next waits for the next buffered block. Once the buffer is stopped, it returns the blocks still buffered, then nil.
func (sb *SyncBuffer) next() *common.Block {
	select {
	case block := <-sb.blockCh:
		return block
	case <-sb.stopCh:
		select {
		case block := <-sb.blockCh:
			return block
		default:
			return nil
		}
	}
}

func (sb *SyncBuffer) Stop() {
	sb.stopOnce.Do(func() {
		close(sb.stopCh)
	})
}
