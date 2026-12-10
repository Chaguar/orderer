/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package fileledger

import (
	"errors"

	"github.com/Chaguar/orderer/common/ledger"
	"github.com/Chaguar/orderer/common/ledger/blkstorage"
	"github.com/Chaguar/orderer/common/ledger/blockledger"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
)

var logger = flogging.MustGetLogger("common.ledger.blockledger.file")

// FileLedger is a struct used to interact with a node's ledger
type FileLedger struct {
	blockStore FileLedgerBlockStore
	signal     chan struct{}
}

// FileLedgerBlockStore defines the interface to interact with deliver when using a
// file ledger
type FileLedgerBlockStore interface {
	AddBlock(block *cb.Block) error
	GetBlockchainInfo() (*cb.BlockchainInfo, error)
	RetrieveBlocks(startBlockNumber uint64) (ledger.ResultsIterator, error)
	Shutdown()
	RetrieveBlockByNumber(blockNum uint64) (*cb.Block, error)
	PruneBefore(blockNum uint64) error
	FirstAvailableBlockNumber() uint64
}

// NewFileLedger creates a new FileLedger for interaction with the ledger
func NewFileLedger(blockStore FileLedgerBlockStore) *FileLedger {
	return &FileLedger{blockStore: blockStore, signal: make(chan struct{})}
}

type fileLedgerIterator struct {
	ledger         *FileLedger
	blockNumber    uint64
	commonIterator ledger.ResultsIterator
}

// Next blocks until there is a new block available, or until Close is called.
// It returns an error if the next block is no longer retrievable.
func (i *fileLedgerIterator) Next() (*cb.Block, cb.Status) {
	result, err := i.commonIterator.Next()
	if err != nil {
		// A prune overtook this iterator, so its next block never arrives: the same answer a seek for that block
		// gets. A client that asked for Oldest can seek Oldest again, and resumes after the pruned blocks.
		if errors.Is(err, blkstorage.ErrPruned) {
			logger.Warnw("Next block was pruned", "error", err)
			return nil, blockledger.StatusGone
		}
		logger.Error(err)
		return nil, cb.Status_SERVICE_UNAVAILABLE
	}
	// Cover the case where another thread calls Close on the iterator.
	if result == nil {
		return nil, cb.Status_SERVICE_UNAVAILABLE
	}
	return result.(*cb.Block), cb.Status_SUCCESS
}

// Close releases resources acquired by the Iterator
func (i *fileLedgerIterator) Close() {
	i.commonIterator.Close()
}

// Iterator returns an Iterator, as specified by an ab.SeekInfo message, and its
// starting block number
func (fl *FileLedger) Iterator(startPosition *ab.SeekPosition) (blockledger.Iterator, uint64) {
	var startingBlockNumber uint64
	switch start := startPosition.Type.(type) {
	case *ab.SeekPosition_Oldest:
		startingBlockNumber = fl.blockStore.FirstAvailableBlockNumber()
	case *ab.SeekPosition_Newest:
		info, err := fl.blockStore.GetBlockchainInfo()
		if err != nil {
			logger.Panic(err)
		}
		newestBlockNumber := info.Height - 1
		startingBlockNumber = newestBlockNumber
	case *ab.SeekPosition_Specified:
		startingBlockNumber = start.Specified.Number
		height := fl.Height()
		if startingBlockNumber > height {
			return &blockledger.NotFoundErrorIterator{}, 0
		}
	case *ab.SeekPosition_NextCommit:
		startingBlockNumber = fl.Height()
	default:
		return &blockledger.NotFoundErrorIterator{}, 0
	}

	iterator, err := fl.blockStore.RetrieveBlocks(startingBlockNumber)
	// Oldest follows a prune that moved the bound after it was read, so that it is not refused. It retries only
	// while the bound moves; a bound that stays put would refuse every retry the same way.
	_, oldest := startPosition.Type.(*ab.SeekPosition_Oldest)
	for oldest && errors.Is(err, blkstorage.ErrPruned) {
		first := fl.blockStore.FirstAvailableBlockNumber()
		if first == startingBlockNumber {
			break
		}
		startingBlockNumber = first
		iterator, err = fl.blockStore.RetrieveBlocks(startingBlockNumber)
	}
	if errors.Is(err, blkstorage.ErrPruned) {
		logger.Warnw("Requested block was pruned", "blockNum", startingBlockNumber, "error", err)
		return &blockledger.GoneErrorIterator{}, 0
	}
	if err != nil {
		logger.Warnw("Failed to initialize block iterator", "blockNum", startingBlockNumber, "error", err)
		return &blockledger.NotFoundErrorIterator{}, 0
	}

	return &fileLedgerIterator{ledger: fl, blockNumber: startingBlockNumber, commonIterator: iterator}, startingBlockNumber
}

// Height returns the number of blocks on the ledger
func (fl *FileLedger) Height() uint64 {
	info, err := fl.blockStore.GetBlockchainInfo()
	if err != nil {
		logger.Panic(err)
	}
	return info.Height
}

// Append a new block to the ledger
func (fl *FileLedger) Append(block *cb.Block) error {
	err := fl.blockStore.AddBlock(block)
	if err == nil {
		close(fl.signal)
		fl.signal = make(chan struct{})
	}
	return err
}

// PruneBefore prunes the blocks below seq, see blockledger.Writer.
func (fl *FileLedger) PruneBefore(seq uint64) error {
	return fl.blockStore.PruneBefore(seq)
}

func (fl *FileLedger) RetrieveBlockByNumber(blockNumber uint64) (*cb.Block, error) {
	return fl.blockStore.RetrieveBlockByNumber(blockNumber)
}
