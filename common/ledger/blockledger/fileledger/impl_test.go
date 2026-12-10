/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package fileledger

import (
	"errors"
	"fmt"
	"testing"

	cl "github.com/Chaguar/orderer/common/ledger"
	"github.com/Chaguar/orderer/common/ledger/blkstorage"
	"github.com/Chaguar/orderer/common/ledger/blockledger"

	"github.com/Chaguar/common/protoutil"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var genesisBlock = protoutil.NewBlock(0, nil)

func init() {
	flogging.ActivateSpec("common.ledger.blockledger.file=DEBUG")
}

type testEnv struct {
	t        *testing.T
	location string
	flf      blockledger.Factory
}

func initialize(t *testing.T) (*testEnv, *FileLedger) {
	name := t.TempDir()

	p, err := New(name, &disabled.Provider{})
	require.NoError(t, err)
	flf := p.(*fileLedgerFactory)
	fl, err := flf.GetOrCreate("testchannelid")
	require.NoError(t, err, "Error GetOrCreate channel")
	fl.Append(genesisBlock)
	return &testEnv{location: name, t: t, flf: flf}, fl.(*FileLedger)
}

func (tev *testEnv) tearDown() {
	tev.shutDown()
}

func (tev *testEnv) shutDown() {
	tev.flf.Close()
}

type mockBlockStore struct {
	blockchainInfo             *cb.BlockchainInfo
	resultsIterator            cl.ResultsIterator
	block                      *cb.Block
	defaultError               error
	getBlockchainInfoError     error
	retrieveBlockByNumberError error
	prunedBefore               uint64
	firstAvailableBlockNumber  uint64
	retrieveBlocksStub         func(startNum uint64) (cl.ResultsIterator, error)
}

func (mbs *mockBlockStore) AddBlock(block *cb.Block) error {
	return mbs.defaultError
}

func (mbs *mockBlockStore) GetBlockchainInfo() (*cb.BlockchainInfo, error) {
	return mbs.blockchainInfo, mbs.getBlockchainInfoError
}

func (mbs *mockBlockStore) RetrieveBlocks(startNum uint64) (cl.ResultsIterator, error) {
	if mbs.retrieveBlocksStub != nil {
		return mbs.retrieveBlocksStub(startNum)
	}
	return mbs.resultsIterator, mbs.defaultError
}

func (mbs *mockBlockStore) FirstAvailableBlockNumber() uint64 {
	return mbs.firstAvailableBlockNumber
}

func (mbs *mockBlockStore) RetrieveBlockByNumber(blockNum uint64) (*cb.Block, error) {
	return mbs.block, mbs.retrieveBlockByNumberError
}

func (*mockBlockStore) Shutdown() {
}

func (mbs *mockBlockStore) PruneBefore(blockNum uint64) error {
	mbs.prunedBefore = blockNum
	return mbs.defaultError
}

type mockBlockStoreIterator struct {
	mock.Mock
}

func (m *mockBlockStoreIterator) Next() (cl.QueryResult, error) {
	args := m.Called()
	return args.Get(0), args.Error(1)
}

func (m *mockBlockStoreIterator) Close() {
	m.Called()
}

func TestInitialization(t *testing.T) {
	tev, fl := initialize(t)
	defer tev.tearDown()

	require.Equal(t, uint64(1), fl.Height(), "Block height should be 1")

	block := blockledger.GetBlock(fl, 0)
	require.NotNil(t, block, "Error retrieving genesis block")
	require.Equal(t, protoutil.BlockHeaderHash(genesisBlock.Header), protoutil.BlockHeaderHash(block.Header), "Block hashes did no match")
}

func TestReinitialization(t *testing.T) {
	tev, ledger1 := initialize(t)
	defer tev.tearDown()

	// create a block to add to the ledger
	envelope := getSampleEnvelopeWithSignatureHeader()
	b1 := blockledger.CreateNextBlock(ledger1, []*cb.Envelope{envelope})

	// add the block to the ledger
	ledger1.Append(b1)

	fl, err := tev.flf.GetOrCreate("testchannelid")
	ledger1, ok := fl.(*FileLedger)
	require.NoError(t, err, "Expected to successfully get test channel")
	require.Equal(t, 1, len(tev.flf.ChannelIDs()), "Exptected not new channel to be created")
	require.True(t, ok, "Exptected type assertion to succeed")
	require.Equal(t, uint64(2), ledger1.Height(), "Block height should be 2. Got %v", ledger1.Height())

	// shut down the ledger provider
	tev.shutDown()

	// re-initialize the ledger provider (not the test ledger itself!)
	provider2, err := New(tev.location, &disabled.Provider{})
	require.NoError(t, err)

	// assert expected ledgers exist
	channels := provider2.ChannelIDs()
	require.Equal(t, 1, len(channels), "Should have recovered the channel")

	// get the existing test channel ledger
	ledger2, err := provider2.GetOrCreate(channels[0])
	require.NoError(t, err, "Unexpected error: %s", err)

	fl = ledger2.(*FileLedger)
	require.Equal(t, uint64(2), fl.Height(), "Block height should be 2. Got %v", fl.Height())

	block := blockledger.GetBlock(fl, 1)
	require.NotNil(t, block, "Error retrieving block 1")
	require.Equal(t, protoutil.BlockHeaderHash(b1.Header), protoutil.BlockHeaderHash(block.Header), "Block hashes did no match")
}

func TestAddition(t *testing.T) {
	tev, fl := initialize(t)
	defer tev.tearDown()
	info, _ := fl.blockStore.GetBlockchainInfo()
	prevHash := info.CurrentBlockHash
	envelope := getSampleEnvelopeWithSignatureHeader()
	b1 := blockledger.CreateNextBlock(fl, []*cb.Envelope{envelope})
	fl.Append(b1)
	require.Equal(t, uint64(2), fl.Height(), "Block height should be 2")

	block := blockledger.GetBlock(fl, 1)
	require.NotNil(t, block, "Error retrieving genesis block")
	require.Equal(t, prevHash, block.Header.PreviousHash, "Block hashes did no match")
}

func TestRetrieval(t *testing.T) {
	tev, fl := initialize(t)
	defer tev.tearDown()
	envelope := getSampleEnvelopeWithSignatureHeader()
	b1 := blockledger.CreateNextBlock(fl, []*cb.Envelope{envelope})
	fl.Append(b1)
	it, num := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Oldest{}})
	defer it.Close()
	require.Zero(t, num, "Expected genesis block iterator, but got %d", num)

	block, status := it.Next()
	require.Equal(t, cb.Status_SUCCESS, status, "Expected to successfully read the genesis block")
	require.Zero(t, block.Header.Number, "Expected to successfully retrieve the genesis block")

	block, status = it.Next()
	require.Equal(t, cb.Status_SUCCESS, status, "Expected to successfully read the second block")
	require.Equal(
		t,
		uint64(1),
		block.Header.Number,
		"Expected to successfully retrieve the second block but got block number %d", block.Header.Number,
	)
}

func TestBlockedRetrieval(t *testing.T) {
	tev, fl := initialize(t)
	defer tev.tearDown()
	it, num := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: 1}}})
	defer it.Close()
	if num != 1 {
		t.Fatalf("Expected block iterator at 1, but got %d", num)
	}
	require.Equal(t, uint64(1), num, "Expected block iterator at 1, but got %d", num)

	envelope := getSampleEnvelopeWithSignatureHeader()
	b1 := blockledger.CreateNextBlock(fl, []*cb.Envelope{envelope})
	fl.Append(b1)

	block, status := it.Next()
	require.Equal(t, cb.Status_SUCCESS, status, "Expected to successfully read the second block")
	require.Equal(
		t,
		uint64(1),
		block.Header.Number,
		"Expected to successfully retrieve the second block but got block number %d", block.Header.Number,
	)

	b2 := blockledger.CreateNextBlock(fl, []*cb.Envelope{envelope})
	fl.Append(b2)

	block, status = it.Next()
	require.Equal(t, cb.Status_SUCCESS, status, "Expected to successfully read the third block")
	require.Equal(t, uint64(2), block.Header.Number, "Expected to successfully retrieve the third block")

	// verify NextCommit seek position
	it2, num2 := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_NextCommit{NextCommit: &ab.SeekNextCommit{}}})
	require.Equal(t, uint64(3), num2)
	defer it2.Close()

	b3 := blockledger.CreateNextBlock(fl, []*cb.Envelope{envelope})
	fl.Append(b3)

	block, status = it.Next()
	require.Equal(t, cb.Status_SUCCESS, status)
	require.Equal(t, uint64(3), block.Header.Number)
}

func TestBlockstoreError(t *testing.T) {
	// Since this test only ensures failed GetBlockchainInfo
	// is properly handled. We don't bother creating fully
	// legit ledgers here (without genesis block).
	{
		fl := &FileLedger{
			blockStore: &mockBlockStore{
				blockchainInfo:         nil,
				getBlockchainInfoError: fmt.Errorf("Error getting blockchain info"),
			},
			signal: make(chan struct{}),
		}
		require.Panics(
			t,
			func() {
				fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Newest{}})
			},
			"Expected Iterator() to panic if blockstore operation fails",
		)

		require.Panics(
			t,
			func() { fl.Height() },
			"Expected Height() to panic if blockstore operation fails ",
		)
	}

	{
		fl := &FileLedger{
			blockStore: &mockBlockStore{
				blockchainInfo:             &cb.BlockchainInfo{Height: uint64(1)},
				getBlockchainInfoError:     nil,
				retrieveBlockByNumberError: fmt.Errorf("Error retrieving block by number"),
			},
			signal: make(chan struct{}),
		}
		it, _ := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: 42}}})
		defer it.Close()
		require.IsType(
			t,
			&blockledger.NotFoundErrorIterator{},
			it,
			"Expected Not Found Error if seek number is greater than ledger height",
		)
	}

	{
		resultsIterator := &mockBlockStoreIterator{}
		resultsIterator.On("Next").Return(nil, errors.New("a mocked error"))
		resultsIterator.On("Close").Return()
		fl := &FileLedger{
			blockStore: &mockBlockStore{
				blockchainInfo:             &cb.BlockchainInfo{Height: uint64(1)},
				getBlockchainInfoError:     nil,
				retrieveBlockByNumberError: fmt.Errorf("Error retrieving block by number"),
				resultsIterator:            resultsIterator,
			},
			signal: make(chan struct{}),
		}
		it, _ := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Oldest{}})
		defer it.Close()
		_, status := it.Next()
		require.Equal(t, cb.Status_SERVICE_UNAVAILABLE, status, "Expected service unavailable error")
	}
}

func getSampleEnvelopeWithSignatureHeader() *cb.Envelope {
	nonce := protoutil.CreateNonceOrPanic()
	sighdr := &cb.SignatureHeader{Nonce: nonce}
	sighdrBytes := protoutil.MarshalOrPanic(sighdr)

	header := &cb.Header{SignatureHeader: sighdrBytes}
	payload := &cb.Payload{Header: header}
	payloadBytes := protoutil.MarshalOrPanic(payload)
	return &cb.Envelope{Payload: payloadBytes}
}

// Scenario:
//  1. Append a block to a ledger holding a genesis block, so it holds two.
//  2. Call PruneBefore(1).
//  3. Expect block 0 to be refused with ErrPruned and block 1 to be returned.
//  4. Expect Height to stay 2.
func TestPruneBefore(t *testing.T) {
	tev, fl := initialize(t)
	defer tev.tearDown()

	envs := []*cb.Envelope{getSampleEnvelopeWithSignatureHeader()}
	require.NoError(t, fl.Append(blockledger.CreateNextBlock(fl, envs)))
	require.Equal(t, uint64(2), fl.Height())

	require.NoError(t, fl.PruneBefore(1))

	_, err := fl.RetrieveBlockByNumber(0)
	require.ErrorIs(t, err, blkstorage.ErrPruned)

	block, err := fl.RetrieveBlockByNumber(1)
	require.NoError(t, err)
	require.Equal(t, uint64(1), block.Header.Number)

	require.Equal(t, uint64(2), fl.Height())
}

// Scenario:
//  1. Call PruneBefore on a ledger whose block store returns an error.
//  2. Expect the error to be returned rather than swallowed, and the requested block number to have reached
//     the store.
func TestPruneBeforeError(t *testing.T) {
	store := &mockBlockStore{defaultError: errors.New("no pruning today")}
	fl := &FileLedger{blockStore: store, signal: make(chan struct{})}

	require.ErrorContains(t, fl.PruneBefore(7), "no pruning today")
	require.Equal(t, uint64(7), store.prunedBefore)
}

// Scenario:
//  1. Append a block to a ledger holding a genesis block, and prune below block 1.
//  2. Expect an Oldest iterator to start at block 1 and return it.
//  3. Expect a Specified iterator for block 0 to report StatusGone.
//  4. Expect a Specified iterator for block 1 to return it.
func TestIteratorOnAPrunedLedger(t *testing.T) {
	tev, fl := initialize(t)
	defer tev.tearDown()

	require.NoError(t, fl.Append(blockledger.CreateNextBlock(fl, []*cb.Envelope{getSampleEnvelopeWithSignatureHeader()})))
	require.NoError(t, fl.PruneBefore(1))

	oldest, num := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Oldest{}})
	defer oldest.Close()
	require.Equal(t, uint64(1), num)
	block, status := oldest.Next()
	require.Equal(t, cb.Status_SUCCESS, status)
	require.Equal(t, uint64(1), block.Header.Number)

	pruned, num := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: 0}}})
	defer pruned.Close()
	require.Zero(t, num)
	_, status = pruned.Next()
	require.Equal(t, blockledger.StatusGone, status)

	available, num := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: 1}}})
	defer available.Close()
	require.Equal(t, uint64(1), num)
	block, status = available.Next()
	require.Equal(t, cb.Status_SUCCESS, status)
	require.Equal(t, uint64(1), block.Header.Number)
}

// Scenario:
//  1. Build a ledger whose first available block is 0, and whose store moves it to 5 when asked for block 0,
//     as a prune that lands between the two calls does.
//  2. Ask for an Oldest iterator.
//  3. Expect it to start at block 5 instead of being refused.
func TestIteratorOldestFollowsAPruneThatMovesTheBound(t *testing.T) {
	resultsIterator := &mockBlockStoreIterator{}
	resultsIterator.On("Close").Return()
	store := &mockBlockStore{blockchainInfo: &cb.BlockchainInfo{Height: 10}}
	store.retrieveBlocksStub = func(startNum uint64) (cl.ResultsIterator, error) {
		if startNum < 5 {
			store.firstAvailableBlockNumber = 5
			return nil, fmt.Errorf("cannot serve block [%d]: %w", startNum, blkstorage.ErrPruned)
		}
		return resultsIterator, nil
	}
	fl := &FileLedger{blockStore: store, signal: make(chan struct{})}

	it, num := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Oldest{}})
	defer it.Close()

	require.Equal(t, uint64(5), num)
	require.IsType(t, &fileLedgerIterator{}, it)
}

// Scenario:
//  1. Build a ledger whose store refuses every start with ErrPruned, while its first available block stays 5.
//  2. Ask for an Oldest iterator.
//  3. Expect StatusGone without retrying, since the bound did not move.
func TestIteratorOldestStopsWhenTheBoundDoesNotMove(t *testing.T) {
	var calls int
	store := &mockBlockStore{blockchainInfo: &cb.BlockchainInfo{Height: 10}, firstAvailableBlockNumber: 5}
	store.retrieveBlocksStub = func(startNum uint64) (cl.ResultsIterator, error) {
		calls++
		if calls > 1 {
			t.Fatalf("RetrieveBlocks called %d times; the Oldest retry should have stopped", calls)
		}
		return nil, fmt.Errorf("cannot serve block [%d]: %w", startNum, blkstorage.ErrPruned)
	}
	fl := &FileLedger{blockStore: store, signal: make(chan struct{})}

	it, num := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Oldest{}})
	defer it.Close()

	require.Equal(t, 1, calls)
	require.Zero(t, num)
	require.IsType(t, &blockledger.GoneErrorIterator{}, it)
	_, status := it.Next()
	require.Equal(t, blockledger.StatusGone, status)
}

// Scenario:
//  1. Build a ledger whose iterator fails with ErrPruned, as it does when a prune overtakes it.
//  2. Read from that iterator.
//  3. Expect StatusGone, not SERVICE_UNAVAILABLE.
func TestIteratorNextOnAPrunedBlockIsTerminal(t *testing.T) {
	resultsIterator := &mockBlockStoreIterator{}
	resultsIterator.On("Next").Return(nil, fmt.Errorf("cannot serve block [7]: %w", blkstorage.ErrPruned))
	resultsIterator.On("Close").Return()
	fl := &FileLedger{
		blockStore: &mockBlockStore{blockchainInfo: &cb.BlockchainInfo{Height: 8}, resultsIterator: resultsIterator},
		signal:     make(chan struct{}),
	}

	it, _ := fl.Iterator(&ab.SeekPosition{Type: &ab.SeekPosition_Oldest{}})
	defer it.Close()

	block, status := it.Next()
	require.Nil(t, block)
	require.Equal(t, blockledger.StatusGone, status)
}
