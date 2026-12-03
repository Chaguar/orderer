/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package synchronizer_test

import (
	"sync"
	"testing"
	"time"

	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/protoutil/identity"
	"github.com/Chaguar/orderer/common/deliverclient/blocksprovider"
	commonsync "github.com/Chaguar/orderer/common/synchronizer"
	commonsyncmocks "github.com/Chaguar/orderer/common/synchronizer/mocks"
	"github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/node/assembler/synchronizer"
	"github.com/Chaguar/orderer/node/assembler/synchronizer/mocks"
	"github.com/Chaguar/orderer/node/comm"
	"github.com/Chaguar/orderer/node/comm/tlsgen"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testChannel      = "arma"
	testTargetHeight = 6 // the genesis block and blocks 1..5
)

// Scenario:
//  1. Start a sync from a ledger holding only the genesis block, to target height 6.
//  2. The deliverer delivers blocks 1 and 2, then calls the max-retry-duration handler.
//  3. If the handler says to stop retrying, the deliverer returns; otherwise it delivers blocks 3, 4 and 5.
//  4. Expect Sync to return no error, with blocks 1..5 written.
func TestAssemblerBFTSynchronizer_KeepsRetryingPastMaxRetryDuration(t *testing.T) {
	s := newSyncFixture(t)
	s.deliver = func(handle blocksprovider.BlockHandler, maxRetryExceeded blocksprovider.MaxRetryDurationExceededHandler, stopped <-chan struct{}) {
		deliverBlocks(t, handle, 1, 2)
		if maxRetryExceeded() {
			return
		}
		deliverBlocks(t, handle, 3, 5)
		<-stopped
	}

	require.NoError(t, s.syncWithin(t, 10*time.Second))
	require.Equal(t, []uint64{1, 2, 3, 4, 5}, s.written())
}

// Scenario:
//  1. Start a sync from a ledger holding only the genesis block, to target height 6.
//  2. The deliverer delivers blocks 1 and 2, then returns.
//  3. Expect Sync to return an error naming the target height, instead of waiting for blocks.
//  4. Expect blocks 1 and 2 written.
func TestAssemblerBFTSynchronizer_DelivererExitEndsSyncShortOfTarget(t *testing.T) {
	s := newSyncFixture(t)
	s.deliver = func(handle blocksprovider.BlockHandler, _ blocksprovider.MaxRetryDurationExceededHandler, _ <-chan struct{}) {
		deliverBlocks(t, handle, 1, 2)
	}

	require.ErrorContains(t, s.syncWithin(t, 10*time.Second), "sync ended at height 3, short of target height 6")
	require.Equal(t, []uint64{1, 2}, s.written())
}

// Scenario:
//  1. Stop the synchronizer, then start a sync from a ledger holding only the genesis block, to target height 6.
//  2. The deliverer, if started, delivers nothing until it is stopped.
//  3. Expect Sync to return a stopped error, with no blocks written.
func TestAssemblerBFTSynchronizer_StopBeforeSync(t *testing.T) {
	s := newSyncFixture(t)
	s.deliver = func(_ blocksprovider.BlockHandler, _ blocksprovider.MaxRetryDurationExceededHandler, stopped <-chan struct{}) {
		<-stopped
	}

	s.sync.Stop()
	require.ErrorContains(t, s.syncWithin(t, 10*time.Second), "sync stopped at height 1, short of target height 6")
	require.Empty(t, s.written())
}

// syncFixture is an AssemblerBFTSynchronizer whose ledger holds only a genesis block, with a fake BFT deliverer that
// runs deliver.
type syncFixture struct {
	sync    *synchronizer.AssemblerBFTSynchronizer
	deliver func(handle blocksprovider.BlockHandler, maxRetryExceeded blocksprovider.MaxRetryDurationExceededHandler, stopped <-chan struct{})

	lock    sync.Mutex
	blocks  []uint64
	support *mocks.FakeAssemblerSupport
}

// newSyncFixture builds the fixture; set deliver before calling syncWithin.
func newSyncFixture(t *testing.T) *syncFixture {
	genesis := configBlock(t)
	s := &syncFixture{support: &mocks.FakeAssemblerSupport{}}

	s.support.HeightReturns(1)
	s.support.BlockReturns(genesis)
	s.support.LastConfigBlockReturns(genesis, nil)
	s.support.ChannelIDReturns(testChannel)
	s.support.WriteBlockSyncCalls(func(b *cb.Block) {
		s.lock.Lock()
		defer s.lock.Unlock()
		s.blocks = append(s.blocks, b.GetHeader().GetNumber())
	})

	ca, err := tlsgen.NewCA()
	require.NoError(t, err)
	clientCert, err := ca.NewClientCertKeyPair()
	require.NoError(t, err)

	delivererFactory := &commonsyncmocks.BFTDelivererFactory{}
	delivererFactory.CreateBFTDelivererCalls(func(
		_ string, handle blocksprovider.BlockHandler, _ blocksprovider.LedgerInfo, _ blocksprovider.UpdatableBlockVerifier,
		_ blocksprovider.Dialer, _ blocksprovider.OrdererConnectionSourceFactory, _ bccsp.BCCSP, _ chan struct{},
		_ identity.SignerSerializer, _ blocksprovider.DeliverStreamer, _ blocksprovider.CensorshipDetectorFactory,
		_ blocksprovider.EndpointsExtractor, _ *flogging.FabricLogger, _, _, _, _ time.Duration,
		maxRetryExceeded blocksprovider.MaxRetryDurationExceededHandler, _ []byte,
	) commonsync.BFTBlockDeliverer {
		stopped := make(chan struct{})
		var stopOnce sync.Once
		deliverer := &commonsyncmocks.BFTBlockDeliverer{}
		deliverer.StopCalls(func() { stopOnce.Do(func() { close(stopped) }) })
		deliverer.DeliverBlocksCalls(func() { s.deliver(handle, maxRetryExceeded, stopped) })
		return deliverer
	})

	s.sync = &synchronizer.AssemblerBFTSynchronizer{
		Logger:              flogging.MustGetLogger("test.assembler.sync"),
		SelfPartyID:         1,
		TargetHeight:        testTargetHeight,
		Support:             s.support,
		ClusterDialer:       &comm.PredicateDialer{Config: comm.ClientConfig{SecOpts: comm.SecureOptions{Certificate: clientCert.Cert}}},
		LocalConfigCluster:  config.Cluster{ReplicationMaxRetryDuration: time.Minute},
		VerifierFactory:     &commonsyncmocks.VerifierFactory{},
		BFTDelivererFactory: delivererFactory,
		JoinConfigBlock:     genesis,
	}

	return s
}

// syncWithin runs Sync and returns its error; it fails the test if Sync does not return within d.
func (s *syncFixture) syncWithin(t *testing.T, d time.Duration) error {
	errC := make(chan error, 1)
	go func() { errC <- s.sync.Sync() }()

	select {
	case err := <-errC:
		return err
	case <-time.After(d):
		s.sync.Stop()
		t.Fatalf("Sync did not return within %s", d)
		return nil
	}
}

// written returns the numbers of the blocks written to the ledger, in order.
func (s *syncFixture) written() []uint64 {
	s.lock.Lock()
	defer s.lock.Unlock()
	return append([]uint64(nil), s.blocks...)
}

// deliverBlocks hands data blocks from..to to the sync buffer, as a deliverer does. It runs on the deliverer's
// goroutine, so it reports a failure with assert and returns.
func deliverBlocks(t *testing.T, handle blocksprovider.BlockHandler, from, to uint64) {
	for n := from; n <= to; n++ {
		if !assert.NoError(t, handle.HandleBlock(testChannel, protoutil.NewBlock(n, nil))) {
			return
		}
	}
}

// configBlock returns a genesis block that carries an empty channel config.
func configBlock(t *testing.T) *cb.Block {
	chHeader := protoutil.MarshalOrPanic(&cb.ChannelHeader{Type: int32(cb.HeaderType_CONFIG), ChannelId: testChannel})
	payload := protoutil.MarshalOrPanic(&cb.Payload{
		Header: &cb.Header{ChannelHeader: chHeader},
		Data:   protoutil.MarshalOrPanic(&cb.ConfigEnvelope{Config: &cb.Config{}}),
	})
	block := protoutil.NewBlock(0, nil)
	block.Data.Data = [][]byte{protoutil.MarshalOrPanic(&cb.Envelope{Payload: payload})}
	require.NotNil(t, block.Header)
	return block
}
