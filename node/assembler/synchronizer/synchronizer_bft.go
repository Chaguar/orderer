/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package synchronizer

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/orderer/common/deliverclient"
	"github.com/Chaguar/orderer/common/deliverclient/blocksprovider"
	"github.com/Chaguar/orderer/common/deliverclient/orderers"
	commonsync "github.com/Chaguar/orderer/common/synchronizer"
	arma_types "github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/node/comm"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
)

// AssemblerBFTSynchronizer brings the local assembler ledger up to TargetHeight by pulling
// committed blocks from the assemblers. It is used when the assembler falls behind (or
// starts fresh) and needs to catch up before it can resume normal operation.
//
// Synchronization proceeds in up to two phases:
//
//  1. Genesis bootstrap (only when the local ledger is empty, i.e. height 0). The genesis block
//     is fetched from every assembler endpoint and the block agreed upon by at least f+1 peers is
//     accepted, tolerating up to f Byzantine faults. The accepted block is written to the ledger.
//
//  2. BFT delivery. A BFT block deliverer streams blocks starting from the current height into an
//     internal SyncBuffer, from which they are drained, verified, and written to the ledger (via
//     WriteConfigBlock for config blocks, WriteBlockSync otherwise) up to and including
//     TargetHeight-1.
//
// Lifecycle: Sync(ctx) runs synchronization to completion, or until an error or ctx is cancelled. A cancelled Sync
// returns an error that wraps the context's error. Sync keeps no state between calls, so it may be called again.
//
// All fields are expected to be set before Sync() is called and are treated as immutable thereafter.
type AssemblerBFTSynchronizer struct {
	Logger      *flogging.FabricLogger
	SelfPartyID uint64
	// TargetHeight is the ledger height to reach (exclusive block number); must be > 0. Sync
	// pulls blocks until the ledger reaches this height, i.e. through block TargetHeight-1.
	TargetHeight uint64
	// Support provides ledger access (height, blocks, config lookup, writes), the channel/shared
	// config, and this node's signing identity.
	Support            AssemblerSupport
	CryptoProvider     bccsp.BCCSP
	ClusterDialer      *comm.PredicateDialer
	LocalConfigCluster config.Cluster
	// BlockPullerFactory creates the genesis fetcher used during the genesis bootstrap phase.
	BlockPullerFactory GenesisFetcherFactory
	// VerifierFactory creates the block verifier used to validate delivered blocks.
	VerifierFactory commonsync.VerifierFactory
	// BFTDelivererFactory creates the BFT block deliverer used during the delivery phase.
	BFTDelivererFactory commonsync.BFTDelivererFactory
	// JoinConfigBlock is the bootstrap config block supplied by the assembler. It provides the
	// live orderer endpoint list used to seed the BFT deliverer and may be distinct from the
	// ledger's last config block, which is used for block verification.
	JoinConfigBlock *common.Block
}

func (a *AssemblerBFTSynchronizer) Sync(ctx context.Context) error {
	a.Logger.Debugf("Starting Assembler Synchronizer")
	return a.synchronize(ctx)
}

func (a *AssemblerBFTSynchronizer) synchronize(ctx context.Context) error {
	startHeight := a.Support.Height()
	if a.TargetHeight == 0 {
		return errors.New("error synchronizing assembler: targetHeight must be > 0")
	}

	if startHeight == a.TargetHeight {
		a.Logger.Infof("Assembler already at target height %d", a.TargetHeight)
		return nil
	}

	if startHeight > a.TargetHeight {
		a.Logger.Warnf("Assembler is ahead of target height: startHeight %d is greater than targetHeight %d", startHeight, a.TargetHeight)
		return nil
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("error synchronizing assembler: %w", syncStoppedError(startHeight, a.TargetHeight, err))
	}

	if startHeight == 0 {
		genesisBlock, err := a.fetchGenesisBlock()
		if err != nil {
			a.Logger.Panicf("Cannot join the cluster: failed to fetch genesis block: %s", err)
		}
		a.Support.WriteConfigBlock(genesisBlock)
		startHeight = a.Support.Height()
		a.Logger.Infof("Fetched and wrote genesis block, new height: %d, party: %d", startHeight, a.SelfPartyID)
	}

	if startHeight == a.TargetHeight {
		a.Logger.Infof("Assembler reached target height %d", a.TargetHeight)
		return nil
	}

	// The genesis fetch can't be interrupted, so check again before the deliverer starts dialing.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("error synchronizing assembler: %w", syncStoppedError(startHeight, a.TargetHeight, err))
	}

	capacityBlocks := uint(100)
	syncBuffer := commonsync.NewSyncBuffer(capacityBlocks)
	// Cancelling ctx stops the buffer, which unblocks the pulling loop.
	defer context.AfterFunc(ctx, syncBuffer.Stop)()

	// Create the BFT block deliverer
	bftDeliverer, err := a.createBFTDeliverer(syncBuffer, startHeight, arma_types.PartyID(a.SelfPartyID))
	if err != nil {
		return fmt.Errorf("cannot create BFT block deliverer: %w", err)
	}

	// Start a go-routine that fetches blocks and inserts them into the syncBuffer. The deliverer retries until it is
	// stopped, so it returns early only on an error it cannot recover from; stopping the buffer then ends the sync,
	// once the blocks already buffered are written, instead of leaving it waiting for blocks that never come.
	go func() {
		bftDeliverer.DeliverBlocks()
		syncBuffer.Stop()
	}()
	defer bftDeliverer.Stop()

	if err := a.getBlocksFromSyncBuffer(ctx, syncBuffer, startHeight, a.TargetHeight); err != nil {
		return fmt.Errorf("error synchronizing assembler: %w", err)
	}

	return nil
}

func (a *AssemblerBFTSynchronizer) getBlocksFromSyncBuffer(
	ctx context.Context, syncBuffer *commonsync.SyncBuffer, startHeight, targetHeight uint64,
) error {
	targetSeq := targetHeight - 1
	seq := startHeight
	a.Logger.Debugf("Will fetch sequences [%d-%d]", seq, targetSeq)

	// PullBlock still returns buffered blocks after Stop, so check ctx too.
	for seq <= targetSeq && ctx.Err() == nil {
		block := syncBuffer.PullBlock(seq)
		if block == nil {
			if ctx.Err() != nil {
				a.Logger.Debugf("Sync was stopped before block [%d]", seq)
			} else {
				a.Logger.Debugf("Failed to fetch block [%d] from cluster", seq)
			}
			break
		}
		if protoutil.IsConfigBlock(block) {
			a.Support.WriteConfigBlock(block)
			a.Logger.Debugf("Fetched and committed config block [%d] from cluster", seq)
		} else {
			a.Support.WriteBlockSync(block)
			a.Logger.Debugf("Fetched and committed block [%d] from cluster", seq)
		}
		seq++
	}

	syncBuffer.Stop()

	if seq <= targetSeq {
		if err := ctx.Err(); err != nil {
			return syncStoppedError(seq, targetHeight, err)
		}
		return fmt.Errorf("sync ended at height %d, short of target height %d", seq, targetHeight)
	}

	a.Logger.Infof("Finished synchronizing with cluster, fetched %d blocks, starting from block [%d], up until and including block [%d]",
		seq-startHeight, startHeight, targetSeq)

	return nil
}

// syncStoppedError reports a sync that ctx stopped at height, before it reached targetHeight; it wraps ctxErr.
func syncStoppedError(height, targetHeight uint64, ctxErr error) error {
	return fmt.Errorf("sync stopped at height %d, short of target height %d: %w", height, targetHeight, ctxErr)
}

// createBFTDeliverer creates and initializes the BFT block deliverer.
func (a *AssemblerBFTSynchronizer) createBFTDeliverer(
	syncBuffer *commonsync.SyncBuffer, startHeight uint64, myParty arma_types.PartyID,
) (commonsync.BFTBlockDeliverer, error) {
	if startHeight == 0 {
		return nil, errors.New("cannot create BFT deliverer from empty ledger (startHeight=0)")
	}

	lastBlock := a.Support.Block(startHeight - 1)
	if lastBlock == nil || lastBlock.Header == nil {
		return nil, fmt.Errorf("failed to retrieve last block %d from ledger", startHeight-1)
	}

	ledgerLastConfigBlock, err := a.Support.LastConfigBlock(lastBlock)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve last config block from ledger: %w", err)
	}
	if ledgerLastConfigBlock == nil || ledgerLastConfigBlock.Header == nil {
		return nil, errors.New("last config block from ledger is nil")
	}

	joinConfigBlock := a.JoinConfigBlock
	if joinConfigBlock == nil || joinConfigBlock.Header == nil {
		return nil, errors.New("join config block is nil")
	}

	a.Logger.Infof("Creating BFTDeliverer, last Block in ledger: %d, last config block in ledger: %d, join config block: %d", lastBlock.Header.Number, ledgerLastConfigBlock.Header.Number, joinConfigBlock.Header.Number)

	blockOps := &utils.CommonConfigBlockOperations{}
	lastConfigEnv, err := blockOps.ConfigFromBlock(joinConfigBlock)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve last config envelope: %w", err)
	}

	var updatableVerifier deliverclient.CloneableUpdatableBlockVerifier
	updatableVerifier, err = a.VerifierFactory.CreateBlockVerifier(ledgerLastConfigBlock, lastBlock, a.CryptoProvider, a.Logger)
	if err != nil {
		return nil, fmt.Errorf("failed to create BlockVerificationAssistant: %w", err)
	}

	clientConfig := a.ClusterDialer.Config // The cluster and block puller use slightly different options
	clientConfig.AsyncConnect = false
	clientConfig.SecOpts.VerifyCertificate = nil

	tlsCertHash, err := protoutil.HashTLSCertificate(clientConfig.SecOpts.Certificate)
	if err != nil {
		return nil, fmt.Errorf("failed hashing the TLS certificate: %w", err)
	}

	// The maximal amount of time to wait before retrying to connect.
	maxRetryInterval := a.LocalConfigCluster.ReplicationMaxRetryInterval
	// The minimal amount of time to wait before retrying. The retry interval doubles after every unsuccessful attempt.
	minRetryInterval := a.LocalConfigCluster.ReplicationMinRetryInterval
	// The retry time after which the deliverer asks the handler below whether to give up; it never does.
	maxRetryDuration := a.LocalConfigCluster.ReplicationMaxRetryDuration
	// If a remote orderer does not deliver blocks for this amount of time, even though it can do so, it is replaced as the block deliverer.
	blockCensorshipTimeOut := maxRetryDuration / 3

	bftDeliverer := a.BFTDelivererFactory.CreateBFTDeliverer(
		a.Support.ChannelID(),
		syncBuffer,
		commonsync.NewLedgerInfoAdapter(a.Support),
		updatableVerifier,
		blocksprovider.DialerAdapter{ClientConfig: clientConfig},
		&orderers.ConnectionSourceFactory{}, // no overrides in the orderer
		a.CryptoProvider,
		make(chan struct{}),
		a.Support,
		blocksprovider.DeliverAdapter{},
		&blocksprovider.BFTCensorshipMonitorFactory{},
		&commonsync.EndpointsExtractor{Extract: config.ExtractAssemblerAddresses},
		flogging.MustGetLogger("orderer.blocksprovider").With("channel", a.Support.ChannelID()),
		minRetryInterval,
		maxRetryInterval,
		blockCensorshipTimeOut,
		maxRetryDuration,
		func() (stopRetries bool) {
			// The assembler can't run correctly short of its target: keep retrying until the target is
			// reached or ctx is cancelled, which stops the buffer and then the deliverer.
			return false
		},
		tlsCertHash,
	)

	a.Logger.Infof("Created a BFTDeliverer ")
	bftDeliverer.Initialize(lastConfigEnv.GetConfig(), myParty)

	return bftDeliverer, nil
}

// fetchGenesisBlock fetches the genesis block from remote orderers.
// TODO make this method stoppable, currently it can take a long time if remote endpoints are not responsive, and we have no way to interrupt it.
func (a *AssemblerBFTSynchronizer) fetchGenesisBlock() (*common.Block, error) {
	a.Logger.Infof("Fetching genesis block, party: %d", a.SelfPartyID)
	blockPuller, err := a.BlockPullerFactory.CreateGenesisFetcher(arma_types.PartyID(a.SelfPartyID), a.Support, a.ClusterDialer, a.LocalConfigCluster, a.CryptoProvider, a.Logger)
	if err != nil {
		return nil, fmt.Errorf("cannot create GenesisFetcher: %w", err)
	}
	defer blockPuller.Close()

	genesisByEndpoint, err := blockPuller.GenesisByEndpoints()
	if err != nil {
		return nil, fmt.Errorf("cannot get GenesisByEndpoints: %w", err)
	}

	a.Logger.Infof("Received genesis blocks from %d endpoints: %v", len(genesisByEndpoint), slices.Collect(maps.Keys(genesisByEndpoint)))

	clusterSize := len(a.Support.SharedConfig().Consenters())
	return commonsync.SelectGenesisBlock(a.Logger, genesisByEndpoint, clusterSize)
}
