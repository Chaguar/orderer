/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package synchronizer

import (
	"context"

	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/protoutil/identity"
	commonsync "github.com/Chaguar/orderer/common/synchronizer"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/node/comm"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
)

//go:generate counterfeiter -o mocks/assembler_support.go . AssemblerSupport
type AssemblerSupport interface {
	identity.SignerSerializer
	Height() uint64
	SharedConfig() channelconfig.Orderer
	ChannelID() string
	// Sequence() uint64
	Block(number uint64) *cb.Block
	LastConfigBlock(block *cb.Block) (*cb.Block, error)
	WriteBlockSync(block *cb.Block)
	WriteConfigBlock(block *cb.Block)
	ClientConfig() comm.ClientConfig
}

// Synchronizer brings the assembler's ledger up to a target height. Cancelling ctx stops Sync, once any genesis-block
// fetch in progress has returned. Calls must not run concurrently.
//
//go:generate counterfeiter -o mocks/synchronizer.go . Synchronizer
type Synchronizer interface {
	Sync(ctx context.Context) error
}

//go:generate counterfeiter -o mocks/synchronizer_factory.go . SynchronizerFactory
type SynchronizerFactory interface {
	CreateSynchronizer(
		logger *flogging.FabricLogger,
		selfID uint64,
		localConfigCluster config.Cluster,
		support AssemblerSupport,
		bccsp bccsp.BCCSP,
		targetHeight uint64,
		bootConfigBlock *cb.Block,
		verifierFactory commonsync.VerifierFactory,
	) Synchronizer
}

type SynchronizerCreator struct{}

func (c *SynchronizerCreator) CreateSynchronizer(
	logger *flogging.FabricLogger,
	selfID uint64,
	localConfigCluster config.Cluster,
	support AssemblerSupport,
	bccsp bccsp.BCCSP,
	targetHeight uint64,
	bootConfigBlock *cb.Block,
	verifierFactory commonsync.VerifierFactory,
) Synchronizer {
	return newSynchronizer(logger, selfID, localConfigCluster, support, bccsp, targetHeight, bootConfigBlock, verifierFactory)
}

// newSynchronizer creates a new synchronizer.
func newSynchronizer(
	logger *flogging.FabricLogger,
	selfID uint64,
	localConfigCluster config.Cluster,
	support AssemblerSupport,
	bccsp bccsp.BCCSP,
	targetHeight uint64,
	bootConfigBlock *cb.Block,
	verifierFactory commonsync.VerifierFactory,
) Synchronizer {
	switch localConfigCluster.ReplicationPolicy {
	case config.ReplicationPolicyAssembler:
		logger.Debugf("Creating an assembler BFT Synchronizer for replication policy '%s'", config.ReplicationPolicyAssembler)
		return &AssemblerBFTSynchronizer{
			SelfPartyID:         selfID,
			TargetHeight:        targetHeight,
			Support:             support,
			CryptoProvider:      bccsp,
			ClusterDialer:       &comm.PredicateDialer{Config: support.ClientConfig()},
			LocalConfigCluster:  localConfigCluster,
			BlockPullerFactory:  &GenesisFetcherCreator{},
			VerifierFactory:     verifierFactory,
			BFTDelivererFactory: &commonsync.BFTDelivererCreator{ConfigBlockOps: &utils.CommonConfigBlockOperations{}},
			Logger:              logger,
			JoinConfigBlock:     bootConfigBlock,
		}

	default:
		logger.Panicf("Unsupported Cluster.ReplicationPolicy: %s", localConfigCluster.ReplicationPolicy)
		return nil
	}
}
