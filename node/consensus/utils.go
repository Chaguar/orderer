/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/Chaguar/common/protoutil"
	arma_types "github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/ledger"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"google.golang.org/protobuf/proto"
)

func toBeSignedBAF(baf arma_types.BatchAttestationFragment) []byte {
	simpleBAF, ok := baf.(*arma_types.SimpleBatchAttestationFragment)
	if !ok {
		return nil
	}
	return simpleBAF.ToBeSigned()
}

func duplicateBAFSetSigner(baf arma_types.BatchAttestationFragment, signer arma_types.PartyID) arma_types.BatchAttestationFragment {
	return arma_types.NewSimpleBatchAttestationFragment(baf.Shard(), baf.Primary(), baf.Seq(), baf.Digest(), signer, baf.ConfigSequence(), baf.TXCount(), baf.PrimarySignature())
}

func printEvent(event []byte) string {
	var ce state.ControlEvent
	if err := ce.FromBytes(event); err != nil {
		return fmt.Sprintf("error: %v", err)
	}
	return ce.String()
}

// MaxClockSkew is the largest error of a correct node's clock from real time.
const MaxClockSkew = 5 * time.Second

// maxDecisionTimeOffset is how far a proposed decision time may be from a validator's own clock. Two correct
// clocks are at most twice MaxClockSkew apart, so a correct leader's time is always within it.
const maxDecisionTimeOffset = 2 * MaxClockSkew

// NextDecisionTime returns the time a leader gives a decision: its clock now, but always after prev, the
// previous decision's time, so that decision times strictly increase.
func NextDecisionTime(prev, now time.Time) time.Time {
	if now.After(prev) {
		return now
	}
	return prev.Add(time.Nanosecond)
}

func CreateDataCommonBlock(blockNum uint64, prevHash []byte, batchID arma_types.BatchID, txCount uint64, decisionNum arma_types.DecisionNum, batchCount, batchIndex int, lastConfigBlockNum uint64) (*common.Block, error) {
	block := protoutil.NewBlock(blockNum, prevHash)
	block.Header.DataHash = batchID.Digest()
	blockMetadata, err := ledger.AssemblerBlockMetadataToBytes(batchID, &state.OrderingInformation{DecisionNum: decisionNum, BatchCount: batchCount, BatchIndex: batchIndex}, txCount)
	if err != nil {
		return nil, fmt.Errorf("failed to invoke AssemblerBlockMetadataToBytes: %w", err)
	}
	block.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = blockMetadata
	block.Metadata.Metadata[common.BlockMetadataIndex_LAST_CONFIG] = protoutil.MarshalOrPanic(&common.Metadata{
		Value: protoutil.MarshalOrPanic(&common.LastConfig{Index: lastConfigBlockNum}),
	})
	return block, err
}

func CreateConfigCommonBlock(blockNum uint64, prevHash []byte, txCount uint64, decisionNum arma_types.DecisionNum, batchCount, batchIndex int, configReq []byte) (*common.Block, error) {
	configBlock := protoutil.NewBlock(blockNum, prevHash)
	configBlock.Data = &common.BlockData{Data: [][]byte{configReq}}
	batchedConfigReq := arma_types.BatchedRequests([][]byte{configReq})
	configBlock.Header.DataHash = batchedConfigReq.Digest()
	blockMetadata, err := ledger.AssemblerBlockMetadataToBytes(arma_types.NewSimpleBatch(arma_types.ShardIDConsensus, 0, 0, nil, 0, nil), &state.OrderingInformation{DecisionNum: decisionNum, BatchCount: batchCount, BatchIndex: batchIndex}, txCount)
	if err != nil {
		return nil, fmt.Errorf("failed to invoke AssemblerBlockMetadataToBytes: %w", err)
	}
	configBlock.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = blockMetadata
	configBlock.Metadata.Metadata[common.BlockMetadataIndex_LAST_CONFIG] = protoutil.MarshalOrPanic(&common.Metadata{
		Value: protoutil.MarshalOrPanic(&common.LastConfig{Index: configBlock.Header.Number}),
	})
	return configBlock, nil
}

func VerifyDataCommonBlock(block *common.Block, blockNum uint64, prevHash []byte, batchID arma_types.BatchID, txCount uint64, decisionNum arma_types.DecisionNum, batchCount, batchIndex int, lastConfigBlockNum uint64) error {
	if err := checkBlockShape(block); err != nil {
		return err
	}

	// A data block carries no data; its batch is fetched from the batchers by its digest. Data, if set,
	// could make protoutil.IsConfigBlock take the block for a config block.
	if n := len(block.GetData().GetData()); n != 0 {
		return fmt.Errorf("proposed data block carries %d data entries instead of none", n)
	}

	// verify hash chain
	if !bytes.Equal(block.Header.PreviousHash, prevHash) {
		return fmt.Errorf("proposed block header prev hash %s isn't equal to computed prev hash %s", hex.EncodeToString(block.Header.PreviousHash), hex.EncodeToString(prevHash))
	}

	// verify data hash
	if !bytes.Equal(block.Header.DataHash, batchID.Digest()) {
		return fmt.Errorf("proposed block data hash isn't equal to computed digest %s", arma_types.BatchIDToString(batchID))
	}

	// verify block number
	if block.Header.Number != blockNum {
		return fmt.Errorf("proposed block header number %d isn't equal to computed number %d", block.Header.Number, blockNum)
	}

	// verify orderer metadata
	computedBlockMetadata, err := ledger.AssemblerBlockMetadataToBytes(batchID, &state.OrderingInformation{DecisionNum: decisionNum, BatchCount: batchCount, BatchIndex: batchIndex}, txCount)
	if err != nil {
		panic(fmt.Errorf("failed to invoke AssemblerBlockMetadataToBytes: %s", err))
	}

	if !bytes.Equal(computedBlockMetadata, block.Metadata.Metadata[common.BlockMetadataIndex_ORDERER]) {
		return errors.New("proposed block metadata isn't equal to computed metadata")
	}

	// verify last config
	rawLastConfig, err := protoutil.GetMetadataFromBlock(block, common.BlockMetadataIndex_LAST_CONFIG)
	if err != nil {
		return fmt.Errorf("failed getting proposed block metadata last config: %w", err)
	}
	lastConf := &common.LastConfig{}
	if err := proto.Unmarshal(rawLastConfig.Value, lastConf); err != nil {
		return fmt.Errorf("failed unmarshaling proposed block metadata last config: %w", err)
	}
	if lastConf.Index != lastConfigBlockNum {
		return fmt.Errorf("last config in block metadata points to %d but our persisted last config is %d", lastConf.Index, lastConfigBlockNum)
	}

	return nil
}

func VerifyConfigCommonBlock(configBlock *common.Block, blockNum uint64, prevHash []byte, dataHash []byte, txCount uint64, decisionNum arma_types.DecisionNum, batchCount, batchIndex int) error {
	if err := checkBlockShape(configBlock); err != nil {
		return err
	}

	// verify block number
	if configBlock.Header.Number != blockNum {
		return fmt.Errorf("proposed config block header number %d isn't equal to computed number %d", configBlock.Header.Number, blockNum)
	}

	// verify hash chain
	if !bytes.Equal(configBlock.Header.PreviousHash, prevHash) {
		return fmt.Errorf("proposed config block header prev hash %s isn't equal to computed prev hash %s", hex.EncodeToString(configBlock.Header.PreviousHash), hex.EncodeToString(prevHash))
	}

	// verify data
	if configBlock.Data == nil || len(configBlock.Data.Data) == 0 {
		return errors.New("empty config block data")
	}

	if len(configBlock.Data.Data) != 1 {
		return errors.New("config block does not contain only one tx")
	}

	// verify data hash
	data := arma_types.BatchedRequests(configBlock.Data.Data)
	if !bytes.Equal(configBlock.Header.DataHash, data.Digest()) {
		return fmt.Errorf("proposed config block data hash isn't equal to computed data digest %s", hex.EncodeToString(data.Digest()))
	}

	if !bytes.Equal(configBlock.Header.DataHash, dataHash) {
		return fmt.Errorf("proposed config block data hash isn't equal to computed data hash %s", hex.EncodeToString(dataHash))
	}

	// verify orderer metadata
	computedBlockMetadata, err := ledger.AssemblerBlockMetadataToBytes(arma_types.NewSimpleBatch(arma_types.ShardIDConsensus, 0, 0, nil, 0, nil), &state.OrderingInformation{DecisionNum: decisionNum, BatchCount: batchCount, BatchIndex: batchIndex}, txCount)
	if err != nil {
		panic(fmt.Errorf("failed to invoke AssemblerBlockMetadataToBytes: %s", err))
	}

	if !bytes.Equal(computedBlockMetadata, configBlock.Metadata.Metadata[common.BlockMetadataIndex_ORDERER]) {
		return errors.New("proposed config block metadata isn't equal to computed metadata")
	}

	// verify last config
	rawLastConfig, err := protoutil.GetMetadataFromBlock(configBlock, common.BlockMetadataIndex_LAST_CONFIG)
	if err != nil {
		return fmt.Errorf("failed getting proposed config block metadata last config: %w", err)
	}
	lastConf := &common.LastConfig{}
	if err := proto.Unmarshal(rawLastConfig.Value, lastConf); err != nil {
		return fmt.Errorf("failed unmarshaling proposed config block metadata last config: %w", err)
	}
	if lastConf.Index != blockNum {
		return fmt.Errorf("last config in block metadata points to %d instead of the config block number %d", lastConf.Index, blockNum)
	}

	return nil
}

// checkBlockShape checks that a proposed block has a header and a metadata entry for every index this
// build knows of, so that the verifiers can read them. A proposed block comes from another consenter, so
// its shape is not assumed. Extra metadata entries are allowed, for a block of a node built with a newer
// fabric-protos.
func checkBlockShape(block *common.Block) error {
	if block == nil {
		return errors.New("block is nil")
	}
	if block.Header == nil {
		return errors.New("block has no header")
	}
	if n := len(block.GetMetadata().GetMetadata()); n < len(common.BlockMetadataIndex_name) {
		return fmt.Errorf("block metadata has %d entries instead of at least %d", n, len(common.BlockMetadataIndex_name))
	}
	return nil
}
