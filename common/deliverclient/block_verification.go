/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package deliverclient

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"google.golang.org/protobuf/proto"

	"github.com/Chaguar/common/common/configtx"
	"github.com/Chaguar/common/protoutil"
)

type CloneableUpdatableBlockVerifier interface {
	// VerifyBlock checks block integrity and its relation to the chain, and verifies the signatures.
	VerifyBlock(block *common.Block) error

	// VerifyBlockAttestation does the same as VerifyBlock, except it assumes block.Data = nil. It therefore does not
	// compute the block.Data.Hash() and compares it to the block.Header.DataHash. This is used when the orderer
	// delivers a block with header & metadata only, as an attestation of block existence.
	VerifyBlockAttestation(block *common.Block) error

	// UpdateConfig sets the config by which blocks are verified. It is assumed that this config block had already been
	// verified using the VerifyBlock method immediately prior to calling this method.
	UpdateConfig(configBlock *common.Block) error

	// UpdateBlockHeader saves the last block header that was verified and handled successfully.
	// This must be called after VerifyBlock and VerifyBlockAttestation and successfully handling the block.
	UpdateBlockHeader(block *common.Block)

	// Clone makes a copy from the current verifier, a copy that can keep being updated independently.
	Clone() CloneableUpdatableBlockVerifier
}

// BlockVerificationAssistant verifies the integrity and signatures of a block stream, while keeping a copy of the
// latest configuration.
//
// Every time a config block arrives, it must first be verified using VerifyBlock and then
// used as an argument to the UpdateConfig method.
// The block stream could be composed of either:
// - full blocks, which are verified using the VerifyBlock method, or
// - block attestations (a header+metadata, with nil data) which are verified using the VerifyBlockAttestation method.
// In both cases, config blocks must arrive in full.
//
// It verifies blocks as Arma signs them: the consenters' signed OrdererBlockMetadata must carry the block's ORDERER
// metadata as its ConsenterMetadata, and the block's LAST_CONFIG metadata must hold the signed last config index.
// Blocks from a Fabric orderer, whose ConsenterMetadata is the consensus metadata instead, do not pass.
type BlockVerificationAssistant struct {
	channelID string

	// Creates the sigVerifierFunc whenever the configuration is set or updated.
	verifierAssembler *BlockVerifierAssembler
	// Verifies block signature(s). Recreated whenever the configuration is set or updated.
	sigVerifierFunc BlockSigVerifierFunc
	// The current config block header.
	// It may be nil if the BlockVerificationAssistant is created from common.Config and not a config block.
	// After 'UpdateConfig(*common.Block) error' this field is always set.
	configBlockHeader *common.BlockHeader
	// The last block header may include the number only, in case we start from common.Config.
	lastBlockHeader *common.BlockHeader
	// The last block header hash is given when we start from common.Config, and is computed otherwise.
	lastBlockHeaderHash []byte

	logger *flogging.FabricLogger
}

// NewBlockVerificationAssistant creates a new BlockVerificationAssistant from a config block.
// This is used in the orderer, where we always have access to the last config block.
func NewBlockVerificationAssistant(configBlock *common.Block, lastBlock *common.Block, cryptoProvider bccsp.BCCSP, lg *flogging.FabricLogger) (*BlockVerificationAssistant, error) {
	if configBlock == nil {
		return nil, errors.New("config block is nil")
	}
	if configBlock.Header == nil {
		return nil, errors.New("config block header is nil")
	}
	if !protoutil.IsConfigBlock(configBlock) {
		return nil, errors.New("config block parameter does not carry a config block")
	}
	configIndex, err := protoutil.GetLastConfigIndexFromBlock(configBlock)
	if err != nil {
		return nil, fmt.Errorf("error getting config index from config block: %w", err)
	}
	if configIndex != configBlock.Header.Number {
		return nil, fmt.Errorf("config block number [%d] is different than its own config index [%d]", configBlock.Header.Number, configIndex)
	}

	if lastBlock == nil {
		return nil, errors.New("last block is nil")
	}
	if lastBlock.Header == nil {
		return nil, errors.New("last verified block header is nil")
	}
	if lastBlock.Header.Number < configBlock.Header.Number {
		return nil, fmt.Errorf("last verified block number [%d] is smaller than the config block number [%d]", lastBlock.Header.Number, configBlock.Header.Number)
	}
	lastBlockConfigIndex, err := protoutil.GetLastConfigIndexFromBlock(lastBlock)
	if err != nil {
		return nil, fmt.Errorf("error getting config index from last verified block: %w", err)
	}
	if lastBlockConfigIndex != configBlock.Header.Number {
		return nil, fmt.Errorf("last verified block [%d] config index [%d] is different than the config block number [%d]", lastBlock.Header.Number, lastBlockConfigIndex, configBlock.Header.Number)
	}

	configTx, err := protoutil.ExtractEnvelope(configBlock, 0)
	if err != nil {
		return nil, fmt.Errorf("error extracting envelope: %w", err)
	}
	payload, err := protoutil.UnmarshalPayload(configTx.Payload)
	if err != nil {
		return nil, fmt.Errorf("error umarshaling envelope to payload: %w", err)
	}

	if payload.Header == nil {
		return nil, errors.New("missing channel header")
	}

	chdr, err := protoutil.UnmarshalChannelHeader(payload.Header.ChannelHeader)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling channel header: %w", err)
	}

	configEnvelope, err := configtx.UnmarshalConfigEnvelope(payload.Data)
	if err != nil {
		return nil, fmt.Errorf("error umarshaling config envelope from payload data: %w", err)
	}

	bva := &BlockVerifierAssembler{
		Logger: lg,
		BCCSP:  cryptoProvider,
	}
	verifierFunc, err := bva.VerifierFromConfig(configEnvelope, chdr.GetChannelId())
	if err != nil {
		return nil, fmt.Errorf("error creating verifier function: %w", err)
	}

	a := &BlockVerificationAssistant{
		channelID:           chdr.GetChannelId(),
		verifierAssembler:   bva,
		sigVerifierFunc:     verifierFunc,
		configBlockHeader:   configBlock.Header,
		lastBlockHeader:     lastBlock.Header,
		lastBlockHeaderHash: protoutil.BlockHeaderHash(lastBlock.Header),
		logger:              lg,
	}

	return a, nil
}

// NewBlockVerificationAssistantFromConfig creates a new BlockVerificationAssistant from a common.Config.
// This is used in the peer, since when the peer starts from a snapshot we may not have access to the last config-block,
// only to the config object.
func NewBlockVerificationAssistantFromConfig(config *common.Config, lastBlockNumber uint64, lastBlockHeaderHash []byte, channelID string, cryptoProvider bccsp.BCCSP, lg *flogging.FabricLogger) (*BlockVerificationAssistant, error) {
	if config == nil {
		return nil, errors.New("config is nil")
	}

	if len(lastBlockHeaderHash) == 0 {
		return nil, errors.New("last block header hash is missing")
	}

	bva := &BlockVerifierAssembler{
		Logger: lg,
		BCCSP:  cryptoProvider,
	}
	verifierFunc, err := bva.VerifierFromConfig(&common.ConfigEnvelope{Config: config}, channelID)
	if err != nil {
		return nil, fmt.Errorf("error creating verifier function: %w", err)
	}

	a := &BlockVerificationAssistant{
		channelID:           channelID,
		verifierAssembler:   bva,
		sigVerifierFunc:     verifierFunc,
		lastBlockHeader:     &common.BlockHeader{Number: lastBlockNumber},
		lastBlockHeaderHash: lastBlockHeaderHash,
		logger:              lg,
	}

	return a, nil
}

func (a *BlockVerificationAssistant) Clone() CloneableUpdatableBlockVerifier {
	c := &BlockVerificationAssistant{
		channelID:           a.channelID,
		verifierAssembler:   a.verifierAssembler,
		sigVerifierFunc:     a.sigVerifierFunc,
		configBlockHeader:   a.configBlockHeader,
		lastBlockHeader:     a.lastBlockHeader,
		lastBlockHeaderHash: a.lastBlockHeaderHash,
		logger:              a.logger,
	}
	return c
}

// UpdateConfig sets the config by which blocks are verified. It is assumed that this config block had already been
// verified using the VerifyBlock method immediately prior to calling this method.
func (a *BlockVerificationAssistant) UpdateConfig(configBlock *common.Block) error {
	configTx, err := protoutil.ExtractEnvelope(configBlock, 0)
	if err != nil {
		return fmt.Errorf("error extracting envelope: %w", err)
	}

	payload, err := protoutil.UnmarshalPayload(configTx.Payload)
	if err != nil {
		return fmt.Errorf("error unmarshalling envelope to payload: %w", err)
	}

	if payload.Header == nil {
		return errors.New("missing channel header")
	}

	chdr, err := protoutil.UnmarshalChannelHeader(payload.Header.ChannelHeader)
	if err != nil {
		return fmt.Errorf("error unmarshalling channel header: %w", err)
	}

	if chdr.GetChannelId() != a.channelID {
		return fmt.Errorf("config block channel ID [%s] does not match expected: [%s]", chdr.GetChannelId(), a.channelID)
	}

	configEnvelope, err := configtx.UnmarshalConfigEnvelope(payload.Data)
	if err != nil {
		return fmt.Errorf("error unmarshalling config envelope from payload data: %w", err)
	}

	verifierFunc, err := a.verifierAssembler.VerifierFromConfig(configEnvelope, chdr.GetChannelId())
	if err != nil {
		return fmt.Errorf("error creating verifier function: %w", err)
	}

	a.configBlockHeader = configBlock.Header
	a.lastBlockHeader = configBlock.Header
	a.lastBlockHeaderHash = protoutil.BlockHeaderHash(configBlock.Header)
	a.sigVerifierFunc = verifierFunc

	return nil
}

// VerifyBlock checks block integrity and its relation to the chain, and verifies the signatures.
func (a *BlockVerificationAssistant) VerifyBlock(block *common.Block) error {
	if err := a.verifyHeader(block); err != nil {
		return err
	}

	if err := a.verifyMetadata(block); err != nil {
		return err
	}

	dataHash, err := protoutil.BlockDataHash(block.Data)
	if err != nil {
		return fmt.Errorf("failed to verify transactions are well formed for block with id [%d] on channel [%s]: %w", block.Header.Number, a.channelID, err)
	}

	// Verify that Header.DataHash is equal to the hash of block.Data
	// This is to ensure that the header is consistent with the data carried by this block
	if !bytes.Equal(dataHash, block.Header.DataHash) {
		return fmt.Errorf("Header.DataHash is different from Hash(block.Data) for block with id [%d] on channel [%s]; Header: %s, Data: %s",
			block.Header.Number, a.channelID, hex.EncodeToString(block.Header.DataHash), hex.EncodeToString(dataHash))
	}

	if err := a.verifyOrdererMetadata(block); err != nil {
		return err
	}

	if err := a.verifySignatures(block); err != nil {
		return err
	}

	a.lastBlockHeader = block.Header
	a.lastBlockHeaderHash = protoutil.BlockHeaderHash(block.Header)

	return nil
}

// VerifyBlockAttestation does the same as VerifyBlock, except it assumes block.Data = nil. It therefore does not
// compute the block.Data.Hash() and compare it to the block.Header.DataHash. This is used when the orderer
// delivers a block with header & metadata only, as an attestation of block existence.
func (a *BlockVerificationAssistant) VerifyBlockAttestation(block *common.Block) error {
	if err := a.verifyHeader(block); err != nil {
		return err
	}

	if err := a.verifyMetadata(block); err != nil {
		return err
	}

	if err := a.verifyOrdererMetadata(block); err != nil {
		return err
	}

	if err := a.verifySignatures(block); err != nil {
		return err
	}

	a.lastBlockHeader = block.Header
	a.lastBlockHeaderHash = protoutil.BlockHeaderHash(block.Header)

	return nil
}

// UpdateBlockHeader saves the last block header that was verified and handled successfully.
// This must be called after VerifyBlock and VerifyBlockAttestation and successfully handling the block.
func (a *BlockVerificationAssistant) UpdateBlockHeader(block *common.Block) {
	a.lastBlockHeader = block.Header
	a.lastBlockHeaderHash = protoutil.BlockHeaderHash(block.Header)
}

func (a *BlockVerificationAssistant) verifyMetadata(block *common.Block) error {
	if block.Metadata == nil || len(block.Metadata.Metadata) < len(common.BlockMetadataIndex_name) {
		return fmt.Errorf("block with id [%d] on channel [%s] does not have metadata or contains too few entries", block.Header.Number, a.channelID)
	}

	return nil
}

// verifySignatures verifies the consenters' signatures over the block and, if they satisfy the policy, removes from
// the block's SIGNATURES metadata the signatures that did not verify, so that the block is stored and served without
// them.
func (a *BlockVerificationAssistant) verifySignatures(block *common.Block) error {
	verified, err := a.sigVerifierFunc(block.Header, block.Metadata)
	if err != nil {
		return err
	}
	received, err := protoutil.UnmarshalBlockMetadataSignatures(block.Metadata.Metadata)
	if err != nil || len(verified.Signatures) == len(received.Signatures) {
		return nil
	}
	a.logger.Warnf("Removed %d of the %d signatures of block [%d] on channel [%s], which did not verify",
		len(received.Signatures)-len(verified.Signatures), len(received.Signatures), block.Header.Number, a.channelID)
	block.Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES] = protoutil.MarshalOrPanic(verified)
	return nil
}

// verifyOrdererMetadata checks that the block's ORDERER and LAST_CONFIG metadata are the ones the consenters signed.
// The consenters sign the block header together with an OrdererBlockMetadata, which is stored as the Value of the
// block's SIGNATURES metadata. The signature check covers that Value, but not the ORDERER and LAST_CONFIG metadata,
// which is what a node reads back (e.g. the assembler's batch ID and decision position). So, as the consenter does
// with the messages it verifies, we rebuild the OrdererBlockMetadata from the block's ORDERER metadata and the last
// config index we track, and require it to match the signed Value byte for byte; and we require the LAST_CONFIG
// metadata to hold the same last config index.
func (a *BlockVerificationAssistant) verifyOrdererMetadata(block *common.Block) error {
	blockNum := block.Header.Number
	md, err := protoutil.GetMetadataFromBlock(block, common.BlockMetadataIndex_SIGNATURES)
	if err != nil {
		return fmt.Errorf("failed to get the signatures metadata of block [%d] on channel [%s]: %w",
			blockNum, a.channelID, err)
	}

	lastConfigIndex, err := a.expectedLastConfigIndex(block, md.Value)
	if err != nil {
		return err
	}

	expectedSigned := protoutil.MarshalOrPanic(&common.OrdererBlockMetadata{
		LastConfig:        &common.LastConfig{Index: lastConfigIndex},
		ConsenterMetadata: block.Metadata.Metadata[common.BlockMetadataIndex_ORDERER],
	})
	if !bytes.Equal(expectedSigned, md.Value) {
		return fmt.Errorf("the signed orderer metadata of block [%d] on channel [%s] does not match "+
			"its ORDERER metadata and last config index [%d]", blockNum, a.channelID, lastConfigIndex)
	}

	expectedLastConfig := protoutil.MarshalOrPanic(&common.Metadata{
		Value: protoutil.MarshalOrPanic(&common.LastConfig{Index: lastConfigIndex}),
	})
	if !bytes.Equal(expectedLastConfig, block.Metadata.Metadata[common.BlockMetadataIndex_LAST_CONFIG]) {
		return fmt.Errorf("the LAST_CONFIG metadata of block [%d] on channel [%s] does not match last config index [%d]",
			blockNum, a.channelID, lastConfigIndex)
	}

	return nil
}

// expectedLastConfigIndex returns the last config index the block must carry: its own number if it is a config block,
// and otherwise the number of the config block the verifier holds. A verifier created from a config, rather than from
// a config block, does not know that number until its first config block, so until then it returns the index in the
// signed orderer metadata.
func (a *BlockVerificationAssistant) expectedLastConfigIndex(
	block *common.Block,
	signedOrdererMetadata []byte,
) (uint64, error) {
	if protoutil.IsConfigBlock(block) {
		return block.Header.Number, nil
	}
	if a.configBlockHeader != nil {
		return a.configBlockHeader.Number, nil
	}
	obm := &common.OrdererBlockMetadata{}
	if err := proto.Unmarshal(signedOrdererMetadata, obm); err != nil {
		return 0, fmt.Errorf("failed to unmarshal the signed orderer metadata of block [%d] on channel [%s]: %w",
			block.Header.Number, a.channelID, err)
	}
	return obm.GetLastConfig().GetIndex(), nil
}

func (a *BlockVerificationAssistant) verifyHeader(block *common.Block) error {
	if block == nil {
		return fmt.Errorf("block must be different from nil, channel=%s", a.channelID)
	}
	if block.Header == nil {
		return fmt.Errorf("invalid block, header must be different from nil, channel=%s", a.channelID)
	}

	expectedBlockNum := a.lastBlockHeader.Number + 1
	if expectedBlockNum != block.Header.Number {
		return fmt.Errorf("expected block number is [%d] but actual block number inside block is [%d]", expectedBlockNum, block.Header.Number)
	}

	if len(a.lastBlockHeaderHash) != 0 {
		if !bytes.Equal(block.Header.PreviousHash, a.lastBlockHeaderHash) {
			return fmt.Errorf("Header.PreviousHash of block [%d] is different from Hash(block.Header) of previous block, on channel [%s], received: %s, expected: %s",
				block.Header.Number, a.channelID, hex.EncodeToString(block.Header.PreviousHash), hex.EncodeToString(a.lastBlockHeaderHash))
		}
	}
	return nil
}
