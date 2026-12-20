/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package synchronizer

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/common/policies"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/orderer/common/deliverclient"
	"github.com/Chaguar/orderer/node/consensus/state"
	smartbft_types "github.com/hyperledger/SmartBFT/pkg/types"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
)

// SigVerifierFunc verifies the signatures of a consenter block and returns the signatures that verified.
type SigVerifierFunc func(block *common.Block, verifyData bool) ([]smartbft_types.Signature, error)

func createErrorFunc(err error) SigVerifierFunc {
	err = fmt.Errorf("failed to initialize sig verifier function: %w", err)
	return func(_ *common.Block, _ bool) ([]smartbft_types.Signature, error) {
		return nil, err
	}
}

// SigVerifierCreator creates a SigVerifier out of a config envelope
type SigVerifierCreator struct {
	Logger *flogging.FabricLogger
	BCCSP  bccsp.BCCSP
}

// SigVerifierFromConfig creates a SigVerifier from the given configuration.
func (svc *SigVerifierCreator) SigVerifierFromConfig(configuration *common.ConfigEnvelope, channel string, configBlockNum uint64) (SigVerifierFunc, error) {
	if configuration == nil {
		err := errors.New("nil configuration")
		return createErrorFunc(err), err
	}

	bundle, err := channelconfig.NewBundle(channel, configuration.Config, svc.BCCSP)
	if err != nil {
		return createErrorFunc(err), err
	}

	policy, exists := bundle.PolicyManager().GetPolicy(policies.BlockValidation)
	if !exists {
		err := fmt.Errorf("no `%s` policy in config block", policies.BlockValidation)
		return createErrorFunc(err), err
	}

	var consenters []*common.Consenter
	cfg, ok := bundle.OrdererConfig()
	if !ok {
		err := errors.New("no orderer section in config block")
		return createErrorFunc(err), err
	}
	consenters = cfg.Consenters()

	bsv := &BlockSigVerifier{
		Policy:         policy,
		Consenters:     consenters,
		Deserializer:   bundle.MSPManager(),
		Logger:         svc.Logger,
		ConfigBlockNum: configBlockNum,
	}

	return bsv.Verify, nil
}

//go:generate counterfeiter -o mocks/policy.go . policy
type policy interface { // copied from common.policies to avoid circular import.
	// EvaluateIdentities takes an array of identities and evaluates whether
	// they satisfy the policy
	EvaluateIdentities(identities []msp.Identity) error
}

// BlockSigVerifier can be used to verify signatures over blocks using the given policy.
type BlockSigVerifier struct {
	Policy         policy
	Consenters     []*common.Consenter
	Deserializer   msp.IdentityDeserializer
	Logger         *flogging.FabricLogger
	ConfigBlockNum uint64
}

// Verify verifies a consenter block's signatures using the verifier's policy, and returns the signatures that
// verified. A signature verifies if each of its parts, the one over the proposal and, if verifyData is set, the ones
// over the available common blocks, is made by its consenter over the message computed from the block. A repeated
// signature of a consenter is dropped too. The signatures of a decision must all be of the view it was committed in,
// so the signatures are grouped by the commit view in their message over the proposal, and the block is accepted by
// the signatures of the lowest view that satisfy the policy; the signatures of other views are dropped.
func (v *BlockSigVerifier) Verify(consenterBlock *common.Block, verifyData bool) ([]smartbft_types.Signature, error) {
	if consenterBlock == nil {
		return nil, errors.New("consenter block is nil")
	}
	if consenterBlock.Header == nil {
		return nil, errors.New("consenter block header is nil")
	}
	if consenterBlock.Metadata == nil || consenterBlock.Metadata.Metadata == nil {
		return nil, errors.New("consenter block metadata is nil")
	}
	if len(consenterBlock.Metadata.Metadata) < len(common.BlockMetadataIndex_name) {
		return nil, errors.New("consenter block metadata len is less than expected")
	}
	if verifyData {
		if consenterBlock.Data == nil || len(consenterBlock.Data.Data) == 0 {
			return nil, errors.New("consenter block data is nil or empty")
		}
	}

	// Extract signatures from metadata
	sigsBytes := consenterBlock.Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES]
	sigs, err := state.BytesToDecisionSignatures(sigsBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize signatures from metadata: %w", err)
	}

	// Pre-calculate the header bytes for proposal signature
	blockHeaderBytes := protoutil.BlockHeaderBytes(consenterBlock.GetHeader())

	// Pre-calculate orderer block metadata for proposal signature
	proposalMetadata := consenterBlock.Metadata.Metadata[common.BlockMetadataIndex_ORDERER]
	lastConfigIndex, err := state.GetLastConfigIndexFromConsenterBlock(consenterBlock)
	if err != nil {
		return nil, fmt.Errorf("failed to get last config index from consenter block: %w", err)
	}

	var hdr state.Header
	var availableCommonBlocksHeaderBytes [][]byte
	var ordererBlockMetadata [][]byte
	if verifyData {
		proposalBytes := consenterBlock.Data.Data[0]
		proposal, err := state.BytesToProposal(proposalBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to deserialize proposal from block data: %w", err)
		}
		if err := hdr.Deserialize(proposal.Header); err != nil {
			return nil, fmt.Errorf("failed deserializing proposal header: %w", err)
		}
		// Pre-calculate the available common blocks block header bytes
		availableCommonBlocksHeaderBytes = make([][]byte, 0, len(hdr.AvailableCommonBlocks))
		for i, availableBlock := range hdr.AvailableCommonBlocks {
			if availableBlock.Header == nil {
				return nil, fmt.Errorf("available common block header is nil at index %d", i)
			}
			availableCommonBlocksHeaderBytes = append(availableCommonBlocksHeaderBytes, protoutil.BlockHeaderBytes(availableBlock.GetHeader()))
		}

		// Pre-calculate orderer block metadata
		ordererBlockMetadata = make([][]byte, 0, len(hdr.AvailableCommonBlocks))
		lastConfigNum := v.ConfigBlockNum
		for i, availableBlock := range hdr.AvailableCommonBlocks {
			if availableBlock.Metadata == nil {
				return nil, fmt.Errorf("available common block metadata is nil at index %d", i)
			}
			if len(availableBlock.Metadata.Metadata) <= int(common.BlockMetadataIndex_ORDERER) {
				return nil, fmt.Errorf("available common block metadata is missing ORDERER entry at index %d", i)
			}
			if protoutil.IsConfigBlock(availableBlock) {
				lastConfigNum = availableBlock.Header.Number
			}
			ordererBlockMetadata = append(ordererBlockMetadata, protoutil.MarshalOrPanic(&common.OrdererBlockMetadata{
				LastConfig:        &common.LastConfig{Index: lastConfigNum},
				ConsenterMetadata: availableBlock.Metadata.Metadata[common.BlockMetadataIndex_ORDERER],
			}))
		}
	}

	views := make(map[uint64]*viewSignatures)
	for _, sig := range sigs {
		var values [][]byte
		if _, err := asn1.Unmarshal(sig.Value, &values); err != nil {
			v.Logger.Warnf("failed to unmarshal signature values with id %d; err: %s", sig.ID, err)
			continue
		}
		var msgs [][]byte
		if _, err := asn1.Unmarshal(sig.Msg, &msgs); err != nil {
			v.Logger.Warnf("failed to unmarshal signature msgs with id %d; err: %s", sig.ID, err)
			continue
		}
		if len(msgs) != len(values) {
			v.Logger.Warnf("signature with id %d has different number of values and msgs", sig.ID)
			continue
		}
		if len(msgs) == 0 {
			v.Logger.Warnf("signature with id %d has no messages", sig.ID)
			continue
		}
		if verifyData {
			if len(msgs) != len(hdr.AvailableCommonBlocks)+1 {
				v.Logger.Warnf("signature with id %d has different number of messages than available common blocks", sig.ID)
				continue
			}
		}
		proposalMsg := &protoutil.MessageToSign{}
		if err := proposalMsg.ASN1Unmarshal(msgs[0]); err != nil {
			v.Logger.Warnf("failed to unmarshal the first signature msg with id %d; err: %s", sig.ID, err)
			continue
		}
		// verify proposal message identifier header
		idHeader, err := protoutil.UnmarshalIdentifierHeader(proposalMsg.IdentifierHeader)
		if err != nil {
			v.Logger.Warnf("failed to unmarshal identifier header from proposal message; err: %s", err)
			continue
		}
		if uint64(idHeader.GetIdentifier()) != sig.ID {
			v.Logger.Warnf("signature ID %d does not match identifier header ID %d in proposal message", sig.ID, idHeader.GetIdentifier())
			continue
		}
		signerIdentity := v.searchConsenterIdentityByID(idHeader.GetIdentifier())
		if signerIdentity == nil {
			v.Logger.Warnf("signature with id %d has unknown consenter identity", sig.ID)
			continue
		}

		commitView, err := state.CommitViewOfProposalMetadata(proposalMsg.OrdererBlockMetadata)
		if err != nil {
			v.Logger.Warnf("first signature msg with id %d has no commit view; err: %s", sig.ID, err)
			continue
		}
		computedMsg := &protoutil.MessageToSign{
			IdentifierHeader:     proposalMsg.IdentifierHeader,
			BlockHeader:          blockHeaderBytes,
			OrdererBlockMetadata: state.ProposalOrdererBlockMetadata(lastConfigIndex, proposalMetadata, commitView),
		}
		marshaledComputedMsg := computedMsg.ASN1MarshalOrPanic()
		if !bytes.Equal(marshaledComputedMsg, msgs[0]) {
			v.Logger.Warnf("first signature msg with id %d does not match computed message", sig.ID)
			continue
		}
		signatures := []*protoutil.SignedData{{
			Identity:  signerIdentity,
			Data:      marshaledComputedMsg,
			Signature: values[0],
		}}

		if verifyData {
			blocksSignatures, err := v.collectBlocksSignatures(
				msgs[1:], values[1:], availableCommonBlocksHeaderBytes, ordererBlockMetadata, sig.ID,
			)
			if err != nil {
				v.Logger.Warnf("failed to collect signatures for all blocks with signer id %d; err: %s", sig.ID, err)
				continue
			}
			signatures = append(signatures, blocksSignatures...)
		}

		if views[commitView] == nil {
			views[commitView] = &viewSignatures{}
		}
		views[commitView].add(sig, signatures)
	}

	blockNum := consenterBlock.GetHeader().GetNumber()
	if len(views) == 0 {
		// No signature is of any view; evaluate the policy on none, for its error.
		return v.verifyView(&viewSignatures{}, blockNum)
	}
	// The views a sender can make up are not bounded, so only the error of the view with the most signatures, the
	// lowest one if several have as many, is reported.
	var mostSigned uint64
	var mostSignedErr error
	for _, view := range slices.Sorted(maps.Keys(views)) {
		verified, err := v.verifyView(views[view], blockNum)
		if err == nil {
			return verified, nil
		}
		if mostSignedErr == nil || len(views[view].candidates) > len(views[mostSigned].candidates) {
			mostSigned, mostSignedErr = view, err
		}
	}
	return nil, fmt.Errorf("no view's signatures satisfy the policy, of %d views; view %d, with the most signatures: %w",
		len(views), mostSigned, mostSignedErr)
}

// verifyView verifies the signatures of one view, and returns those that verified if they satisfy the policy.
func (v *BlockSigVerifier) verifyView(view *viewSignatures, blockNum uint64) ([]smartbft_types.Signature, error) {
	valid, identities := deliverclient.ValidSignatures(view.signers, v.Deserializer)
	if err := v.Policy.EvaluateIdentities(identities); err != nil {
		return nil, fmt.Errorf("failed to evaluate the signatures of block ID %d: %w", blockNum, err)
	}

	verified := make([]smartbft_types.Signature, 0, len(valid))
	for _, i := range valid {
		verified = append(verified, view.candidates[i])
	}
	return verified, nil
}

func (v *BlockSigVerifier) searchConsenterIdentityByID(identifier uint32) *msppb.Identity {
	for _, consenter := range v.Consenters {
		if consenter.Id == identifier {
			return msppb.NewIdentity(consenter.MspId, consenter.Identity)
		}
	}
	return nil
}

func (v *BlockSigVerifier) collectBlocksSignatures(msgs, values, blockHeaderBytes, ordererBlockMetadata [][]byte, id uint64) ([]*protoutil.SignedData, error) {
	if len(msgs) != len(values) || len(msgs) != len(blockHeaderBytes) || len(msgs) != len(ordererBlockMetadata) {
		return nil, fmt.Errorf("the length of the msgs, values, blockHeaderBytes and ordererBlockMetadata slices are not equal for signature id %d", id)
	}
	signatureSet := make([]*protoutil.SignedData, 0, len(msgs))
	for i, msg := range msgs {
		signedMsg := &protoutil.MessageToSign{}
		if err := signedMsg.ASN1Unmarshal(msg); err != nil {
			return nil, fmt.Errorf("failed to unmarshal the signature msg in index %d with id %d: %w", i, id, err)
		}
		// verify message identifier header
		idHeader, err := protoutil.UnmarshalIdentifierHeader(signedMsg.IdentifierHeader)
		if err != nil {
			return nil, fmt.Errorf("failed to unmarshal identifier header from the signature msg in index %d with id %d: %w", i, id, err)
		}
		if uint64(idHeader.GetIdentifier()) != id {
			return nil, fmt.Errorf("signature ID %d does not match identifier header ID %d in signature msg in index %d", id, idHeader.GetIdentifier(), i)
		}
		signerIdentity := v.searchConsenterIdentityByID(idHeader.GetIdentifier())
		if signerIdentity == nil {
			return nil, fmt.Errorf("signature with id %d has unknown consenter identity", id)
		}
		computedMsg := &protoutil.MessageToSign{
			IdentifierHeader:     signedMsg.IdentifierHeader,
			BlockHeader:          blockHeaderBytes[i],
			OrdererBlockMetadata: ordererBlockMetadata[i],
		}
		marshaledComputedMsg := computedMsg.ASN1MarshalOrPanic()
		if !bytes.Equal(marshaledComputedMsg, msg) {
			return nil, fmt.Errorf("signature msg in index %d with id %d does not match computed message", i, id)
		}
		signatureSet = append(signatureSet, &protoutil.SignedData{
			Identity:  signerIdentity,
			Data:      marshaledComputedMsg,
			Signature: values[i],
		})
	}
	return signatureSet, nil
}

// viewSignatures are the signatures of a block that were made in one view, with the signed data of the parts of each.
type viewSignatures struct {
	candidates []smartbft_types.Signature
	signers    [][]*protoutil.SignedData
}

func (vs *viewSignatures) add(sig smartbft_types.Signature, parts []*protoutil.SignedData) {
	vs.candidates = append(vs.candidates, sig)
	vs.signers = append(vs.signers, parts)
}
