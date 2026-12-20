/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package state

import (
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/Chaguar/common/protoutil"
	stateprotos "github.com/Chaguar/orderer/node/protos/state"
	smartbft_types "github.com/hyperledger/SmartBFT/pkg/types"
	"google.golang.org/protobuf/proto"
)

// CompoundSig is a signature that includes 1+numBlocks signatures, by the same party.
// The Value and the Msg fields can be unmarshalled to an array of 1+numBlocks []byte slices, one for each signature.
// The first signature is on the proposal, the rest are on the block headers.
type CompoundSig smartbft_types.Signature

// UnPack extracts the individual signatures from the compound sig.
func (cSig CompoundSig) UnPack() ([]smartbft_types.Signature, error) {
	if len(cSig.Value) == 0 {
		return nil, errors.New("empty signature value")
	}
	var values [][]byte
	if _, err := asn1.Unmarshal(cSig.Value, &values); err != nil {
		return nil, fmt.Errorf("failed to unmarshal values: %w", err)
	}
	if len(values) == 0 {
		return nil, errors.New("zero signature values")
	}
	var msgs [][]byte
	if _, err := asn1.Unmarshal(cSig.Msg, &msgs); err != nil {
		return nil, fmt.Errorf("failed to unmarshal msgs: %w", err)
	}
	if len(msgs) == 0 {
		return nil, errors.New("zero signature msgs")
	}
	if len(msgs) != len(values) {
		return nil, fmt.Errorf("number of msgs (%d) does not match number of values (%d)", len(msgs), len(values))
	}

	var sigs []smartbft_types.Signature
	for i, v := range values {
		sig := smartbft_types.Signature{
			ID:    cSig.ID,
			Value: v,
			Msg:   msgs[i],
		}
		sigs = append(sigs, sig)
	}

	return sigs, nil
}

// CommitView returns the view in which the compound sig was made. The signature over the proposal carries it, in the
// orderer block metadata of its message.
func (cSig CompoundSig) CommitView() (uint64, error) {
	sigs, err := cSig.UnPack()
	if err != nil {
		return 0, err
	}
	proposalMsg := &protoutil.MessageToSign{}
	if err := proposalMsg.ASN1Unmarshal(sigs[0].Msg); err != nil {
		return 0, fmt.Errorf("failed to unmarshal the message over the proposal: %w", err)
	}
	return CommitViewOfProposalMetadata(proposalMsg.OrdererBlockMetadata)
}

// UnpackBlockHeaderSigs returns the unpacked block header signature matrix.
// The incoming array includes compound signatures, one for each party.
// Each compound signature includes 1+numBlocks signatures.
// The output 2D array includes for each block, the signatures of Q parties.
// In the first dimension is the block index, second dimensions is partyID. Proposal sig is dropped.
func UnpackBlockHeaderSigs(compoundSigs []smartbft_types.Signature, numBlocks int) ([][]smartbft_types.Signature, error) {
	if len(compoundSigs) == 0 {
		return nil, errors.New("zero compound sigs")
	}

	sigsBnP := make([][]smartbft_types.Signature, numBlocks)
	if numBlocks == 0 {
		return sigsBnP, nil
	}

	for i := 0; i < numBlocks; i++ {
		sigsBnP[i] = make([]smartbft_types.Signature, len(compoundSigs))
	}

	for partyIdx, cSig := range compoundSigs {
		partySigs, err := CompoundSig(cSig).UnPack()
		if err != nil {
			return nil, fmt.Errorf("failed to Unpack compound sig: %+v: %w", cSig, err)
		}
		if len(partySigs) != numBlocks+1 {
			return nil, fmt.Errorf("extracted %d signatures but expected %d, compound sig: %+v", len(partySigs), numBlocks+1, cSig)
		}

		for blockIdx, sig := range partySigs {
			if blockIdx == 0 {
				continue // This is the sig on the proposal, we don't need it
			}

			sigsBnP[blockIdx-1][partyIdx] = sig
		}
	}

	return sigsBnP, nil
}

// ProposalOrdererBlockMetadata returns the orderer block metadata that a consenter signs, in its message over a
// proposal, when it commits the proposal in commitView. Signing the view binds the signature to it: a proposal carried
// into a later view keeps its bytes, and the signatures of one decision must all be of one view.
func ProposalOrdererBlockMetadata(lastConfigIndex uint64, consenterMetadata []byte, commitView uint64) []byte {
	return protoutil.MarshalOrPanic(&stateprotos.OrdererBlockMetadata{
		LastConfig:        &stateprotos.LastConfig{Index: lastConfigIndex},
		ConsenterMetadata: consenterMetadata,
		CommitView:        proto.Uint64(commitView),
	})
}

// CommitViewOfProposalMetadata returns the commit view in the orderer block metadata of a message over a proposal. It
// returns an error if the metadata has no commit view.
func CommitViewOfProposalMetadata(ordererBlockMetadata []byte) (uint64, error) {
	md := &stateprotos.OrdererBlockMetadata{}
	if err := proto.Unmarshal(ordererBlockMetadata, md); err != nil {
		return 0, fmt.Errorf("failed to unmarshal the orderer block metadata: %w", err)
	}
	if md.CommitView == nil {
		return 0, errors.New("the orderer block metadata has no commit view")
	}
	return md.GetCommitView(), nil
}
