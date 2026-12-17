/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package deliverclient

import (
	"errors"
	"fmt"

	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/common/policies"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
)

// BlockSigVerifierFunc verifies the consenters' signatures over a block, given its header and metadata, and returns
// the block's SIGNATURES metadata with only the signatures that verified.
type BlockSigVerifierFunc func(header *common.BlockHeader, metadata *common.BlockMetadata) (*common.Metadata, error)

func createErrorFunc(err error) BlockSigVerifierFunc {
	err = fmt.Errorf("failed to initialize block verifier function: %w", err)
	return func(_ *common.BlockHeader, _ *common.BlockMetadata) (*common.Metadata, error) {
		return nil, err
	}
}

// BlockVerifierAssembler creates a BlockVerifier out of a config envelope
type BlockVerifierAssembler struct {
	Logger *flogging.FabricLogger
	BCCSP  bccsp.BCCSP
}

// VerifierFromConfig creates a BlockVerifier from the given configuration.
func (bva *BlockVerifierAssembler) VerifierFromConfig(
	configuration *common.ConfigEnvelope,
	channel string,
) (BlockSigVerifierFunc, error) {
	bundle, err := channelconfig.NewBundle(channel, configuration.Config, bva.BCCSP)
	if err != nil {
		return createErrorFunc(err), err
	}

	policy, exists := bundle.PolicyManager().GetPolicy(policies.BlockValidation)
	if !exists {
		err := fmt.Errorf("no `%s` policy in config block", policies.BlockValidation)
		return createErrorFunc(err), err
	}

	cfg, ok := bundle.OrdererConfig()
	if !ok {
		err := errors.New("no orderer section in config block")
		return createErrorFunc(err), err
	}

	v := &blockSigVerifier{policy: policy, consenters: cfg.Consenters(), deserializer: bundle.MSPManager()}
	return v.verify, nil
}

// blockSigVerifier verifies the consenters' signatures over a block, as Fabric's protoutil.BlockSigVerifier does, but
// it reports which signatures verified, so that the others are not stored.
type blockSigVerifier struct {
	policy       policies.Policy
	consenters   []*common.Consenter
	deserializer msp.IdentityDeserializer
}

// verify returns the block's SIGNATURES metadata with only the signatures that verified, if they satisfy the policy.
// A signature is dropped if it is not identified by a consenter ID as the consenters sign, if its consenter already
// signed, or if it does not verify over the block header and the signed orderer metadata.
func (v *blockSigVerifier) verify(
	header *common.BlockHeader,
	metadata *common.BlockMetadata,
) (*common.Metadata, error) {
	md, err := protoutil.UnmarshalBlockMetadataSignatures(metadata.GetMetadata())
	if err != nil {
		return nil, err
	}

	blockHeaderBytes := protoutil.BlockHeaderBytes(header)
	candidates := make([]*common.MetadataSignature, 0, len(md.Signatures))
	signers := make([][]*protoutil.SignedData, 0, len(md.Signatures))
	for _, sig := range md.Signatures {
		identity := v.signerIdentity(sig)
		if identity == nil {
			continue
		}
		candidates = append(candidates, sig)
		signers = append(signers, []*protoutil.SignedData{{
			Identity: identity,
			Data: protoutil.MessageToSign{
				IdentifierHeader:     sig.IdentifierHeader,
				BlockHeader:          blockHeaderBytes,
				OrdererBlockMetadata: md.Value,
			}.ASN1MarshalOrPanic(),
			Signature: sig.Signature,
		}})
	}

	valid, identities := ValidSignatures(signers, v.deserializer)
	if err := v.policy.EvaluateIdentities(identities); err != nil {
		return nil, err
	}

	verified := &common.Metadata{Value: md.Value, Signatures: make([]*common.MetadataSignature, 0, len(valid))}
	for _, i := range valid {
		verified.Signatures = append(verified.Signatures, candidates[i])
	}
	return verified, nil
}

// signerIdentity returns the identity of the consenter that made the signature, or nil if the signature is not
// identified by the ID of a consenter, the way the consenters sign.
func (v *blockSigVerifier) signerIdentity(sig *common.MetadataSignature) *msppb.Identity {
	if sig == nil || len(sig.SignatureHeader) > 0 {
		return nil
	}
	identifierHeader, err := protoutil.UnmarshalIdentifierHeader(sig.IdentifierHeader)
	if err != nil {
		return nil
	}
	for _, consenter := range v.consenters {
		if consenter.Id == identifierHeader.GetIdentifier() {
			return msppb.NewIdentity(consenter.MspId, consenter.Identity)
		}
	}
	return nil
}

// ValidSignatures returns the indexes of the signers whose signatures all verify, in order, together with their
// identities. Each entry of signers holds the signatures one signer made, all with the same identity. Only the first
// signer with a given identity is considered, so that repeats cost no verification. A signer is left out if it made
// no signature, if a signature is nil, if its identity does not deserialize, if one of its signatures does not
// verify, or if an earlier signer has the same identity. Evaluating a policy with the returned identities is then the
// same as evaluating it with the signatures of the valid signers, and the signers that are left out can be dropped.
func ValidSignatures(
	signers [][]*protoutil.SignedData,
	deserializer msp.IdentityDeserializer,
) ([]int, []msp.Identity) {
	var valid []int
	var identities []msp.Identity
	seen := make(map[msp.IdentityIdentifier]struct{}, len(signers))
	for i, signatures := range signers {
		if len(signatures) == 0 || signatures[0] == nil {
			continue
		}
		identity, err := deserializer.DeserializeIdentity(signatures[0].Identity)
		if err != nil {
			continue
		}
		key := *identity.GetIdentifier()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if !allVerify(identity, signatures) {
			continue
		}
		valid = append(valid, i)
		identities = append(identities, identity)
	}
	return valid, identities
}

// allVerify reports whether every one of the signatures is made by the identity.
func allVerify(identity msp.Identity, signatures []*protoutil.SignedData) bool {
	for _, sd := range signatures {
		if sd == nil || identity.Verify(sd.Data, sd.Signature) != nil {
			return false
		}
	}
	return true
}
