/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package configutil

import (
	"bytes"
	"errors"
	"slices"
	"time"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/common/crypto"
	"github.com/Chaguar/common/msp"
	mspMocks "github.com/Chaguar/orderer/common/msputils/mock"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/test/mocks"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
)

// SetPartyMSPs gives the bundle an orderer config whose consenter of each of the parties names mspID, and MSPs that
// stand in for the MSP mspID in a test that runs no MSP. They deserialize every identity, into one that expires as
// crypto.ExpiresAt finds from its certificate, as when the bundle has no MSPs, and verifies ECDSA signatures over
// SHA-256 with the key of its certificate, as the tests' signers sign. It is valid only if it names mspID and its
// certificate is one of validCerts. An identity of another MSP still deserializes, so that the deliver access
// control, which reads only its expiry, serves it as when the bundle has no MSPs.
func SetPartyMSPs(bundle *mocks.FakeConfigResources, mspID string, parties []types.PartyID, validCerts ...[]byte) {
	consenters := make([]*common.Consenter, 0, len(parties))
	for _, partyID := range parties {
		consenters = append(consenters, &common.Consenter{Id: uint32(partyID), MspId: mspID})
	}
	ordererConfig := &mocks.FakeOrdererConfig{}
	ordererConfig.ConsentersReturns(consenters)
	bundle.OrdererConfigReturns(ordererConfig, true)

	identities := &mspMocks.MSPManager{}
	identities.DeserializeIdentityStub = func(identity *msppb.Identity) (msp.Identity, error) {
		valid := identity.GetMspId() == mspID && slices.ContainsFunc(validCerts, func(validCert []byte) bool {
			return bytes.Equal(validCert, identity.GetCertificate())
		})
		return &certIdentity{cert: identity.GetCertificate(), valid: valid}, nil
	}
	bundle.MSPManagerReturns(identities)
}

// certIdentity is the identity of a PEM certificate, which verifies ECDSA signatures over SHA-256.
type certIdentity struct {
	msp.Identity
	cert  []byte
	valid bool
}

func (i *certIdentity) ExpiresAt() time.Time {
	return crypto.ExpiresAt(i.cert)
}

func (i *certIdentity) Validate() error {
	if !i.valid {
		return errors.New("the identity is not a valid identity of the MSP")
	}
	return nil
}

func (i *certIdentity) Verify(msg []byte, sig []byte) error {
	return verifyWithCert(i.cert, msg, sig)
}
