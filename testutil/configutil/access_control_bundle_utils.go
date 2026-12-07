/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package configutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/utils/certificate"
	mspMocks "github.com/Chaguar/orderer/common/msputils/mock"
	policyMocks "github.com/Chaguar/orderer/common/policy/mocks"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/test/mocks"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/stretchr/testify/require"
)

// AdmitSigners makes every policy of the bundle admit a request signed with one of the given
// certificates, or every request when none is given. It stands in for the policies of the
// configuration in a test that runs no MSP: a request must carry one of the certificates, and its
// signature must verify against the key of that certificate.
func AdmitSigners(bundle *mocks.FakeConfigResources, signCerts ...[]byte) {
	policy := &policyMocks.FakePolicyEvaluator{}
	policy.EvaluateSignedDataStub = func(signedData []*protoutil.SignedData) error {
		if len(signCerts) == 0 {
			return nil
		}

		for _, data := range signedData {
			if signedByOneOf(data, signCerts) {
				return nil
			}
		}

		return errors.New("the request is signed with no certificate the policy admits")
	}

	policyManager := &policyMocks.FakePolicyManager{}
	policyManager.GetPolicyReturns(policy, true)
	bundle.PolicyManagerReturns(policyManager)
}

// signedByOneOf reports whether the request carries one of the certificates, and its signature
// verifies against the key of that certificate.
func signedByOneOf(data *protoutil.SignedData, signCerts [][]byte) bool {
	certPEM := data.Identity.GetCertificate()
	for _, signCert := range signCerts {
		if !bytes.Equal(certPEM, signCert) {
			continue
		}

		return verifyWithCert(signCert, data.Data, data.Signature) == nil
	}

	return false
}

// verifyWithCert verifies that sig is an ECDSA signature over the SHA-256 of msg by the key of the PEM certificate
// cert, as the tests' signers sign.
func verifyWithCert(cert []byte, msg []byte, sig []byte) error {
	parsed, err := utils.Parsex509Cert(cert)
	if err != nil {
		return err
	}
	publicKey, ok := parsed.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("unsupported public key type %T", parsed.PublicKey)
	}
	digest := sha256.Sum256(msg)
	if !ecdsa.VerifyASN1(publicKey, digest[:], sig) {
		return errors.New("the signature is invalid")
	}
	return nil
}

// ResolveCertIDs makes the MSPs of the bundle resolve the certificate ID of each of the given
// certificates, under mspID, to an identity that expires with that certificate. Any other identity
// does not resolve.
func ResolveCertIDs(t *testing.T, bundle *mocks.FakeConfigResources, mspID string, certs ...[]byte) {
	t.Helper()

	known := make(map[msp.IdentityIdentifier]time.Time, len(certs))
	for _, cert := range certs {
		digest, err := certificate.DigestPemContent(cert, bccsp.SHA256)
		require.NoError(t, err)
		parsed, err := utils.Parsex509Cert(cert)
		require.NoError(t, err)

		known[msp.IdentityIdentifier{Mspid: mspID, Id: hex.EncodeToString(digest)}] = parsed.NotAfter
	}

	identities := &mspMocks.MSPManager{}
	identities.DeserializeIdentityStub = func(identity *msppb.Identity) (msp.Identity, error) {
		expiry, ok := known[msp.IdentityIdentifier{Mspid: identity.GetMspId(), Id: identity.GetCertificateId()}]
		if !ok {
			return nil, errors.New("identity is unknown")
		}

		return &expiringIdentity{expiresAt: expiry}, nil
	}
	bundle.MSPManagerReturns(identities)
}

// expiringIdentity is an identity of which only the expiry is known.
type expiringIdentity struct {
	msp.Identity
	expiresAt time.Time
}

func (i *expiringIdentity) ExpiresAt() time.Time {
	return i.expiresAt
}
