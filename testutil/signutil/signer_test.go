/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package signutil_test

import (
	"path/filepath"
	"testing"

	"github.com/Chaguar/common/api/types"
	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/common/policies"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/requestfilter"
	"github.com/Chaguar/orderer/common/requestfilter/mocks"
	"github.com/Chaguar/orderer/node/protos/comm"
	"github.com/Chaguar/orderer/testutil/signutil"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Scenario:
//  1. Generate a config block with an orderer org and a peer org, whose crypto material is ECDSA, Ed25519 or ML-DSA.
//  2. Load the signer of the orderer org's client user from its MSP directory.
//  3. Sign a transaction envelope padded to 32 KiB, and expect its size to be at most 32 KiB and at least 4 bytes
//     less.
//  4. Expect the router's signature filter to accept the envelope against /Channel/Writers.
//  5. Replace the signature with a signature of another message, and expect the filter to reject the envelope.
func TestSignerSatisfiesWritersPolicy(t *testing.T) {
	for _, keyAlgorithm := range []string{
		cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA44, cryptogen.MLDSA65, cryptogen.MLDSA87,
	} {
		t.Run(keyAlgorithm, func(t *testing.T) {
			dir := t.TempDir()
			block, err := cryptogen.CreateOrExtendConfigBlockWithCrypto(cryptogen.ConfigBlockParameters{
				TargetPath:         dir,
				ChannelID:          "arma",
				EnableNodeOUs:      true,
				PublicKeyAlgorithm: keyAlgorithm,
				ArmaMetaBytes:      []byte("arma"),
				Organizations: []cryptogen.OrganizationParameters{{
					Name:   "org1",
					Domain: "org1",
					OrdererEndpoints: []*types.OrdererEndpoint{
						{ID: 1, Host: "127.0.0.1", Port: 7050, API: []string{types.Broadcast}},
					},
					ConsenterNodes: []cryptogen.Node{
						{CommonName: "consenter", Hostname: "127.0.0.1:7051", SANS: []string{"127.0.0.1"}},
					},
				}, {
					// Without an application org, Application/Writers accepts any request, and so does
					// /Channel/Writers.
					Name:      "peer1",
					Domain:    "peer1",
					PeerNodes: []cryptogen.Node{{CommonName: "peer1", Hostname: "peer1", SANS: []string{"127.0.0.1"}}},
				}},
			})
			require.NoError(t, err)
			filter := writersSigFilter(t, block)

			mspDir := filepath.Join(dir, cryptogen.OrdererOrganizationsDir, "org1", cryptogen.UsersDir, "client@org1",
				cryptogen.MSPDir)
			signer, certBytes, err := signutil.LoadCryptoMaterialForSigner(mspDir)
			require.NoError(t, err)

			// Above the smallest ML-DSA-87 envelope, whose certificate is large.
			const envSize = 32 * 1024
			env := tx.PrepareSignedEnvelopeWithCertificate(0, envSize, make([]byte, 16), signer, certBytes, "org1")
			require.NotNil(t, env)
			// At most a few bytes short, as an ECDSA signature can be shorter than the largest one.
			require.LessOrEqual(t, proto.Size(env), envSize)
			require.GreaterOrEqual(t, proto.Size(env), envSize-4)
			_, err = filter.VerifyAndClassify(&comm.Request{Payload: env.Payload, Signature: env.Signature})
			require.NoError(t, err)

			otherSignature, err := signer.Sign([]byte("another message"))
			require.NoError(t, err)
			_, err = filter.VerifyAndClassify(&comm.Request{Payload: env.Payload, Signature: otherSignature})
			require.ErrorContains(t, err, "signature did not satisfy policy /Channel/Writers")
		})
	}
}

// writersSigFilter returns the router's signature filter for /Channel/Writers, over the policies of the config in
// block, with client signature verification required.
func writersSigFilter(t *testing.T, block *common.Block) *requestfilter.SigFilter {
	t.Helper()
	env, err := protoutil.ExtractEnvelope(block, 0)
	require.NoError(t, err)
	bundle, err := channelconfig.NewBundleFromEnvelope(env, factory.GetDefault())
	require.NoError(t, err)

	filterConfig := &mocks.FakeFilterConfig{}
	filterConfig.GetChannelIDReturns("arma")
	filterConfig.GetClientSignatureVerificationRequiredReturns(true)
	filterConfig.GetPolicyManagerReturns(bundle.PolicyManager())
	return requestfilter.NewSigFilter(filterConfig, policies.ChannelWriters)
}
