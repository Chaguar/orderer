/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package ecdsautil_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/Chaguar/common/common/util"
	"github.com/Chaguar/orderer/testutil/ecdsautil"
	"github.com/hyperledger/fabric-lib-go/bccsp/utils"
	"github.com/stretchr/testify/require"
)

func TestECDSASigner(t *testing.T) {
	// Generate a private key
	ecdsaPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := ecdsautil.ECDSASigner(*ecdsaPrivateKey)

	// Sign a message
	msg := []byte("foo")
	sig, err := signer.Sign(msg)
	require.NoError(t, err)

	// Verify the signature over the massage
	r, s, err := utils.UnmarshalECDSASignature(sig)
	require.NoError(t, err)
	verify := ecdsa.Verify(&(*ecdsa.PrivateKey)(&signer).PublicKey, util.ComputeSHA256(msg), r, s)
	require.True(t, verify)
}
