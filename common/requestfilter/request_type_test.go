/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package requestfilter_test

import (
	"testing"

	"github.com/Chaguar/orderer/common/requestfilter"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
)

func TestRequestTypes(t *testing.T) {
	for _, tc := range []struct {
		reqType   common.HeaderType
		supported bool
		batched   bool
	}{
		{reqType: common.HeaderType_MESSAGE, supported: true, batched: true},
		{reqType: common.HeaderType_ENDORSER_TRANSACTION, supported: true, batched: true},
		{reqType: common.HeaderType_CHAINCODE_PACKAGE, supported: true, batched: true},
		{reqType: common.HeaderType_CONFIG_UPDATE, supported: true, batched: false},
		{reqType: common.HeaderType_CONFIG, supported: false, batched: false},
		{reqType: common.HeaderType_ORDERER_TRANSACTION, supported: false, batched: false},
		{reqType: common.HeaderType_DELIVER_SEEK_INFO, supported: false, batched: false},
		{reqType: common.HeaderType(1000), supported: false, batched: false},
		{reqType: common.HeaderType(-1), supported: false, batched: false},
	} {
		require.Equal(t, tc.supported, requestfilter.IsSupportedRequestType(tc.reqType), tc.reqType)
		require.Equal(t, tc.batched, requestfilter.IsBatchedRequestType(tc.reqType), tc.reqType)
	}
}
