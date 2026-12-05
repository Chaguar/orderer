/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package verify_test

import (
	"fmt"
	"math"
	"testing"

	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/config/verify"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
)

func TestPartyMSPIDs(t *testing.T) {
	partyMSPIDs, err := verify.PartyMSPIDs([]*common.Consenter{
		{Id: 1, MspId: "org1"},
		{Id: 2, MspId: "org2"},
	})
	require.NoError(t, err)
	require.Equal(t, map[types.PartyID]string{1: "org1", 2: "org2"}, partyMSPIDs)

	// A party that is not in the consenter mapping is not in the map.
	_, exists := partyMSPIDs[3]
	require.False(t, exists)
}

func TestPartyMSPIDsErrors(t *testing.T) {
	for _, tc := range []struct {
		name       string
		consenters []*common.Consenter
		errMsg     string
	}{
		{
			name:       "nil consenter",
			consenters: []*common.Consenter{{Id: 1, MspId: "org1"}, nil},
			errMsg:     "consenter config is nil",
		},
		{
			name:       "duplicate consenter ID",
			consenters: []*common.Consenter{{Id: 1, MspId: "org1"}, {Id: 1, MspId: "org2"}},
			errMsg:     "duplicate consenter ID 1",
		},
		{
			name:       "consenter ID exceeds uint16",
			consenters: []*common.Consenter{{Id: math.MaxUint16 + 1, MspId: "org1"}},
			errMsg:     fmt.Sprintf("consenter ID %d exceeds uint16 maximum %d", math.MaxUint16+1, math.MaxUint16),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verify.PartyMSPIDs(tc.consenters)
			require.EqualError(t, err, tc.errMsg)
		})
	}
}
