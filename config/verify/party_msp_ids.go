/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package verify

import (
	"errors"
	"fmt"
	"math"

	"github.com/Chaguar/common/common/channelconfig"
	arma_types "github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/crypto"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
)

// NewNodeSigVerifier returns a verifier of node signatures through the MSPs of bundle, without any node added.
func NewNodeSigVerifier(bundle channelconfig.Resources) (*crypto.NodeSigVerifier, error) {
	ordererConfig, exists := bundle.OrdererConfig()
	if !exists {
		return nil, errors.New("the config has no orderer section")
	}
	partyMSPIDs, err := PartyMSPIDs(ordererConfig.Consenters())
	if err != nil {
		return nil, fmt.Errorf("failed mapping the parties to their MSP IDs: %w", err)
	}
	return crypto.NewNodeSigVerifier(bundle.MSPManager(), partyMSPIDs), nil
}

// PartyMSPIDs maps each party to the MSP ID of its organization, as the consenter mapping of the orderer config
// declares it. Every node of a party is expected to have an identity of that organization's MSP, so the MSP ID is
// used for all of the party's nodes, not only its consenter. A party that is not in the consenter mapping is not in
// the map.
func PartyMSPIDs(consenters []*common.Consenter) (map[arma_types.PartyID]string, error) {
	partyMSPIDs := make(map[arma_types.PartyID]string, len(consenters))
	for _, consenter := range consenters {
		if consenter == nil {
			return nil, errors.New("consenter config is nil")
		}
		if consenter.Id > math.MaxUint16 {
			return nil, fmt.Errorf("consenter ID %d exceeds uint16 maximum %d", consenter.Id, math.MaxUint16)
		}

		partyID := arma_types.PartyID(consenter.Id)
		if _, exists := partyMSPIDs[partyID]; exists {
			return nil, fmt.Errorf("duplicate consenter ID %d", consenter.Id)
		}
		partyMSPIDs[partyID] = consenter.MspId
	}
	return partyMSPIDs, nil
}
