/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package requestfilter

import "github.com/hyperledger/fabric-protos-go-apiv2/common"

// IsBatchedRequestType reports whether the router sends a request of the given type to the batchers: any supported
// type except CONFIG_UPDATE, which it sends to the consenters.
func IsBatchedRequestType(reqType common.HeaderType) bool {
	return IsSupportedRequestType(reqType) && reqType != common.HeaderType_CONFIG_UPDATE
}

// IsSupportedRequestType reports whether the router accepts a client request of the given type: any known type
// except CONFIG and ORDERER_TRANSACTION, which only the orderer creates, and DELIVER_SEEK_INFO, which is not
// broadcast.
func IsSupportedRequestType(reqType common.HeaderType) bool {
	if _, known := common.HeaderType_name[int32(reqType)]; !known {
		return false
	}
	switch reqType {
	case common.HeaderType_CONFIG, common.HeaderType_ORDERER_TRANSACTION, common.HeaderType_DELIVER_SEEK_INFO:
		return false
	default:
		return true
	}
}
