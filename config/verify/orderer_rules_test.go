/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package verify_test

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/protoutil/identity"
	mockSigner "github.com/Chaguar/common/protoutil/identity/mocks"
	"github.com/Chaguar/orderer/common/policy"
	"github.com/Chaguar/orderer/common/requestfilter"
	mocksVerifier "github.com/Chaguar/orderer/common/requestfilter/mocks"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config/verify"
	"github.com/Chaguar/orderer/node/protos/comm"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/configutil"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestValidateNewConfig(t *testing.T) {
	for _, keyAlgorithm := range []string{"ecdsa", "ed25519", "mldsa65"} {
		t.Run(keyAlgorithm, func(t *testing.T) {
			_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 1, "--keyAlgorithm", keyAlgorithm)
			or := verify.DefaultOrdererRules{}
			require.NoError(t, or.ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1)))
		})
	}
}

// TestProposeConfigUpdate_SetsTxIDOnConfigEnvelope verifies that the outer CONFIG
// envelope the consenter signs carries a TxId matching its own creator and nonce, so the
// Committer can track the config TX's processing.
func TestProposeConfigUpdate_SetsTxIDOnConfigEnvelope(t *testing.T) {
	dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 1)
	bccsp := factory.GetDefault()

	updatePb := builder.UpdateBatchTimeouts(t, configutil.NewBatchTimeoutsConfig(
		configutil.BatchTimeoutsConfigName.BatchCreationTimeout, "1s",
	))
	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	cfgReq, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	payload, err := protoutil.UnmarshalPayload(cfgReq.Payload)
	require.NoError(t, err)
	chdr, err := protoutil.UnmarshalChannelHeader(payload.Header.ChannelHeader)
	require.NoError(t, err)
	shdr, err := protoutil.UnmarshalSignatureHeader(payload.Header.SignatureHeader)
	require.NoError(t, err)

	require.Equal(t, int32(common.HeaderType_CONFIG), chdr.Type)
	require.NotEmpty(t, chdr.TxId, "outer config envelope should carry a TxId")
	require.Equal(t, protoutil.ComputeTxID(shdr.Nonce, shdr.Creator), chdr.TxId)
}

func TestValidateNewConfig_InvalidTimeout(t *testing.T) {
	dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 1)

	bccsp := factory.GetDefault()

	// update the batch timeout to an invalid value
	updatePb := builder.UpdateBatchTimeouts(t, configutil.NewBatchTimeoutsConfig(configutil.BatchTimeoutsConfigName.BatchCreationTimeout, "0s"))
	require.NotEmpty(t, updatePb)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	env := &common.Envelope{
		Payload:   nextCfgEnv.Payload,
		Signature: nextCfgEnv.Signature,
	}

	or := verify.DefaultOrdererRules{}
	err = or.ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))

	require.Error(t, err)
	require.Contains(t, err.Error(), "batch creation timeout")
}

func TestValidateNewConfig_BFTParams(t *testing.T) {
	dir, env, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 1)

	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()
	partyID := types.PartyID(1)

	// validate the initial config
	require.NoError(t, or.ValidateNewConfig(env, bccsp, partyID))

	// set an invalid smartbft config value
	updatePb := builder.UpdateSmartBFTConfig(t, configutil.NewSmartBFTConfig(configutil.SmartBFTConfigName.LeaderHeartbeatCount, "0"))
	require.NotEmpty(t, updatePb)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	env = &common.Envelope{
		Payload:   nextCfgEnv.Payload,
		Signature: nextCfgEnv.Signature,
	}

	// validate the new config, expect error
	err = or.ValidateNewConfig(env, bccsp, partyID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "smartbft config validation failed")
}

func TestValidateNewConfig_NilBatchSize(t *testing.T) {
	_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 1)

	env = updateSharedConfig(t, env, func(shared *ordererpb.SharedConfig) {
		shared.BatchingConfig.BatchSize = nil
	})

	err := (&verify.DefaultOrdererRules{}).ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
	require.EqualError(t, err, "batch size differs between shared and orderer config")
}

func TestValidateNewConfig_InvalidRequestMaxBytes(t *testing.T) {
	dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 1)

	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()

	// set smartbft RequestMaxBytes to a value smaller than BatchingConfig RequestMaxBytes
	updatePb := builder.UpdateSmartBFTConfig(t, configutil.NewSmartBFTConfig(configutil.SmartBFTConfigName.RequestMaxBytes, "1"))
	require.NotEmpty(t, updatePb)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1}, 1, updatePb)
	req := &comm.Request{
		Payload:   updateEnv.Payload,
		Signature: updateEnv.Signature,
	}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	env := &common.Envelope{
		Payload:   nextCfgEnv.Payload,
		Signature: nextCfgEnv.Signature,
	}

	err = or.ValidateNewConfig(env, bccsp, types.PartyID(1))
	require.Error(t, err)
	require.Contains(t, err.Error(), "smartbft RequestMaxBytes must be equal or greater than BatchingConfig RequestMaxBytes")
}

func TestValidateNewConfig_BatchingBytesAboveInternalLimit(t *testing.T) {
	dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 1)
	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()

	validateUpdate := func(updatePb []byte) error {
		updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1}, 1, updatePb)
		req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}
		nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
		require.NoError(t, err)
		env := &common.Envelope{Payload: nextCfgEnv.Payload, Signature: nextCfgEnv.Signature}
		return or.ValidateNewConfig(env, bccsp, types.PartyID(1))
	}

	// set smartbft RequestBatchMaxBytes to 100MB, above the internal connections limit minus the margin, expect error
	err := validateUpdate(builder.UpdateSmartBFTConfig(t, configutil.NewSmartBFTConfig(configutil.SmartBFTConfigName.RequestBatchMaxBytes, "104857600")))
	require.ErrorContains(t, err, "smartbft RequestBatchMaxBytes + RequestMaxBytes must not exceed")

	// set RequestMaxBytes to 100MB, above the internal connections limit minus the margin, expect error
	err = validateUpdate(builder.UpdateBatchRequestMaxBytes(t, 100*1024*1024))
	require.ErrorContains(t, err, "BatchingConfig RequestMaxBytes must not exceed")

	// set AbsoluteMaxBytes to 100MB, above the internal connections limit minus the margin, expect error
	err = validateUpdate(builder.UpdateBatchSizeConfig(t, configutil.NewBatchSizeConfig(configutil.BatchSizeConfigName.AbsoluteMaxBytes, 100*1024*1024)))
	require.ErrorContains(t, err, "BatchSize AbsoluteMaxBytes must not exceed")
}

func TestValidateNewConfig_InvalidOrdererEndpoint(t *testing.T) {
	_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 1)

	payload, err := protoutil.UnmarshalPayload(env.Payload)
	require.NoError(t, err)

	cfgEnv := &common.ConfigEnvelope{}
	require.NoError(t, proto.Unmarshal(payload.Data, cfgEnv))

	endpointsVal := cfgEnv.Config.ChannelGroup.Groups["Orderer"].Groups["org1"].Values["Endpoints"]

	oa := &common.OrdererAddresses{}
	require.NoError(t, proto.Unmarshal(endpointsVal.Value, oa))

	// remove broadcast
	var addresses []string
	for _, a := range oa.Addresses {
		if !strings.Contains(a, ",broadcast,") {
			addresses = append(addresses, a)
		}
	}
	oa.Addresses = addresses
	endpointsVal.Value, err = proto.Marshal(oa)
	require.NoError(t, err)

	payload.Data, err = proto.Marshal(cfgEnv)
	require.NoError(t, err)

	env.Payload, err = proto.Marshal(payload)
	require.NoError(t, err)

	or := verify.DefaultOrdererRules{}
	err = or.ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
	require.Error(t, err)
	require.Contains(t, err.Error(), "missing broadcast endpoint")
}

func TestValidateNewConfig_ConsenterConsistency(t *testing.T) {
	dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 1)

	bccsp := factory.GetDefault()

	// create a valid config update first
	cert := generateConsenterTLSCert(t, dir, 1)
	updatePb := builder.UpdateConsensusTLSCert(t, types.PartyID(1), cert)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	env := &common.Envelope{
		Payload:   nextCfgEnv.Payload,
		Signature: nextCfgEnv.Signature,
	}

	// change TLSCert in consenter_mapping to a different value
	payload := &common.Payload{}
	err = proto.Unmarshal(env.Payload, payload)
	require.NoError(t, err)

	cfgEnv := &common.ConfigEnvelope{}
	require.NoError(t, proto.Unmarshal(payload.Data, cfgEnv))

	orderersVal := cfgEnv.Config.ChannelGroup.Groups["Orderer"].Values["Orderers"]
	orderers := &common.Orderers{}
	require.NoError(t, proto.Unmarshal(orderersVal.Value, orderers))

	// change the TLS cert in consenter_mapping to create mismatch
	otherCert := generateConsenterTLSCert(t, dir, 1)
	orderers.ConsenterMapping[0].ServerTlsCert = otherCert
	orderers.ConsenterMapping[0].ClientTlsCert = otherCert

	orderersVal.Value, err = proto.Marshal(orderers)
	require.NoError(t, err)

	payload.Data, err = proto.Marshal(cfgEnv)
	require.NoError(t, err)

	env.Payload, err = proto.Marshal(payload)
	require.NoError(t, err)

	or := verify.DefaultOrdererRules{}
	err = or.ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))

	require.Error(t, err)
	require.Contains(t, err.Error(), "TLS certificate mismatch for party 1")
}

func TestValidateNewConfig_ConsenterWithoutOrdererOrganization(t *testing.T) {
	_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 2)

	// Both consenters have an MSP ID without an orderer organization, and the consenter mapping lists party 2 first.
	// Rule 8 names the lowest party ID, not the first consenter of the mapping.
	env = updateConsenterMapping(t, env, func(orderers *common.Orderers) {
		slices.Reverse(orderers.ConsenterMapping)
		for _, consenter := range orderers.ConsenterMapping {
			consenter.MspId = "unknown-msp"
		}
	})

	err := (&verify.DefaultOrdererRules{}).ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
	require.EqualError(t, err, "missing orderer organization for party 1")
}

func TestValidateNewConfig_DuplicateConsenterID(t *testing.T) {
	_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 2)

	// Replace the consenter of party 2 with a second copy of the consenter of party 1. Rule 7 matches both to party
	// 1, so rule 8 is the first rule to reject the mapping.
	env = updateConsenterMapping(t, env, func(orderers *common.Orderers) {
		require.Equal(t, uint32(1), orderers.ConsenterMapping[0].Id)
		orderers.ConsenterMapping[1] = proto.Clone(orderers.ConsenterMapping[0]).(*common.Consenter)
	})

	err := (&verify.DefaultOrdererRules{}).ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
	require.EqualError(t, err, "invalid consenter mapping: duplicate consenter ID 1")
}

// updateConsenterMapping applies update to the consenter mapping of the config in env.
func updateConsenterMapping(t *testing.T, env *common.Envelope, update func(*common.Orderers)) *common.Envelope {
	t.Helper()
	payload, err := protoutil.UnmarshalPayload(env.Payload)
	require.NoError(t, err)
	cfgEnv := &common.ConfigEnvelope{}
	require.NoError(t, proto.Unmarshal(payload.Data, cfgEnv))

	orderersVal := cfgEnv.Config.ChannelGroup.Groups["Orderer"].Values["Orderers"]
	orderers := &common.Orderers{}
	require.NoError(t, proto.Unmarshal(orderersVal.Value, orderers))
	update(orderers)
	orderersVal.Value = protoutil.MarshalOrPanic(orderers)
	payload.Data = protoutil.MarshalOrPanic(cfgEnv)

	return &common.Envelope{Payload: protoutil.MarshalOrPanic(payload), Signature: env.Signature}
}

func TestValidateNewConfig_CertificateExpiration(t *testing.T) {
	dir, env, _, _, _, _, _ := setupOrdererRulesTest(t, 1)
	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()

	payload, err := protoutil.UnmarshalPayload(env.Payload)
	require.NoError(t, err)
	cfgEnv := &common.ConfigEnvelope{}
	require.NoError(t, proto.Unmarshal(payload.Data, cfgEnv))

	// expire the router certificate
	shared := configutil.GetSharedConfig(t, cfgEnv)
	caCertPEM, err := os.ReadFile(filepath.Join(dir, "crypto", "ordererOrganizations", "org1", "tlsca", "tlsorg1-CA-cert.pem"))
	require.NoError(t, err)
	caKeyPEM, err := os.ReadFile(filepath.Join(dir, "crypto", "ordererOrganizations", "org1", "tlsca", "priv_sk"))
	require.NoError(t, err)
	routerCert, err := utils.Parsex509Cert(shared.PartiesConfig[0].RouterConfig.NodeConfig.ServerTlsCert)
	require.NoError(t, err)
	caCert, err := utils.Parsex509Cert(caCertPEM)
	require.NoError(t, err)
	caKey, err := tx.CreateECDSAPrivateKey(caKeyPEM)
	require.NoError(t, err)
	tmpl := *routerCert
	tmpl.NotAfter = routerCert.NotBefore.Add(time.Second)
	expiredDER, err := x509.CreateCertificate(rand.Reader, &tmpl, caCert, routerCert.PublicKey, caKey)
	require.NoError(t, err)
	expiredPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expiredDER})
	shared.PartiesConfig[0].RouterConfig.NodeConfig.ServerTlsCert = expiredPEM
	shared.PartiesConfig[0].RouterConfig.NodeConfig.ClientTlsCert = expiredPEM

	// validate the new config, expect error
	consensusType := &orderer.ConsensusType{}
	require.NoError(t, proto.Unmarshal(cfgEnv.Config.ChannelGroup.Groups["Orderer"].Values["ConsensusType"].Value, consensusType))
	consensusType.Metadata = protoutil.MarshalOrPanic(shared)
	cfgEnv.Config.ChannelGroup.Groups["Orderer"].Values["ConsensusType"].Value = protoutil.MarshalOrPanic(consensusType)

	payload.Data = protoutil.MarshalOrPanic(cfgEnv)
	env.Payload = protoutil.MarshalOrPanic(payload)

	err = or.ValidateNewConfig(env, bccsp, types.PartyID(1))
	require.ErrorContains(t, err, "certificate validation failed for party ID 1")

	cfgEnv.Config.Sequence = 1
	payload.Data = protoutil.MarshalOrPanic(cfgEnv)
	env.Payload = protoutil.MarshalOrPanic(payload)
	require.NoError(t, or.ValidateNewConfig(env, bccsp, types.PartyID(1)))
}

func TestValidateNewConfig_InvalidMaxPartyID(t *testing.T) {
	_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 1)

	env = updateSharedConfig(t, env, func(shared *ordererpb.SharedConfig) {
		shared.MaxPartyID = math.MaxUint16 + 1
	})

	err := (&verify.DefaultOrdererRules{}).ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
	require.EqualError(t, err, fmt.Sprintf("MaxPartyID %d exceeds uint16 maximum %d", math.MaxUint16+1, math.MaxUint16))
}

func TestValidateNewConfig_PartyIDExceedsMaxPartyID(t *testing.T) {
	_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 1)
	or := verify.DefaultOrdererRules{}

	payload, err := protoutil.UnmarshalPayload(env.Payload)
	require.NoError(t, err)
	cfgEnv := &common.ConfigEnvelope{}
	require.NoError(t, proto.Unmarshal(payload.Data, cfgEnv))

	shared := configutil.GetSharedConfig(t, cfgEnv)
	shared.MaxPartyID = 0

	consensusType := &orderer.ConsensusType{}
	ordererValues := cfgEnv.Config.ChannelGroup.Groups["Orderer"].Values
	require.NoError(t, proto.Unmarshal(ordererValues["ConsensusType"].Value, consensusType))
	consensusType.Metadata = protoutil.MarshalOrPanic(shared)
	ordererValues["ConsensusType"].Value = protoutil.MarshalOrPanic(consensusType)

	payload.Data = protoutil.MarshalOrPanic(cfgEnv)
	env.Payload = protoutil.MarshalOrPanic(payload)

	// Genesis config is rejected
	err = or.ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
	require.EqualError(t, err, "invalid party or shard ID in shared config: party ID 1 exceeds MaxPartyID 0")

	// Config updates are rejected as well
	cfgEnv.Config.Sequence = 1
	payload.Data = protoutil.MarshalOrPanic(cfgEnv)
	env.Payload = protoutil.MarshalOrPanic(payload)
	err = or.ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
	require.EqualError(t, err, "invalid party or shard ID in shared config: party ID 1 exceeds MaxPartyID 0")
}

func TestValidateNewConfig_RouterAndAssemblerEndpointsMismatch(t *testing.T) {
	_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 1)
	or := verify.DefaultOrdererRules{}

	for _, tc := range []struct {
		name   string
		update func(party *ordererpb.PartyConfig)
	}{
		{
			name:   "router host",
			update: func(party *ordererpb.PartyConfig) { party.RouterConfig.NodeConfig.Host = "router.example.com" },
		},
		{
			name:   "router port",
			update: func(party *ordererpb.PartyConfig) { party.RouterConfig.NodeConfig.Port++ },
		},
		{
			name:   "assembler host",
			update: func(party *ordererpb.PartyConfig) { party.AssemblerConfig.NodeConfig.Host = "assembler.example.com" },
		},
		{
			name:   "assembler port",
			update: func(party *ordererpb.PartyConfig) { party.AssemblerConfig.NodeConfig.Port++ },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// change the host or port in the shared config without updating the orderer endpoints
			nextEnv := updateSharedConfig(t, env, func(shared *ordererpb.SharedConfig) {
				tc.update(shared.PartiesConfig[0])
			})

			// a host or port mismatch only logs a warning and does not fail the validation
			require.NoError(t, or.ValidateNewConfig(nextEnv, factory.GetDefault(), types.PartyID(1)))
		})
	}
}

func TestValidateNewConfig_DuplicateSigningCertInGenesis(t *testing.T) {
	_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 2)

	env = updateSharedConfig(t, env, func(shared *ordererpb.SharedConfig) {
		shared.PartiesConfig[0].AssemblerConfig.NodeConfig.SignCert = shared.PartiesConfig[0].RouterConfig.NodeConfig.SignCert
	})

	err := (&verify.DefaultOrdererRules{}).ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
	require.EqualError(t, err, "router of party 1 and assembler of party 1 share the same signing key")
}

func TestValidateNewConfig_SigningCertInConfigUpdate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		duplicate bool
	}{
		{name: "duplicate", duplicate: true},
		{name: "unique", duplicate: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 2)
			bccsp := factory.GetDefault()
			or := verify.DefaultOrdererRules{}

			var signCert []byte
			if tc.duplicate {
				var err error
				signCert, err = os.ReadFile(filepath.Join(dir, "crypto", "ordererOrganizations", "org1", "orderers", "party1", "router", "msp", "signcerts", "router-cert.pem"))
				require.NoError(t, err)
			} else {
				signCert = generateAssemblerSignCert(t, dir, 1)
			}

			updatePb := builder.UpdateAssemblerSignCert(t, types.PartyID(1), signCert)
			updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1, 2}, 1, updatePb)
			req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

			nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
			require.NoError(t, err)

			nextEnv := &common.Envelope{
				Payload:   nextCfgEnv.Payload,
				Signature: nextCfgEnv.Signature,
			}

			err = or.ValidateNewConfig(nextEnv, bccsp, types.PartyID(1))
			if tc.duplicate {
				require.EqualError(t, err, "router of party 1 and assembler of party 1 share the same signing key")
			} else {
				require.NoError(t, err)
				require.NoError(t, or.ValidateTransition(currBundle, nextEnv, bccsp))
			}
		})
	}
}

func TestValidateNewConfig_ExpiredKnownCert(t *testing.T) {
	for _, tc := range []struct {
		group   string
		orgsDir string
		org     string
	}{
		{group: "Orderer", orgsDir: "ordererOrganizations", org: "org1"},
		{group: "Application", orgsDir: "peerOrganizations", org: "peer1"},
	} {
		t.Run(tc.group, func(t *testing.T) {
			dir, env, _, _, _, _, _ := setupOrdererRulesTest(t, 1)
			or := verify.DefaultOrdererRules{}
			bccsp := factory.GetDefault()

			payload, err := protoutil.UnmarshalPayload(env.Payload)
			require.NoError(t, err)
			cfgEnv := &common.ConfigEnvelope{}
			require.NoError(t, proto.Unmarshal(payload.Data, cfgEnv))

			// expire a known certificate of the organization MSP
			mspValue := cfgEnv.Config.ChannelGroup.Groups[tc.group].Groups[tc.org].Values["MSP"]
			mspConfig := &msp.MSPConfig{}
			require.NoError(t, proto.Unmarshal(mspValue.Value, mspConfig))
			fabricConfig := &msppb.FabricMSPConfig{}
			require.NoError(t, proto.Unmarshal(mspConfig.Config, fabricConfig))
			require.NotEmpty(t, fabricConfig.KnownCerts)
			orgDir := filepath.Join(dir, "crypto", tc.orgsDir, tc.org)
			fabricConfig.KnownCerts[0] = expireCert(t, orgDir, fabricConfig.KnownCerts[0])
			mspConfig.Config = protoutil.MarshalOrPanic(fabricConfig)
			mspValue.Value = protoutil.MarshalOrPanic(mspConfig)

			payload.Data = protoutil.MarshalOrPanic(cfgEnv)
			env.Payload = protoutil.MarshalOrPanic(payload)
			err = or.ValidateNewConfig(env, bccsp, types.PartyID(1))
			require.ErrorContains(t, err, "invalid known certificate of MSP "+tc.org)

			// in a config update, ValidateNewConfig ignores known certificate expiration, since it cannot tell
			// an added known certificate from an existing one; ValidateTransition checks the added and changed ones
			cfgEnv.Config.Sequence = 1
			payload.Data = protoutil.MarshalOrPanic(cfgEnv)
			env.Payload = protoutil.MarshalOrPanic(payload)
			require.NoError(t, or.ValidateNewConfig(env, bccsp, types.PartyID(1)))
		})
	}
}

func TestValidateNewConfig_SigningCAConsistency(t *testing.T) {
	_, otherEnv, _, _, _, _, _ := setupOrdererRulesTest(t, 2)
	additionalCA := partyCACerts(t, otherEnv, 1)[0]
	rules := &verify.DefaultOrdererRules{}

	t.Run("node OUs enabled", func(t *testing.T) {
		_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 2)
		require.NoError(t, rules.ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1)))

		t.Run("OU pin changed before node certificates", func(t *testing.T) {
			env := updateSharedConfig(t, env, func(shared *ordererpb.SharedConfig) {
				shared.PartiesConfig[0].CACerts = append(shared.PartiesConfig[0].CACerts, additionalCA)
			})
			env = updateOrgMSP(t, env, "org1", func(c *msppb.FabricMSPConfig) {
				c.RootCerts = append(c.RootCerts, additionalCA)
				c.FabricNodeOus.OrdererOuIdentifier.Certificate = additionalCA
			})

			err := rules.ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
			require.ErrorContains(t, err, "invalid signing certificate of")
			require.ErrorContains(t, err, "certifiersIdentifier does not match")
		})
	})

	t.Run("node OUs disabled", func(t *testing.T) {
		_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 2, "--noOUs")
		require.NoError(t, rules.ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1)))
	})
}

func TestValidateNewConfig_InvalidPartyNode(t *testing.T) {
	_, env, _, _, _, _, _ := setupOrdererRulesTest(t, 2)

	env = updateSharedConfig(t, env, func(shared *ordererpb.SharedConfig) {
		require.Equal(t, uint32(2), shared.PartiesConfig[1].PartyID)
		shared.PartiesConfig[1].BatchersConfig[0].NodeConfig.Host = "300.1.1.1"
	})

	err := (&verify.DefaultOrdererRules{}).ValidateNewConfig(env, factory.GetDefault(), types.PartyID(1))
	require.EqualError(t, err, "invalid party nodes in shared config: "+
		`batcher of party 2 in shard 1: invalid host "300.1.1.1": not a valid IPv4 address`)
}

func TestValidateTransition_RemoveAndAddSameParty(t *testing.T) {
	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()

	// create a config with 3 parties
	dir, currEnv, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 3)

	// remove partyID=3, MaxPartyID is still 3
	updatePb := builder.RemoveParty(t, 3)
	require.NotEmpty(t, updatePb)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1, 2}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	nextEnv := &common.Envelope{
		Payload:   nextCfgEnv.Payload,
		Signature: nextCfgEnv.Signature,
	}

	// validate the transition after the removal
	err = or.ValidateTransition(currBundle, nextEnv, bccsp)
	require.NoError(t, err)

	// try to add partyID=3 again, should fail
	nextBundle, err := channelconfig.NewBundleFromEnvelope(nextEnv, bccsp)
	require.NoError(t, err)

	err = or.ValidateTransition(nextBundle, currEnv, bccsp)
	require.Error(t, err)
	require.ErrorContains(t, err, "proposed party ID 3 must be greater than previous MaxPartyID 3")
}

func TestValidateTransition_FailedRemoveTwoParties(t *testing.T) {
	or := verify.DefaultOrdererRules{}

	// create a config with 5 parties
	dir, _, bundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 5)

	bccsp := factory.GetDefault()

	// remove two parties
	builder.RemoveParty(t, 5)
	builder.RemoveParty(t, 4)
	updatePb := builder.ConfigUpdatePBData(t)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1, 2, 3}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, bundle, signer, verifier, bccsp)
	require.NoError(t, err)

	nextEnv := &common.Envelope{Payload: nextCfgEnv.Payload, Signature: nextCfgEnv.Signature}

	// should fail because more than one party is removed
	err = or.ValidateTransition(bundle, nextEnv, factory.GetDefault())
	require.Error(t, err)
	require.ErrorContains(t, err, "more than one party removed in config tx")
}

func TestValidateTransition_FailedAddTwoParties(t *testing.T) {
	or := verify.DefaultOrdererRules{}

	// create a config with 3 parties
	dir, _, bundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 3)

	bccsp := factory.GetDefault()

	// add two parties
	_, netInfo1 := builder.PrepareAndAddNewParty(t, dir, true)
	defer func() {
		for _, ni := range netInfo1 {
			if ni != nil {
				ni.Close()
			}
		}
	}()
	_, netInfo2 := builder.PrepareAndAddNewParty(t, dir, true)
	defer func() {
		for _, ni := range netInfo2 {
			if ni != nil {
				ni.Close()
			}
		}
	}()

	updatePb := builder.ConfigUpdatePBData(t)
	require.NotEmpty(t, updatePb)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1, 2}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, bundle, signer, verifier, bccsp)
	require.NoError(t, err)

	nextEnv := &common.Envelope{Payload: nextCfgEnv.Payload, Signature: nextCfgEnv.Signature}

	err = or.ValidateTransition(bundle, nextEnv, factory.GetDefault())
	require.Error(t, err)
	require.ErrorContains(t, err, "more than one party added in config tx")
}

func TestValidateTransition_ModifyOneParty(t *testing.T) {
	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()

	// create a config with 2 parties
	dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 2)

	// modify party 1 TLS cert
	newCert := generateConsenterTLSCert(t, dir, 1)
	updatePb := builder.UpdateConsensusTLSCert(t, types.PartyID(1), newCert)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1, 2}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	nextEnv := &common.Envelope{
		Payload:   nextCfgEnv.Payload,
		Signature: nextCfgEnv.Signature,
	}

	// should succeed, one party modified
	err = or.ValidateTransition(currBundle, nextEnv, bccsp)
	require.NoError(t, err)
}

func TestValidateTransition_FailedModifyTwoParties(t *testing.T) {
	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()
	// create a config with 3 parties

	dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 3)

	// modify two parties TLS certs
	builder.UpdateConsensusTLSCert(t, types.PartyID(1), generateConsenterTLSCert(t, dir, 1))
	builder.UpdateConsensusTLSCert(t, types.PartyID(2), generateConsenterTLSCert(t, dir, 2))
	updatePb := builder.ConfigUpdatePBData(t)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1, 2, 3}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	nextEnv := &common.Envelope{
		Payload:   nextCfgEnv.Payload,
		Signature: nextCfgEnv.Signature,
	}

	// should fail, more than one party modified
	err = or.ValidateTransition(currBundle, nextEnv, bccsp)
	require.Error(t, err)
	require.ErrorContains(t, err, "more than one party modified in config tx")
}

func TestValidateTransition_FailedAddAndModify(t *testing.T) {
	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()

	// create a config with 2 parties
	dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 2)

	// add a new party
	_, netInfo := builder.PrepareAndAddNewParty(t, dir, true)
	defer func() {
		for _, ni := range netInfo {
			if ni != nil {
				ni.Close()
			}
		}
	}()

	// also modify an existing party
	newCert := generateConsenterTLSCert(t, dir, 1)
	builder.UpdateConsensusTLSCert(t, types.PartyID(1), newCert)
	updatePb := builder.ConfigUpdatePBData(t)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1, 2}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	nextEnv := &common.Envelope{
		Payload:   nextCfgEnv.Payload,
		Signature: nextCfgEnv.Signature,
	}

	// should fail, add and modify in same config tx
	err = or.ValidateTransition(currBundle, nextEnv, bccsp)
	require.Error(t, err)
	require.ErrorContains(t, err, "only one party can be changed in a config tx")
}

func TestValidateTransition_FailedRemoveAndModify(t *testing.T) {
	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()

	// create a config with 3 parties
	dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 3)

	// remove party 3
	builder.RemoveParty(t, 3)

	// also modify party 1
	newCert := generateConsenterTLSCert(t, dir, 1)
	builder.UpdateConsensusTLSCert(t, types.PartyID(1), newCert)
	updatePb := builder.ConfigUpdatePBData(t)

	updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1, 2}, 1, updatePb)
	req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

	nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
	require.NoError(t, err)

	nextEnv := &common.Envelope{
		Payload:   nextCfgEnv.Payload,
		Signature: nextCfgEnv.Signature,
	}

	// should fail, remove and modify in same config tx
	err = or.ValidateTransition(currBundle, nextEnv, bccsp)
	require.Error(t, err)
	require.ErrorContains(t, err, "only one party can be changed in a config tx")
}

func TestValidateTransition_ChannelID(t *testing.T) {
	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()

	_, env, currBundle, _, _, _, _ := setupOrdererRulesTest(t, 2)

	payload := &common.Payload{}
	require.NoError(t, proto.Unmarshal(env.Payload, payload))

	ch := &common.ChannelHeader{}
	require.NoError(t, proto.Unmarshal(payload.Header.ChannelHeader, ch))

	// change channel ID
	ch.ChannelId = "different-channel"
	payload.Header.ChannelHeader = protoutil.MarshalOrPanic(ch)
	nextEnv := &common.Envelope{
		Payload:   protoutil.MarshalOrPanic(payload),
		Signature: env.Signature,
	}

	err := or.ValidateTransition(currBundle, nextEnv, bccsp)
	require.Error(t, err)
	require.Contains(t, err.Error(), "channel ID cannot change")
}

func TestValidateTransition_PartyMSPID(t *testing.T) {
	or := verify.DefaultOrdererRules{}
	bccsp := factory.GetDefault()

	_, env, currBundle, _, _, _, _ := setupOrdererRulesTest(t, 2)

	// move party 1 to the MSP of party 2, and modify both parties
	nextEnv := updateConsenterMapping(t, env, func(orderers *common.Orderers) {
		require.Equal(t, uint32(1), orderers.ConsenterMapping[0].Id)
		orderers.ConsenterMapping[0].MspId = orderers.ConsenterMapping[1].MspId
	})
	nextEnv = updateSharedConfig(t, nextEnv, func(shared *ordererpb.SharedConfig) {
		for _, party := range shared.PartiesConfig {
			party.RouterConfig.NodeConfig.Port++
		}
	})

	err := or.ValidateTransition(currBundle, nextEnv, bccsp)
	require.Error(t, err)
	require.Contains(t, err.Error(), "MSP ID cannot change for party 1")
}

func TestValidateTransition_KnownCerts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		expired bool
	}{
		{name: "valid known cert"},
		{name: "expired known cert", expired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(t, 1)
			or := verify.DefaultOrdererRules{}
			bccsp := factory.GetDefault()

			knownCert := generateAssemblerSignCert(t, dir, 1)
			if tc.expired {
				knownCert = expireCert(t, filepath.Join(dir, "crypto", "ordererOrganizations", "org1"), knownCert)
			}

			updatePb := builder.UpdateOrdererOrgKnownCerts(t, "org1", [][]byte{knownCert})
			updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1}, 1, updatePb)
			req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

			nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
			require.NoError(t, err)

			nextEnv := &common.Envelope{
				Payload:   nextCfgEnv.Payload,
				Signature: nextCfgEnv.Signature,
			}

			err = or.ValidateTransition(currBundle, nextEnv, bccsp)
			if tc.expired {
				require.ErrorContains(t, err, "invalid known certificate of MSP org1")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestValidateTransition_KnownCertsOfRemovedCA removes an orderer org's CA, replacing it with another one, without
// replacing the known certs it issued. The MSP setup accepts them, as it checks the chain of ECDSA-signed certs only.
func TestValidateTransition_KnownCertsOfRemovedCA(t *testing.T) {
	for _, keyAlgorithm := range []string{"ed25519", "mldsa65"} {
		t.Run(keyAlgorithm, func(t *testing.T) {
			dir, _, currBundle, builder, proposer, signer, verifier := setupOrdererRulesTest(
				t, 2, "--keyAlgorithm", keyAlgorithm)
			or := verify.DefaultOrdererRules{}
			bccsp := factory.GetDefault()

			org2CADir := filepath.Join(dir, "crypto", "ordererOrganizations", "org2", "ca")
			org2CACert, err := os.ReadFile(filepath.Join(org2CADir, "org2-CA-cert.pem"))
			require.NoError(t, err)
			builder.UpdateMSPRootCerts(t, 1, [][]byte{org2CACert})
			updatePb := builder.UpdateMSPNodeOUsCertificate(t, 1, org2CACert)
			updateEnv := configutil.CreateConfigTX(t, dir, []types.PartyID{1, 2}, 1, updatePb)
			req := &comm.Request{Payload: updateEnv.Payload, Signature: updateEnv.Signature}

			nextCfgEnv, err := proposer.ProposeConfigUpdate(req, currBundle, signer, verifier, bccsp)
			require.NoError(t, err)

			nextEnv := &common.Envelope{Payload: nextCfgEnv.Payload, Signature: nextCfgEnv.Signature}
			err = or.ValidateTransition(currBundle, nextEnv, bccsp)
			require.ErrorContains(t, err, "invalid known certificate of MSP org1")
			require.ErrorContains(t, err, "certificate signed by unknown authority")
		})
	}
}

func TestValidateTransition_TLSCertHosts(t *testing.T) {
	dir, env, currBundle, _, _, _, _ := setupOrdererRulesTest(t, 1)
	rules := verify.DefaultOrdererRules{}

	var logs bytes.Buffer
	prev := flogging.SetWriter(&logs)
	t.Cleanup(func() { flogging.SetWriter(prev) })

	nextEnv := updateSharedConfig(t, env, func(shared *ordererpb.SharedConfig) {
		party := shared.PartiesConfig[0]
		party.RouterConfig.NodeConfig.Host = "router.example.com"
		party.AssemblerConfig.NodeConfig.Host = "assembler.example.com"
		party.ConsenterConfig.NodeConfig.ServerTlsCert = generateConsenterTLSCert(t, dir, 1, "consenter.example.com")
		party.BatchersConfig[0].NodeConfig.Host = "batcher.example.com"
	})
	require.NoError(t, rules.ValidateTransition(currBundle, nextEnv, factory.GetDefault()))
	for _, warning := range []string{
		"router of party 1: TLS certificate does not cover host router.example.com",
		"assembler of party 1: TLS certificate does not cover host assembler.example.com",
		"consenter of party 1: TLS certificate does not cover host 127.0.0.1",
		"batcher of party 1 in shard 1: TLS certificate does not cover host batcher.example.com",
	} {
		require.Contains(t, logs.String(), warning)
	}

	logs.Reset()
	cert := generateConsenterTLSCert(t, dir, 1, "127.0.0.1", "consenter.example.com")
	currEnv := updateSharedConfig(t, env, func(shared *ordererpb.SharedConfig) {
		shared.PartiesConfig[0].ConsenterConfig.NodeConfig.ServerTlsCert = cert
	})
	currBundle, err := channelconfig.NewBundleFromEnvelope(currEnv, factory.GetDefault())
	require.NoError(t, err)
	nextEnv = updateSharedConfig(t, currEnv, func(shared *ordererpb.SharedConfig) {
		party := shared.PartiesConfig[0]
		party.RouterConfig.NodeConfig.Port++
		party.ConsenterConfig.NodeConfig.Host = "consenter.example.com"
	})
	require.NoError(t, rules.ValidateTransition(currBundle, nextEnv, factory.GetDefault()))
	require.NotContains(t, logs.String(), "TLS certificate does not cover")
}

func setupOrdererRulesTest(t *testing.T, parties int, genArgs ...string) (
	string,
	*common.Envelope,
	channelconfig.Resources,
	*configutil.ConfigUpdateBuilder,
	*policy.DefaultConfigUpdateProposer,
	identity.SignerSerializer,
	*requestfilter.RulesVerifier,
) {
	t.Helper()
	dir := t.TempDir()

	configPath := filepath.Join(dir, "config.yaml")
	testutil.CreateNetwork(t, configPath, parties, 1, "TLS", "none")
	armageddon.NewCLI().Run(append([]string{"generate", "--config", configPath, "--output", dir}, genArgs...))

	genesisBlockPath := filepath.Join(dir, "bootstrap", "bootstrap.block")
	blockBytes, err := os.ReadFile(genesisBlockPath)
	require.NoError(t, err)

	block := protoutil.UnmarshalBlockOrPanic(blockBytes)
	env, err := protoutil.ExtractEnvelope(block, 0)
	require.NoError(t, err)

	bundle, err := channelconfig.NewBundleFromEnvelope(env, factory.GetDefault())
	require.NoError(t, err)

	builder := configutil.NewConfigUpdateBuilder(t, dir, genesisBlockPath)

	proposer := &policy.DefaultConfigUpdateProposer{}

	fakeSigner := &mockSigner.SignerSerializer{}
	fakeSigner.SignReturns([]byte("signature"), nil)
	fakeSigner.SerializeReturns([]byte("identity"), nil)

	verifier := requestfilter.NewRulesVerifier(nil)
	sr := &mocksVerifier.FakeStructureRule{}
	sr.VerifyAndClassifyReturns(common.HeaderType_CONFIG, nil)
	verifier.AddStructureRule(sr)

	return dir, env, bundle, builder, proposer, fakeSigner, verifier
}

func updateSharedConfig(t *testing.T, env *common.Envelope, update func(*ordererpb.SharedConfig)) *common.Envelope {
	t.Helper()

	payload, err := protoutil.UnmarshalPayload(env.Payload)
	require.NoError(t, err)
	cfgEnv := &common.ConfigEnvelope{}
	require.NoError(t, proto.Unmarshal(payload.Data, cfgEnv))

	shared := configutil.GetSharedConfig(t, cfgEnv)
	update(shared)

	consensusType := &orderer.ConsensusType{}
	ordererValues := cfgEnv.Config.ChannelGroup.Groups["Orderer"].Values
	require.NoError(t, proto.Unmarshal(ordererValues["ConsensusType"].Value, consensusType))
	consensusType.Metadata = protoutil.MarshalOrPanic(shared)
	ordererValues["ConsensusType"].Value = protoutil.MarshalOrPanic(consensusType)
	payload.Data = protoutil.MarshalOrPanic(cfgEnv)

	return &common.Envelope{Payload: protoutil.MarshalOrPanic(payload), Signature: env.Signature}
}

func generateConsenterTLSCert(t *testing.T, dir string, partyID int, sans ...string) []byte {
	t.Helper()

	if len(sans) == 0 {
		sans = []string{"127.0.0.1"}
	}

	org := fmt.Sprintf("org%d", partyID)

	tlsCACertPath := filepath.Join(dir, "crypto", "ordererOrganizations", org, "tlsca", fmt.Sprintf("tls%s-CA-cert.pem", org))
	tlsCAPrivKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", org, "tlsca", "priv_sk")

	tlsCertPath := filepath.Join(dir, "crypto", "ordererOrganizations", org, "orderers", fmt.Sprintf("party%d", partyID), "consenter", "tls", "server.crt")
	newKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", org, "orderers", fmt.Sprintf("party%d", partyID), "consenter", "tls", "server.key")

	newCert, err := armageddon.CreateNewCertificateFromCA(tlsCACertPath, tlsCAPrivKeyPath, "tls", "consenter",
		tlsCertPath, newKeyPath, sans)
	require.NoError(t, err)

	return newCert
}

func generateAssemblerSignCert(t *testing.T, dir string, partyID int) []byte {
	t.Helper()

	org := fmt.Sprintf("org%d", partyID)

	signCACertPath := filepath.Join(dir, "crypto", "ordererOrganizations", org, "ca", fmt.Sprintf("%s-CA-cert.pem", org))
	signCAPrivKeyPath := filepath.Join(dir, "crypto", "ordererOrganizations", org, "ca", "priv_sk")

	mspDir := filepath.Join(dir, "crypto", "ordererOrganizations", org, "orderers", fmt.Sprintf("party%d", partyID), "assembler", "msp")
	signCertPath := filepath.Join(mspDir, "signcerts", "assembler-cert.pem")
	newKeyPath := filepath.Join(mspDir, "keystore", "priv_sk")

	newCert, err := armageddon.CreateNewCertificateFromCA(signCACertPath, signCAPrivKeyPath, "sign", "assembler",
		signCertPath, newKeyPath, []string{"127.0.0.1"})
	require.NoError(t, err)

	return newCert
}

func partyCACerts(t *testing.T, env *common.Envelope, partyID uint32) [][]byte {
	t.Helper()

	payload, err := protoutil.UnmarshalPayload(env.Payload)
	require.NoError(t, err)
	cfgEnv := &common.ConfigEnvelope{}
	require.NoError(t, proto.Unmarshal(payload.Data, cfgEnv))

	for _, p := range configutil.GetSharedConfig(t, cfgEnv).PartiesConfig {
		if p.PartyID == partyID {
			require.NotEmpty(t, p.CACerts)
			return p.CACerts
		}
	}
	require.FailNowf(t, "party not found", "party %d", partyID)
	return nil
}

func updateOrgMSP(t *testing.T, env *common.Envelope, org string, update func(*msppb.FabricMSPConfig)) *common.Envelope {
	t.Helper()

	payload, err := protoutil.UnmarshalPayload(env.Payload)
	require.NoError(t, err)
	cfgEnv := &common.ConfigEnvelope{}
	require.NoError(t, proto.Unmarshal(payload.Data, cfgEnv))

	mspValue := cfgEnv.Config.ChannelGroup.Groups["Orderer"].Groups[org].Values["MSP"]
	mspConfig := &msp.MSPConfig{}
	require.NoError(t, proto.Unmarshal(mspValue.Value, mspConfig))
	fabricConfig := &msppb.FabricMSPConfig{}
	require.NoError(t, proto.Unmarshal(mspConfig.Config, fabricConfig))

	update(fabricConfig)

	mspConfig.Config = protoutil.MarshalOrPanic(fabricConfig)
	mspValue.Value = protoutil.MarshalOrPanic(mspConfig)
	payload.Data = protoutil.MarshalOrPanic(cfgEnv)

	return &common.Envelope{Payload: protoutil.MarshalOrPanic(payload), Signature: env.Signature}
}

// expireCert reissues the certificate from the CA of the organization in orgDir, so that it expires
// one second after it becomes valid.
func expireCert(t *testing.T, orgDir string, certPEM []byte) []byte {
	t.Helper()

	caDir := filepath.Join(orgDir, "ca")
	caCertPEM, err := os.ReadFile(filepath.Join(caDir, filepath.Base(orgDir)+"-CA-cert.pem"))
	require.NoError(t, err)
	caKeyPEM, err := os.ReadFile(filepath.Join(caDir, "priv_sk"))
	require.NoError(t, err)
	caCert, err := utils.Parsex509Cert(caCertPEM)
	require.NoError(t, err)
	caKey, err := tx.CreateECDSAPrivateKey(caKeyPEM)
	require.NoError(t, err)
	cert, err := utils.Parsex509Cert(certPEM)
	require.NoError(t, err)

	tmpl := *cert
	tmpl.NotAfter = cert.NotBefore.Add(time.Second)
	expiredDER, err := x509.CreateCertificate(rand.Reader, &tmpl, caCert, cert.PublicKey, caKey)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expiredDER})
}
