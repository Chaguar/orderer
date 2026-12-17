/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package deliverclient

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"testing"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/common/crypto/tlsgen"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/tools/configtxgen"
	"github.com/Chaguar/orderer/common/ledger/testutil/fakes"
	"github.com/Chaguar/orderer/common/msputils/mock"
	policymocks "github.com/Chaguar/orderer/common/policy/mocks"
	arma_testutil "github.com/Chaguar/orderer/testutil/fabric"
	"github.com/hyperledger/fabric-lib-go/bccsp/sw"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNewBlockVerificationAssistantFromConfig(t *testing.T) {
	certDir := t.TempDir()
	tlsCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	configProfile := configtxgen.Load(configtxgen.SampleAppChannelSmartBftProfile, arma_testutil.GetDevConfigDir())
	generateCertificatesSmartBFT(t, configProfile, tlsCA, certDir)
	group, err := configtxgen.NewChannelGroup(configProfile)
	require.NoError(t, err)
	require.NotNil(t, group)
	cryptoProvider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)

	block := blockWithGroups(group, "channel1", 1)
	blockHeaderHash := protoutil.BlockHeaderHash(block.Header)

	config := &common.Config{ChannelGroup: group}
	logger := flogging.MustGetLogger("logger")
	blockVerifierAssembler := &BlockVerifierAssembler{Logger: logger, BCCSP: cryptoProvider}
	require.NoError(t, err)

	t.Run("creating new block verification assistant succeed", func(t *testing.T) {
		assistant, err := NewBlockVerificationAssistantFromConfig(config, 1, blockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		require.Equal(t, "channel1", assistant.channelID)
		require.Equal(t, blockVerifierAssembler, assistant.verifierAssembler)
		require.Nil(t, assistant.configBlockHeader)
		require.Equal(t, &common.BlockHeader{Number: 1}, assistant.lastBlockHeader)
		require.Equal(t, blockHeaderHash, assistant.lastBlockHeaderHash)
		require.Equal(t, logger, assistant.logger)
		_, err = assistant.sigVerifierFunc(block.Header, block.Metadata)
		require.EqualError(t, err, "signature set did not satisfy policy")
	})

	t.Run("config is nil", func(t *testing.T) {
		assistant, err := NewBlockVerificationAssistantFromConfig(nil, 1, blockHeaderHash, "channel1", cryptoProvider, logger)
		require.Error(t, err)
		require.Nil(t, assistant)
		require.Contains(t, err.Error(), "config is nil")
	})

	t.Run("last block header hash is nil", func(t *testing.T) {
		assistant, err := NewBlockVerificationAssistantFromConfig(config, 1, nil, "channel1", cryptoProvider, logger)
		require.Error(t, err)
		require.Nil(t, assistant)
		require.Contains(t, err.Error(), "last block header hash is missing")
	})
}

func TestNewBlockVerificationAssistantFromConfigBlock(t *testing.T) {
	certDir := t.TempDir()
	tlsCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	configProfile := configtxgen.Load(configtxgen.SampleAppChannelSmartBftProfile, arma_testutil.GetDevConfigDir())
	generateCertificatesSmartBFT(t, configProfile, tlsCA, certDir)
	group, err := configtxgen.NewChannelGroup(configProfile)
	require.NoError(t, err)
	require.NotNil(t, group)
	cryptoProvider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)

	configBlock := blockWithGroups(group, "channel1", 0)
	lastBlock := nonConfigBlock("channel1", 10)
	nextBlock := nonConfigBlock("channel1", 11)
	logger := flogging.MustGetLogger("logger")

	blockVerifierAssembler := &BlockVerifierAssembler{Logger: logger, BCCSP: cryptoProvider}
	require.NoError(t, err)

	t.Run("success: creating new block verification assistant succeed", func(t *testing.T) {
		assistant, err := NewBlockVerificationAssistant(configBlock, lastBlock, cryptoProvider, logger)
		require.NoError(t, err)
		require.Equal(t, "channel1", assistant.channelID)
		require.Equal(t, blockVerifierAssembler, assistant.verifierAssembler)
		require.Equal(t, configBlock.Header, assistant.configBlockHeader)
		require.Equal(t, lastBlock.Header, assistant.lastBlockHeader)
		require.Equal(t, protoutil.BlockHeaderHash(lastBlock.Header), assistant.lastBlockHeaderHash)
		require.Equal(t, logger, assistant.logger)
		_, err = assistant.sigVerifierFunc(nextBlock.Header, nextBlock.Metadata)
		require.EqualError(t, err, "signature set did not satisfy policy")
	})

	t.Run("config block is nil", func(t *testing.T) {
		assistant, err := NewBlockVerificationAssistant(nil, lastBlock, cryptoProvider, logger)
		require.Error(t, err)
		require.Nil(t, assistant)
		require.EqualError(t, err, "config block is nil")
	})

	t.Run("last block header is nil", func(t *testing.T) {
		lastBlock2 := nonConfigBlock("channel1", 10)
		lastBlock2.Header = nil
		assistant, err := NewBlockVerificationAssistant(configBlock, lastBlock2, cryptoProvider, logger)
		require.Error(t, err)
		require.Nil(t, assistant)
		require.EqualError(t, err, "last verified block header is nil")
	})

	t.Run("last block config index mismatch", func(t *testing.T) {
		configBlock1 := blockWithGroups(group, "channel1", 3)
		assistant, err := NewBlockVerificationAssistant(configBlock1, lastBlock, cryptoProvider, logger)
		require.Error(t, err)
		require.Nil(t, assistant)
		require.EqualError(t, err, "last verified block [10] config index [0] is different than the config block number [3]")
	})

	t.Run("last block number mismatch", func(t *testing.T) {
		configBlock1 := blockWithGroups(group, "channel1", 3)
		lastBlock2 := nonConfigBlock("channel1", 2)
		assistant, err := NewBlockVerificationAssistant(configBlock1, lastBlock2, cryptoProvider, logger)
		require.Error(t, err)
		require.Nil(t, assistant)
		require.EqualError(t, err, "last verified block number [2] is smaller than the config block number [3]")
	})
}

func TestBlockVerificationAssistant_VerifyBlock(t *testing.T) {
	certDir := t.TempDir()
	tlsCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	configProfile := configtxgen.Load(configtxgen.SampleAppChannelSmartBftProfile, arma_testutil.GetDevConfigDir())
	generateCertificatesSmartBFT(t, configProfile, tlsCA, certDir)
	group, err := configtxgen.NewChannelGroup(configProfile)
	require.NoError(t, err)
	require.NotNil(t, group)
	config := &common.Config{ChannelGroup: group}
	cryptoProvider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)
	logger := flogging.MustGetLogger("logger")

	t.Run("success: verify config block ", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		err = assistant.VerifyBlock(block)
		require.NoError(t, err)
		require.Equal(t, assistant.lastBlockHeader, block.Header)
		require.Equal(t, assistant.lastBlockHeaderHash, protoutil.BlockHeaderHash(block.Header))
	})

	t.Run("success: verify non config block", func(t *testing.T) {
		block := nonConfigBlock("channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		err = assistant.VerifyBlock(block)
		require.NoError(t, err)
	})

	t.Run("invalid block: empty", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		block.Data.Data = [][]byte{}

		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, "failed to verify transactions are well formed for block with id [1] on channel [channel1]: empty block")

		block.Data.Data = nil

		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, "failed to verify transactions are well formed for block with id [1] on channel [channel1]: empty block")

		block.Data = nil

		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, "failed to verify transactions are well formed for block with id [1] on channel [channel1]: empty block")

		err = assistant.VerifyBlock(nil)
		require.Error(t, err)
		require.EqualError(t, err, "block must be different from nil, channel=channel1")
	})

	t.Run("invalid block TXs: invalid TXs", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		block.Data.Data = [][]byte{{0x66, 0x77}, {0x88, 0x99}}

		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.Contains(t, err.Error(), "failed to verify transactions are well formed for block with id [1] on channel [channel1]: transaction 0 is invalid:")
	})

	t.Run("bad metadata", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		block.Metadata = nil

		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, "block with id [1] on channel [channel1] does not have metadata or contains too few entries")

		block.Metadata = &common.BlockMetadata{Metadata: nil}
		require.Error(t, err)
		require.EqualError(t, err, "block with id [1] on channel [channel1] does not have metadata or contains too few entries")
	})

	t.Run("invalid header: empty", func(t *testing.T) {
		block := nonConfigBlock("channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		block.Header.Number = 2
		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, "expected block number is [1] but actual block number inside block is [2]")

		block.Header = nil
		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, "invalid block, header must be different from nil, channel=channel1")
	})

	t.Run("invalid header: wrong number", func(t *testing.T) {
		block := nonConfigBlock("channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		block.Header.Number = 2
		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, "expected block number is [1] but actual block number inside block is [2]")
	})

	t.Run("Header.DataHash is different from Hash(block.Data)", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		expectedDataHash := block.Header.DataHash
		block.Header.DataHash = []byte{4, 5, 6}

		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, fmt.Sprintf("Header.DataHash is different from Hash(block.Data) for block with id [1] on channel [channel1]; Header: 040506, Data: %s", hex.EncodeToString(expectedDataHash)))
	})

	t.Run("Header.PreviousHash is different from expected", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{2, 3, 4}

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		block.Header.DataHash = []byte{4, 5, 6}

		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, "Header.PreviousHash of block [1] is different from Hash(block.Header) of previous block, on channel [channel1], received: 010203, expected: 020304")
	})

	t.Run("sig verifier func return policy error", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnPolicyError()

		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.EqualError(t, err, errors.New("signature set did not satisfy policy").Error())
	})

	t.Run("non config block with tx not well formed", func(t *testing.T) {
		block := nonConfigBlock("channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		txEnv := &common.Envelope{
			Payload: protoutil.MarshalOrPanic(&common.Payload{
				Header: &common.Header{
					ChannelHeader: protoutil.MarshalOrPanic(&common.ChannelHeader{
						Type:      int32(common.HeaderType_ENDORSER_TRANSACTION),
						ChannelId: "channel1",
					}),
				},
			}),
		}
		block.Data.Data[0] = protoutil.MarshalOrPanic(txEnv)

		err = assistant.VerifyBlock(block)
		require.Error(t, err)
		require.Equal(t, err.Error(), fmt.Errorf("failed to verify transactions are well formed for block with id [%d] on channel [%s]: transaction 0 has no signature", block.Header.Number, assistant.channelID).Error())
	})
}

func TestBlockVerificationAssistant_UpdateConfig(t *testing.T) {
	certDir := t.TempDir()
	tlsCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	configProfile := configtxgen.Load(configtxgen.SampleAppChannelSmartBftProfile, arma_testutil.GetDevConfigDir())
	generateCertificatesSmartBFT(t, configProfile, tlsCA, certDir)
	group, err := configtxgen.NewChannelGroup(configProfile)
	require.NoError(t, err)
	require.NotNil(t, group)
	cryptoProvider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)

	t.Run("update config succeed", func(t *testing.T) {
		configBlock := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		config := &common.Config{ChannelGroup: group}
		logger := flogging.MustGetLogger("logger")

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)

		expectedVerifierFunc, err := assistant.verifierAssembler.VerifierFromConfig(&common.ConfigEnvelope{Config: config}, "channel1")
		require.NoError(t, err)

		err = assistant.UpdateConfig(configBlock)
		require.NoError(t, err)
		require.Equal(t, assistant.configBlockHeader, configBlock.Header)
		require.Equal(t, assistant.lastBlockHeader, configBlock.Header)
		require.Equal(t, assistant.lastBlockHeaderHash, protoutil.BlockHeaderHash(configBlock.Header))
		_, err = assistant.sigVerifierFunc(configBlock.Header, configBlock.Metadata)
		_, expectedErr := expectedVerifierFunc(configBlock.Header, configBlock.Metadata)
		require.EqualError(t, err, expectedErr.Error())
	})

	t.Run("block data is corrupt", func(t *testing.T) {
		configBlock := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		config := &common.Config{ChannelGroup: group}
		logger := flogging.MustGetLogger("logger")

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)

		configTx, err := protoutil.ExtractEnvelope(configBlock, 0)
		require.NoError(t, err)
		configTx.Payload = []byte{1, 2, 3, 4}
		configBlock.Data.Data[0] = protoutil.MarshalOrPanic(configTx)
		err = assistant.UpdateConfig(configBlock)
		require.Error(t, err)
		require.Contains(t, err.Error(), "error unmarshalling envelope to payload: error unmarshalling Payload: proto:")

		configBlock.Data.Data = nil

		err = assistant.UpdateConfig(configBlock)
		require.Error(t, err)
		require.EqualError(t, err, "error extracting envelope: envelope index out of bounds")

		configBlock.Data = nil

		err = assistant.UpdateConfig(configBlock)
		require.Error(t, err)
		require.EqualError(t, err, "error extracting envelope: block data is nil")
	})

	t.Run("missing channel header", func(t *testing.T) {
		configBlock := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		config := &common.Config{ChannelGroup: group}
		logger := flogging.MustGetLogger("logger")

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)

		configBlock.Data.Data[0] = protoutil.MarshalOrPanic(&common.Envelope{
			Payload: protoutil.MarshalOrPanic(&common.Payload{
				Header: nil,
			}),
		})

		err = assistant.UpdateConfig(configBlock)
		require.Error(t, err)
		require.EqualError(t, err, "missing channel header")
	})

	t.Run("config block channel id is different from the assistant channel id", func(t *testing.T) {
		configBlock := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		config := &common.Config{ChannelGroup: group}
		logger := flogging.MustGetLogger("logger")

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel2", cryptoProvider, logger)
		require.NoError(t, err)

		blockChannelId, err := protoutil.GetChannelIDFromBlock(configBlock)
		require.NoError(t, err)

		err = assistant.UpdateConfig(configBlock)
		require.Error(t, err)
		require.Equal(t, err.Error(), fmt.Errorf("config block channel ID [%s] does not match expected: [%s]", blockChannelId, assistant.channelID).Error())
	})
}

func TestBlockVerificationAssistant_UpdateBlockHeader(t *testing.T) {
	certDir := t.TempDir()
	tlsCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	configProfile := configtxgen.Load(configtxgen.SampleAppChannelSmartBftProfile, arma_testutil.GetDevConfigDir())
	generateCertificatesSmartBFT(t, configProfile, tlsCA, certDir)
	group, err := configtxgen.NewChannelGroup(configProfile)
	require.NoError(t, err)
	require.NotNil(t, group)
	cryptoProvider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)

	block := blockWithGroups(group, "channel1", 1)
	lastBlockHeaderHash := []byte{1, 2, 3}
	config := &common.Config{ChannelGroup: group}
	logger := flogging.MustGetLogger("logger")

	assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel2", cryptoProvider, logger)
	require.NoError(t, err)

	assistant.UpdateBlockHeader(block)
	require.Equal(t, assistant.lastBlockHeader, block.Header)
	require.Equal(t, assistant.lastBlockHeaderHash, protoutil.BlockHeaderHash(block.Header))
}

func TestBlockVerificationAssistant_VerifyBlockAttestation(t *testing.T) {
	certDir := t.TempDir()
	tlsCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	configProfile := configtxgen.Load(configtxgen.SampleAppChannelSmartBftProfile, arma_testutil.GetDevConfigDir())
	generateCertificatesSmartBFT(t, configProfile, tlsCA, certDir)
	group, err := configtxgen.NewChannelGroup(configProfile)
	require.NoError(t, err)
	require.NotNil(t, group)
	cryptoProvider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)

	t.Run("verify non config block attestation with data succeed", func(t *testing.T) {
		block := nonConfigBlock("channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		config := &common.Config{ChannelGroup: group}
		logger := flogging.MustGetLogger("logger")

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		err = assistant.VerifyBlockAttestation(block)
		require.NoError(t, err)
		require.Equal(t, assistant.lastBlockHeader, block.Header)
		require.Equal(t, assistant.lastBlockHeaderHash, protoutil.BlockHeaderHash(block.Header))
	})

	t.Run("verify non block attestation with nil data succeed", func(t *testing.T) {
		block := nonConfigBlock("channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		config := &common.Config{ChannelGroup: group}
		logger := flogging.MustGetLogger("logger")

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		block.Data = nil

		err = assistant.VerifyBlockAttestation(block)
		require.NoError(t, err)
	})

	t.Run("nil metadata", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		config := &common.Config{ChannelGroup: group}
		logger := flogging.MustGetLogger("logger")

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		block.Metadata = nil

		err = assistant.VerifyBlockAttestation(block)
		require.Error(t, err)
		require.EqualError(t, err, "block with id [1] on channel [channel1] does not have metadata or contains too few entries")
	})

	t.Run("sig verifier func return policy error", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 1)
		lastBlockHeaderHash := []byte{1, 2, 3}
		config := &common.Config{ChannelGroup: group}
		logger := flogging.MustGetLogger("logger")

		assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnPolicyError()

		err = assistant.VerifyBlockAttestation(block)
		require.Error(t, err)
		require.EqualError(t, err, errors.New("signature set did not satisfy policy").Error())
	})
}

func TestBlockVerificationAssistant_VerifyOrdererMetadata(t *testing.T) {
	certDir := t.TempDir()
	tlsCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	configProfile := configtxgen.Load(configtxgen.SampleAppChannelSmartBftProfile, arma_testutil.GetDevConfigDir())
	generateCertificatesSmartBFT(t, configProfile, tlsCA, certDir)
	group, err := configtxgen.NewChannelGroup(configProfile)
	require.NoError(t, err)
	cryptoProvider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)
	logger := flogging.MustGetLogger("logger")

	// The verifier holds config block 3, and block 10 is the last block it verified.
	configBlock := blockWithGroups(group, "channel1", 3)
	lastBlock := nonConfigBlock("channel1", 10)
	setSignedOrdererMetadata(lastBlock, 3)

	newAssistant := func(t *testing.T) *BlockVerificationAssistant {
		assistant, err := NewBlockVerificationAssistant(configBlock, lastBlock, cryptoProvider, logger)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()
		return assistant
	}
	nextBlock := func(lastConfigIndex uint64) *common.Block {
		block := nonConfigBlock("channel1", 11)
		block.Header.PreviousHash = protoutil.BlockHeaderHash(lastBlock.Header)
		setSignedOrdererMetadata(block, lastConfigIndex)
		return block
	}
	verifyBlock := func(a *BlockVerificationAssistant, block *common.Block) error {
		return a.VerifyBlock(block)
	}
	verifyAttestation := func(a *BlockVerificationAssistant, block *common.Block) error {
		block.Data = nil
		return a.VerifyBlockAttestation(block)
	}
	verifiers := map[string]func(*BlockVerificationAssistant, *common.Block) error{
		"block":       verifyBlock,
		"attestation": verifyAttestation,
	}

	const signedMismatch = "the signed orderer metadata of block [11] on channel [channel1] does not match " +
		"its ORDERER metadata and last config index [3]"

	for name, verify := range verifiers {
		t.Run(name+": signed metadata matches", func(t *testing.T) {
			require.NoError(t, verify(newAssistant(t), nextBlock(3)))
		})

		t.Run(name+": ORDERER metadata changed", func(t *testing.T) {
			block := nextBlock(3)
			block.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = []byte("changed orderer metadata")
			require.EqualError(t, verify(newAssistant(t), block), signedMismatch)
		})

		t.Run(name+": ORDERER metadata removed", func(t *testing.T) {
			block := nextBlock(3)
			block.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = nil
			require.EqualError(t, verify(newAssistant(t), block), signedMismatch)
		})

		t.Run(name+": signed last config index is not the config block the verifier holds", func(t *testing.T) {
			require.EqualError(t, verify(newAssistant(t), nextBlock(2)), signedMismatch)
		})

		t.Run(name+": LAST_CONFIG metadata changed", func(t *testing.T) {
			block := nextBlock(3)
			block.Metadata.Metadata[common.BlockMetadataIndex_LAST_CONFIG] = lastConfigMetadata(2)
			require.EqualError(t, verify(newAssistant(t), block),
				"the LAST_CONFIG metadata of block [11] on channel [channel1] does not match last config index [3]")
		})

		t.Run(name+": LAST_CONFIG metadata removed", func(t *testing.T) {
			block := nextBlock(3)
			block.Metadata.Metadata[common.BlockMetadataIndex_LAST_CONFIG] = nil
			require.EqualError(t, verify(newAssistant(t), block),
				"the LAST_CONFIG metadata of block [11] on channel [channel1] does not match last config index [3]")
		})

		t.Run(name+": signatures metadata is not well formed", func(t *testing.T) {
			block := nextBlock(3)
			block.Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES] = []byte{0xff}
			require.ErrorContains(t, verify(newAssistant(t), block),
				"failed to get the signatures metadata of block [11] on channel [channel1]")
		})
	}

	t.Run("config block must carry its own number as its last config index", func(t *testing.T) {
		block := blockWithGroups(group, "channel1", 11)
		block.Header.PreviousHash = protoutil.BlockHeaderHash(lastBlock.Header)
		require.NoError(t, newAssistant(t).VerifyBlock(block))

		setSignedOrdererMetadata(block, 3)
		require.EqualError(t, newAssistant(t).VerifyBlock(block),
			"the signed orderer metadata of block [11] on channel [channel1] does not match "+
				"its ORDERER metadata and last config index [11]")
	})

	t.Run("updating the config moves the expected last config index", func(t *testing.T) {
		assistant := newAssistant(t)
		newConfigBlock := blockWithGroups(group, "channel1", 11)
		newConfigBlock.Header.PreviousHash = protoutil.BlockHeaderHash(lastBlock.Header)
		require.NoError(t, assistant.VerifyBlock(newConfigBlock))
		require.NoError(t, assistant.UpdateConfig(newConfigBlock))
		assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()

		block := nonConfigBlock("channel1", 12)
		block.Header.PreviousHash = protoutil.BlockHeaderHash(newConfigBlock.Header)
		setSignedOrdererMetadata(block, 3)
		require.EqualError(t, assistant.Clone().VerifyBlock(block),
			"the signed orderer metadata of block [12] on channel [channel1] does not match "+
				"its ORDERER metadata and last config index [11]")

		setSignedOrdererMetadata(block, 11)
		require.NoError(t, assistant.VerifyBlock(block))
	})

	t.Run("verifier created from a config", func(t *testing.T) {
		config := &common.Config{ChannelGroup: group}
		newFromConfig := func(t *testing.T) *BlockVerificationAssistant {
			assistant, err := NewBlockVerificationAssistantFromConfig(
				config, 0, []byte{1, 2, 3}, "channel1", cryptoProvider, logger,
			)
			require.NoError(t, err)
			assistant.sigVerifierFunc = sigVerifierFuncReturnNoError()
			return assistant
		}

		block := nonConfigBlock("channel1", 1)
		setSignedOrdererMetadata(block, 7)
		require.NoError(t, newFromConfig(t).VerifyBlock(block))

		block.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = []byte("changed orderer metadata")
		require.EqualError(t, newFromConfig(t).VerifyBlock(block),
			"the signed orderer metadata of block [1] on channel [channel1] does not match "+
				"its ORDERER metadata and last config index [7]")

		block.Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES] = protoutil.MarshalOrPanic(&common.Metadata{
			Value: []byte{0xff},
		})
		require.ErrorContains(t, newFromConfig(t).VerifyBlock(block),
			"failed to unmarshal the signed orderer metadata of block [1] on channel [channel1]")
	})
}

func TestBlockVerificationAssistant_KeepsOnlyVerifiedSignatures(t *testing.T) {
	certDir := t.TempDir()
	tlsCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	configProfile := configtxgen.Load(configtxgen.SampleAppChannelSmartBftProfile, arma_testutil.GetDevConfigDir())
	generateCertificatesSmartBFT(t, configProfile, tlsCA, certDir)
	group, err := configtxgen.NewChannelGroup(configProfile)
	require.NoError(t, err)
	cryptoProvider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)
	config := &common.Config{ChannelGroup: group}
	logger := flogging.MustGetLogger("logger")

	// The signature verifier keeps only the first signature of the block.
	keepFirst := func(_ *common.BlockHeader, metadata *common.BlockMetadata) (*common.Metadata, error) {
		md, err := protoutil.UnmarshalBlockMetadataSignatures(metadata.GetMetadata())
		if err != nil {
			return nil, err
		}
		return &common.Metadata{Value: md.Value, Signatures: md.Signatures[:1]}, nil
	}
	blockWithTwoSignatures := func() *common.Block {
		block := nonConfigBlock("channel1", 1)
		md, err := protoutil.UnmarshalBlockMetadataSignatures(block.Metadata.Metadata)
		require.NoError(t, err)
		md.Signatures = []*common.MetadataSignature{
			{IdentifierHeader: []byte("verified"), Signature: []byte("verified")},
			{IdentifierHeader: []byte("junk"), Signature: []byte("junk")},
		}
		block.Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES] = protoutil.MarshalOrPanic(md)
		return block
	}
	newAssistant := func(t *testing.T, sigVerifier BlockSigVerifierFunc) *BlockVerificationAssistant {
		assistant, err := NewBlockVerificationAssistantFromConfig(
			config, 0, []byte{1, 2, 3}, "channel1", cryptoProvider, logger,
		)
		require.NoError(t, err)
		assistant.sigVerifierFunc = sigVerifier
		return assistant
	}
	verifiedSignatures := func(t *testing.T, block *common.Block) []*common.MetadataSignature {
		md, err := protoutil.UnmarshalBlockMetadataSignatures(block.Metadata.Metadata)
		require.NoError(t, err)
		return md.Signatures
	}

	verifiers := map[string]func(*BlockVerificationAssistant, *common.Block) error{
		"block":       (*BlockVerificationAssistant).VerifyBlock,
		"attestation": (*BlockVerificationAssistant).VerifyBlockAttestation,
	}
	for name, verify := range verifiers {
		t.Run(name+": signatures that do not verify are removed from the block", func(t *testing.T) {
			block := blockWithTwoSignatures()
			require.NoError(t, verify(newAssistant(t, keepFirst), block))
			signatures := verifiedSignatures(t, block)
			require.Len(t, signatures, 1)
			require.Equal(t, []byte("verified"), signatures[0].Signature)
		})

		t.Run(name+": a block that fails verification is left as it is", func(t *testing.T) {
			block := blockWithTwoSignatures()
			before := proto.Clone(block.Metadata)
			require.Error(t, verify(newAssistant(t, sigVerifierFuncReturnPolicyError()), block))
			require.True(t, proto.Equal(before, block.Metadata))
		})
	}
}

// Consenters 1, 2 and 3 are known. A signature verifies iff it is "valid by <consenter>" over the message the
// consenters sign: the entry's identifier header, the block header and the signed orderer metadata.
func TestBlockSigVerifier(t *testing.T) {
	header := &common.BlockHeader{Number: 5, PreviousHash: []byte{1}, DataHash: []byte{2}}
	signedValue := []byte("signed orderer metadata")
	consenters := []*common.Consenter{
		{Id: 1, MspId: "org1", Identity: []byte("consenter1")},
		{Id: 2, MspId: "org2", Identity: []byte("consenter2")},
		{Id: 3, MspId: "org3", Identity: []byte("consenter3")},
	}
	idHeader := func(id uint32) []byte {
		return protoutil.MarshalOrPanic(&common.IdentifierHeader{Identifier: id, Nonce: []byte{byte(id)}})
	}
	entry := func(id uint32, sig string) *common.MetadataSignature {
		return &common.MetadataSignature{IdentifierHeader: idHeader(id), Signature: []byte(sig)}
	}
	valid := func(id uint32) *common.MetadataSignature {
		return entry(id, "valid by "+string(consenters[id-1].Identity))
	}

	deserializer := &mock.MSPManager{}
	deserializer.DeserializeIdentityCalls(func(id *msppb.Identity) (msp.Identity, error) {
		for _, c := range consenters {
			if c.MspId == id.GetMspId() && bytes.Equal(c.Identity, id.GetCertificate()) {
				return newIdentity(
					&msp.IdentityIdentifier{Mspid: c.MspId, Id: string(c.Identity)},
					func(msg, sig []byte) error {
						expected := protoutil.MessageToSign{
							IdentifierHeader:     idHeader(c.Id),
							BlockHeader:          protoutil.BlockHeaderBytes(header),
							OrdererBlockMetadata: signedValue,
						}
						if !bytes.Equal(msg, expected.ASN1MarshalOrPanic()) || string(sig) != "valid by "+string(c.Identity) {
							return errors.New("invalid signature")
						}
						return nil
					},
				), nil
			}
		}
		return nil, errors.New("unknown identity")
	})
	newVerifier := func() (*blockSigVerifier, *policymocks.FakePolicyEvaluator) {
		policy := &policymocks.FakePolicyEvaluator{}
		return &blockSigVerifier{policy: policy, consenters: consenters, deserializer: deserializer}, policy
	}
	metadataWith := func(sigs ...*common.MetadataSignature) *common.BlockMetadata {
		metadata := &common.BlockMetadata{Metadata: make([][]byte, len(common.BlockMetadataIndex_name))}
		metadata.Metadata[common.BlockMetadataIndex_SIGNATURES] = protoutil.MarshalOrPanic(&common.Metadata{
			Value:      signedValue,
			Signatures: sigs,
		})
		return metadata
	}
	signersOf := func(policy *policymocks.FakePolicyEvaluator) []string {
		var signers []string
		for _, identity := range policy.EvaluateIdentitiesArgsForCall(0) {
			signers = append(signers, identity.GetIdentifier().Id)
		}
		return signers
	}

	t.Run("all signatures valid", func(t *testing.T) {
		verifier, policy := newVerifier()
		verified, err := verifier.verify(header, metadataWith(valid(1), valid(2), valid(3)))
		require.NoError(t, err)
		require.Equal(t, signedValue, verified.Value)
		require.Len(t, verified.Signatures, 3)
		require.Equal(t, []string{"consenter1", "consenter2", "consenter3"}, signersOf(policy))
	})

	t.Run("signatures that do not verify are dropped", func(t *testing.T) {
		verifier, policy := newVerifier()
		withSignatureHeader := valid(3)
		withSignatureHeader.SignatureHeader = []byte("signature header")
		verified, err := verifier.verify(header, metadataWith(
			valid(1),
			nil,
			&common.MetadataSignature{IdentifierHeader: []byte{0xff}, Signature: []byte("junk")}, // no identifier
			entry(9, "valid by consenter9"), // unknown consenter
			entry(3, "junk"),                // invalid signature
			valid(1),                        // repeated signer
			withSignatureHeader,             // not how consenters sign
			valid(3),                        // repeat of an invalid signer
			valid(2),
		))
		require.NoError(t, err)
		require.Equal(t, signedValue, verified.Value)
		require.True(t, proto.Equal(valid(1), verified.Signatures[0]))
		require.True(t, proto.Equal(valid(2), verified.Signatures[1]))
		require.Len(t, verified.Signatures, 2)
		require.Equal(t, []string{"consenter1", "consenter2"}, signersOf(policy))
	})

	t.Run("policy not satisfied", func(t *testing.T) {
		verifier, policy := newVerifier()
		policy.EvaluateIdentitiesReturns(errors.New("signature set did not satisfy policy"))
		_, err := verifier.verify(header, metadataWith(valid(1), entry(2, "junk")))
		require.EqualError(t, err, "signature set did not satisfy policy")
		require.Equal(t, []string{"consenter1"}, signersOf(policy))
	})

	t.Run("signatures metadata is not well formed", func(t *testing.T) {
		verifier, _ := newVerifier()
		metadata := metadataWith()
		metadata.Metadata[common.BlockMetadataIndex_SIGNATURES] = []byte{0xff}
		_, err := verifier.verify(header, metadata)
		require.ErrorContains(t, err, "error unmarshalling signatures from metadata")
	})
}

// The deserializer knows the identities "a" and "b" of MSP "org"; a signature verifies iff it is "valid".
func TestValidSignatures(t *testing.T) {
	var verifies int
	deserializer := &mock.MSPManager{}
	deserializer.DeserializeIdentityCalls(func(id *msppb.Identity) (msp.Identity, error) {
		name := string(id.GetCertificate())
		if name != "a" && name != "b" {
			return nil, errors.New("unknown identity")
		}
		return newIdentity(
			&msp.IdentityIdentifier{Mspid: "org", Id: name},
			func(_, sig []byte) error {
				verifies++
				if string(sig) != "valid" {
					return errors.New("invalid signature")
				}
				return nil
			},
		), nil
	})
	// signedBy returns the signatures that id made, one per given signature.
	signedBy := func(id string, sigs ...string) []*protoutil.SignedData {
		var signedData []*protoutil.SignedData
		for _, sig := range sigs {
			signedData = append(signedData, &protoutil.SignedData{
				Identity:  msppb.NewIdentity("org", []byte(id)),
				Data:      []byte("data"),
				Signature: []byte(sig),
			})
		}
		return signedData
	}

	for _, tc := range []struct {
		name             string
		signers          [][]*protoutil.SignedData
		expectedValid    []int
		expectedIDs      []string
		expectedVerifies int
	}{
		{
			name:             "all valid",
			signers:          [][]*protoutil.SignedData{signedBy("a", "valid"), signedBy("b", "valid", "valid")},
			expectedValid:    []int{0, 1},
			expectedIDs:      []string{"a", "b"},
			expectedVerifies: 3,
		},
		{
			name:             "invalid signature",
			signers:          [][]*protoutil.SignedData{signedBy("a", "junk"), signedBy("b", "valid")},
			expectedValid:    []int{1},
			expectedIDs:      []string{"b"},
			expectedVerifies: 2,
		},
		{
			name:             "one of the signer's signatures is invalid",
			signers:          [][]*protoutil.SignedData{signedBy("a", "valid", "junk"), signedBy("b", "valid", "valid")},
			expectedValid:    []int{1},
			expectedIDs:      []string{"b"},
			expectedVerifies: 4,
		},
		{
			name:             "unknown identity",
			signers:          [][]*protoutil.SignedData{signedBy("a", "valid"), signedBy("c", "valid")},
			expectedValid:    []int{0},
			expectedIDs:      []string{"a"},
			expectedVerifies: 1,
		},
		{
			name:             "repeated identity after a valid signer",
			signers:          [][]*protoutil.SignedData{signedBy("a", "valid"), signedBy("a", "valid"), signedBy("b", "valid")},
			expectedValid:    []int{0, 2},
			expectedIDs:      []string{"a", "b"},
			expectedVerifies: 2,
		},
		{
			// Only the first signature of an identity is considered, so repeats cost no verification.
			name:             "repeated identity after an invalid signer",
			signers:          [][]*protoutil.SignedData{signedBy("a", "junk"), signedBy("a", "valid")},
			expectedVerifies: 1,
		},
		{
			name: "many repeats of an invalid signer",
			signers: [][]*protoutil.SignedData{
				signedBy("a", "valid", "junk"), signedBy("a", "valid", "junk"), signedBy("a", "valid", "junk"),
				signedBy("b", "valid"),
			},
			expectedValid:    []int{3},
			expectedIDs:      []string{"b"},
			expectedVerifies: 3,
		},
		{
			name:             "none valid",
			signers:          [][]*protoutil.SignedData{signedBy("a", "junk"), signedBy("b"), nil, {nil}},
			expectedVerifies: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifies = 0
			valid, identities := ValidSignatures(tc.signers, deserializer)
			require.Equal(t, tc.expectedVerifies, verifies)
			require.Equal(t, tc.expectedValid, valid)
			var ids []string
			for _, identity := range identities {
				ids = append(ids, identity.GetIdentifier().Id)
			}
			require.Equal(t, tc.expectedIDs, ids)
		})
	}
}

func TestBlockVerificationAssistant_Clone(t *testing.T) {
	certDir := t.TempDir()
	tlsCA, err := tlsgen.NewCA()
	require.NoError(t, err)
	configProfile := configtxgen.Load(configtxgen.SampleAppChannelSmartBftProfile, arma_testutil.GetDevConfigDir())
	generateCertificatesSmartBFT(t, configProfile, tlsCA, certDir)
	group, err := configtxgen.NewChannelGroup(configProfile)
	require.NoError(t, err)
	require.NotNil(t, group)
	cryptoProvider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)

	lastBlockHeaderHash := []byte{1, 2, 3}
	config := &common.Config{ChannelGroup: group}
	logger := flogging.MustGetLogger("logger")

	assistant, err := NewBlockVerificationAssistantFromConfig(config, 0, lastBlockHeaderHash, "channel1", cryptoProvider, logger)
	require.NoError(t, err)
	cloned := assistant.Clone().(*BlockVerificationAssistant)

	require.Equal(t, assistant.channelID, cloned.channelID)
	require.Equal(t, assistant.verifierAssembler, cloned.verifierAssembler)
	require.Equal(t, assistant.configBlockHeader, cloned.configBlockHeader)
	require.Equal(t, assistant.lastBlockHeader, cloned.lastBlockHeader)
	require.Equal(t, assistant.lastBlockHeaderHash, cloned.lastBlockHeaderHash)
	require.Equal(t, assistant.logger, cloned.logger)
}

func generateCertificatesSmartBFT(t *testing.T, confAppSmartBFT *configtxgen.Profile, tlsCA tlsgen.CA, certDir string) {
	t.Helper()
	for i, c := range confAppSmartBFT.Orderer.ConsenterMapping {
		t.Logf("BFT Consenter: %+v", c)
		srvC, err := tlsCA.NewServerCertKeyPair(c.Host)
		require.NoError(t, err)
		srvP := path.Join(certDir, fmt.Sprintf("server%d.crt", i))
		err = os.WriteFile(srvP, srvC.Cert, 0o644)
		require.NoError(t, err)

		clnC, err := tlsCA.NewClientCertKeyPair()
		require.NoError(t, err)
		clnP := path.Join(certDir, fmt.Sprintf("client%d.crt", i))
		err = os.WriteFile(clnP, clnC.Cert, 0o644)
		require.NoError(t, err)

		c.Identity = srvP
		c.ServerTLSCert = srvP
		c.ClientTLSCert = clnP
	}
}

func blockWithGroups(groups *common.ConfigGroup, channelID string, blockNumber uint64) *common.Block {
	block := protoutil.NewBlock(blockNumber, []byte{1, 2, 3})
	block.Data = &common.BlockData{
		Data: [][]byte{
			protoutil.MarshalOrPanic(&common.Envelope{
				Payload: protoutil.MarshalOrPanic(&common.Payload{
					Data: protoutil.MarshalOrPanic(&common.ConfigEnvelope{
						Config: &common.Config{
							ChannelGroup: groups,
						},
					}),
					Header: &common.Header{
						ChannelHeader: protoutil.MarshalOrPanic(&common.ChannelHeader{
							Type:      int32(common.HeaderType_CONFIG),
							ChannelId: channelID,
						}),
					},
				}),
			}),
		},
	}
	block.Header.DataHash = protoutil.ComputeBlockDataHash(block.Data)
	setSignedOrdererMetadata(block, blockNumber)

	return block
}

func nonConfigBlock(channelID string, blockNumber uint64) *common.Block {
	block := protoutil.NewBlock(blockNumber, []byte{1, 2, 3})

	txEnv := &common.Envelope{
		Payload: protoutil.MarshalOrPanic(&common.Payload{
			Header: &common.Header{
				ChannelHeader: protoutil.MarshalOrPanic(&common.ChannelHeader{
					Type:      int32(common.HeaderType_ENDORSER_TRANSACTION),
					ChannelId: channelID,
				}),
			},
		}),
		Signature: []byte{1, 2, 3},
	}

	block.Data = &common.BlockData{
		Data: [][]byte{
			protoutil.MarshalOrPanic(txEnv),
		},
	}

	block.Header.DataHash = protoutil.ComputeBlockDataHash(block.Data)
	protoutil.InitBlockMetadata(block)
	setSignedOrdererMetadata(block, 0)

	return block
}

// setSignedOrdererMetadata sets the block's ORDERER and LAST_CONFIG metadata and, as the Value of its SIGNATURES
// metadata, the OrdererBlockMetadata the consenters sign over them.
func setSignedOrdererMetadata(block *common.Block, lastConfigIndex uint64) {
	ordererMetadata := []byte(fmt.Sprintf("orderer metadata of block %d", block.Header.Number))
	block.Metadata.Metadata[common.BlockMetadataIndex_ORDERER] = ordererMetadata
	block.Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES] = protoutil.MarshalOrPanic(&common.Metadata{
		Value: protoutil.MarshalOrPanic(&common.OrdererBlockMetadata{
			LastConfig:        &common.LastConfig{Index: lastConfigIndex},
			ConsenterMetadata: ordererMetadata,
		}),
	})
	block.Metadata.Metadata[common.BlockMetadataIndex_LAST_CONFIG] = lastConfigMetadata(lastConfigIndex)
}

// lastConfigMetadata returns the LAST_CONFIG metadata the consenters set on a block.
func lastConfigMetadata(lastConfigIndex uint64) []byte {
	return protoutil.MarshalOrPanic(&common.Metadata{
		Value: protoutil.MarshalOrPanic(&common.LastConfig{Index: lastConfigIndex}),
	})
}

// sigVerifierFuncReturnNoError returns a signature verifier that accepts every block and keeps all its signatures.
func sigVerifierFuncReturnNoError() BlockSigVerifierFunc {
	return func(header *common.BlockHeader, metadata *common.BlockMetadata) (*common.Metadata, error) {
		return protoutil.UnmarshalBlockMetadataSignatures(metadata.GetMetadata())
	}
}

func sigVerifierFuncReturnPolicyError() BlockSigVerifierFunc {
	return func(header *common.BlockHeader, metadata *common.BlockMetadata) (*common.Metadata, error) {
		return nil, errors.New("signature set did not satisfy policy")
	}
}

// newIdentity returns an identity that only names itself and verifies signatures with verify.
func newIdentity(identifier *msp.IdentityIdentifier, verify func(msg, sig []byte) error) *fakes.SigningIdentity {
	identity := &fakes.SigningIdentity{}
	identity.GetIdentifierReturns(identifier)
	identity.VerifyCalls(verify)
	return identity
}
