/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package batcher_test

import (
	"context"
	"testing"

	"github.com/Chaguar/common/common/policies"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/protoutil/identity"
	"github.com/Chaguar/orderer/common/deliver"
	"github.com/Chaguar/orderer/common/ledger/blockledger"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/node/batcher"
	"github.com/Chaguar/orderer/node/delivery"
	node_ledger "github.com/Chaguar/orderer/node/ledger"
	"github.com/Chaguar/orderer/test/mocks"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/configutil"
	"github.com/Chaguar/orderer/testutil/signutil"
	"github.com/Chaguar/orderer/testutil/tlsgen"
	"github.com/Chaguar/orderer/testutil/tlsutil"
	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Scenario:
//  1. Generate the signing identity of the assembler of one party and of a batcher of the shard in
//     another party, and let the policy of the configuration admit only those two.
//  2. Serve the batcher deliver service of shard 1 over a batch ledger holding one batch, with the
//     access control a batcher builds from that configuration.
//  3. Pull with a request signed by the assembler, and expect the batch to be delivered.
//  4. Pull with a request signed by the batcher, and expect the batch to be delivered.
//  5. Pull with a request signed by an identity the policy does not admit, and expect it to be refused
//     as forbidden, with no batch delivered.
//  6. Pull with a request that carries the certificate of the assembler but is signed by another key,
//     and expect it to be refused as forbidden, with no batch delivered.
func TestBatcherDeliverServiceServesOnlyAdmittedSigners(t *testing.T) {
	shardID := types.ShardID(1)
	partyID := types.PartyID(1)
	channelID := "arma"

	assemblerSigner, assemblerCert := signutil.NewSelfSignedSigner(t, "org")
	batcherSigner, batcherCert := signutil.NewSelfSignedSigner(t, "org")
	foreignSigner, _ := signutil.NewSelfSignedSigner(t, "org")

	bundle := &mocks.FakeConfigResources{}
	configutil.AdmitSigners(bundle, assemblerCert, batcherCert)

	accessControl, err := deliver.NewAccessControl(bundle, policies.ChannelOrdererReaders)
	require.NoError(t, err)

	ca, err := tlsgen.NewCA()
	require.NoError(t, err)

	endpoint := serveBatcherDeliverService(t, shardID, partyID, channelID, accessControl, ca)
	channelName := node_ledger.ShardPartyChannelIDToChannelName(shardID, partyID, channelID)

	t.Run("the assembler the policy admits", func(t *testing.T) {
		response, err := pullBatch(t, endpoint, channelName, assemblerSigner, tlsutil.NewClient(t, ca))
		require.NoError(t, err)
		require.NotNil(t, response.GetBlock())
	})

	t.Run("the batcher the policy admits", func(t *testing.T) {
		response, err := pullBatch(t, endpoint, channelName, batcherSigner, tlsutil.NewClient(t, ca))
		require.NoError(t, err)
		require.NotNil(t, response.GetBlock())
	})

	t.Run("an identity the policy does not admit", func(t *testing.T) {
		response, err := pullBatch(t, endpoint, channelName, foreignSigner, tlsutil.NewClient(t, ca))
		require.NoError(t, err)
		require.Equal(t, common.Status_FORBIDDEN, response.GetStatus())
		require.Nil(t, response.GetBlock())
	})

	t.Run("the certificate of the assembler, signed by another key", func(t *testing.T) {
		response, err := pullBatch(t, endpoint, channelName, &mismatchedSigner{cert: assemblerCert, key: foreignSigner}, tlsutil.NewClient(t, ca))
		require.NoError(t, err)
		require.Equal(t, common.Status_FORBIDDEN, response.GetStatus())
		require.Nil(t, response.GetBlock())
	})
}

// Scenario:
//  1. Generate the signing identity of the assembler of one party, and let the policy of the
//     configuration admit it.
//  2. Serve the batcher deliver service of shard 1 over a batch ledger holding one batch, with the
//     access control a batcher builds from that configuration.
//  3. Pull with a request the assembler signed that carries no TLS certificate hash, and expect it to
//     be refused as a bad request, with no batch delivered.
//  4. Pull with a request the assembler signed that carries the TLS certificate hash of another
//     client, and expect it to be refused as a bad request, with no batch delivered.
func TestBatcherDeliverServiceBindsRequestToClientCertificate(t *testing.T) {
	shardID := types.ShardID(1)
	partyID := types.PartyID(1)
	channelID := "arma"

	assemblerSigner, assemblerCert := signutil.NewSelfSignedSigner(t, "org")

	bundle := &mocks.FakeConfigResources{}
	configutil.AdmitSigners(bundle, assemblerCert)

	accessControl, err := deliver.NewAccessControl(bundle, policies.ChannelOrdererReaders)
	require.NoError(t, err)

	ca, err := tlsgen.NewCA()
	require.NoError(t, err)

	endpoint := serveBatcherDeliverService(t, shardID, partyID, channelID, accessControl, ca)
	channelName := node_ledger.ShardPartyChannelIDToChannelName(shardID, partyID, channelID)

	t.Run("no TLS certificate hash", func(t *testing.T) {
		client := tlsutil.NewClient(t, ca)
		client.TLSCertHash = nil

		response, err := pullBatch(t, endpoint, channelName, assemblerSigner, client)
		require.NoError(t, err)
		require.Equal(t, common.Status_BAD_REQUEST, response.GetStatus())
		require.Nil(t, response.GetBlock())
	})

	t.Run("the TLS certificate hash of another client", func(t *testing.T) {
		client := tlsutil.NewClient(t, ca)
		client.TLSCertHash = tlsutil.NewClient(t, ca).TLSCertHash

		response, err := pullBatch(t, endpoint, channelName, assemblerSigner, client)
		require.NoError(t, err)
		require.Equal(t, common.Status_BAD_REQUEST, response.GetStatus())
		require.Nil(t, response.GetBlock())
	})
}

// Scenario:
//  1. Generate the signing identity of the assembler of one party with a certificate that has
//     expired, and let the policy of the configuration admit it.
//  2. Serve the batcher deliver service of shard 1 over a batch ledger holding one batch, with the
//     access control a batcher builds from that configuration.
//  3. Pull with a request the assembler signed, and expect it to be refused as forbidden, with no
//     batch delivered.
func TestBatcherDeliverServiceRefusesAnExpiredCertificate(t *testing.T) {
	shardID := types.ShardID(1)
	partyID := types.PartyID(1)
	channelID := "arma"

	expiredSigner, expiredCert := signutil.NewExpiredSigner(t, "org")

	bundle := &mocks.FakeConfigResources{}
	configutil.AdmitSigners(bundle, expiredCert)

	accessControl, err := deliver.NewAccessControl(bundle, policies.ChannelOrdererReaders)
	require.NoError(t, err)

	ca, err := tlsgen.NewCA()
	require.NoError(t, err)

	endpoint := serveBatcherDeliverService(t, shardID, partyID, channelID, accessControl, ca)
	channelName := node_ledger.ShardPartyChannelIDToChannelName(shardID, partyID, channelID)

	response, err := pullBatch(t, endpoint, channelName, expiredSigner, tlsutil.NewClient(t, ca))
	require.NoError(t, err)
	require.Equal(t, common.Status_FORBIDDEN, response.GetStatus())
	require.Nil(t, response.GetBlock())
}

// Scenario:
//  1. Let the policy of the configuration admit every request, so that signatures are out of scope,
//     and let its MSPs resolve the certificate ID of a signer whose certificate is valid and of one
//     whose certificate has expired.
//  2. Serve the batcher deliver service of shard 1 over a batch ledger holding one batch, with the
//     access control a batcher builds from that configuration.
//  3. Pull with a request sent by the certificate ID of the valid signer, and expect the batch.
//  4. Pull with a request sent by the certificate ID of the expired signer, and expect it to be
//     refused as forbidden, with no batch delivered.
func TestBatcherDeliverServiceRefusesAnExpiredIdentitySentByCertificateID(t *testing.T) {
	shardID := types.ShardID(1)
	partyID := types.PartyID(1)
	channelID := "arma"

	valid, validCert := signutil.NewSelfSignedSigner(t, "org")
	expired, expiredCert := signutil.NewExpiredSigner(t, "org")

	bundle := &mocks.FakeConfigResources{}
	configutil.AdmitSigners(bundle)
	configutil.ResolveCertIDs(t, bundle, "org", validCert, expiredCert)

	accessControl, err := deliver.NewAccessControl(bundle, policies.ChannelOrdererReaders)
	require.NoError(t, err)

	ca, err := tlsgen.NewCA()
	require.NoError(t, err)

	endpoint := serveBatcherDeliverService(t, shardID, partyID, channelID, accessControl, ca)
	channelName := node_ledger.ShardPartyChannelIDToChannelName(shardID, partyID, channelID)

	t.Run("a valid identity", func(t *testing.T) {
		response, err := pullBatch(t, endpoint, channelName, valid.ByCertID(t), tlsutil.NewClient(t, ca))
		require.NoError(t, err)
		require.NotNil(t, response.GetBlock())
	})

	t.Run("an expired identity", func(t *testing.T) {
		response, err := pullBatch(t, endpoint, channelName, expired.ByCertID(t), tlsutil.NewClient(t, ca))
		require.NoError(t, err)
		require.Equal(t, common.Status_FORBIDDEN, response.GetStatus())
		require.Nil(t, response.GetBlock())
	})
}

// Scenario:
//  1. Let the policy of the configuration admit the assembler of one party.
//  2. Serve the batcher deliver service of shard 1 over a batch ledger holding two batches, with batch 0
//     pruned.
//  3. Pull batch 0 with a request the assembler signed, and expect it to be refused as gone, with no
//     batch delivered.
//  4. Pull from the oldest batch to batch 0, and expect it to be refused as gone: the oldest batch is 1,
//     so every batch it asks for was pruned.
//  5. Pull from batch 1 to batch 0, and expect it to be refused as a bad request: that stop is below its
//     own start.
//  6. Pull batch 1 with a request the assembler signed, and expect it to be delivered.
func TestBatcherDeliverServiceAnswersGoneForAPrunedBatch(t *testing.T) {
	shardID := types.ShardID(1)
	partyID := types.PartyID(1)
	channelID := "arma"

	assemblerSigner, assemblerCert := signutil.NewSelfSignedSigner(t, "org")

	bundle := &mocks.FakeConfigResources{}
	configutil.AdmitSigners(bundle, assemblerCert)

	accessControl, err := deliver.NewAccessControl(bundle, policies.ChannelOrdererReaders)
	require.NoError(t, err)

	ca, err := tlsgen.NewCA()
	require.NoError(t, err)

	ledgerArray := newBatchLedgerArray(t, shardID, partyID, channelID, 2)
	require.NoError(t, ledgerArray.PruneBefore(partyID, 1))

	endpoint := serveBatcherDeliverServiceOver(t, ledgerArray, partyID, accessControl, ca)
	channelName := node_ledger.ShardPartyChannelIDToChannelName(shardID, partyID, channelID)

	response, err := pullBatchAt(t, endpoint, channelName, assemblerSigner, tlsutil.NewClient(t, ca), 0)
	require.NoError(t, err)
	require.Equal(t, blockledger.StatusGone, response.GetStatus())
	require.Nil(t, response.GetBlock())

	response, err = pullBatches(t, endpoint, channelName, assemblerSigner, tlsutil.NewClient(t, ca), seekInfo(oldest(), specified(0)))
	require.NoError(t, err)
	require.Equal(t, blockledger.StatusGone, response.GetStatus())
	require.Nil(t, response.GetBlock())

	response, err = pullBatches(t, endpoint, channelName, assemblerSigner, tlsutil.NewClient(t, ca), seekInfo(specified(1), specified(0)))
	require.NoError(t, err)
	require.Equal(t, common.Status_BAD_REQUEST, response.GetStatus())
	require.Nil(t, response.GetBlock())

	response, err = pullBatchAt(t, endpoint, channelName, assemblerSigner, tlsutil.NewClient(t, ca), 1)
	require.NoError(t, err)
	require.Equal(t, uint64(1), response.GetBlock().GetHeader().GetNumber())
}

// serveBatcherDeliverService serves a batcher deliver service over a ledger holding a single batch,
// and returns the endpoint it listens on.
func serveBatcherDeliverService(t *testing.T, shardID types.ShardID, partyID types.PartyID, channelID string, accessControl *deliver.AccessControl, ca tlsgen.CA) string {
	ledgerArray := newBatchLedgerArray(t, shardID, partyID, channelID, 1)
	return serveBatcherDeliverServiceOver(t, ledgerArray, partyID, accessControl, ca)
}

// newBatchLedgerArray creates a batch ledger array whose only part, that of partyID, holds batches 0 to
// batches-1.
func newBatchLedgerArray(t *testing.T, shardID types.ShardID, partyID types.PartyID, channelID string, batches int) *node_ledger.BatchLedgerArray {
	ledgerMetrics := &node_ledger.BatchLedgerMetrics{}
	ledgerMetrics.NewBatchLedgerMetrics(&disabled.Provider{}, "1", "1")
	ledgerArray, err := node_ledger.NewBatchLedgerArray(shardID, partyID, []types.PartyID{partyID}, channelID, t.TempDir(), testutil.CreateLogger(t, int(partyID)), ledgerMetrics)
	require.NoError(t, err)
	t.Cleanup(ledgerArray.Close)

	requests := types.BatchedRequests{[]byte("tx")}
	for seq := range batches {
		ledgerArray.Append(partyID, types.BatchSequence(seq), types.ConfigSequence(0), requests, requests.Digest(), nil)
	}
	return ledgerArray
}

// serveBatcherDeliverServiceOver serves a batcher deliver service over ledgerArray, and returns the endpoint
// it listens on.
func serveBatcherDeliverServiceOver(t *testing.T, ledgerArray *node_ledger.BatchLedgerArray, partyID types.PartyID, accessControl *deliver.AccessControl, ca tlsgen.CA) string {
	logger := testutil.CreateLogger(t, int(partyID))

	serverKeyPair, err := ca.NewServerCertKeyPair(localhost)
	require.NoError(t, err)

	server, err := tlsutil.NewMutualTLSServer(testutil.AllocateLocalhostAddress(t), ca, serverKeyPair)
	require.NoError(t, err)

	orderer.RegisterAtomicBroadcastServer(server.Server(), &batcher.BatcherDeliverService{
		LedgerArray:   ledgerArray,
		AccessControl: accessControl,
		Logger:        logger,
	})

	go func() {
		if err := server.Start(); err != nil {
			logger.Errorf("Deliver service stopped serving: %s", err)
		}
	}()
	t.Cleanup(server.Stop)

	return server.Address()
}

// pullBatch pulls batches over the mutual TLS connection of client, and returns the first response.
func pullBatch(t *testing.T, endpoint string, channelName string, signer identity.SignerSerializer, client *tlsutil.Client) (*orderer.DeliverResponse, error) {
	return pullBatchAt(t, endpoint, channelName, signer, client, 0)
}

// pullBatchAt pulls the batch at seq over the mutual TLS connection of client, and returns the first response.
func pullBatchAt(t *testing.T, endpoint string, channelName string, signer identity.SignerSerializer, client *tlsutil.Client, seq uint64) (*orderer.DeliverResponse, error) {
	return pullBatches(t, endpoint, channelName, signer, client, delivery.SingleSpecifiedSeekInfo(seq))
}

// pullBatches sends request over the mutual TLS connection of client, and returns the first response.
func pullBatches(t *testing.T, endpoint string, channelName string, signer identity.SignerSerializer, client *tlsutil.Client, request *orderer.SeekInfo) (*orderer.DeliverResponse, error) {
	connection, err := client.Dial(endpoint)
	require.NoError(t, err)
	t.Cleanup(func() { connection.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	stream, err := orderer.NewAtomicBroadcastClient(connection).Deliver(ctx)
	require.NoError(t, err)

	envelope, err := protoutil.CreateSignedEnvelopeWithTLSBinding(
		common.HeaderType_DELIVER_SEEK_INFO,
		channelName,
		signer,
		request,
		int32(0),
		uint64(0),
		client.TLSCertHash,
	)
	require.NoError(t, err)
	require.NoError(t, stream.Send(envelope))

	return stream.Recv()
}

// seekInfo is a request for the batches from start to stop, that waits for batches not written yet.
func seekInfo(start, stop *orderer.SeekPosition) *orderer.SeekInfo {
	return &orderer.SeekInfo{Start: start, Stop: stop, Behavior: orderer.SeekInfo_BLOCK_UNTIL_READY}
}

func oldest() *orderer.SeekPosition {
	return &orderer.SeekPosition{Type: &orderer.SeekPosition_Oldest{Oldest: &orderer.SeekOldest{}}}
}

func specified(seq uint64) *orderer.SeekPosition {
	return &orderer.SeekPosition{Type: &orderer.SeekPosition_Specified{Specified: &orderer.SeekSpecified{Number: seq}}}
}

// mismatchedSigner presents the certificate of one node and signs with the key of another.
type mismatchedSigner struct {
	cert []byte
	key  identity.SignerSerializer
}

func (s *mismatchedSigner) Sign(message []byte) ([]byte, error) {
	return s.key.Sign(message)
}

func (s *mismatchedSigner) Serialize() ([]byte, error) {
	return proto.Marshal(&msp.SerializedIdentity{Mspid: "org", IdBytes: s.cert})
}
