/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mockparty

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"sync"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/hyperledger/fabric-x-common/protoutil"
	"github.com/hyperledger/fabric-x-orderer/common/types"
	"github.com/hyperledger/fabric-x-orderer/common/utils"
	"github.com/hyperledger/fabric-x-orderer/node/batcher"
	"github.com/hyperledger/fabric-x-orderer/node/comm"
	node_config "github.com/hyperledger/fabric-x-orderer/node/config"
	"github.com/hyperledger/fabric-x-orderer/node/consensus/state"
	"github.com/hyperledger/fabric-x-orderer/node/crypto"
	"github.com/hyperledger/fabric-x-orderer/node/delivery"
	node_ledger "github.com/hyperledger/fabric-x-orderer/node/ledger"
	protos "github.com/hyperledger/fabric-x-orderer/node/protos/comm"
	node_utils "github.com/hyperledger/fabric-x-orderer/node/utils"
	"github.com/pkg/errors"
)

// member is a mocked batcher of one party in one shard.
// It does not verify, pool or persist requests it pulls; it only signs and sends BAFs and acks.
// When it is the shard's primary, it batches requests from the mocked router and serves them.
type member struct {
	conf        *node_config.BatcherNodeConfig
	id          types.PartyID
	shard       *shard
	logger      *flogging.FabricLogger
	signer      crypto.ECDSASigner
	cfgSeq      types.ConfigSequence
	ledger      *node_ledger.BatchLedgerArray
	server      *comm.GRPCServer
	broadcaster *batcher.ControlEventBroadcaster
	sendLock    sync.Mutex // the consenter streams are not safe for concurrent sends
	certToID    map[string]types.PartyID

	ackerLock sync.RWMutex
	acker     *batcher.Acker // set while this member is the primary

	// pulled holds, per primary, the next batch sequence to pull. Only used by the follow loop.
	pulled map[types.PartyID]uint64

	// used only with Options.Verify
	requestsVerifier *batcher.RequestsInspectorVerifier
	sigVerifier      crypto.ECDSAVerifier
}

func newMember(conf *node_config.BatcherNodeConfig) (*member, error) {
	logger := flogging.MustGetLogger("MockBatcher").With("party", conf.PartyId, "shard", conf.ShardId)

	signer, err := parseSigner(conf.SigningPrivateKey)
	if err != nil {
		return nil, errors.Wrapf(err, "party %d shard %d", conf.PartyId, conf.ShardId)
	}

	batchers := shardBatchers(conf)
	parties := batcher.GetBatchersIDs(batchers)
	ledgerMetrics := &node_ledger.BatchLedgerMetrics{}
	ledgerMetrics.NewBatchLedgerMetrics(&disabled.Provider{}, "", "")
	ledger, err := node_ledger.NewBatchLedgerArray(conf.ShardId, conf.PartyId, parties, conf.GetChannelID(),
		conf.Directory, logger, ledgerMetrics)
	if err != nil {
		return nil, errors.Wrapf(err, "failed creating batch ledger for party %d shard %d", conf.PartyId, conf.ShardId)
	}

	senders := make([]batcher.ConsenterControlEventSender, len(conf.Consenters))
	factory := &batcher.ConsenterControlEventSenderFactory{}
	for i, c := range conf.Consenters {
		senders[i] = factory.CreateConsenterControlEventSender(conf.TLSPrivateKeyFile, conf.TLSCertificateFile, c)
	}
	n := len(conf.Consenters)
	ctx, cancel := context.WithCancel(context.Background())
	broadcaster := batcher.NewControlEventBroadcaster(senders, n, (n-1)/3, 100*time.Millisecond, 10*time.Second,
		logger, ctx, cancel)

	certToID := make(map[string]types.PartyID)
	for _, b := range batchers {
		if block, _ := pem.Decode(b.TLSCert); block != nil {
			certToID[string(block.Bytes)] = b.PartyID
		}
	}

	sigVerifier := make(crypto.ECDSAVerifier)
	for _, b := range batchers {
		sigVerifier.AddPublicKeyToVerifier(b.PublicKey, "batcher", conf.ShardId, b.PartyID, logger)
	}

	return &member{
		requestsVerifier: batcher.NewRequestsInspectorVerifier(logger, conf, nil, batcher.DefaultRequestID),
		sigVerifier:      sigVerifier,
		conf:             conf,
		id:               conf.PartyId,
		logger:           logger,
		signer:           signer,
		cfgSeq:           types.ConfigSequence(conf.Bundle.ConfigtxValidator().Sequence()),
		ledger:           ledger,
		broadcaster:      broadcaster,
		certToID:         certToID,
		pulled:           make(map[types.PartyID]uint64),
	}, nil
}

func (m *member) start() {
	m.server = node_utils.CreateGRPCBatcher(m.conf)
	deliverService := &batcher.BatcherDeliverService{LedgerArray: m.ledger, Logger: m.logger}
	orderer.RegisterAtomicBroadcastServer(m.server.Server(), deliverService)
	protos.RegisterBatcherControlServiceServer(m.server.Server(), m)
	go func() {
		if err := m.server.Start(); err != nil {
			m.logger.Errorf("mock batcher server stopped: %v", err)
		}
	}()
	m.logger.Infof("Mock batcher listening on %s", m.server.Address())
}

func (m *member) stop() {
	m.broadcaster.Stop()
	if m.server != nil {
		m.server.Stop()
	}
	m.ledger.Close()
}

// NotifyAck receives acks from the real secondary while this member is the primary.
func (m *member) NotifyAck(stream protos.BatcherControlService_NotifyAckServer) error {
	cert := utils.ExtractCertificateFromContext(stream.Context())
	if cert == nil {
		return errors.New("access denied; no client certificate")
	}
	from, exists := m.certToID[string(cert.Raw)]
	if !exists {
		return errors.New("access denied; unknown batcher certificate")
	}
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		m.ackerLock.RLock()
		if m.acker != nil {
			m.acker.HandleAck(types.BatchSequence(msg.Seq), from)
		}
		m.ackerLock.RUnlock()
	}
}

// FwdRequestStream receives requests the real secondary forwards after a first-strike timeout.
// A forwarded request means the mocked primary never got it, which should not happen in a valid run.
func (m *member) FwdRequestStream(stream protos.BatcherControlService_FwdRequestStreamServer) error {
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		m.logger.Warnf("Received a forwarded request; the mocked primary missed it")
		// ponytail: no dedup, a request already batched may be batched again; add a seen-set if this shows up.
		m.shard.enqueue(stream.Context(), msg.Request)
	}
}

func (m *member) setAcker(a *batcher.Acker) {
	m.ackerLock.Lock()
	m.acker = a
	m.ackerLock.Unlock()
}

func (m *member) broadcast(ctx context.Context, ce state.ControlEvent) {
	m.sendLock.Lock()
	defer m.sendLock.Unlock()
	if err := m.broadcaster.BroadcastControlEvent(ce, ctx); err != nil {
		m.logger.Warnf("Failed broadcasting control event: %v", err)
	}
}

func (m *member) createBAF(
	seq types.BatchSequence, primary types.PartyID, digest []byte, txCount int, primarySig []byte,
) types.BatchAttestationFragment {
	baf, err := batcher.CreateBAF(m.signer, m.id, m.conf.ShardId, digest, primary, seq, m.cfgSeq,
		uint64(txCount), primarySig)
	if err != nil {
		m.logger.Panicf("Failed creating BAF: %v", err)
	}
	return baf
}

// follow pulls batches from the real primary until ctx is done.
// If sign is set, it also sends a BAF and an ack per batch, as a real secondary would.
func (m *member) follow(ctx context.Context, primary node_config.BatcherInfo, sign bool) {
	channel := node_ledger.ShardPartyChannelIDToChannelName(m.conf.ShardId, primary.PartyID, m.conf.GetChannelID())

	var acks *batcher.PrimaryAckConnector
	if sign {
		endpoints := batcher.GetBatchersEndpointsAndCerts(shardBatchers(m.conf))
		acks = batcher.CreatePrimaryAckConnector(primary.PartyID, m.conf.ShardId, m.logger, m.conf, endpoints, ctx,
			time.Second, 100*time.Millisecond, 500*time.Millisecond)
		defer acks.Stop()
	}

	envelope := func() *common.Envelope {
		env, err := protoutil.CreateSignedEnvelopeWithTLSBinding(common.HeaderType_DELIVER_SEEK_INFO, channel, nil,
			delivery.NextSeekInfo(m.pulled[primary.PartyID]), 0, 0, nil)
		if err != nil {
			m.logger.Panicf("Failed creating seek envelope: %v", err)
		}
		return env
	}

	handle := func(block *common.Block) {
		batch := (*node_ledger.FabricBatch)(block)
		seq := batch.Seq()
		if uint64(seq) != m.pulled[primary.PartyID] {
			return
		}
		if m.shard.verify {
			if err := m.verify(batch); err != nil {
				// A real secondary would complain; the mock only reports it, since the real primary is under test.
				m.logger.Errorf("Batch %d from the real primary failed verification: %v", seq, err)
			}
		}
		if sign {
			baf := m.createBAF(seq, primary.PartyID, batch.Digest(), len(batch.Requests()), batch.PrimarySignature())
			m.broadcast(ctx, state.ControlEvent{BAF: baf})
			if m.shard.ackDelay > 0 {
				select {
				case <-time.After(m.shard.ackDelay):
				case <-ctx.Done():
					return
				}
			}
			acks.SendAck(seq)
		}
		m.pulled[primary.PartyID]++
	}

	endpoint := func() string { return primary.Endpoint }
	delivery.Pull(ctx, channel, m.logger, endpoint, envelope, m.pullClientConfig(primary), handle, nil)
}

// verify does what the real secondary's verifyBatch does.
func (m *member) verify(batch *node_ledger.FabricBatch) error {
	reqs := batch.Requests()
	if !bytes.Equal(reqs.Digest(), batch.Digest()) {
		return errors.New("digest mismatch")
	}
	primaryBAF := types.NewSimpleBatchAttestationFragment(batch.Shard(), batch.Primary(), batch.Seq(), batch.Digest(),
		batch.Primary(), batch.ConfigSequence(), uint64(len(reqs)), nil)
	err := m.sigVerifier.VerifySignature(batch.Primary(), batch.Shard(), primaryBAF.ToBeSigned(), batch.PrimarySignature())
	if err != nil {
		return errors.Wrap(err, "primary signature")
	}
	return m.requestsVerifier.VerifyBatchedRequests(reqs)
}

func (m *member) pullClientConfig(primary node_config.BatcherInfo) comm.ClientConfig {
	var cas [][]byte
	for _, ca := range primary.TLSCACerts {
		cas = append(cas, ca)
	}
	return comm.ClientConfig{
		AsyncConnect: true,
		KaOpts:       comm.KeepaliveOptions{ClientInterval: time.Hour, ClientTimeout: time.Hour},
		SecOpts: comm.SecureOptions{
			Key:               m.conf.TLSPrivateKeyFile,
			Certificate:       m.conf.TLSCertificateFile,
			RequireClientCert: true,
			UseTLS:            true,
			ServerRootCAs:     cas,
		},
		DialTimeout: 5 * time.Second,
	}
}

func parseSigner(keyPEM []byte) (crypto.ECDSASigner, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return crypto.ECDSASigner{}, errors.New("failed decoding signing key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return crypto.ECDSASigner{}, errors.Wrap(err, "failed parsing signing key")
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return crypto.ECDSASigner{}, errors.New("signing key is not ECDSA")
	}
	return crypto.ECDSASigner(*ecKey), nil
}
