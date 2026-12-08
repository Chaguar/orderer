/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package utils

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/common/protoutil/identity"
	"github.com/Chaguar/orderer/common/configstore"
	"github.com/Chaguar/orderer/common/controlevent"
	"github.com/Chaguar/orderer/common/deliverclient"
	"github.com/Chaguar/orderer/common/operations"
	policyMocks "github.com/Chaguar/orderer/common/policy/mocks"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/config/verify"
	ordererRulesMocks "github.com/Chaguar/orderer/config/verify/mocks"
	"github.com/Chaguar/orderer/node/assembler"
	"github.com/Chaguar/orderer/node/batcher"
	"github.com/Chaguar/orderer/node/comm"
	"github.com/Chaguar/orderer/node/comm/tlsgen"
	node_config "github.com/Chaguar/orderer/node/config"
	"github.com/Chaguar/orderer/node/consensus"
	consensusMocks "github.com/Chaguar/orderer/node/consensus/mocks"
	"github.com/Chaguar/orderer/node/consensus/state"
	"github.com/Chaguar/orderer/node/crypto"
	"github.com/Chaguar/orderer/node/ledger"
	protos "github.com/Chaguar/orderer/node/protos/comm"
	"github.com/Chaguar/orderer/node/router"
	configMocks "github.com/Chaguar/orderer/test/mocks"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/client"
	"github.com/Chaguar/orderer/testutil/configutil"
	"github.com/Chaguar/orderer/testutil/pinning"
	"github.com/Chaguar/orderer/testutil/signutil"
	"github.com/Chaguar/orderer/testutil/tx"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

//go:generate counterfeiter -o ../mocks/config_resources.go . configResources
type configResources channelconfig.Resources

var _ configResources = &configMocks.FakeConfigResources{}

//go:generate counterfeiter -o ../mocks/orderer_config.go --fake-name FakeOrdererConfig . ordererConfig
type ordererConfig channelconfig.Orderer

var _ ordererConfig = &configMocks.FakeOrdererConfig{}

type node struct {
	*comm.GRPCServer
	TLSCert  []byte
	TLSKey   []byte
	sk       *ecdsa.PrivateKey
	pk       node_config.RawBytes
	signCert node_config.RawBytes
}

func (n *node) ToString() string {
	return fmt.Sprintf("GRPC.Address: %s", n.GRPCServer.Address())
}

func newGRPCServer(addr string, ca tlsgen.CA, kp *tlsgen.CertKeyPair) (*comm.GRPCServer, error) {
	return comm.NewGRPCServer(addr, comm.ServerConfig{
		SecOpts: comm.SecureOptions{
			ClientRootCAs:     [][]byte{ca.CertBytes()},
			Key:               kp.Key,
			Certificate:       kp.Cert,
			RequireClientCert: true,
			UseTLS:            true,
			ServerRootCAs:     [][]byte{ca.CertBytes()},
		},
	})
}

func keygen(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	rawPK, err := x509.MarshalPKIXPublicKey(&sk.PublicKey)
	require.NoError(t, err)
	return sk, rawPK
}

func CreateRouters(t *testing.T, num int, batcherInfos []node_config.BatcherInfo, ca tlsgen.CA, routerKeyPairs []*tlsgen.CertKeyPair, shardId types.ShardID, consenterEndpoint []string, genesisBlock *common.Block) ([]*router.Router, []node_config.RawBytes, []*node_config.RouterNodeConfig, []*flogging.FabricLogger) {
	var routers []*router.Router
	var certs []node_config.RawBytes
	var configs []*node_config.RouterNodeConfig
	var loggers []*flogging.FabricLogger
	for i := 0; i < num; i++ {
		l := testutil.CreateLogger(t, i)
		loggers = append(loggers, l)
		kp := routerKeyPairs[i]

		bundle := &configMocks.FakeConfigResources{}
		configtxValidator := &policyMocks.FakeConfigtxValidator{}
		configtxValidator.ChannelIDReturns("arma")
		bundle.ConfigtxValidatorReturns(configtxValidator)
		policy := &policyMocks.FakePolicyEvaluator{}
		policy.EvaluateSignedDataReturns(nil)
		policyManager := &policyMocks.FakePolicyManager{}
		policyManager.GetPolicyReturns(policy, true)
		bundle.PolicyManagerReturns(policyManager)

		// The router pulls the decisions of its consenter, whose MSP must accept the router's identity.
		routerKey, _ := keygen(t)
		signer := signutil.NewSignerOfCert(t, routerKey, configutil.IssueNodeSignCert(t, ca, &routerKey.PublicKey), "org")

		fileStorePath := t.TempDir()
		cs, err := configstore.NewStore(fileStorePath)
		require.NoError(t, err)
		require.NoError(t, cs.Add(genesisBlock))

		config := &node_config.RouterNodeConfig{
			ListenAddress: "0.0.0.0:0",
			Operations: &operations.Operations{
				ListenAddress: "127.0.0.1:0",
			},
			Metrics:            &operations.Metrics{Provider: "disabled", MetricsLogInterval: 10 * time.Second},
			FileStorePath:      fileStorePath,
			TLSPrivateKeyFile:  kp.Key,
			TLSCertificateFile: kp.Cert,
			PartyID:            types.PartyID(i + 1),
			Shards: []node_config.ShardInfo{{
				ShardId:  shardId,
				Batchers: batcherInfos,
			}},
			UseTLS:                              true,
			NumOfConnectionsForBatcher:          config.DefaultRouterParams.NumberOfConnectionsPerBatcher,
			NumOfgRPCStreamsPerConnection:       config.DefaultRouterParams.NumberOfStreamsPerConnection,
			RequestMaxBytes:                     1 << 10,
			ClientSignatureVerificationRequired: false,
			Bundle:                              bundle,
			BCCSP:                               factory.GetDefault(),
			Consenter:                           node_config.ConsenterInfo{PartyID: types.PartyID(i + 1), Endpoint: consenterEndpoint[i], TLSCACerts: []node_config.RawBytes{ca.CertBytes()}},
		}
		configs = append(configs, config)

		certs = append(certs, kp.Cert)

		configUpdateProposer := &policyMocks.FakeConfigUpdateProposer{}
		req := &protos.Request{}
		configUpdateProposer.ProposeConfigUpdateReturns(req, nil)

		configRulesVerifier := &ordererRulesMocks.FakeOrdererRules{}
		configRulesVerifier.ValidateNewConfigReturns(nil)
		configRulesVerifier.ValidateTransitionReturns(nil)

		router := router.NewRouter(config, nil, l, signer, make(chan struct{}), configUpdateProposer, configRulesVerifier)
		routers = append(routers, router)
	}

	return routers, certs, configs, loggers
}

func CreateAssemblers(t *testing.T, num int, ca tlsgen.CA, shards []node_config.ShardInfo, consenterInfos []node_config.ConsenterInfo, genesisBlock *common.Block) ([]*assembler.Assembler, []string, []*node_config.AssemblerNodeConfig, []*flogging.FabricLogger, func()) {
	var assemblerDirs []string
	var assemblers []*assembler.Assembler
	var loggers []*flogging.FabricLogger
	var configs []*node_config.AssemblerNodeConfig

	for i := 0; i < num; i++ {
		ckp, err := ca.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)

		assemblerDir := t.TempDir()
		assemblerDirs = append(assemblerDirs, assemblerDir)

		assemblerConf := &node_config.AssemblerNodeConfig{
			TLSPrivateKeyFile:         ckp.Key,
			TLSCertificateFile:        ckp.Cert,
			PartyId:                   types.PartyID(i + 1),
			Directory:                 assemblerDir,
			ListenAddress:             testutil.AllocateLocalhostAddress(t),
			PrefetchBufferMemoryBytes: 1 * 1024 * 1024 * 1024, // 1GB
			RestartLedgerScanTimeout:  5 * time.Second,
			PrefetchEvictionTtl:       time.Hour,
			PopWaitMonitorTimeout:     time.Second,
			ReplicationChannelSize:    100,
			BatchRequestsChannelSize:  1000,
			Shards:                    shards,
			Consenters:                consenterInfos,
			UseTLS:                    true,
			ClientAuthRequired:        false,
			Operations: &operations.Operations{
				ListenAddress: "127.0.0.1:0",
			},
			Metrics: &operations.Metrics{Provider: "disabled", MetricsLogInterval: 10 * time.Second},
			Bundle:  testutil.CreateAssemblerBundleForTest(0),
		}
		configs = append(configs, assemblerConf)

		logger := testutil.CreateLogger(t, i+1)
		loggers = append(loggers, logger)

		configuration := testutil.ConfigurationWithDefaultCluster()
		configuration.LocalConfig.ClusterConfig.ReplicationPolicy = config.ReplicationPolicyAssembler
		// The assembler pulls the decisions of the consenters, whose MSP must accept the assembler's identity.
		assemblerKey, _ := keygen(t)
		signer := signutil.NewSignerOfCert(t, assemblerKey, configutil.IssueNodeSignCert(t, ca, &assemblerKey.PublicKey), "org")
		assembler := assembler.NewAssembler(assemblerConf, configuration, genesisBlock, make(chan struct{}), logger, signer)
		assembler.StartAssemblerService()
		assemblers = append(assemblers, assembler)

	}

	return assemblers, assemblerDirs, configs, loggers, func() {
		for i := range assemblers {
			assemblers[i].Stop()
		}
	}
}

// CreateConsenters creates and starts a consenter for each of the first num parties. Their config bundle trusts the
// signing certificates that ca issued to the nodes of consenterInfos and shardInfo.
func CreateConsenters(t *testing.T, num int, ca tlsgen.CA, consenterNodes []*node, consenterInfos []node_config.ConsenterInfo, shardInfo []node_config.ShardInfo, genesisBlock *common.Block) ([]*consensus.Consensus, []*node_config.ConsenterNodeConfig, []*flogging.FabricLogger, func()) {
	parties := make([]types.PartyID, 0, len(consenterInfos))
	for _, ci := range consenterInfos {
		parties = append(parties, ci.PartyID)
	}
	var consensuses []*consensus.Consensus
	var loggers []*flogging.FabricLogger
	var configs []*node_config.ConsenterNodeConfig

	for i := 0; i < num; i++ {

		gRPCServer := consenterNodes[i].Server()

		partyID := types.PartyID(i + 1)

		logger := testutil.CreateLogger(t, int(partyID))
		loggers = append(loggers, logger)

		sk, err := x509.MarshalPKCS8PrivateKey(consenterNodes[i].sk)
		require.NoError(t, err)

		dir := t.TempDir()

		BFTConfig := config.DefaultArmaBFTConfig()
		BFTConfig.SelfID = uint64(partyID)

		bundle := &configMocks.FakeConfigResources{}
		configtxValidator := &policyMocks.FakeConfigtxValidator{}
		configtxValidator.ChannelIDReturns("arma")
		bundle.ConfigtxValidatorReturns(configtxValidator)

		policy := &policyMocks.FakePolicyEvaluator{}
		policy.EvaluateSignedDataReturns(nil)
		policyManager := &policyMocks.FakePolicyManager{}
		policyManager.GetPolicyReturns(policy, true)
		bundle.PolicyManagerReturns(policyManager)
		configutil.TrustNodeSignCerts(t, bundle, ca, "org", parties...)

		conf := &node_config.ConsenterNodeConfig{
			ListenAddress:                       testutil.AllocateLocalhostAddress(t),
			Shards:                              shardInfo,
			Consenters:                          consenterInfos,
			PartyId:                             partyID,
			TLSPrivateKeyFile:                   consenterNodes[i].TLSKey,
			TLSCertificateFile:                  consenterNodes[i].TLSCert,
			SigningPrivateKey:                   pem.EncodeToMemory(&pem.Block{Bytes: sk}),
			Directory:                           dir,
			BFTConfig:                           BFTConfig,
			Bundle:                              bundle,
			BCCSP:                               factory.GetDefault(),
			ClientSignatureVerificationRequired: false,
			RequestMaxBytes:                     1000,
			Operations: &operations.Operations{
				ListenAddress: "127.0.0.1:0",
			},
			Metrics: &operations.Metrics{
				Provider:           "disabled",
				MetricsLogInterval: 10 * time.Second,
			},
		}
		configs = append(configs, conf)

		net := consenterNodes[i].GRPCServer
		signer := signutil.NewSignerOfCert(t, consenterNodes[i].sk, consenterNodes[i].signCert, "org")

		mockConfigUpdateProposer := &policyMocks.FakeConfigUpdateProposer{}
		mockConfigUpdateProposer.ProposeConfigUpdateReturns(nil, nil)

		c := consensus.CreateConsensus(conf, testutil.ConfigurationWithDefaultCluster(), genesisBlock, logger, make(chan struct{}), signer, mockConfigUpdateProposer)
		c.Net = net
		mockConfigApplier := &consensusMocks.FakeConfigApplier{}
		mockConfigApplier.ApplyConfigToStateCalls(func(s *state.State, request *state.ConfigRequest, _ []types.PartyID) (*state.State, error) {
			return s, nil
		})
		c.ConfigApplier = mockConfigApplier

		consensuses = append(consensuses, c)
		protos.RegisterConsensusServer(gRPCServer, c)
		orderer.RegisterAtomicBroadcastServer(gRPCServer, c.DeliverService)
		orderer.RegisterClusterNodeServiceServer(gRPCServer, c)

		go consenterNodes[i].Start()
		err = c.Start()
		require.NoError(t, err)
		t.Log("Consenter gRPC service listening on", consenterNodes[i].Address())
	}

	return consensuses, configs, loggers, func() {
		for i := range consensuses {
			consensuses[i].Stop()
		}
	}
}

func CreateBatchersForShard(t *testing.T, num int, batcherNodes []*node, shards []node_config.ShardInfo, consenterInfos []node_config.ConsenterInfo, routerKeyPairs []*tlsgen.CertKeyPair, shardID types.ShardID, genesisBlock *common.Block) ([]*batcher.Batcher, []*node_config.BatcherNodeConfig, []*flogging.FabricLogger, func()) {
	var batchers []*batcher.Batcher
	var loggers []*flogging.FabricLogger
	var configs []*node_config.BatcherNodeConfig
	parties := make([]types.PartyID, 0, num)
	for i := 0; i < num; i++ {
		parties = append(parties, types.PartyID(i+1))
	}

	for i := 0; i < num; i++ {
		dir, err := os.MkdirTemp("", fmt.Sprintf("%s-batcher%d", t.Name(), i+1))
		require.NoError(t, err)

		key, err := x509.MarshalPKCS8PrivateKey(batcherNodes[i].sk)
		require.NoError(t, err)

		bundle := &configMocks.FakeConfigResources{}
		configtxValidator := &policyMocks.FakeConfigtxValidator{}
		configtxValidator.ChannelIDReturns("arma")
		bundle.ConfigtxValidatorReturns(configtxValidator)
		configutil.AdmitSigners(bundle)
		// The batchers verify each other's signatures through the MSPs of the parties.
		configutil.SetPartyMSPs(bundle, "org", parties, batcherSignCerts(shards, shardID)...)

		configStorePath := t.TempDir()
		cs, err := configstore.NewStore(configStorePath)
		require.NoError(t, err)
		require.NoError(t, cs.Add(genesisBlock))

		batcherConf := &node_config.BatcherNodeConfig{
			ListenAddress:                       testutil.AllocateLocalhostAddress(t),
			Shards:                              shards,
			ShardId:                             shardID,
			ConfigStorePath:                     configStorePath,
			PartyId:                             types.PartyID(i + 1),
			Consenters:                          consenterInfos,
			TLSPrivateKeyFile:                   batcherNodes[i].TLSKey,
			TLSCertificateFile:                  batcherNodes[i].TLSCert,
			SigningPrivateKey:                   node_config.RawBytes(pem.EncodeToMemory(&pem.Block{Bytes: key})),
			Directory:                           dir,
			MemPoolMaxSize:                      1000000,
			BatchMaxSize:                        10000,
			BatchMaxBytes:                       1024 * 1024 * 10,
			RequestMaxBytes:                     1024 * 1024,
			SubmitTimeout:                       time.Millisecond * 500,
			FirstStrikeThreshold:                time.Second * 10,
			SecondStrikeThreshold:               time.Second * 10,
			AutoRemoveTimeout:                   time.Second * 10,
			BatchCreationTimeout:                time.Millisecond * 500,
			BatchSequenceGap:                    types.BatchSequence(10),
			ClientSignatureVerificationRequired: false,
			Bundle:                              bundle,
			Operations: &operations.Operations{
				ListenAddress: "127.0.0.1:0",
			},
			Metrics: &operations.Metrics{
				Provider:           "disabled",
				MetricsLogInterval: 10 * time.Second,
			},
		}

		configs = append(configs, batcherConf)

		logger := testutil.CreateLogger(t, i+int(shardID)*10)
		loggers = append(loggers, logger)
		signer := signutil.NewSignerOfCert(t, batcherNodes[i].sk, batcherNodes[i].signCert, "org")

		fullConfig := pinning.ConfigurationWithRouters(types.PartyID(i+1), routerKeyPairs)

		batcher := batcher.CreateBatcher(batcherConf, fullConfig, logger, make(chan struct{}), &batcher.ConsensusDecisionReplicatorFactory{}, &controlevent.SenderFactory{}, signer)
		batcher.Net = batcherNodes[i]
		batchers = append(batchers, batcher)
		batcher.Run()

		protos.RegisterRequestTransmitServer(batcherNodes[i].Server(), batcher)
		protos.RegisterBatcherControlServiceServer(batcherNodes[i].Server(), batcher)
		orderer.RegisterAtomicBroadcastServer(batcherNodes[i].Server(), batcher)

		go func() {
			err := batcherNodes[i].Start()
			if err != nil {
				panic(err)
			}
		}()

		t.Log("Batcher gRPC service listening on", batcherNodes[i].Address())
	}

	return batchers, configs, loggers, func() {
		for _, b := range batchers {
			b.Stop()
		}
	}
}

// batcherSignCerts returns the signing certificates of the batchers of the shard.
func batcherSignCerts(shards []node_config.ShardInfo, shardID types.ShardID) [][]byte {
	var signCerts [][]byte
	for _, shard := range shards {
		if shard.ShardId != shardID {
			continue
		}
		for _, batcherInfo := range shard.Batchers {
			signCerts = append(signCerts, batcherInfo.SignCert)
		}
	}
	return signCerts
}

func CreateBatcherNodesAndInfo(t *testing.T, ca tlsgen.CA, num int) ([]*node, []node_config.BatcherInfo) {
	nodes := createNodes(t, num, ca)

	var batchersInfo []node_config.BatcherInfo
	for i := 0; i < num; i++ {
		batchersInfo = append(batchersInfo, node_config.BatcherInfo{
			PartyID:    types.PartyID(i + 1),
			Endpoint:   nodes[i].Address(),
			TLSCert:    nodes[i].TLSCert,
			TLSCACerts: []node_config.RawBytes{ca.CertBytes()},
			PublicKey:  nodes[i].pk,
			SignCert:   nodes[i].signCert,
		})
	}

	return nodes, batchersInfo
}

func CreateConsenterNodesAndInfo(t *testing.T, ca tlsgen.CA, num int) ([]*node, []node_config.ConsenterInfo) {
	nodes := createNodes(t, num, ca)

	var consentersInfo []node_config.ConsenterInfo
	for i := 0; i < num; i++ {
		consentersInfo = append(consentersInfo, node_config.ConsenterInfo{
			PartyID:    types.PartyID(i + 1),
			Endpoint:   nodes[i].Address(),
			TLSCACerts: []node_config.RawBytes{ca.CertBytes()},
			PublicKey:  nodes[i].pk,
			SignCert:   nodes[i].signCert,
		})
	}

	return nodes, consentersInfo
}

func createNodes(t *testing.T, num int, ca tlsgen.CA) []*node {
	var result []*node
	var sks []*ecdsa.PrivateKey
	var pks []node_config.RawBytes

	for i := 0; i < num; i++ {
		sk, rawPK := keygen(t)
		sks = append(sks, sk)
		pks = append(pks, pem.EncodeToMemory(&pem.Block{Bytes: rawPK, Type: "PUBLIC KEY"}))
	}

	for i := 0; i < num; i++ {
		kp, err := ca.NewServerCertKeyPair("127.0.0.1")
		require.NoError(t, err)
		srv, err := newGRPCServer(testutil.AllocateLocalhostAddress(t), ca, kp)
		require.NoError(t, err)

		signCert := configutil.IssueNodeSignCert(t, ca, &sks[i].PublicKey)
		result = append(result, &node{
			GRPCServer: srv, TLSKey: kp.Key, TLSCert: kp.Cert, pk: pks[i], sk: sks[i], signCert: signCert,
		})
	}

	return result
}

func RecoverBatcher(t *testing.T, ca tlsgen.CA, conf *node_config.BatcherNodeConfig, routerKeyPairs []*tlsgen.CertKeyPair, batcherNode *node, logger *flogging.FabricLogger) *batcher.Batcher {
	newBatcherNode := &node{
		TLSCert:  batcherNode.TLSCert,
		TLSKey:   batcherNode.TLSKey,
		sk:       batcherNode.sk,
		pk:       batcherNode.pk,
		signCert: batcherNode.signCert,
	}
	var err error

	kp := &tlsgen.CertKeyPair{
		Key:  batcherNode.TLSKey,
		Cert: batcherNode.TLSCert,
	}

	newBatcherNode.GRPCServer, err = newGRPCServer(batcherNode.Address(), ca, kp)
	require.NoError(t, err)
	signer := signutil.NewSignerOfCert(t, newBatcherNode.sk, newBatcherNode.signCert, "org")

	batcher := batcher.CreateBatcher(conf, pinning.ConfigurationWithRouters(conf.PartyId, routerKeyPairs), logger, make(chan struct{}), &batcher.ConsensusDecisionReplicatorFactory{}, &controlevent.SenderFactory{}, signer)
	batcher.Net = newBatcherNode
	batcher.Run()

	gRPCServer := newBatcherNode.Server()
	protos.RegisterRequestTransmitServer(gRPCServer, batcher)
	protos.RegisterBatcherControlServiceServer(gRPCServer, batcher)
	orderer.RegisterAtomicBroadcastServer(gRPCServer, batcher)

	go func() {
		err := newBatcherNode.Start()
		require.NoError(t, err)
	}()

	return batcher
}

func RecoverConsenter(t *testing.T, ca tlsgen.CA, conf *node_config.ConsenterNodeConfig, consenterNode *node, logger *flogging.FabricLogger, lastConfigBlock *common.Block) *consensus.Consensus {
	newConsenterNode := &node{
		TLSCert:  consenterNode.TLSCert,
		TLSKey:   consenterNode.TLSKey,
		sk:       consenterNode.sk,
		pk:       consenterNode.pk,
		signCert: consenterNode.signCert,
	}
	var err error

	kp := &tlsgen.CertKeyPair{
		Key:  newConsenterNode.TLSKey,
		Cert: newConsenterNode.TLSCert,
	}

	newConsenterNode.GRPCServer, err = newGRPCServer(consenterNode.Address(), ca, kp)
	require.NoError(t, err)
	signer := signutil.NewSignerOfCert(t, newConsenterNode.sk, newConsenterNode.signCert, "org")

	mockConfigUpdateProposer := &policyMocks.FakeConfigUpdateProposer{}
	mockConfigUpdateProposer.ProposeConfigUpdateReturns(nil, nil)

	consenter := consensus.CreateConsensus(conf, testutil.ConfigurationWithDefaultCluster(), lastConfigBlock, logger, make(chan struct{}), signer, mockConfigUpdateProposer)
	consenter.Net = newConsenterNode.GRPCServer
	mockConfigApplier := &consensusMocks.FakeConfigApplier{}
	mockConfigApplier.ApplyConfigToStateCalls(func(s *state.State, request *state.ConfigRequest, _ []types.PartyID) (*state.State, error) {
		return s, nil
	})
	consenter.ConfigApplier = mockConfigApplier

	gRPCServer := newConsenterNode.Server()
	protos.RegisterConsensusServer(gRPCServer, consenter)
	orderer.RegisterAtomicBroadcastServer(gRPCServer, consenter.DeliverService)
	orderer.RegisterClusterNodeServiceServer(gRPCServer, consenter)

	go func() {
		err := newConsenterNode.Start()
		require.NoError(t, err)
	}()

	err = consenter.Start()
	require.NoError(t, err)

	return consenter
}

func SendTxn(workerID int, txnNum int, routers []*router.Router) {
	txn := make([]byte, 32)
	binary.BigEndian.PutUint64(txn, uint64(txnNum))
	binary.BigEndian.PutUint16(txn[30:], uint16(workerID))

	for routerId := 0; routerId < len(routers); routerId++ {
		req := tx.CreateStructuredRequest(txn)
		routers[routerId].Submit(context.Background(), req)
	}
}

type BlockPullerInfo struct {
	TotalTxs    int
	TotalBlocks int
	Primary     map[types.ShardID]types.PartyID
	TermChanged bool
	Duplicate   []uint64
	Missing     []uint64
	Status      common.Status
}

// TestBlockHandler defines an interface for performing an action by an user on a block.
type TestBlockHandler interface {
	HandleBlock(t *testing.T, block *common.Block) error
}

type BlockPullerOptions struct {
	UserConfig       *armageddon.UserConfig
	Parties          []types.PartyID
	NeedVerification bool
	StartBlock       uint64
	EndBlock         uint64
	Transactions     int
	Blocks           int
	Timeout          int
	ErrString        string
	LogString        string
	Status           *common.Status
	// Verifier verifies the consenters' signatures on the blocks. Leave it unset to skip that check: a typed nil, such
	// as a nil *crypto.NodeSigVerifier, is not nil as an interface value, and panics when used.
	Verifier NodeSignatureVerifier
	// UpdatableVerifier replaces Verifier, after each config block it verifies, by a verifier of the consenters
	// of that block's config (NodeSigVerifierOfConfigBlock). Each block is then verified against the consenters of the
	// config it was ordered under, as when a reconfiguration replaces their certificates.
	UpdatableVerifier bool
	BlockHandler      TestBlockHandler
	Signer            identity.SignerSerializer
}

func PullFromAssemblers(t *testing.T, options *BlockPullerOptions) map[types.PartyID]*BlockPullerInfo {
	require.NotNil(t, options)
	require.NotNil(t, options.UserConfig)
	require.NotEmpty(t, options.Parties)
	require.GreaterOrEqual(t, options.StartBlock, uint64(0))
	require.GreaterOrEqual(t, options.EndBlock, uint64(0))
	require.GreaterOrEqual(t, options.Transactions, 0)
	require.GreaterOrEqual(t, options.Blocks, 0)

	var buf bytes.Buffer
	// Set log output to the buffer
	log.SetOutput(&buf)
	defer log.SetOutput(nil) // Reset log output at the end of the test

	log.SetFlags(0) // Disable log flags like date/time

	if options.Timeout <= 0 {
		options.Timeout = 30
	}

	if options.EndBlock == 0 {
		options.EndBlock = math.MaxUint64
	}

	var waitForPullDone sync.WaitGroup
	pullInfos := make(map[types.PartyID]*BlockPullerInfo, len(options.Parties))
	lock := sync.Mutex{}

	for _, partyID := range options.Parties {
		waitForPullDone.Go(func() {
			pullInfo, err := pullFromAssembler(t, options.UserConfig, partyID, options.StartBlock, options.EndBlock, (len(options.Parties)-1)/3, options.Transactions,
				options.Blocks, options.Timeout, options.NeedVerification, options.Verifier, options.UpdatableVerifier,
				options.BlockHandler, options.Signer)
			lock.Lock()
			defer lock.Unlock()
			pullInfos[partyID] = pullInfo

			require.True(t, err != nil && options.ErrString != "" || options.ErrString == "" && err == nil)

			if len(options.ErrString) > 0 {
				errString := fmt.Sprintf(options.ErrString, partyID)
				require.ErrorContains(t, err, errString)
			}

			if options.Status != nil {
				require.Equal(t, *options.Status, pullInfo.Status)
			}
			require.GreaterOrEqual(t, int64(pullInfo.TotalTxs), int64(options.Transactions))
			require.GreaterOrEqual(t, int64(pullInfo.TotalBlocks), int64(options.Blocks))
			require.Empty(t, pullInfo.Missing)

			if len(options.LogString) > 0 {
				logOutput := buf.String()
				logString := fmt.Sprintf(options.LogString, partyID)
				require.Contains(t, logOutput, logString, "Expected log output to contain specified log string")
			}
		})
	}

	waitForPullDone.Wait()
	return pullInfos
}

func pullFromAssembler(t *testing.T, userConfig *armageddon.UserConfig, partyID types.PartyID,
	startBlock uint64, endBlock uint64, fval, transactions, blocks, timeout int,
	needVerification bool, sigVerifier NodeSignatureVerifier, updatableVerifier bool, blockHandler TestBlockHandler,
	signer identity.SignerSerializer,
) (*BlockPullerInfo, error) {
	dc := client.NewDeliverClient(userConfig)
	toCtx, toCancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer toCancel()

	totalTxs := 0
	totalBlocks := 0
	primaryMap := make(map[types.ShardID]types.PartyID)
	termChanged := false

	expectedNumOfTxs := transactions + 1
	expectedNumOfBlocks := blocks

	m := make(map[uint64]int, transactions)
	for i := range transactions {
		m[uint64(i)] = 0
	}

	var blockVerificationAssistant *deliverclient.BlockVerificationAssistant
	var err error

	handler := func(block *common.Block) error {
		if block == nil {
			return errors.New("nil block")
		}
		if block.Header == nil {
			return errors.New("nil block header")
		}

		if blockHandler != nil {
			if err := blockHandler.HandleBlock(t, block); err != nil {
				return fmt.Errorf("error handling block %d: %w", block.Header.Number, err)
			}
		}

		totalBlocks++

		data := block.GetData().GetData()
		transactionsNumber := len(data)

		// Check if the block is genesis block or not
		isGenesisBlock := block.Header.Number == 0 || block.Header.GetDataHash() == nil
		isConfigBlock := protoutil.IsConfigBlock(block)

		// Built before a genesis block is skipped below, so that NeedVerification and Verifier can be combined.
		if isGenesisBlock && sigVerifier != nil {
			blockVerificationAssistant, err = deliverclient.NewBlockVerificationAssistant(block, block, factory.GetDefault(), testutil.CreateLogger(t, int(partyID)))
			if err != nil {
				return fmt.Errorf("failed creating block verification assistant: %w", err)
			}
		}

		if !isGenesisBlock {
			primaryID, shardID, _, _, _, _, _, err := ledger.AssemblerBlockMetadataFromBytes(
				block.GetMetadata().GetMetadata()[common.BlockMetadataIndex_ORDERER],
			)
			if err != nil {
				return fmt.Errorf("failed to parse assembler block metadata: %w", err)
			}

			if pr, ok := primaryMap[shardID]; !ok {
				primaryMap[shardID] = primaryID
			} else if pr != primaryID {
				t.Logf("primary id changed from %d to %d", pr, primaryID)
				termChanged = true
				primaryMap[shardID] = primaryID
			}
		} else if needVerification {
			require.Equal(t, 1, transactionsNumber)
			totalTxs++
			t.Log("skipping genesis block")
			return nil
		}

		if !isGenesisBlock && sigVerifier != nil {
			bhdr := &common.BlockHeader{Number: block.Header.Number, DataHash: block.Header.DataHash, PreviousHash: block.Header.PreviousHash}
			sigsBytes := block.Metadata.Metadata[common.BlockMetadataIndex_SIGNATURES]
			md := &common.Metadata{}
			if err := proto.Unmarshal(sigsBytes, md); err != nil {
				return fmt.Errorf("error unmarshalling signatures from metadata: %w", err)
			}

			// The consenters whose signature verifies, so that a consenter's signature that the block carries more than
			// once counts once.
			verifiedSigners := make(map[types.PartyID]struct{}, len(md.Signatures))
			for _, metadataSignature := range md.Signatures {
				identifierHeader, err := protoutil.UnmarshalIdentifierHeader(metadataSignature.IdentifierHeader)
				if err != nil {
					return fmt.Errorf("failed unmarshalling identifier header for block %d: %w", block.Header.GetNumber(), err)
				}
				if identifierHeader.Identifier > math.MaxUint16 {
					t.Logf("signature of block %d by consenter %d, which is no party ID", block.Header.GetNumber(), identifierHeader.Identifier)
					continue
				}
				signer := types.PartyID(identifierHeader.Identifier)
				msg := &protoutil.MessageToSign{
					IdentifierHeader:     metadataSignature.IdentifierHeader,
					BlockHeader:          protoutil.BlockHeaderBytes(bhdr),
					OrdererBlockMetadata: md.GetValue(),
				}
				if err = sigVerifier.VerifySignature(types.NewConsenterIdentity(signer), msg.ASN1MarshalOrPanic(), metadataSignature.GetSignature()); err != nil {
					t.Logf("failed verifying signature for block %d: %v", block.Header.GetNumber(), err)
					continue
				}

				verifiedSigners[signer] = struct{}{}
			}

			if len(verifiedSigners) < 2*fval+1 {
				return fmt.Errorf("not enough signatures: got %d, need at least %d (2*f + 1)", len(verifiedSigners), 2*fval+1)
			}

			if isConfigBlock {
				log.Printf("configuration block %d partyID %d verified with %d signatures\n", block.Header.Number, partyID, len(verifiedSigners))
			}

			if blockVerificationAssistant == nil {
				return errors.New("block verification assistant was never initialized, must start pulling from genesis block")
			}
			err = blockVerificationAssistant.VerifyBlock(block)
			if err != nil {
				return fmt.Errorf("failed verifying block %d using the block verification assistant: %w", block.Header.Number, err)
			}

			if isConfigBlock {
				err = blockVerificationAssistant.UpdateConfig(block)
				if err != nil {
					return fmt.Errorf("failed updating block verification assistant with config block %d: %w", block.Header.Number, err)
				}
				if updatableVerifier {
					if sigVerifier, err = NodeSigVerifierOfConfigBlock(block); err != nil {
						return fmt.Errorf("failed building the signature verifier of config block %d: %w", block.Header.Number, err)
					}
				}
			}
		}

		if isConfigBlock && needVerification {
			require.Equal(t, 1, transactionsNumber)
			// skip config block txs
			m[uint64(len(m)-1)]++
			totalTxs++
			return nil
		}

		for i := range transactionsNumber {
			envelope, err := protoutil.UnmarshalEnvelope(data[i])
			if err != nil {
				return fmt.Errorf("failed to unmarshal envelope: %w", err)
			}

			if needVerification && transactions > 0 {
				data, err := tx.GetDataFromEnvelope(envelope)
				require.NoError(t, err)
				require.NotNil(t, data)
				txNumber := binary.BigEndian.Uint64(data[0:8])
				// count only unique txs
				if m[txNumber] == 0 {
					totalTxs++
				}
				m[txNumber]++
			} else {
				totalTxs++
			}
		}

		if blocks > 0 && totalBlocks >= expectedNumOfBlocks {
			toCancel()
		}
		if transactions > 0 && totalTxs >= expectedNumOfTxs {
			toCancel()
		}

		return nil
	}

	t.Logf("Pulling from party: %d\n", partyID)
	status, err := dc.PullBlocks(toCtx, partyID, startBlock, endBlock, handler, signer)
	t.Logf("Finished pull and count: blocks %d, txs %d from party: %d\n", totalBlocks, totalTxs, partyID)
	blockPullerInfo := &BlockPullerInfo{TotalTxs: totalTxs, TotalBlocks: totalBlocks, Primary: primaryMap, TermChanged: termChanged, Missing: make([]uint64, 0), Duplicate: make([]uint64, 0), Status: status}

	if needVerification {
		for k, v := range m {
			if v == 0 {
				blockPullerInfo.Missing = append(blockPullerInfo.Missing, k)
			} else if v > 1 {
				blockPullerInfo.Duplicate = append(blockPullerInfo.Duplicate, k)
			}
		}
	}
	return blockPullerInfo, err
}

// NodeSignatureVerifier verifies the signature of a node, such as a consenter's signature on a block.
type NodeSignatureVerifier interface {
	VerifySignature(id types.NodeIdentity, msg, sig []byte) error
}

// BuildNodeSigVerifier returns a verifier of the consenters' signatures through the MSPs of the bootstrap block in
// configDir, so it verifies signatures of every scheme the MSPs support. It holds the consenters of the block's
// consenter mapping, by their signing certificates.
func BuildNodeSigVerifier(t *testing.T, configDir string) *crypto.NodeSigVerifier {
	data, err := os.ReadFile(filepath.Join(configDir, "bootstrap", "bootstrap.block"))
	require.NoError(t, err)
	block, err := protoutil.UnmarshalBlock(data)
	require.NoError(t, err)
	verifier, err := NodeSigVerifierOfConfigBlock(block)
	require.NoError(t, err)
	return verifier
}

// NodeSigVerifierOfConfigBlock returns a verifier of the consenters' signatures through the MSPs of the config in
// configBlock. It holds the consenters of the config's consenter mapping, by their signing certificates.
func NodeSigVerifierOfConfigBlock(configBlock *common.Block) (*crypto.NodeSigVerifier, error) {
	envelope, err := protoutil.ExtractEnvelope(configBlock, 0)
	if err != nil {
		return nil, fmt.Errorf("failed extracting the config envelope: %w", err)
	}
	bundle, err := channelconfig.NewBundleFromEnvelope(envelope, factory.GetDefault())
	if err != nil {
		return nil, fmt.Errorf("failed building the config bundle: %w", err)
	}
	ordererConfig, exists := bundle.OrdererConfig()
	if !exists {
		return nil, errors.New("the config has no orderer section")
	}
	partyMSPIDs, err := verify.PartyMSPIDs(ordererConfig.Consenters())
	if err != nil {
		return nil, fmt.Errorf("failed mapping the parties to their MSP IDs: %w", err)
	}

	verifier := crypto.NewNodeSigVerifier(bundle.MSPManager(), partyMSPIDs)
	for _, consenter := range ordererConfig.Consenters() {
		id := types.NewConsenterIdentity(types.PartyID(consenter.Id))
		if err := verifier.AddNode(id, consenter.Identity); err != nil {
			return nil, fmt.Errorf("failed adding the %s: %w", id, err)
		}
	}
	return verifier, nil
}

func BuildVerifier(configDir string, partyID types.PartyID, logger *flogging.FabricLogger) *crypto.ECDSAVerifier {
	localConfig, _, err := config.LoadLocalConfig(filepath.Join(configDir, fmt.Sprintf("config/party%d/local_config_consenter.yaml", int(partyID))), logger)
	if err != nil {
		logger.Panicf("Failed loading local config: %v", err)
	}
	sharedConfig, _, err := config.LoadSharedConfig(filepath.Join(configDir, "bootstrap/shared_config.yaml"))
	if err != nil {
		logger.Panicf("Failed loading shared config: %v", err)
	}

	conf := &config.Configuration{
		LocalConfig:  localConfig,
		SharedConfig: sharedConfig,
	}
	consenterInfos := conf.ExtractConsenters()

	verifier := make(crypto.ECDSAVerifier)
	for _, ci := range consenterInfos {
		pk, _ := pem.Decode(ci.PublicKey)
		if pk == nil || pk.Bytes == nil {
			logger.Panicf("Failed decoding consenter public key")
		}

		pk4, err := x509.ParsePKIXPublicKey(pk.Bytes)
		if err != nil {
			logger.Panicf("Failed parsing consenter public key: %v", err)
		}

		verifier[types.NewConsenterIdentity(types.PartyID(ci.PartyID))] = *pk4.(*ecdsa.PublicKey)
	}

	return &verifier
}

func SendTransactions(t *testing.T, routers []*router.Router, assembler *assembler.Assembler) {
	SendTxn(runtime.NumCPU()+1, 0, routers)

	time.Sleep(time.Second)

	var wg sync.WaitGroup
	wg.Add(runtime.NumCPU())

	workPerWorker := 100

	initialCount := int(assembler.GetTxCount())

	start := time.Now()

	for workerID := 0; workerID < runtime.NumCPU(); workerID++ {
		go func(workerID int) {
			defer wg.Done()

			for txNum := 0; txNum < workPerWorker; txNum++ {
				SendTxn(workerID, initialCount+txNum, routers)
			}
		}(workerID)
	}

	wg.Wait()

	totalTxn := workPerWorker * runtime.NumCPU()
	expected := initialCount + totalTxn
	t.Logf("Expecting %d TXs (%d to %d)", totalTxn, initialCount, expected)
	require.Eventually(t, func() bool {
		n := assembler.GetTxCount()
		t.Logf("Received TXs: %d", n)
		return int(n) >= expected
	}, time.Minute, time.Second)

	elapsed := int(time.Since(start).Seconds())
	if elapsed == 0 {
		elapsed = 1
	}

	t.Logf("%f (totalTxn / elapsed)\n", float32(totalTxn)/float32(elapsed))
}
