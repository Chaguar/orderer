/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package comm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/node/comm/tlsgen"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	mspproto "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// TestConfigureNodeCerts_PruneOnIdentityChange asserts that when an existing
// node keeps its ID but rotates its identity (cert), any stream that was
// already authorized under the old identity is de-authorized, forcing
// re-authentication against the new cert.
func TestConfigureNodeCerts_PruneOnIdentityChange(t *testing.T) {
	org := newClusterOrg(t, "org1", cryptogen.ECDSA, 2)
	oldIdentity := org.nodes[0].identity
	newIdentity := org.nodes[1].identity

	tests := []struct {
		name             string
		configuredCert   []byte
		expectAuthorized bool
	}{
		{
			name:             "identity unchanged keeps stream authorized",
			configuredCert:   oldIdentity,
			expectAuthorized: true,
		},
		{
			name:             "identity rotated de-authorizes stream",
			configuredCert:   newIdentity,
			expectAuthorized: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := &ClusterService{
				Logger: flogging.MustGetLogger("test"),
				Membership: &MembersConfig{
					MemberMapping: map[uint64][]byte{5: oldIdentity},
				},
			}

			// Simulate a stream that authenticated under the old identity.
			const streamID = uint64(1)
			cs.Membership.AuthorizedStreams.Store(streamID, authorizedStream{nodeID: 5, identity: oldIdentity})

			err := cs.ConfigureNodeCerts([]*common.Consenter{{Id: 5, Identity: tc.configuredCert}}, org.configMSPs)
			if err != nil {
				t.Fatalf("ConfigureNodeCerts returned error: %v", err)
			}

			_, authorized := cs.Membership.AuthorizedStreams.Load(streamID)
			if authorized != tc.expectAuthorized {
				t.Fatalf("stream authorized = %v, want %v", authorized, tc.expectAuthorized)
			}
		})
	}
}

// TestConfigureNodeCerts_PruneOnRemovedID asserts that a stream whose node ID
// is no longer a member is de-authorized.
func TestConfigureNodeCerts_PruneOnRemovedID(t *testing.T) {
	org := newClusterOrg(t, "org1", cryptogen.ECDSA, 1)
	identity := org.nodes[0].identity

	cs := &ClusterService{
		Logger: flogging.MustGetLogger("test"),
		Membership: &MembersConfig{
			MemberMapping: map[uint64][]byte{5: identity},
		},
	}

	const streamID = uint64(1)
	cs.Membership.AuthorizedStreams.Store(streamID, authorizedStream{nodeID: 5, identity: identity})

	// Reconfigure with node 5 removed (only node 6 remains).
	err := cs.ConfigureNodeCerts([]*common.Consenter{{Id: 6, Identity: identity}}, org.configMSPs)
	if err != nil {
		t.Fatalf("ConfigureNodeCerts returned error: %v", err)
	}

	if _, authorized := cs.Membership.AuthorizedStreams.Load(streamID); authorized {
		t.Fatalf("stream for removed node ID should be de-authorized")
	}
}

// fakeStepServer is a ClusterNodeService_StepServer whose Recv returns a fixed
// request, and whose context is ctx, or the background context if ctx is nil.
type fakeStepServer struct {
	grpc.ServerStream
	request *orderer.ClusterNodeServiceStepRequest
	ctx     context.Context
}

func (f *fakeStepServer) Recv() (*orderer.ClusterNodeServiceStepRequest, error) {
	return f.request, nil
}

func (f *fakeStepServer) Send(*orderer.ClusterNodeServiceStepResponse) error {
	return nil
}

func (f *fakeStepServer) Context() context.Context {
	if f.ctx != nil {
		return f.ctx
	}
	return context.Background()
}

// TestVerifyAuthRequestMissingTimestamp asserts that an auth request without a
// timestamp is rejected by VerifyAuthRequest, and that Step turns the
// rejection into Unauthenticated.
func TestVerifyAuthRequestMissingTimestamp(t *testing.T) {
	s := &ClusterService{Logger: flogging.MustGetLogger("test")}
	stream := &fakeStepServer{
		request: &orderer.ClusterNodeServiceStepRequest{
			Payload: &orderer.ClusterNodeServiceStepRequest_NodeAuthrequest{
				NodeAuthrequest: &orderer.NodeAuthRequest{FromId: 1, ToId: 2, Channel: "arma"},
			},
		},
	}

	authReq, fromIdentity, err := s.VerifyAuthRequest(stream, stream.request)
	require.EqualError(t, err, "auth request is missing a timestamp")
	require.Nil(t, authReq)
	require.Nil(t, fromIdentity)

	err = s.Step(stream)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

// TestGetTLSSessionBindingWithoutTLS asserts that a stream context without TLS
// auth info yields an error.
func TestGetTLSSessionBindingWithoutTLS(t *testing.T) {
	ctx := peer.NewContext(context.Background(), &peer.Peer{})
	_, err := GetTLSSessionBinding(ctx, []byte("payload"))
	require.EqualError(t, err, "expected TLS auth info, got <nil>")
}

// TestEncodeTimestampNil asserts that encoding a nil timestamp yields zero
// seconds.
func TestEncodeTimestampNil(t *testing.T) {
	require.Equal(t, make([]byte, 8), EncodeTimestamp(nil))
}

// TestVerifyAuthRequestThroughMSP verifies that the cluster service verifies the auth requests of its members through
// their MSP identities, for every signature scheme the MSP supports, and follows the rotation of a member's
// certificate.
func TestVerifyAuthRequestThroughMSP(t *testing.T) {
	for _, keyAlg := range []string{cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA65} {
		t.Run(keyAlg, func(t *testing.T) {
			org := newClusterOrg(t, "org1", keyAlg, 3)
			node1, node2, rotatedNode1 := org.nodes[0], org.nodes[1], org.nodes[2]
			clientTLS, serverTLS := newTLSConnectionStates(t)

			// The cluster service of node 2, whose members are nodes 1 and 2.
			cs := &ClusterService{Logger: flogging.MustGetLogger("test"), NodeIdentity: node2.identity}
			require.NoError(t, cs.ConfigureNodeCerts([]*common.Consenter{
				{Id: 1, Identity: node1.identity},
				{Id: 2, Identity: node2.identity},
			}, org.configMSPs))

			t.Run("valid auth request", func(t *testing.T) {
				request := newAuthRequest(t, node1.signer, 1, 2, clientTLS)
				authReq, fromIdentity, err := cs.VerifyAuthRequest(serverStream(request, serverTLS), request)
				require.NoError(t, err)
				require.Equal(t, uint64(1), authReq.FromId)
				require.Equal(t, node1.identity, fromIdentity)
			})

			t.Run("corrupted signature", func(t *testing.T) {
				request := newAuthRequest(t, node1.signer, 1, 2, clientTLS)
				signature := request.GetNodeAuthrequest().Signature
				signature[len(signature)/2] ^= 0xff
				_, _, err := cs.VerifyAuthRequest(serverStream(request, serverTLS), request)
				require.ErrorContains(t, err, "signature mismatch")
			})

			t.Run("signed by another member", func(t *testing.T) {
				request := newAuthRequest(t, node2.signer, 1, 2, clientTLS)
				_, _, err := cs.VerifyAuthRequest(serverStream(request, serverTLS), request)
				require.ErrorContains(t, err, "signature mismatch")
			})

			t.Run("certificate rotation", func(t *testing.T) {
				// A stream that authenticated under node 1's current certificate.
				const streamID = uint64(1)
				cs.Membership.AuthorizedStreams.Store(streamID, authorizedStream{nodeID: 1, identity: node1.identity})

				require.NoError(t, cs.ConfigureNodeCerts([]*common.Consenter{
					{Id: 1, Identity: rotatedNode1.identity},
					{Id: 2, Identity: node2.identity},
				}, org.configMSPs))

				_, authorized := cs.Membership.AuthorizedStreams.Load(streamID)
				require.False(t, authorized, "the stream of the old certificate must re-authenticate")

				request := newAuthRequest(t, node1.signer, 1, 2, clientTLS)
				_, _, err := cs.VerifyAuthRequest(serverStream(request, serverTLS), request)
				require.ErrorContains(t, err, "signature mismatch")

				request = newAuthRequest(t, rotatedNode1.signer, 1, 2, clientTLS)
				_, fromIdentity, err := cs.VerifyAuthRequest(serverStream(request, serverTLS), request)
				require.NoError(t, err)
				require.Equal(t, rotatedNode1.identity, fromIdentity)
			})
		})
	}
}

// TestConfigureNodeCertsRejectsInvalidIdentities verifies that ConfigureNodeCerts fails on a member whose identity is
// not valid in the config's MSPs, and leaves the members as they were.
func TestConfigureNodeCertsRejectsInvalidIdentities(t *testing.T) {
	for _, keyAlg := range []string{cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA65} {
		t.Run(keyAlg, func(t *testing.T) {
			org1 := newClusterOrg(t, "org1", keyAlg, 2)
			org2 := newClusterOrg(t, "org2", keyAlg, 1)
			node1, node2, foreignNode := org1.nodes[0], org1.nodes[1], org2.nodes[0]
			clientTLS, serverTLS := newTLSConnectionStates(t)

			for _, tc := range []struct {
				name     string
				identity []byte
			}{
				{name: "certificate of another CA", identity: NewMemberIdentity("org1", foreignNode.signCert)},
				{name: "MSP that is not in the config", identity: foreignNode.identity},
				{name: "no MSP ID", identity: NewMemberIdentity("", foreignNode.signCert)},
				{name: "not a serialized identity", identity: []byte("not an identity")},
			} {
				t.Run(tc.name, func(t *testing.T) {
					// The config's MSPs hold only org1's MSP. Nodes 1 and 2 are the current members.
					cs := &ClusterService{Logger: flogging.MustGetLogger("test"), NodeIdentity: node2.identity}
					members := []*common.Consenter{{Id: 1, Identity: node1.identity}, {Id: 2, Identity: node2.identity}}
					require.NoError(t, cs.ConfigureNodeCerts(members, org1.configMSPs))
					const streamID = uint64(1)
					cs.Membership.AuthorizedStreams.Store(streamID, authorizedStream{nodeID: 1, identity: node1.identity})

					err := cs.ConfigureNodeCerts(append(members, &common.Consenter{Id: 3, Identity: tc.identity}), org1.configMSPs)
					require.ErrorContains(t, err, "invalid identity of node 3")

					// The members are as they were: node 3 is not a member, node 1 still authenticates, and the
					// stream of node 1 stays authorized.
					request := newAuthRequest(t, foreignNode.signer, 3, 2, clientTLS)
					_, _, err = cs.VerifyAuthRequest(serverStream(request, serverTLS), request)
					require.EqualError(t, err, "node 3 is not member of channel ")

					request = newAuthRequest(t, node1.signer, 1, 2, clientTLS)
					_, _, err = cs.VerifyAuthRequest(serverStream(request, serverTLS), request)
					require.NoError(t, err)

					_, authorized := cs.Membership.AuthorizedStreams.Load(streamID)
					require.True(t, authorized)
				})
			}
		})
	}
}

// clusterOrg is an orderer organization generated with cryptogen, whose nodes are cluster members.
type clusterOrg struct {
	// configMSPs is the MSP manager of a config that holds only the organization's MSP.
	configMSPs msp.MSPManager
	nodes      []clusterNode
}

// clusterNode is a node of a clusterOrg.
type clusterNode struct {
	// signCert is the node's signing certificate.
	signCert []byte
	// identity is the node's cluster identity, in the MSP of its organization.
	identity []byte
	// signer is the node's signing identity, from its local MSP.
	signer msp.SigningIdentity
}

// newClusterOrg generates an organization named name, with numNodes nodes, whose CA and node keys use keyAlg.
func newClusterOrg(t *testing.T, name, keyAlg string, numNodes int) *clusterOrg {
	t.Helper()
	root := t.TempDir()
	domain := name + ".example.com"
	require.NoError(t, cryptogen.Generate(root, &cryptogen.Config{
		OrdererOrgs: []cryptogen.OrgSpec{{
			Name:          name,
			Domain:        domain,
			EnableNodeOUs: true,
			CA:            cryptogen.NodeSpec{PublicKeyAlgorithm: keyAlg},
			Template:      cryptogen.NodeTemplate{Count: numNodes, PublicKeyAlgorithm: keyAlg},
		}},
	}))
	orgDir := filepath.Join(root, "ordererOrganizations", domain)

	verifyingConf, err := msp.GetVerifyingMspConfig(filepath.Join(orgDir, "msp"), name, msp.ProviderTypeToString(msp.FABRIC))
	require.NoError(t, err)
	configMSPs := msp.NewMSPManager()
	require.NoError(t, configMSPs.Setup([]msp.MSP{newTestMSP(t, verifyingConf, factory.GetDefault())}))

	nodeMSPDirs, err := filepath.Glob(filepath.Join(orgDir, "orderers", "*", "msp"))
	require.NoError(t, err)
	require.Len(t, nodeMSPDirs, numNodes)

	org := &clusterOrg{configMSPs: configMSPs}
	for _, nodeMSPDir := range nodeMSPDirs {
		cspConf := factory.GetDefaultOpts()
		nodeConf, err := msp.GetLocalMspConfig(nodeMSPDir, cspConf, name)
		require.NoError(t, err)
		nodeCSP, err := factory.GetBCCSPFromOpts(cspConf)
		require.NoError(t, err)
		signer, err := newTestMSP(t, nodeConf, nodeCSP).GetDefaultSigningIdentity()
		require.NoError(t, err)

		signCertPaths, err := filepath.Glob(filepath.Join(nodeMSPDir, "signcerts", "*.pem"))
		require.NoError(t, err)
		require.Len(t, signCertPaths, 1)
		signCert, err := os.ReadFile(signCertPaths[0])
		require.NoError(t, err)

		org.nodes = append(org.nodes, clusterNode{
			signCert: signCert,
			identity: NewMemberIdentity(name, signCert),
			signer:   signer,
		})
	}
	return org
}

func newTestMSP(t *testing.T, conf *mspproto.MSPConfig, csp bccsp.BCCSP) msp.MSP {
	t.Helper()
	m, err := msp.New(&msp.BCCSPNewOpts{NewBaseOpts: msp.NewBaseOpts{Version: msp.MSPv3_0}}, csp)
	require.NoError(t, err)
	require.NoError(t, m.Setup(conf))
	return m
}

// newTLSConnectionStates returns the states of the two ends of a TLS connection, so that both derive the same session
// binding.
func newTLSConnectionStates(t *testing.T) (client, server tls.ConnectionState) {
	t.Helper()
	ca, err := tlsgen.NewCA()
	require.NoError(t, err)
	serverKeyPair, err := ca.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)
	serverCert, err := tls.X509KeyPair(serverKeyPair.Cert, serverKeyPair.Key)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(ca.CertBytes()))

	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	tlsServer := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12})
	tlsClient := tls.Client(clientConn, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})

	serverHandshake := make(chan error, 1)
	go func() { serverHandshake <- tlsServer.Handshake() }()
	require.NoError(t, tlsClient.Handshake())
	require.NoError(t, <-serverHandshake)

	return tlsClient.ConnectionState(), tlsServer.ConnectionState()
}

func tlsContext(state tls.ConnectionState) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: state}})
}

// serverStream returns the server end of a cluster stream over the TLS connection whose server state is serverTLS, on
// which request arrives.
func serverStream(request *orderer.ClusterNodeServiceStepRequest, serverTLS tls.ConnectionState) *fakeStepServer {
	return &fakeStepServer{request: request, ctx: tlsContext(serverTLS)}
}

// newAuthRequest returns the auth request that the client of the cluster, over the TLS connection whose client state
// is clientTLS, sends as node from to node to, signed by signer.
func newAuthRequest(t *testing.T, signer Signer, from, to uint64, clientTLS tls.ConnectionState) *orderer.ClusterNodeServiceStepRequest {
	t.Helper()
	stepClient := &capturingStepClient{ctx: tlsContext(clientTLS)}
	clientStream := &NodeClientStream{StepClient: stepClient, SourceNodeID: from, DestinationNodeID: to, Signer: signer}
	require.NoError(t, clientStream.Auth())
	require.NotNil(t, stepClient.sent)
	return stepClient.sent
}

// capturingStepClient is a ClusterNodeService_StepClient that keeps the last request sent on it.
type capturingStepClient struct {
	grpc.ClientStream
	ctx  context.Context
	sent *orderer.ClusterNodeServiceStepRequest
}

func (c *capturingStepClient) Send(request *orderer.ClusterNodeServiceStepRequest) error {
	c.sent = request
	return nil
}

func (c *capturingStepClient) Recv() (*orderer.ClusterNodeServiceStepResponse, error) {
	return nil, io.EOF
}

func (c *capturingStepClient) Context() context.Context {
	return c.ctx
}
