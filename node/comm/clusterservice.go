/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package comm

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/common/util"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/common/protoutil"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

//go:generate mockery --dir . --name ClusterStepStream --case underscore --output ./mocks/

// ClusterStepStream defines the gRPC stream for sending
// transactions, and receiving corresponding responses
type ClusterStepStream interface {
	Send(response *orderer.ClusterNodeServiceStepResponse) error
	Recv() (*orderer.ClusterNodeServiceStepRequest, error)
	grpc.ServerStream
}

type MembersConfig struct {
	// MemberMapping maps each member to its identity: its serialized MSP identity, as NewMemberIdentity builds it.
	MemberMapping map[uint64][]byte
	// memberMSPIdentities maps each member whose identity validated to its MSP identity, which verifies the
	// signatures of the member's auth requests. A member that is in MemberMapping but not here cannot authenticate.
	memberMSPIdentities map[uint64]msp.Identity
	AuthorizedStreams   sync.Map // Stream ID --> authorizedStream
	nextStreamID        atomic.Uint64
}

// NewMemberIdentity returns the identity of a cluster member: its serialized MSP identity, made of the MSP ID of its
// organization and its signing certificate. The identity of a member must be built the same way wherever it is used,
// since cluster members are matched by comparing identities.
func NewMemberIdentity(mspID string, signCert []byte) []byte {
	return protoutil.MarshalOrPanic(msppb.NewIdentity(mspID, signCert))
}

// authorizedStream records the node and the identity (cert) a stream
// authenticated under, so a later identity rotation for that node can
// invalidate the stream and force re-authentication.
type authorizedStream struct {
	nodeID   uint64
	identity []byte
}

// ClusterService implements the server API for ClusterNodeService service
type ClusterService struct {
	RequestHandler                   Handler
	Logger                           *flogging.FabricLogger
	StepLogger                       *flogging.FabricLogger
	MinimumExpirationWarningInterval time.Duration
	CertExpWarningThreshold          time.Duration
	Membership                       *MembersConfig
	Lock                             sync.RWMutex
	NodeIdentity                     []byte
}

type AuthRequestSignature struct {
	Version        int64
	Timestamp      []byte
	FromId         string
	ToId           string
	SessionBinding []byte
}

// Step passes an implementation-specific message to another cluster member.
func (s *ClusterService) Step(stream orderer.ClusterNodeService_StepServer) error {
	addr := util.ExtractRemoteAddress(stream.Context())
	commonName := commonNameFromContext(stream.Context())
	exp := s.initializeExpirationCheck(stream, addr, commonName)
	s.Logger.Debugf("Connection from %s(%s)", commonName, addr)

	// On a new stream, auth request is the first msg
	request, err := stream.Recv()
	if err == io.EOF {
		s.Logger.Debugf("%s(%s) disconnected well before establishing the stream", commonName, addr)
		return nil
	}
	if err != nil {
		s.Logger.Warnf("Stream read from %s failed: %v", addr, err)
		return err
	}

	s.Lock.RLock()
	authReq, fromIdentity, err := s.VerifyAuthRequest(stream, request)
	if err != nil {
		s.Lock.RUnlock()
		s.Logger.Warnf("service authentication of %s failed with error: %v", addr, err)
		return status.Errorf(codes.Unauthenticated, "access denied")
	}

	streamID := s.Membership.nextStreamID.Add(1)
	s.Membership.AuthorizedStreams.Store(streamID, authorizedStream{
		nodeID:   authReq.FromId,
		identity: fromIdentity,
	})
	s.Lock.RUnlock()

	defer s.Logger.Debugf("Closing connection from %s(%s)", commonName, addr)
	defer func() {
		s.Lock.RLock()
		s.Membership.AuthorizedStreams.Delete(streamID)
		s.Lock.RUnlock()
	}()

	for {
		err := s.handleMessage(stream, addr, exp, authReq.Channel, authReq.FromId, streamID)
		if err == io.EOF {
			s.Logger.Debugf("%s(%s) disconnected", commonName, addr)
			return nil
		}
		if err != nil {
			return err
		}
		// Else, no error occurred, so we continue to the next iteration
	}
}

func (s *ClusterService) VerifyAuthRequest(stream orderer.ClusterNodeService_StepServer, request *orderer.ClusterNodeServiceStepRequest) (*orderer.NodeAuthRequest, []byte, error) {
	authReq := request.GetNodeAuthrequest()
	if authReq == nil {
		return nil, nil, errors.New("invalid request object")
	}
	if authReq.GetTimestamp() == nil {
		return nil, nil, errors.New("auth request is missing a timestamp")
	}

	bindingFieldsHash := GetSessionBindingHash(authReq)

	tlsBinding, err := GetTLSSessionBinding(stream.Context(), bindingFieldsHash)
	if err != nil {
		return nil, nil, fmt.Errorf("session binding read failed: %w", err)
	}

	if !bytes.Equal(tlsBinding, authReq.SessionBinding) {
		return nil, nil, errors.New("session binding mismatch")
	}

	msg, err := asn1.Marshal(AuthRequestSignature{
		Version:        int64(authReq.Version),
		Timestamp:      EncodeTimestamp(authReq.Timestamp),
		FromId:         strconv.FormatUint(authReq.FromId, 10),
		ToId:           strconv.FormatUint(authReq.ToId, 10),
		SessionBinding: tlsBinding,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("ASN encoding failed: %w", err)
	}

	membership := s.Membership
	if membership == nil {
		return nil, nil, fmt.Errorf("channel %s not found in config", authReq.Channel)
	}

	fromIdentity := membership.MemberMapping[authReq.FromId]
	if fromIdentity == nil {
		return nil, nil, fmt.Errorf("node %d is not member of channel %s", authReq.FromId, authReq.Channel)
	}

	toIdentity := membership.MemberMapping[authReq.ToId]
	if toIdentity == nil {
		return nil, nil, fmt.Errorf("node %d is not member of channel %s", authReq.ToId, authReq.Channel)
	}

	if !bytes.Equal(toIdentity, s.NodeIdentity) {
		return nil, nil, errors.New("node id mismatch")
	}

	fromMSPIdentity := membership.memberMSPIdentities[authReq.FromId]
	if fromMSPIdentity == nil {
		return nil, nil, fmt.Errorf("node %d has no valid identity", authReq.FromId)
	}

	if err := fromMSPIdentity.Verify(msg, authReq.Signature); err != nil {
		return nil, nil, fmt.Errorf("signature mismatch: %w", err)
	}

	return authReq, fromIdentity, nil
}

func (s *ClusterService) handleMessage(stream ClusterStepStream, addr string, exp *certificateExpirationCheck, channel string, sender uint64, streamID uint64) error {
	request, err := stream.Recv()
	if err == io.EOF {
		return err
	}
	if err != nil {
		s.Logger.Warnf("Stream read from %s failed: %v", addr, err)
		return err
	}
	if request == nil {
		return errors.New("request message is nil")
	}

	s.Lock.RLock()
	_, authorized := s.Membership.AuthorizedStreams.Load(streamID)
	s.Lock.RUnlock()

	if !authorized {
		return fmt.Errorf("stream %d is stale", streamID)
	}

	exp.checkExpiration(time.Now(), channel)

	if tranReq := request.GetNodeTranrequest(); tranReq != nil {
		submitReq := &orderer.SubmitRequest{
			Channel:           channel,
			LastValidationSeq: tranReq.LastValidationSeq,
			Payload:           tranReq.Payload,
		}
		return s.RequestHandler.OnSubmit(channel, sender, submitReq)
	} else if clusterConReq := request.GetNodeConrequest(); clusterConReq != nil {
		conReq := &orderer.ConsensusRequest{
			Channel:  channel,
			Payload:  clusterConReq.Payload,
			Metadata: clusterConReq.Metadata,
		}
		return s.RequestHandler.OnConsensus(channel, sender, conReq)
	}
	return errors.New("message is neither a Submit nor Consensus request")
}

func (s *ClusterService) initializeExpirationCheck(stream orderer.ClusterNodeService_StepServer, endpoint, nodeName string) *certificateExpirationCheck {
	expiresAt := time.Time{}
	cert := util.ExtractCertificateFromContext(stream.Context())
	if cert != nil {
		expiresAt = cert.NotAfter
	}

	return &certificateExpirationCheck{
		minimumExpirationWarningInterval: s.MinimumExpirationWarningInterval,
		expirationWarningThreshold:       s.CertExpWarningThreshold,
		expiresAt:                        expiresAt,
		endpoint:                         endpoint,
		nodeName:                         nodeName,
		alert: func(template string, args ...interface{}) {
			s.Logger.Warnf(template, args...)
		},
	}
}

// ConfigureNodeCerts sets the members of the cluster. The Identity of each node is its serialized MSP identity, as
// NewMemberIdentity builds it, and configMSPs is the MSP manager of the config the nodes come from. It deserializes
// and validates each node's identity once, here, so that the auth requests of the node are verified with it.
//
// A node whose identity does not validate stays a member, with an error log, but cannot authenticate: its auth
// requests are rejected. The consenter keeps running, as BFT tolerates a minority of such nodes, while a panic would
// stop every consenter that processes the same config.
func (c *ClusterService) ConfigureNodeCerts(newNodes []*common.Consenter, configMSPs msp.IdentityDeserializer) error {
	c.Lock.Lock()
	defer c.Lock.Unlock()

	if c.Membership == nil {
		c.Membership = &MembersConfig{}
	}

	// Log only the node IDs: each identity holds a full signing certificate, several KB for ML-DSA.
	nodeIDs := make([]uint32, 0, len(newNodes))
	for _, node := range newNodes {
		nodeIDs = append(nodeIDs, node.Id)
	}
	c.Logger.Infof("Updating nodes identity, node IDs: %v", nodeIDs)

	c.Membership.MemberMapping = make(map[uint64][]byte)
	c.Membership.memberMSPIdentities = make(map[uint64]msp.Identity)

	for _, nodeIdentity := range newNodes {
		nodeID := uint64(nodeIdentity.Id)
		c.Membership.MemberMapping[nodeID] = nodeIdentity.Identity
		mspIdentity, err := deserializeMemberIdentity(configMSPs, nodeIdentity.Identity)
		if err != nil {
			c.Logger.Errorf("Node %d cannot authenticate, as its identity is not valid: %v", nodeID, err)
			continue
		}
		c.Membership.memberMSPIdentities[nodeID] = mspIdentity
	}

	// Iterate over existing streams and prune those that should not be there
	// anymore: either the node ID was removed, or its identity (cert) was
	// rotated. In the latter case the stream authenticated under the old cert
	// and must re-authenticate against the new one.
	c.Membership.AuthorizedStreams.Range(func(streamID, stream any) bool {
		as, ok := stream.(authorizedStream)
		if !ok {
			c.Membership.AuthorizedStreams.Delete(streamID.(uint64))
			return true
		}
		currentIdentity, exists := c.Membership.MemberMapping[as.nodeID]
		if !exists || !bytes.Equal(currentIdentity, as.identity) {
			c.Membership.AuthorizedStreams.Delete(streamID.(uint64))
		}
		return true
	})

	return nil
}

// deserializeMemberIdentity deserializes the identity of a member, as NewMemberIdentity built it, through configMSPs,
// and validates it. Validation applies to every signature scheme the checks that deserialization applies only to
// ECDSA-signed certificates: the chain to the MSP's CA certificates, its CRLs, its node OUs, and the public key
// algorithms its version accepts.
func deserializeMemberIdentity(configMSPs msp.IdentityDeserializer, identity []byte) (msp.Identity, error) {
	serialized := &msppb.Identity{}
	if err := proto.Unmarshal(identity, serialized); err != nil {
		return nil, fmt.Errorf("failed unmarshalling the identity: %w", err)
	}
	mspIdentity, err := configMSPs.DeserializeIdentity(serialized)
	if err != nil {
		return nil, fmt.Errorf("failed deserializing the identity: %w", err)
	}
	if err := mspIdentity.Validate(); err != nil {
		return nil, fmt.Errorf("invalid identity: %w", err)
	}
	return mspIdentity, nil
}
