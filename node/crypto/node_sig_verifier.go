/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package crypto

import (
	"fmt"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/msp"
	"github.com/Chaguar/orderer/common/types"
)

// NodeSigVerifier verifies the signatures of nodes through the MSP. It holds the MSP identity of each node: the
// node's signing certificate, deserialized and validated by the MSP of the node's organization. It verifies a
// signature with that MSP identity, and the MSP decides how from the key type and its hash family: it hashes the
// message for ECDSA, and verifies the message itself for Ed25519 and ML-DSA. So the verifier supports every signature
// scheme the MSP supports, and verifies exactly what the node's msp.SigningIdentity.Sign signed.
//
// Add every node with AddNode before sharing the verifier. VerifySignature only reads it, so it is safe for
// concurrent use from then on.
type NodeSigVerifier struct {
	// configMSPs turns a node's signing certificate into its MSP identity, through the MSP whose ID the identity
	// names. It is the MSP manager of one config, which holds the MSP of every organization of that config.
	configMSPs msp.IdentityDeserializer
	// partyMSPIDs maps each party to the MSP ID of its organization, in the same config. Every node of a party is
	// expected to have an identity of that organization's MSP, so AddNode finds a node's MSP from the party in its
	// NodeIdentity.
	partyMSPIDs map[types.PartyID]string
	// nodeMSPIdentities maps each node added with AddNode to its validated MSP identity, which VerifySignature uses to
	// verify the node's signatures.
	nodeMSPIdentities map[types.NodeIdentity]msp.Identity
}

// NewNodeSigVerifier creates a verifier that deserializes the identity of each node with configMSPs, through the MSP
// whose ID partyMSPIDs gives for the node's party. Both must come from the same config: configMSPs is its MSP
// manager, and partyMSPIDs the mapping of its parties to their MSP IDs. The verifier keeps partyMSPIDs, so the
// caller must not change it afterwards.
func NewNodeSigVerifier(configMSPs msp.IdentityDeserializer, partyMSPIDs map[types.PartyID]string) *NodeSigVerifier {
	return &NodeSigVerifier{
		configMSPs:        configMSPs,
		partyMSPIDs:       partyMSPIDs,
		nodeMSPIdentities: make(map[types.NodeIdentity]msp.Identity),
	}
}

// AddNode deserializes the node's signing certificate through the MSP of its party, validates it once, and adds it
// to the verifier.
//
// It validates the identity because deserialization alone checks the certificate chain only for ECDSA-signed
// certificates. Validation applies the same checks to every scheme: the chain to the MSP's CA certificates, its
// CRLs, its node OUs, and the public key algorithms its version accepts.
func (v *NodeSigVerifier) AddNode(id types.NodeIdentity, signCert []byte) error {
	mspID, exists := v.partyMSPIDs[id.PartyID]
	if !exists {
		return fmt.Errorf("no MSP ID for the party of %s", id)
	}
	identity, err := v.configMSPs.DeserializeIdentity(msppb.NewIdentity(mspID, signCert))
	if err != nil {
		return fmt.Errorf("failed deserializing the identity of %s: %w", id, err)
	}
	if err := identity.Validate(); err != nil {
		return fmt.Errorf("invalid identity of %s: %w", id, err)
	}
	v.nodeMSPIdentities[id] = identity
	return nil
}

// VerifySignature verifies that sig is the signature of the node id over msg.
func (v *NodeSigVerifier) VerifySignature(id types.NodeIdentity, msg, sig []byte) error {
	identity, exists := v.nodeMSPIdentities[id]
	if !exists {
		return fmt.Errorf("identity does not exist: %s", id)
	}
	if err := identity.Verify(msg, sig); err != nil {
		return fmt.Errorf("invalid signature of %s: %w", id, err)
	}
	return nil
}
