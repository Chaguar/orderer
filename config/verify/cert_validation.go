/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package verify

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Chaguar/common/api/msppb"
	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/common/channelconfig"
	fabmsp "github.com/Chaguar/common/msp"
	arma_types "github.com/Chaguar/orderer/common/types"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"google.golang.org/protobuf/proto"
)

// validatePartyCertificates validates TLS CA and CA certificates, and verifies TLS and signing certificates for the party.
func validatePartyCertificates(party *ordererpb.PartyConfig, ignoreExpiration bool) error {
	if len(party.TLSCACerts) == 0 {
		return errors.New("empty TLS CA certificates")
	}

	if len(party.CACerts) == 0 {
		return errors.New("empty signing CA certificates")
	}

	tlsPool := x509.NewCertPool()
	for _, raw := range party.TLSCACerts {
		cert, err := validateCACert(raw)
		if err != nil {
			return fmt.Errorf("invalid TLS CA certificate: %w", err)
		}
		tlsPool.AddCert(cert)
	}

	// A node presents its server TLS certificate when other nodes connect to it, and its client TLS certificate when it
	// connects to them, so each must allow that use. One certificate may serve as both, if it allows both.
	serverTLSOpts := x509.VerifyOptions{
		Roots:         tlsPool,
		Intermediates: nil, // TODO: add intermediate TLS CA certs when added to the party config
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	clientTLSOpts := serverTLSOpts
	clientTLSOpts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}

	signPool := x509.NewCertPool()
	for _, raw := range party.CACerts {
		cert, err := validateCACert(raw)
		if err != nil {
			return fmt.Errorf("invalid CA certificate: %w", err)
		}
		signPool.AddCert(cert)
	}

	signOpts := x509.VerifyOptions{
		Roots: signPool,
		// TODO: When the party config supports signing intermediates, use them here
		// and allow them as orderer OU pins in validateSigningCAConsistency.
		Intermediates: nil,
		KeyUsages: []x509.ExtKeyUsage{
			x509.ExtKeyUsageAny,
		},
	}

	if party.RouterConfig == nil {
		return errors.New("router config is nil")
	}
	if err := verifyNodeCerts("router", party.RouterConfig.GetNodeConfig(), serverTLSOpts, clientTLSOpts, signOpts,
		ignoreExpiration); err != nil {
		return err
	}

	if party.AssemblerConfig == nil {
		return errors.New("assembler config is nil")
	}
	if err := verifyNodeCerts("assembler", party.AssemblerConfig.GetNodeConfig(), serverTLSOpts, clientTLSOpts, signOpts,
		ignoreExpiration); err != nil {
		return err
	}

	if party.ConsenterConfig == nil {
		return errors.New("consenter config is nil")
	}
	if err := verifyNodeCerts("consenter", party.ConsenterConfig.GetNodeConfig(), serverTLSOpts, clientTLSOpts, signOpts,
		ignoreExpiration); err != nil {
		return err
	}

	for _, b := range party.BatchersConfig {
		if b == nil {
			return errors.New("batcher config is nil")
		}
		if err := verifyNodeCerts("batcher", b.GetNodeConfig(), serverTLSOpts, clientTLSOpts, signOpts,
			ignoreExpiration); err != nil {
			return err
		}
	}

	return nil
}

// verifyNodeCerts verifies the server TLS, client TLS and signing certificates of a node of the given role.
func verifyNodeCerts(role string, nodeConfig *ordererpb.NodeConfig,
	serverTLSOpts, clientTLSOpts, signOpts x509.VerifyOptions, ignoreExpiration bool,
) error {
	if err := verifyCert(nodeConfig.GetServerTlsCert(), serverTLSOpts, ignoreExpiration); err != nil {
		return fmt.Errorf("%s server TLS certificate validation failed: %w", role, err)
	}
	if err := verifyCert(nodeConfig.GetClientTlsCert(), clientTLSOpts, ignoreExpiration); err != nil {
		return fmt.Errorf("%s client TLS certificate validation failed: %w", role, err)
	}
	if err := verifyCert(nodeConfig.GetSignCert(), signOpts, ignoreExpiration); err != nil {
		return fmt.Errorf("%s signing certificate validation failed: %w", role, err)
	}
	return nil
}

type nodeSignCert struct {
	node arma_types.NodeIdentity
	cert []byte
}

// partySignCerts returns each node's identity and signing certificate.
func partySignCerts(party *ordererpb.PartyConfig) []nodeSignCert {
	partyID := arma_types.PartyID(party.PartyID)
	signCerts := []nodeSignCert{
		{node: arma_types.NewRouterIdentity(partyID), cert: party.GetRouterConfig().GetNodeConfig().GetSignCert()},
		{node: arma_types.NewAssemblerIdentity(partyID), cert: party.GetAssemblerConfig().GetNodeConfig().GetSignCert()},
		{node: arma_types.NewConsenterIdentity(partyID), cert: party.GetConsenterConfig().GetNodeConfig().GetSignCert()},
	}
	for _, b := range party.BatchersConfig {
		signCerts = append(signCerts, nodeSignCert{
			node: arma_types.NewBatcherIdentity(partyID, arma_types.ShardID(b.GetShardId())),
			cert: b.GetNodeConfig().GetSignCert(),
		})
	}
	return signCerts
}

// validateUniqueSigningCerts verifies that signing certificates have unique public keys across all nodes.
func validateUniqueSigningCerts(parties []*ordererpb.PartyConfig) error {
	signCertOwners := make(map[string]arma_types.NodeIdentity)
	for _, party := range parties {
		if party == nil {
			return errors.New("party config is nil")
		}

		for _, sc := range partySignCerts(party) {
			cert, err := parseCertificateFromBytes(sc.cert)
			if err != nil {
				return fmt.Errorf("invalid signing certificate of %s: %w", sc.node, err)
			}

			certKey := string(cert.RawSubjectPublicKeyInfo)
			if owner, exists := signCertOwners[certKey]; exists {
				return fmt.Errorf("%s and %s share the same signing key", owner, sc.node)
			}
			signCertOwners[certKey] = sc.node
		}
	}

	return nil
}

// validateKnownCerts verifies the known certificates of every orderer and application organization MSP in config.
// Each must be a PEM-encoded certificate that chains to the MSP's root or intermediate CA certificates. Which known
// certificates are verified depends on prev, the previous config, which is nil for a genesis config:
//   - A known certificate that prev does not hold in the same MSP, one that is added or changed, is always verified,
//     with expiration enforced. With a nil prev, every known certificate is added.
//   - A known certificate that prev holds in the same MSP, one that is unchanged, is verified only when config removes
//     a root or intermediate CA certificate from the MSP, so that it chains to the CA certificates that remain. It is
//     verified at its NotBefore, so a known certificate that expired after it was added does not block the update.
//
// So when config removes a CA certificate from an MSP, all of the MSP's known certificates must chain to the CA
// certificates that remain.
//
// The MSP also verifies the chain of an identity's certificate at the certificate's NotBefore, a second after it
// (getValidityOptsForCert), so an unchanged known certificate is verified as the MSP verifies its identity. Its CA
// certificates must have been valid at its NotBefore, not now: one that has expired since is accepted, but a CA
// certificate renewed over the same key that becomes valid only after the known certificate's NotBefore is rejected,
// as the MSP rejects the known certificate's identity under it. Such a renewal must reissue the known certificates or
// keep the renewed CA certificate's NotBefore before theirs.
//
// The MSP setup does not reject an unchanged known certificate that no longer chains to the MSP's CA certificates,
// unless it is ECDSA-signed: it checks the chain only while it rewrites an ECDSA signature to low-S (sanitizeCert).
func validateKnownCerts(config, prev *common.Config) error {
	mspConfigs, err := orgMSPConfigs(config)
	if err != nil {
		return err
	}
	prevMSPConfigs, err := orgMSPConfigs(prev)
	if err != nil {
		return err
	}

	for mspID, mspConfig := range mspConfigs {
		opts := x509.VerifyOptions{
			Roots:         x509.NewCertPool(),
			Intermediates: x509.NewCertPool(),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		for _, cert := range mspConfig.RootCerts {
			opts.Roots.AppendCertsFromPEM(cert)
		}
		for _, cert := range mspConfig.IntermediateCerts {
			opts.Intermediates.AppendCertsFromPEM(cert)
		}

		prevMSPConfig := prevMSPConfigs[mspID]
		caRemoved := caCertRemoved(prevMSPConfig, mspConfig)
		prevKnownCerts := make(map[string]struct{}, len(prevMSPConfig.GetKnownCerts()))
		for _, cert := range prevMSPConfig.GetKnownCerts() {
			prevKnownCerts[string(cert)] = struct{}{}
		}

		for _, cert := range mspConfig.KnownCerts {
			_, unchanged := prevKnownCerts[string(cert)]
			if unchanged && !caRemoved {
				continue
			}
			if err := verifyCert(cert, opts, unchanged); err != nil {
				if unchanged {
					return fmt.Errorf("invalid known certificate of MSP %s, verified at its NotBefore: %w", mspID, err)
				}
				return fmt.Errorf("invalid known certificate of MSP %s: %w", mspID, err)
			}
		}
	}

	return nil
}

// caCertRemoved reports whether next lacks a root or intermediate CA certificate that prev holds. A nil prev, of an
// MSP that the update adds, holds none.
func caCertRemoved(prev, next *msppb.FabricMSPConfig) bool {
	return certRemoved(prev.GetRootCerts(), next.GetRootCerts()) ||
		certRemoved(prev.GetIntermediateCerts(), next.GetIntermediateCerts())
}

// certRemoved reports whether next lacks a certificate that prev holds. It compares the DER encodings, so a certificate
// that next holds in another PEM encoding is not removed.
func certRemoved(prev, next [][]byte) bool {
	for _, cert := range prev {
		der := certDER(cert)
		if !slices.ContainsFunc(next, func(c []byte) bool { return bytes.Equal(certDER(c), der) }) {
			return true
		}
	}
	return false
}

// certDER returns the DER encoding of the first PEM block of cert, as the MSP reads it, or cert itself when it holds
// no PEM block.
func certDER(cert []byte) []byte {
	block, _ := pem.Decode(cert)
	if block == nil {
		return cert
	}
	return block.Bytes
}

// orgMSPConfigs returns the Fabric MSP config of every orderer and application organization, keyed by MSP ID.
// An MSP ID defined in both groups has the same config in each, as channelconfig enforces.
func orgMSPConfigs(config *common.Config) (map[string]*msppb.FabricMSPConfig, error) {
	mspConfigs := make(map[string]*msppb.FabricMSPConfig)
	for _, groupKey := range []string{channelconfig.OrdererGroupKey, channelconfig.ApplicationGroupKey} {
		for orgName, org := range config.GetChannelGroup().GetGroups()[groupKey].GetGroups() {
			mspConfig := &msp.MSPConfig{}
			if err := proto.Unmarshal(org.GetValues()[channelconfig.MSPKey].GetValue(), mspConfig); err != nil {
				return nil, fmt.Errorf("failed to unmarshal MSP config of organization %s: %w", orgName, err)
			}
			if mspConfig.Type != int32(fabmsp.FABRIC) {
				continue
			}

			fabricConfig := &msppb.FabricMSPConfig{}
			if err := proto.Unmarshal(mspConfig.Config, fabricConfig); err != nil {
				return nil, fmt.Errorf("failed to unmarshal Fabric MSP config of organization %s: %w", orgName, err)
			}
			mspConfigs[fabricConfig.Name] = fabricConfig
		}
	}

	return mspConfigs, nil
}

// validateCACert decodes PEM cert, parses and ensures it is a CA.
func validateCACert(raw []byte) (*x509.Certificate, error) {
	if len(raw) == 0 {
		return nil, errors.New("certificate is empty")
	}
	cert, err := parseCertificateFromBytes(raw)
	if err != nil {
		return nil, err
	}

	if !cert.IsCA {
		return nil, fmt.Errorf("certificate %q is not a CA", cert.Subject.String())
	}

	return cert, nil
}

// verifyCert decodes PEM cert, parses and verifies the certificate chain, with optional expiration handling.
func verifyCert(raw []byte, opts x509.VerifyOptions, ignoreExpiration bool) error {
	if len(raw) == 0 {
		return errors.New("certificate is empty")
	}

	cert, err := parseCertificateFromBytes(raw)
	if err != nil {
		return err
	}

	if ignoreExpiration {
		opts.CurrentTime = cert.NotBefore
	}

	if _, err := cert.Verify(opts); err != nil {
		return fmt.Errorf("verifying certificate with serial number %d: %w", cert.SerialNumber, err)
	}

	if ignoreExpiration && time.Now().Before(cert.NotBefore) {
		return fmt.Errorf("certificate with serial number %d is not yet valid", cert.SerialNumber)
	}

	return nil
}

func parseCertificateFromBytes(cert []byte) (*x509.Certificate, error) {
	pemBlock, _ := pem.Decode(cert)
	if pemBlock == nil {
		return nil, errors.New("no PEM data found in certificate")
	}

	if pemBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("expected PEM block of type CERTIFICATE, but found %s", pemBlock.Type)
	}

	certificate, err := x509.ParseCertificate(pemBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate from ASN1 structure: %w", err)
	}

	return certificate, nil
}
