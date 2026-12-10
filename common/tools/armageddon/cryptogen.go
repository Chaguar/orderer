/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package armageddon

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Chaguar/common/tools/configtxgen"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config/generate"
	"github.com/cockroachdb/errors"
)

// GenerateCryptoConfigWithProfile provides all crypto material of Arma network, divided into parties and written to files in a folder structure.
// For each party for all nodes (i.e. Router, Batchers, Consenter and Assembler) it is required to provide TLS certificate and private key for secure communications between nodes using TLS.
// For all nodes it is also required to provide a signing certificate with a corresponding private key, used to sign BAFs by Batchers and blocks by Consenter, and pinned in the shared configuration for every node so that a mismatch between a node's local identity and the network's view of it is detected at startup.
//
// Folder structure:
//
// dir
// └── crypto
//
//			└── ordererOrganizations
//			        └── org{partyID}
//			            ├── ca   (sign ca cert + private key)
//			            ├── tlsca  (tls ca cert + private key)
//			            ├── msp
//			                  ├── cacerts
//			                  ├── tlscacerts
//	                          ├── knowncerts
//			                  ├── admincerts
//			            ├── orderers
//			            │    └── party{partyID}
//			            │          ├── router
//			            │          │   ├── tls
//			            │          │   └── msp
//			            │          │       ├── cacerts
//			            │          │       ├── admincerts  (ignored)
//			            │          │       ├── keystore
//			            │          │       ├── signcerts
//			            │          │       ├── tlscacerts
//			            │          ├── batcher1
//			            │          ├── batcher2
//			            │          ├── ...
//			            │          ├── batcher{shards}
//			            │          ├── consenter
//			            │          └── assembler
//			            └── users
//		                  └── user (admin, orderer loadgen)
//		                       ├── tls
//			                   └── msp
//			                        ├── cacerts
//			                        ├── admincerts  (ignored)
//			                        ├── keystore
//			                        ├── signcerts
//			                        ├── tlscacerts
//
// enableNodeOUs selects how the role of an identity is expressed: when true, every MSP gets a NodeOUs
// config.yaml and admin authority is conveyed by the admin OU; when false, it is conveyed by admincerts.
//
// keyAlgorithm is the algorithm of every generated key, CAs and TLS keys included: one of the cryptogen key
// algorithms (cryptogen.ECDSA, cryptogen.ED25519, cryptogen.MLDSA44, cryptogen.MLDSA65, cryptogen.MLDSA87). An empty
// keyAlgorithm means ECDSA.
func GenerateCryptoConfigWithProfile(
	networkConfig *generate.Network,
	outputDir string,
	enableNodeOUs bool,
	keyAlgorithm string,
) (*configtxgen.Profile, error) {
	orgs := make([]cryptogen.OrganizationParameters, 0, len(networkConfig.Parties)+len(networkConfig.Peers))

	for _, party := range networkConfig.Parties {
		partyName := fmt.Sprintf("party%d", party.ID)
		routerHost := utils.TrimPortFromEndpoint(party.RouterEndpoint)
		routerNodeSANS := []string{routerHost}
		routerTLSHostname := routerHost
		if party.RouterTLSHostname != "" {
			routerTLSHostname = party.RouterTLSHostname
			routerNodeSANS = append(routerNodeSANS, routerTLSHostname)
		}
		assemblerHost := utils.TrimPortFromEndpoint(party.AssemblerEndpoint)
		assemblerNodeSANS := []string{assemblerHost}
		assemblerTLSHostname := assemblerHost
		if party.AssemblerTLSHostname != "" {
			assemblerTLSHostname = party.AssemblerTLSHostname
			assemblerNodeSANS = append(assemblerNodeSANS, assemblerTLSHostname)
		}
		consenterHost := utils.TrimPortFromEndpoint(party.ConsenterEndpoint)
		routerPort := utils.GetPortFromEndpoint(party.RouterEndpoint)
		assemblerPort := utils.GetPortFromEndpoint(party.AssemblerEndpoint)

		ordererNodes := []cryptogen.Node{
			{
				CommonName: "router",
				PartyName:  partyName,
				Hostname:   routerHost,
				SANS:       routerNodeSANS,
			},
			{
				CommonName: "assembler",
				PartyName:  partyName,
				Hostname:   assemblerHost,
				SANS:       assemblerNodeSANS,
			},
		}
		for batcherID, ep := range party.BatchersEndpoints {
			batcherHost := utils.TrimPortFromEndpoint(ep)
			ordererNodes = append(ordererNodes, cryptogen.Node{
				CommonName: fmt.Sprintf("batcher%d", batcherID+1),
				PartyName:  partyName,
				Hostname:   batcherHost,
				SANS:       []string{batcherHost},
			})
		}

		orgName := fmt.Sprintf("org%d", party.ID)
		orgs = append(orgs, cryptogen.OrganizationParameters{
			Name:             orgName,
			Domain:           orgName,
			OrdererEndpoints: generate.BuildOrdererEndpoints(uint32(party.ID), routerTLSHostname, int(routerPort), assemblerTLSHostname, int(assemblerPort)),
			ConsenterNodes: []cryptogen.Node{{
				Hostname:   party.ConsenterEndpoint,
				CommonName: "consenter",
				PartyName:  partyName,
				SANS:       []string{consenterHost},
			}},
			OrdererNodes: ordererNodes,
		})
	}

	for _, peer := range networkConfig.Peers {
		orgs = append(orgs, cryptogen.OrganizationParameters{
			Name:   peer,
			Domain: peer,
			PeerNodes: []cryptogen.Node{
				newPeer(peer),
			},
		})
	}

	targetPath := filepath.Join(outputDir, "crypto")
	err := os.MkdirAll(targetPath, 0o750)
	if err != nil {
		return nil, errors.Wrap(err, "error creating crypto artifacts folder")
	}

	return cryptogen.CreateOrExtendProfileWithCrypto(&cryptogen.ConfigBlockParameters{
		TargetPath:         targetPath,
		BaseProfile:        configtxgen.SampleChaguar,
		ChannelID:          "arma",
		Organizations:      orgs,
		EnableNodeOUs:      enableNodeOUs,
		PublicKeyAlgorithm: keyAlgorithm,
	})
}

func newPeer(name string) cryptogen.Node {
	return cryptogen.Node{
		CommonName: name,
		Hostname:   name,
		SANS:       []string{"localhost", "127.0.0.1"},
	}
}

func CopyFile(src, dst string) error {
	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	dstFile, err := os.Create(dst)
	if err != nil {
		return err
	}

	_, copyErr := io.Copy(dstFile, srcFile)
	closeErr := dstFile.Close()
	if copyErr != nil {
		_ = os.Remove(dst) // best-effort cleanup of a partial file
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dst) // best-effort cleanup on close failure
	}
	return closeErr
}

// CreateNewCertificateFromCA issues a certificate of certType for commonName, with a new private key, signed by the CA
// whose certificate is at caCertPath and whose private key is at caPrivateKeyPath, and writes them to pathToNewCert
// and pathToNewPrivateKey. The new key has the algorithm of the CA's key, and its file is readable only by its owner.
// The certificate type sets what the certificate is for, and commonName, the subject common name, the node it belongs
// to, for example "router" or "batcher1". The certificate types are:
//   - "tls": a TLS certificate that serves both as a client and as a server certificate;
//   - "tls-server": a TLS certificate that serves only as a server certificate;
//   - "tls-client": a TLS certificate that serves only as a client certificate;
//   - "sign": a signing certificate of an orderer node.
//
// nodesIPs are the subject alternative names of the certificate.
func CreateNewCertificateFromCA(caCertPath string, caPrivateKeyPath string, certType string, commonName string,
	pathToNewCert string, pathToNewPrivateKey string, nodesIPs []string,
) ([]byte, error) {
	var ku x509.KeyUsage
	var orgUnits []string
	extKeyUsages := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	switch certType {
	case "tls":
		ku = x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
	case "tls-server":
		ku = x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
		extKeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case "tls-client":
		ku = x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
		extKeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case "sign":
		ku = x509.KeyUsageDigitalSignature
		// A signing certificate is an orderer node identity; with node OUs enabled the org MSP only
		// accepts it if it carries the orderer OU.
		orgUnits = []string{cryptogen.OrdererOU}
	default:
		return nil, fmt.Errorf("unsupported cert type: %s", certType)
	}

	caCertPEM, err := utils.ReadPem(caCertPath)
	if err != nil {
		return nil, err
	}
	caCert, err := utils.Parsex509Cert(caCertPEM)
	if err != nil {
		return nil, fmt.Errorf("failed parsing the CA certificate %s: %w", caCertPath, err)
	}
	caKeyPEM, err := utils.ReadPem(caPrivateKeyPath)
	if err != nil {
		return nil, err
	}
	caKeyBlock, _ := pem.Decode(caKeyPEM)
	if caKeyBlock == nil || caKeyBlock.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("no PEM private key in %s", caPrivateKeyPath)
	}
	caKey, err := x509.ParsePKCS8PrivateKey(caKeyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed parsing the CA private key %s: %w", caPrivateKeyPath, err)
	}
	var caSigner crypto.Signer
	switch k := caKey.(type) {
	case *ecdsa.PrivateKey:
		// cryptogen's signer issues the low-S ECDSA signatures that Fabric requires.
		caSigner = &cryptogen.ECDSASigner{PrivateKey: k}
	case ed25519.PrivateKey:
		caSigner = &cryptogen.ED25519Signer{PrivateKey: k}
	case *mldsa.PrivateKey:
		caSigner = k
	default:
		return nil, fmt.Errorf("unsupported CA private key type %T in %s", caKey, caPrivateKeyPath)
	}
	caPublicKey, ok := caCert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !caPublicKey.Equal(caSigner.Public()) {
		return nil, fmt.Errorf("the CA private key %s is not the key of the certificate %s",
			caPrivateKeyPath, caCertPath)
	}
	ca := &cryptogen.CAParams{SignCert: caCert, Signer: caSigner}

	privateKey, err := newPrivateKey(ca.SignCert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed creating a new private key: %w", err)
	}
	privateKeyBytes, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed marshaling private key: %w", err)
	}

	newCertDir := filepath.Dir(pathToNewCert)
	_, err = ca.SignCertificate(newCertDir, commonName, cryptogen.SignCertParams{
		OrgUnits:       orgUnits,
		AlternateNames: nodesIPs,
		KeyUsage:       ku,
		ExtKeyUsage:    extKeyUsages,
		PublicKey:      privateKey.Public(),
	})
	if err != nil {
		return nil, err
	}

	err = os.Rename(filepath.Join(newCertDir, fmt.Sprintf("%s-cert.pem", commonName)), pathToNewCert)
	if err != nil {
		return nil, err
	}

	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyBytes})
	err = os.WriteFile(pathToNewPrivateKey, privateKeyPEM, 0o600)
	if err != nil {
		return nil, err
	}

	newCertBytes, err := os.ReadFile(pathToNewCert)
	if err != nil {
		return nil, err
	}

	return newCertBytes, nil
}

// newPrivateKey generates a private key of the algorithm of the public key pub: ECDSA on the same curve, Ed25519,
// or ML-DSA with the same parameters.
func newPrivateKey(pub crypto.PublicKey) (crypto.Signer, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		priv, err := ecdsa.GenerateKey(k.Curve, rand.Reader)
		if err != nil {
			return nil, err
		}
		return priv, nil
	case ed25519.PublicKey:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return priv, nil
	case *mldsa.PublicKey:
		priv, err := mldsa.GenerateKey(k.Parameters())
		if err != nil {
			return nil, err
		}
		return priv, nil
	default:
		return nil, fmt.Errorf("unsupported CA public key type %T", pub)
	}
}
