/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package armageddon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Chaguar/common/tools/configtxgen"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config"
)

// generateSeparateClientTLSCerts gives every orderer node generated in outputDir a client TLS certificate of its own.
// Without it, a node has one TLS certificate, which serves both as its server and as its client certificate. It runs
// after the local and shared configs are generated, and before the bootstrap block is created from profile.
//
// For every node, generateSeparateClientTLSCerts issues a client certificate (tls/client.crt and tls/client.key) that
// serves only as a client certificate, and re-issues the server certificate (tls/server.crt and tls/server.key) so that
// it serves only as a server certificate. Both are issued by the TLS CA of the node's party and keep the subject common
// name of the generated server certificate, and the server certificate keeps its hosts. It then points the node's local
// config (General.Cluster.ClientCertificate and ClientPrivateKey), the shared config (ClientTLSCert) and the consenter
// mapping of profile at the client certificate.
func generateSeparateClientTLSCerts(outputDir string, profile *configtxgen.Profile) error {
	if profile.Orderer == nil {
		return errors.New("the profile has no orderer section")
	}

	localConfigPaths, err := localConfigFiles(filepath.Join(outputDir, "config"))
	if err != nil {
		return fmt.Errorf("failed listing the local config files: %w", err)
	}
	if len(localConfigPaths) == 0 {
		return fmt.Errorf("no local config files in %s", filepath.Join(outputDir, "config"))
	}
	for _, localConfigPath := range localConfigPaths {
		if err := separateNodeClientTLSCert(outputDir, localConfigPath); err != nil {
			return fmt.Errorf("failed separating the client TLS certificate of the node of %s: %w", localConfigPath, err)
		}
	}

	if err := setClientTLSCertsInSharedConfig(filepath.Join(outputDir, "bootstrap", "shared_config.yaml")); err != nil {
		return err
	}

	// The consenter mapping holds the paths of the consenters' TLS certificates, which are read when the block is
	// created.
	for _, consenter := range profile.Orderer.ConsenterMapping {
		consenter.ClientTLSCert, _ = clientTLSCertPaths(consenter.ServerTLSCert)
	}
	return nil
}

// localConfigFiles returns the paths of the local config files in configDir, configDir/party*/local_config_*.yaml.
// It matches the patterns against the names in configDir only, so configDir may hold characters of a pattern.
func localConfigFiles(configDir string) ([]string, error) {
	partyDirs, err := os.ReadDir(configDir)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, partyDir := range partyDirs {
		if !partyDir.IsDir() || !strings.HasPrefix(partyDir.Name(), "party") {
			continue
		}
		files, err := os.ReadDir(filepath.Join(configDir, partyDir.Name()))
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			matched, err := filepath.Match("local_config_*.yaml", file.Name())
			if err != nil {
				return nil, err
			}
			if matched && !file.IsDir() {
				paths = append(paths, filepath.Join(configDir, partyDir.Name(), file.Name()))
			}
		}
	}
	return paths, nil
}

// separateNodeClientTLSCert re-issues the server certificate of the node whose local config is in localConfigPath,
// issues its client certificate, and sets the client certificate in its local config.
func separateNodeClientTLSCert(outputDir string, localConfigPath string) error {
	localConfig := &config.NodeLocalConfig{}
	if err := utils.ReadFromYAML(localConfig, localConfigPath); err != nil {
		return fmt.Errorf("failed reading the local config: %w", err)
	}
	if localConfig.GeneralConfig == nil {
		return errors.New("the local config has no General section")
	}
	general := localConfig.GeneralConfig

	org := fmt.Sprintf("org%d", localConfig.PartyID)
	tlsCADir := filepath.Join(outputDir, "crypto", "ordererOrganizations", org, "tlsca")
	tlsCACertPath := filepath.Join(tlsCADir, fmt.Sprintf("tls%s-CA-cert.pem", org))
	tlsCAKeyPath := filepath.Join(tlsCADir, "priv_sk")

	// Both certificates name the node like the generated server certificate, e.g. "router" or "batcher1", and the
	// server certificate keeps its hosts.
	serverCertPEM, err := utils.ReadPem(general.TLSConfig.Certificate)
	if err != nil {
		return err
	}
	serverCert, err := utils.Parsex509Cert(serverCertPEM)
	if err != nil {
		return fmt.Errorf("failed parsing the server TLS certificate: %w", err)
	}
	commonName := serverCert.Subject.CommonName
	hosts := append([]string{}, serverCert.DNSNames...)
	for _, ip := range serverCert.IPAddresses {
		hosts = append(hosts, ip.String())
	}
	if _, err := CreateNewCertificateFromCA(tlsCACertPath, tlsCAKeyPath, "tls-server", commonName,
		general.TLSConfig.Certificate, general.TLSConfig.PrivateKey, hosts); err != nil {
		return fmt.Errorf("failed issuing the server TLS certificate: %w", err)
	}

	clientCertPath, clientKeyPath := clientTLSCertPaths(general.TLSConfig.Certificate)
	if _, err := CreateNewCertificateFromCA(tlsCACertPath, tlsCAKeyPath, "tls-client", commonName,
		clientCertPath, clientKeyPath, nil); err != nil {
		return fmt.Errorf("failed issuing the client TLS certificate: %w", err)
	}

	general.Cluster.ClientCertificate = clientCertPath
	general.Cluster.ClientPrivateKey = clientKeyPath
	if err := utils.WriteToYAML(localConfig, localConfigPath); err != nil {
		return fmt.Errorf("failed writing the local config: %w", err)
	}
	return nil
}

// setClientTLSCertsInSharedConfig sets the client TLS certificate of every node in the shared config yaml in
// sharedConfigYamlPath.
func setClientTLSCertsInSharedConfig(sharedConfigYamlPath string) error {
	sharedConfigYaml := &config.SharedConfigYaml{}
	if err := utils.ReadFromYAML(sharedConfigYaml, sharedConfigYamlPath); err != nil {
		return fmt.Errorf("failed reading the shared config: %w", err)
	}
	for i := range sharedConfigYaml.PartiesConfig {
		party := &sharedConfigYaml.PartiesConfig[i]
		party.RouterConfig.ClientTLSCert, _ = clientTLSCertPaths(party.RouterConfig.ServerTLSCert)
		for j := range party.BatchersConfig {
			party.BatchersConfig[j].ClientTLSCert, _ = clientTLSCertPaths(party.BatchersConfig[j].ServerTLSCert)
		}
		party.ConsenterConfig.ClientTLSCert, _ = clientTLSCertPaths(party.ConsenterConfig.ServerTLSCert)
		party.AssemblerConfig.ClientTLSCert, _ = clientTLSCertPaths(party.AssemblerConfig.ServerTLSCert)
	}
	if err := utils.WriteToYAML(sharedConfigYaml, sharedConfigYamlPath); err != nil {
		return fmt.Errorf("failed writing the shared config: %w", err)
	}
	return nil
}

// clientTLSCertPaths returns the paths of the client TLS certificate and private key of the node whose server TLS
// certificate is in serverCertPath: client.crt and client.key, next to the server certificate.
func clientTLSCertPaths(serverCertPath string) (certPath string, keyPath string) {
	tlsDir := filepath.Dir(serverCertPath)
	return filepath.Join(tlsDir, "client.crt"), filepath.Join(tlsDir, "client.key")
}
