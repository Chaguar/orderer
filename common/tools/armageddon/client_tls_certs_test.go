/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package armageddon_test

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/common/channelconfig"
	"github.com/Chaguar/common/protoutil"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/config/verify"
	"github.com/Chaguar/orderer/testutil"
	"github.com/Chaguar/orderer/testutil/fabric"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// TestGenerateSeparateClientTLSCerts checks that with --separateClientTLSCerts every node gets a client TLS certificate
// that serves only as a client certificate and a server TLS certificate that serves only as a server certificate,
// both issued by the TLS CA of its party and naming the node like the generated server certificate, and that its
// local config, the shared config and the consenter mapping of the bootstrap block hold them.
func TestGenerateSeparateClientTLSCerts(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	netInfo := testutil.CreateNetwork(t, configPath, 4, 2, "TLS", "TLS")
	defer netInfo.CleanUp()
	// In a default generation a node has one TLS certificate. Its subject and hosts are the ones the new certificates
	// must keep.
	defaultDir := generateConfig(t, configPath)
	dir := generateConfig(t, configPath, "--separateClientTLSCerts")

	block, sharedConfig := readBootstrapBlock(t, dir)
	env, err := protoutil.ExtractEnvelope(block, 0)
	require.NoError(t, err)
	require.NoError(t, (&verify.DefaultOrdererRules{}).ValidateNewConfig(env, factory.GetDefault(), 1),
		"a node validates the bootstrap block at startup")
	consenters := consenterMapping(t, block)

	for _, name := range localConfigNames(t, dir) {
		t.Run(name, func(t *testing.T) {
			localConfig := readLocalConfig(t, filepath.Join(dir, "config", name))
			general := localConfig.GeneralConfig
			party := partyConfig(t, sharedConfig, localConfig)
			tlsCAs := x509.NewCertPool()
			for _, tlsCACert := range party.GetTLSCACerts() {
				require.True(t, tlsCAs.AppendCertsFromPEM(tlsCACert))
			}

			defaultLocalConfig := readLocalConfig(t, filepath.Join(defaultDir, "config", name))
			defaultServerCert := readCertFile(t, defaultLocalConfig.GeneralConfig.TLSConfig.Certificate)
			require.NotEmpty(t, defaultServerCert.Subject.CommonName)

			serverCertPEM := requireKeyPair(t, general.TLSConfig.Certificate, general.TLSConfig.PrivateKey)
			serverCert := parseCert(t, serverCertPEM)
			require.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, serverCert.ExtKeyUsage)
			require.Equal(t, defaultServerCert.Subject.CommonName, serverCert.Subject.CommonName,
				"the server certificate names the node like the generated one")
			require.Equal(t, subjectAltNames(defaultServerCert), subjectAltNames(serverCert))
			_, err := serverCert.Verify(x509.VerifyOptions{
				Roots: tlsCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			require.NoError(t, err)

			clientCertPEM := requireKeyPair(t, general.Cluster.ClientCertificate, general.Cluster.ClientPrivateKey)
			clientCert := parseCert(t, clientCertPEM)
			require.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, clientCert.ExtKeyUsage)
			require.Equal(t, defaultServerCert.Subject.CommonName, clientCert.Subject.CommonName,
				"the client certificate names the node like the generated server certificate")
			_, err = clientCert.Verify(x509.VerifyOptions{
				Roots: tlsCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			})
			require.NoError(t, err)

			nodeConfig := sharedNodeConfig(t, party, localConfig)
			require.Equal(t, serverCertPEM, nodeConfig.GetServerTlsCert())
			require.Equal(t, clientCertPEM, nodeConfig.GetClientTlsCert())

			if localConfig.ConsensusParams != nil {
				consenter := consenters[uint32(localConfig.PartyID)]
				require.NotNil(t, consenter)
				require.Equal(t, serverCertPEM, consenter.GetServerTlsCert())
				require.Equal(t, clientCertPEM, consenter.GetClientTlsCert())
			}
		})
	}
}

// TestGenerateSeparateClientTLSCertsWithPatternCharactersInOutputDir checks that --separateClientTLSCerts gives every
// node its client TLS certificate also when the name of the output directory holds characters of a file name pattern.
func TestGenerateSeparateClientTLSCertsWithPatternCharactersInOutputDir(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	netInfo := testutil.CreateNetwork(t, configPath, 4, 2, "TLS", "TLS")
	defer netInfo.CleanUp()
	dir := filepath.Join(t.TempDir(), "out[1]")
	armageddon.NewCLI().Run([]string{
		"generate", "--config", configPath, "--output", dir, "--sampleConfigPath", fabric.GetDevConfigDir(),
		"--separateClientTLSCerts",
	})

	for partyID := 1; partyID <= 4; partyID++ {
		for _, node := range []string{"router", "batcher1", "batcher2", "consenter", "assembler"} {
			localConfigPath := filepath.Join(dir, "config", fmt.Sprintf("party%d", partyID), "local_config_"+node+".yaml")
			general := readLocalConfig(t, localConfigPath).GeneralConfig
			require.Equal(t, filepath.Join(filepath.Dir(general.TLSConfig.Certificate), "client.crt"),
				general.Cluster.ClientCertificate, "party %d %s", partyID, node)
			requireKeyPair(t, general.Cluster.ClientCertificate, general.Cluster.ClientPrivateKey)
		}
	}
}

// TestGenerateWithoutSeparateClientTLSCerts checks that by default every node has one TLS certificate, which serves
// both as its server and as its client certificate.
func TestGenerateWithoutSeparateClientTLSCerts(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	netInfo := testutil.CreateNetwork(t, configPath, 4, 2, "TLS", "TLS")
	defer netInfo.CleanUp()
	dir := generateConfig(t, configPath)

	block, sharedConfig := readBootstrapBlock(t, dir)
	consenters := consenterMapping(t, block)

	for _, name := range localConfigNames(t, dir) {
		t.Run(name, func(t *testing.T) {
			localConfig := readLocalConfig(t, filepath.Join(dir, "config", name))
			general := localConfig.GeneralConfig

			serverCertPEM, err := utils.ReadPem(general.TLSConfig.Certificate)
			require.NoError(t, err)
			require.ElementsMatch(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
				parseCert(t, serverCertPEM).ExtKeyUsage)
			require.Equal(t, general.TLSConfig.Certificate, general.Cluster.ClientCertificate)
			require.Equal(t, general.TLSConfig.PrivateKey, general.Cluster.ClientPrivateKey)
			require.NoFileExists(t, filepath.Join(filepath.Dir(general.TLSConfig.Certificate), "client.crt"))

			nodeConfig := sharedNodeConfig(t, partyConfig(t, sharedConfig, localConfig), localConfig)
			require.Equal(t, serverCertPEM, nodeConfig.GetServerTlsCert())
			require.Equal(t, serverCertPEM, nodeConfig.GetClientTlsCert())

			if localConfig.ConsensusParams != nil {
				consenter := consenters[uint32(localConfig.PartyID)]
				require.NotNil(t, consenter)
				require.Equal(t, serverCertPEM, consenter.GetServerTlsCert())
				require.Equal(t, serverCertPEM, consenter.GetClientTlsCert())
			}
		})
	}
}

// generateConfig runs armageddon generate, with the given extra flags, on the network config in configPath, and
// returns the directory of the generated material.
func generateConfig(t *testing.T, configPath string, flags ...string) string {
	t.Helper()
	dir := t.TempDir()
	args := []string{"generate", "--config", configPath, "--output", dir, "--sampleConfigPath", fabric.GetDevConfigDir()}
	armageddon.NewCLI().Run(append(args, flags...))
	return dir
}

// localConfigNames returns the paths of the generated local config files, relative to dir/config.
func localConfigNames(t *testing.T, dir string) []string {
	t.Helper()
	configDir := filepath.Join(dir, "config")
	paths, err := filepath.Glob(filepath.Join(configDir, "party*", "local_config_*.yaml"))
	require.NoError(t, err)
	require.Len(t, paths, 4*5, "4 parties, each with a router, 2 batchers, a consenter and an assembler")
	names := make([]string, 0, len(paths))
	for _, path := range paths {
		name, err := filepath.Rel(configDir, path)
		require.NoError(t, err)
		names = append(names, name)
	}
	return names
}

// readBootstrapBlock returns the generated bootstrap block and its shared config.
func readBootstrapBlock(t *testing.T, dir string) (*cb.Block, *ordererpb.SharedConfig) {
	t.Helper()
	blockBytes, err := os.ReadFile(filepath.Join(dir, "bootstrap", "bootstrap.block"))
	require.NoError(t, err)
	block, err := protoutil.UnmarshalBlock(blockBytes)
	require.NoError(t, err)
	sharedConfigBytes, err := config.ReadSharedConfigFromBootstrapConfigBlock(block, factory.GetDefault())
	require.NoError(t, err)
	sharedConfig := &ordererpb.SharedConfig{}
	require.NoError(t, proto.Unmarshal(sharedConfigBytes, sharedConfig))
	return block, sharedConfig
}

func readLocalConfig(t *testing.T, path string) *config.NodeLocalConfig {
	t.Helper()
	localConfig := &config.NodeLocalConfig{}
	require.NoError(t, utils.ReadFromYAML(localConfig, path))
	return localConfig
}

func parseCert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	cert, err := utils.Parsex509Cert(certPEM)
	require.NoError(t, err)
	return cert
}

func readCertFile(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	certPEM, err := utils.ReadPem(path)
	require.NoError(t, err)
	return parseCert(t, certPEM)
}

func subjectAltNames(cert *x509.Certificate) []string {
	sans := append([]string{}, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	return sans
}

// requireKeyPair requires that the private key in keyPath matches the certificate in certPath, and returns the
// certificate.
func requireKeyPair(t *testing.T, certPath, keyPath string) []byte {
	t.Helper()
	certPEM, err := utils.ReadPem(certPath)
	require.NoError(t, err)
	keyPEM, err := utils.ReadPem(keyPath)
	require.NoError(t, err)
	_, err = tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return certPEM
}

// consenterMapping returns the consenter mapping of a config block by party ID.
func consenterMapping(t *testing.T, block *cb.Block) map[uint32]*cb.Consenter {
	t.Helper()
	env, err := protoutil.ExtractEnvelope(block, 0)
	require.NoError(t, err)
	bundle, err := channelconfig.NewBundleFromEnvelope(env, factory.GetDefault())
	require.NoError(t, err)
	ordererConfig, ok := bundle.OrdererConfig()
	require.True(t, ok)
	consenters := make(map[uint32]*cb.Consenter)
	for _, consenter := range ordererConfig.Consenters() {
		consenters[consenter.GetId()] = consenter
	}
	return consenters
}

func partyConfig(
	t *testing.T, sharedConfig *ordererpb.SharedConfig, localConfig *config.NodeLocalConfig,
) *ordererpb.PartyConfig {
	t.Helper()
	for _, party := range sharedConfig.GetPartiesConfig() {
		if party.GetPartyID() == uint32(localConfig.PartyID) {
			return party
		}
	}
	require.FailNow(t, "party is not in the shared config", "party %d", localConfig.PartyID)
	return nil
}

// sharedNodeConfig returns the shared config of the node whose local config is localConfig.
func sharedNodeConfig(
	t *testing.T, party *ordererpb.PartyConfig, localConfig *config.NodeLocalConfig,
) *ordererpb.NodeConfig {
	t.Helper()
	switch {
	case localConfig.RouterParams != nil:
		return party.GetRouterConfig().GetNodeConfig()
	case localConfig.BatcherParams != nil:
		for _, batcher := range party.GetBatchersConfig() {
			if batcher.GetShardId() == uint32(localConfig.BatcherParams.ShardID) {
				return batcher.GetNodeConfig()
			}
		}
		require.FailNow(t, "batcher is not in the shared config", "party %d, shard %d",
			localConfig.PartyID, localConfig.BatcherParams.ShardID)
	case localConfig.ConsensusParams != nil:
		return party.GetConsenterConfig().GetNodeConfig()
	case localConfig.AssemblerParams != nil:
		return party.GetAssemblerConfig().GetNodeConfig()
	}
	require.FailNow(t, "unknown node role", "party %d", localConfig.PartyID)
	return nil
}
