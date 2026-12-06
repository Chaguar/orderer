/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package config_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Chaguar/common/api/ordererpb"
	"github.com/Chaguar/common/tools/cryptogen"
	"github.com/Chaguar/orderer/common/tools/armageddon"
	"github.com/Chaguar/orderer/common/utils"
	"github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/config/generate"
	"github.com/Chaguar/orderer/testutil"
	"github.com/stretchr/testify/require"
)

func TestSharedConfigLoading(t *testing.T) {
	dir, err := os.MkdirTemp("", t.Name())
	require.NoError(t, err)
	defer os.RemoveAll(dir)

	// 1.
	networkConfig := testutil.GenerateNetworkConfig(t, "none", "none")
	_, err = armageddon.GenerateCryptoConfigWithProfile(&networkConfig, dir, true, cryptogen.ECDSA)
	require.NoError(t, err)

	// 2.
	networkLocalConfig, err := generate.CreateArmaLocalConfig(networkConfig, dir, dir, false)
	require.NoError(t, err)
	require.NotNil(t, networkLocalConfig)
	// check that all nodes know the same boostrap file
	bootstrapPath := networkLocalConfig.PartiesLocalConfig[0].AssemblerLocalConfig.GeneralConfig.Bootstrap.File
	for _, party := range networkLocalConfig.PartiesLocalConfig {
		require.Equal(t, bootstrapPath, party.RouterLocalConfig.GeneralConfig.Bootstrap.File)
		for _, batcher := range party.BatchersLocalConfig {
			require.Equal(t, bootstrapPath, batcher.GeneralConfig.Bootstrap.File)
		}
		require.Equal(t, bootstrapPath, party.ConsenterLocalConfig.GeneralConfig.Bootstrap.File)
		require.Equal(t, bootstrapPath, party.AssemblerLocalConfig.GeneralConfig.Bootstrap.File)
	}

	// 3.
	networkSharedConfig, err := generate.CreateArmaSharedConfig(networkConfig, networkLocalConfig, dir, dir)
	require.NoError(t, err)
	require.NotNil(t, networkSharedConfig)

	// 4.
	sharedConfig, _, err := config.LoadSharedConfig(filepath.Join(dir, "bootstrap", "shared_config.yaml"))
	require.NoError(t, err)
	require.NotNil(t, sharedConfig)
	require.NotNil(t, sharedConfig.BatchingConfig)
	require.NotNil(t, sharedConfig.ConsensusConfig)
	require.NotNil(t, sharedConfig.MaxPartyID)
	require.NotNil(t, sharedConfig.PartiesConfig)
	require.Equal(t, len(sharedConfig.PartiesConfig), len(networkConfig.Parties))

	// check that all certificates are valid x509 certificates
	for _, partyConfig := range sharedConfig.PartiesConfig {
		cert, err := utils.Parsex509Cert(partyConfig.RouterConfig.NodeConfig.ServerTlsCert)
		require.NotNil(t, cert)
		require.NoError(t, err)

		for _, batcher := range partyConfig.BatchersConfig {
			cert, err = utils.Parsex509Cert(batcher.NodeConfig.ServerTlsCert)
			require.NotNil(t, cert)
			require.NoError(t, err)
			cert, err = utils.Parsex509Cert(batcher.NodeConfig.SignCert)
			require.NotNil(t, cert)
			require.NoError(t, err)
		}

		cert, err = utils.Parsex509Cert(partyConfig.ConsenterConfig.NodeConfig.ServerTlsCert)
		require.NotNil(t, cert)
		require.NoError(t, err)
		cert, err = utils.Parsex509Cert(partyConfig.ConsenterConfig.NodeConfig.SignCert)
		require.NotNil(t, cert)
		require.NoError(t, err)

		cert, err = utils.Parsex509Cert(partyConfig.AssemblerConfig.NodeConfig.ServerTlsCert)
		require.NotNil(t, cert)
		require.NoError(t, err)
	}
}

// TestSharedConfigLoadingClientTLSCert checks that a node's client TLS certificate is read from its ClientTLSCert
// path and its server TLS certificate from its ServerTLSCert path.
func TestSharedConfigLoadingClientTLSCert(t *testing.T) {
	dir := t.TempDir()
	networkConfig := testutil.GenerateNetworkConfig(t, "none", "none")
	_, err := armageddon.GenerateCryptoConfigWithProfile(&networkConfig, dir, true, cryptogen.ECDSA)
	require.NoError(t, err)
	networkLocalConfig, err := generate.CreateArmaLocalConfig(networkConfig, dir, dir, false)
	require.NoError(t, err)
	sharedConfigYaml, err := generate.CreateArmaSharedConfig(networkConfig, networkLocalConfig, dir, dir)
	require.NoError(t, err)

	// Only the nodes of party 1 get a client certificate of their own, a different one per node.
	tlsCADir := filepath.Join(dir, "crypto", "ordererOrganizations", "org1", "tlsca")
	newClientCert := func(name string) string {
		certPath := filepath.Join(t.TempDir(), name+".crt")
		_, err := armageddon.CreateNewCertificateFromCA(
			filepath.Join(tlsCADir, "tlsorg1-CA-cert.pem"), filepath.Join(tlsCADir, "priv_sk"),
			"tls", name, certPath, filepath.Join(filepath.Dir(certPath), name+".key"), nil)
		require.NoError(t, err)
		return certPath
	}
	party1 := &sharedConfigYaml.PartiesConfig[0]
	party1.RouterConfig.ClientTLSCert = newClientCert("router")
	for i := range party1.BatchersConfig {
		party1.BatchersConfig[i].ClientTLSCert = newClientCert(fmt.Sprintf("batcher%d", i+1))
	}
	party1.ConsenterConfig.ClientTLSCert = newClientCert("consenter")
	party1.AssemblerConfig.ClientTLSCert = newClientCert("assembler")
	sharedConfigPath := filepath.Join(dir, "bootstrap", "shared_config.yaml")
	require.NoError(t, utils.WriteToYAML(sharedConfigYaml, sharedConfigPath))

	sharedConfig, _, err := config.LoadSharedConfig(sharedConfigPath)
	require.NoError(t, err)

	requireTLSCerts := func(t *testing.T, nodeConfig *ordererpb.NodeConfig, serverCertPath, clientCertPath string) {
		serverCert, err := utils.ReadPem(serverCertPath)
		require.NoError(t, err)
		require.Equal(t, serverCert, nodeConfig.GetServerTlsCert())
		clientCert, err := utils.ReadPem(clientCertPath)
		require.NoError(t, err)
		require.Equal(t, clientCert, nodeConfig.GetClientTlsCert())
	}
	for i, partyYaml := range sharedConfigYaml.PartiesConfig {
		party := sharedConfig.PartiesConfig[i]
		t.Run(fmt.Sprintf("party%d", partyYaml.PartyID), func(t *testing.T) {
			requireTLSCerts(t, party.GetRouterConfig().GetNodeConfig(),
				partyYaml.RouterConfig.ServerTLSCert, partyYaml.RouterConfig.ClientTLSCert)
			for j, batcher := range partyYaml.BatchersConfig {
				requireTLSCerts(t, party.GetBatchersConfig()[j].GetNodeConfig(), batcher.ServerTLSCert, batcher.ClientTLSCert)
			}
			requireTLSCerts(t, party.GetConsenterConfig().GetNodeConfig(),
				partyYaml.ConsenterConfig.ServerTLSCert, partyYaml.ConsenterConfig.ClientTLSCert)
			requireTLSCerts(t, party.GetAssemblerConfig().GetNodeConfig(),
				partyYaml.AssemblerConfig.ServerTLSCert, partyYaml.AssemblerConfig.ClientTLSCert)
		})
	}
}

// TestSharedConfigLoadingRequiresTLSCertPaths checks that a shared config with a node that has no server or no client
// TLS certificate path is not loaded, and that the error names the missing key.
func TestSharedConfigLoadingRequiresTLSCertPaths(t *testing.T) {
	writeSharedConfig := func(t *testing.T, edit func(*config.SharedConfigYaml)) string {
		dir := t.TempDir()
		networkConfig := testutil.GenerateNetworkConfig(t, "none", "none")
		_, err := armageddon.GenerateCryptoConfigWithProfile(&networkConfig, dir, true, cryptogen.ECDSA)
		require.NoError(t, err)
		networkLocalConfig, err := generate.CreateArmaLocalConfig(networkConfig, dir, dir, false)
		require.NoError(t, err)
		sharedConfigYaml, err := generate.CreateArmaSharedConfig(networkConfig, networkLocalConfig, dir, dir)
		require.NoError(t, err)
		edit(sharedConfigYaml)
		sharedConfigPath := filepath.Join(dir, "bootstrap", "shared_config.yaml")
		require.NoError(t, utils.WriteToYAML(sharedConfigYaml, sharedConfigPath))
		return sharedConfigPath
	}

	t.Run("no ServerTLSCert", func(t *testing.T) {
		sharedConfigPath := writeSharedConfig(t, func(sharedConfigYaml *config.SharedConfigYaml) {
			sharedConfigYaml.PartiesConfig[0].RouterConfig.ServerTLSCert = ""
		})

		_, _, err := config.LoadSharedConfig(sharedConfigPath)
		require.ErrorContains(t, err, "the router has no ServerTLSCert")
	})

	t.Run("no ClientTLSCert", func(t *testing.T) {
		sharedConfigPath := writeSharedConfig(t, func(sharedConfigYaml *config.SharedConfigYaml) {
			sharedConfigYaml.PartiesConfig[0].RouterConfig.ClientTLSCert = ""
		})

		_, _, err := config.LoadSharedConfig(sharedConfigPath)
		require.ErrorContains(t, err, "the router has no ClientTLSCert")
	})
}
