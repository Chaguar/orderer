/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package config

import (
	"fmt"

	"github.com/Chaguar/common/api/ordererpb"

	"github.com/Chaguar/orderer/common/types"
	"github.com/Chaguar/orderer/common/utils"
)

// SharedConfigYaml holds the initial configuration that will be used to bootstrap new nodes.
// This configuration is common to all Arma nodes.
type SharedConfigYaml struct {
	PartiesConfig   []PartyConfig   `yaml:"Parties,omitempty"`
	ConsensusConfig ConsensusConfig `yaml:"Consensus,omitempty"`
	BatchingConfig  BatchingConfig  `yaml:"Batching,omitempty"`
	MaxPartyID      types.PartyID   `yaml:"MaxPartyID,omitempty"`
}

// LoadSharedConfig reads the shared config yaml and translate it to the proto shared config.
func LoadSharedConfig(filePath string) (*ordererpb.SharedConfig, *SharedConfigYaml, error) {
	sharedConfigYaml, err := loadSharedConfigYAML(filePath)
	if err != nil {
		return nil, nil, err
	}
	sharedConfig, err := parseSharedConfigYaml(sharedConfigYaml)
	if err != nil {
		return nil, nil, err
	}
	return sharedConfig, sharedConfigYaml, nil
}

// loadSharedConfigYAML reads the boostrap/shared_config.yaml file.
func loadSharedConfigYAML(filePath string) (*SharedConfigYaml, error) {
	if filePath == "" {
		return nil, fmt.Errorf("cannot load shared configuration, path: %s is empty", filePath)
	}

	sharedConfigYaml := SharedConfigYaml{}
	err := utils.ReadFromYAML(&sharedConfigYaml, filePath)
	if err != nil {
		return nil, fmt.Errorf("cannot load shared configuration, failed reading config yaml, err: %w", err)
	}

	return &sharedConfigYaml, nil
}

// parseSharedConfigYaml converts the shared config yaml representation to the config.SharedConfig representation, in which the paths are replaced by certificates.
func parseSharedConfigYaml(sharedConfigYaml *SharedConfigYaml) (*ordererpb.SharedConfig, error) {
	var partiesConfig []*ordererpb.PartyConfig

	for _, partyConfig := range sharedConfigYaml.PartiesConfig {
		caCerts, tlsCACerts, err := loadCACerts(partyConfig.CACerts, partyConfig.TLSCACerts)
		if err != nil {
			return nil, err
		}

		routerConfig, err := loadRouterConfig(partyConfig.RouterConfig)
		if err != nil {
			return nil, err
		}

		batchersConfig, err := loadBatchersConfig(partyConfig.BatchersConfig)
		if err != nil {
			return nil, err
		}

		consenterConfig, err := loadConsenterConfig(partyConfig.ConsenterConfig)
		if err != nil {
			return nil, err
		}

		assemblerConfig, err := loadAssemblerConfig(partyConfig.AssemblerConfig)
		if err != nil {
			return nil, err
		}

		pc := &ordererpb.PartyConfig{
			PartyID:         uint32(partyConfig.PartyID),
			CACerts:         caCerts,
			TLSCACerts:      tlsCACerts,
			RouterConfig:    routerConfig,
			BatchersConfig:  batchersConfig,
			ConsenterConfig: consenterConfig,
			AssemblerConfig: assemblerConfig,
		}
		partiesConfig = append(partiesConfig, pc)
	}

	sharedConfig := ordererpb.SharedConfig{
		PartiesConfig: partiesConfig,
		ConsensusConfig: &ordererpb.ConsensusConfig{
			SmartBFTConfig: &ordererpb.SmartBFTConfig{
				RequestBatchMaxCount:          sharedConfigYaml.ConsensusConfig.BFTConfig.RequestBatchMaxCount,
				RequestBatchMaxBytes:          sharedConfigYaml.ConsensusConfig.BFTConfig.RequestBatchMaxBytes,
				RequestBatchMaxInterval:       sharedConfigYaml.ConsensusConfig.BFTConfig.RequestBatchMaxInterval.String(),
				IncomingMessageBufferSize:     sharedConfigYaml.ConsensusConfig.BFTConfig.IncomingMessageBufferSize,
				RequestPoolSize:               sharedConfigYaml.ConsensusConfig.BFTConfig.RequestPoolSize,
				RequestForwardTimeout:         sharedConfigYaml.ConsensusConfig.BFTConfig.RequestForwardTimeout.String(),
				RequestComplainTimeout:        sharedConfigYaml.ConsensusConfig.BFTConfig.RequestComplainTimeout.String(),
				RequestAutoRemoveTimeout:      sharedConfigYaml.ConsensusConfig.BFTConfig.RequestAutoRemoveTimeout.String(),
				ViewChangeResendInterval:      sharedConfigYaml.ConsensusConfig.BFTConfig.ViewChangeResendInterval.String(),
				ViewChangeTimeout:             sharedConfigYaml.ConsensusConfig.BFTConfig.ViewChangeTimeout.String(),
				LeaderHeartbeatTimeout:        sharedConfigYaml.ConsensusConfig.BFTConfig.LeaderHeartbeatTimeout.String(),
				LeaderHeartbeatCount:          sharedConfigYaml.ConsensusConfig.BFTConfig.LeaderHeartbeatCount,
				NumOfTicksBehindBeforeSyncing: sharedConfigYaml.ConsensusConfig.BFTConfig.NumOfTicksBehindBeforeSyncing,
				CollectTimeout:                sharedConfigYaml.ConsensusConfig.BFTConfig.CollectTimeout.String(),
				SyncOnStart:                   sharedConfigYaml.ConsensusConfig.BFTConfig.SyncOnStart,
				SpeedUpViewChange:             sharedConfigYaml.ConsensusConfig.BFTConfig.SpeedUpViewChange,
				LeaderRotation:                sharedConfigYaml.ConsensusConfig.BFTConfig.LeaderRotation,
				DecisionsPerLeader:            sharedConfigYaml.ConsensusConfig.BFTConfig.DecisionsPerLeader,
				RequestMaxBytes:               sharedConfigYaml.ConsensusConfig.BFTConfig.RequestMaxBytes,
				RequestPoolSubmitTimeout:      sharedConfigYaml.ConsensusConfig.BFTConfig.RequestPoolSubmitTimeout.String(),
			},
		},
		BatchingConfig: &ordererpb.BatchingConfig{
			BatchTimeouts: &ordererpb.BatchTimeouts{
				BatchCreationTimeout:  sharedConfigYaml.BatchingConfig.BatchTimeouts.BatchCreationTimeout.String(),
				FirstStrikeThreshold:  sharedConfigYaml.BatchingConfig.BatchTimeouts.FirstStrikeThreshold.String(),
				SecondStrikeThreshold: sharedConfigYaml.BatchingConfig.BatchTimeouts.SecondStrikeThreshold.String(),
				AutoRemoveTimeout:     sharedConfigYaml.BatchingConfig.BatchTimeouts.AutoRemoveTimeout.String(),
			},
			BatchSize: &ordererpb.BatchSize{
				MaxMessageCount:   sharedConfigYaml.BatchingConfig.BatchSize.MaxMessageCount,
				AbsoluteMaxBytes:  sharedConfigYaml.BatchingConfig.BatchSize.AbsoluteMaxBytes,
				PreferredMaxBytes: sharedConfigYaml.BatchingConfig.BatchSize.PreferredMaxBytes,
			},
			RequestMaxBytes: sharedConfigYaml.BatchingConfig.RequestMaxBytes,
		},
		MaxPartyID: uint32(sharedConfigYaml.MaxPartyID),
	}
	return &sharedConfig, nil
}

func loadCACerts(caCertsPaths []string, tlsCACertsPaths []string) ([][]byte, [][]byte, error) {
	var caCerts [][]byte
	for _, caCertPath := range caCertsPaths {
		caCert, err := utils.ReadPem(caCertPath)
		if err != nil {
			return nil, nil, fmt.Errorf("load shared config failed, read ca cert failed, err: %w", err)
		}
		caCerts = append(caCerts, caCert)
	}

	var TLSCACerts [][]byte
	for _, TLSCACertPath := range tlsCACertsPaths {
		TLSCACert, err := utils.ReadPem(TLSCACertPath)
		if err != nil {
			return nil, nil, fmt.Errorf("load shared config failed, read tls ca cert failed, err: %w", err)
		}
		TLSCACerts = append(TLSCACerts, TLSCACert)
	}

	return caCerts, TLSCACerts, nil
}

func loadRouterConfig(routerConfig RouterNodeConfig) (*ordererpb.RouterNodeConfig, error) {
	nodeConfig, err := loadNodeConfig("router", routerConfig.Host, routerConfig.Port,
		routerConfig.ServerTLSCert, routerConfig.ClientTLSCert, routerConfig.SignCert)
	if err != nil {
		return nil, err
	}
	return &ordererpb.RouterNodeConfig{NodeConfig: nodeConfig}, nil
}

func loadBatchersConfig(batchersConfigYaml []BatcherNodeConfig) ([]*ordererpb.BatcherNodeConfig, error) {
	var batchersConfig []*ordererpb.BatcherNodeConfig

	for _, batcher := range batchersConfigYaml {
		nodeConfig, err := loadNodeConfig("batcher", batcher.Host, batcher.Port,
			batcher.ServerTLSCert, batcher.ClientTLSCert, batcher.SignCert)
		if err != nil {
			return nil, err
		}
		batcherConfig := &ordererpb.BatcherNodeConfig{
			NodeConfig: nodeConfig,
			ShardId:    uint32(batcher.ShardID),
		}
		batchersConfig = append(batchersConfig, batcherConfig)
	}
	return batchersConfig, nil
}

func loadConsenterConfig(consenterConfig ConsenterNodeConfig) (*ordererpb.ConsenterNodeConfig, error) {
	nodeConfig, err := loadNodeConfig("consenter", consenterConfig.Host, consenterConfig.Port,
		consenterConfig.ServerTLSCert, consenterConfig.ClientTLSCert, consenterConfig.SignCert)
	if err != nil {
		return nil, err
	}
	return &ordererpb.ConsenterNodeConfig{NodeConfig: nodeConfig}, nil
}

func loadAssemblerConfig(assemblerConfig AssemblerNodeConfig) (*ordererpb.AssemblerNodeConfig, error) {
	nodeConfig, err := loadNodeConfig("assembler", assemblerConfig.Host, assemblerConfig.Port,
		assemblerConfig.ServerTLSCert, assemblerConfig.ClientTLSCert, assemblerConfig.SignCert)
	if err != nil {
		return nil, err
	}
	return &ordererpb.AssemblerNodeConfig{NodeConfig: nodeConfig}, nil
}

// loadNodeConfig loads the shared config of a node of the given role, reading its certificates from their paths.
func loadNodeConfig(role string, host string, port uint32, serverTLSCertPath, clientTLSCertPath, signCertPath string,
) (*ordererpb.NodeConfig, error) {
	if serverTLSCertPath == "" {
		return nil, fmt.Errorf("load shared config failed, the %s has no ServerTLSCert", role)
	}
	if clientTLSCertPath == "" {
		return nil, fmt.Errorf("load shared config failed, the %s has no ClientTLSCert", role)
	}

	serverTLSCert, err := utils.ReadPem(serverTLSCertPath)
	if err != nil {
		return nil, fmt.Errorf("load shared config failed, read %s server tls cert failed, err: %w", role, err)
	}

	clientTLSCert, err := utils.ReadPem(clientTLSCertPath)
	if err != nil {
		return nil, fmt.Errorf("load shared config failed, read %s client tls cert failed, err: %w", role, err)
	}

	signCert, err := utils.ReadPem(signCertPath)
	if err != nil {
		return nil, fmt.Errorf("load shared config failed, read %s sign cert failed, err: %w", role, err)
	}
	return &ordererpb.NodeConfig{
		Host:          host,
		Port:          port,
		ClientTlsCert: clientTLSCert,
		ServerTlsCert: serverTLSCert,
		SignCert:      signCert,
	}, nil
}
