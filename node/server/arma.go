/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package arma

import (
	"fmt"
	"os"
	"strings"

	"github.com/Chaguar/orderer/common/controlevent"
	msp "github.com/Chaguar/orderer/common/msputils"
	"github.com/Chaguar/orderer/common/policy"
	"github.com/Chaguar/orderer/config"
	"github.com/Chaguar/orderer/config/verify"
	"github.com/Chaguar/orderer/node/assembler"
	"github.com/Chaguar/orderer/node/batcher"
	"github.com/Chaguar/orderer/node/consensus"
	"github.com/Chaguar/orderer/node/router"
	"github.com/Chaguar/orderer/node/utils"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"go.uber.org/zap/zapcore"
	"google.golang.org/grpc/grpclog"
	"gopkg.in/alecthomas/kingpin.v2"
)

func init() {
	grpclog.SetLoggerV2(&silentLogger{})
}

var help = map[string]string{
	"router":    "run a router node",
	"assembler": "run an assembler node",
	"batcher":   "run a batcher node",
	"consensus": "run a consensus node",
}

var testLogger *flogging.FabricLogger

type CLI struct {
	app         *kingpin.Application
	dispatchers map[string]func(configFile *os.File)
	stop        chan struct{}
}

func (cli *CLI) Command(name, help string, onCmd func(configFile *os.File)) {
	cli.app.Command(name, help)
	cli.dispatchers[name] = onCmd
}

func (cli *CLI) configureNodesCommands() {
	for name, f := range map[string]func(configFile *os.File){
		"router":    launchRouter(cli.stop),
		"assembler": launchAssembler(cli.stop),
		"batcher":   launchBatcher(cli.stop),
		"consensus": launchConsensus(cli.stop),
	} {
		cli.Command(name, help[name], f)
	}
}

func launchAssembler(stop chan struct{}) func(configFile *os.File) {
	return func(configFile *os.File) {
		configuration, lastConfigBlock, err := config.ReadConfig(configFile.Name(), flogging.MustGetLogger("ReadConfigAssembler"))
		if err != nil {
			panic(fmt.Sprintf("error launching assembler, err: %s", err))
		}

		if err := activateLogSpec(configuration.LocalConfig.NodeLocalConfig.GeneralConfig.LogSpec); err != nil {
			panic(fmt.Sprintf("error launching assembler, err: %s", err))
		}

		conf := configuration.ExtractAssemblerConfig(lastConfigBlock)

		localmsp := msp.BuildLocalMSP(configuration.LocalConfig.NodeLocalConfig.GeneralConfig.LocalMSPDir, configuration.LocalConfig.NodeLocalConfig.GeneralConfig.LocalMSPID, configuration.LocalConfig.NodeLocalConfig.GeneralConfig.BCCSP)
		signer, err := localmsp.GetDefaultSigningIdentity()
		if err != nil {
			panic(fmt.Sprintf("Failed to get local MSP identity: %s", err))
		}

		localSignCert, err := signer.GetCertificatePEM()
		if err != nil {
			panic(fmt.Sprintf("Failed to get sign certificate from signing identity: %s", err))
		}

		if err := configuration.CheckIfAssemblerNodeExistsInSharedConfig(localSignCert); err != nil {
			panic(err)
		}

		var assemblerLogger *flogging.FabricLogger
		if testLogger != nil {
			assemblerLogger = testLogger
		} else {
			assemblerLogger = flogging.MustGetLogger(fmt.Sprintf("Assembler%d", conf.PartyId))
		}

		assembler := assembler.NewAssembler(conf, configuration, lastConfigBlock, stop, assemblerLogger, signer)
		assembler.StartAssemblerService()

		utils.StopSignalListen(assembler, assemblerLogger, assembler.Address())

		assemblerLogger.Infof("Assembler listening on %s", assembler.Address())
	}
}

func launchConsensus(stop chan struct{}) func(configFile *os.File) {
	return func(configFile *os.File) {
		config, lastConfigBlock, err := config.ReadConfig(configFile.Name(), flogging.MustGetLogger("ReadConfigConsensus"))
		if err != nil {
			panic(fmt.Sprintf("error launching consensus, err: %s", err))
		}

		if err := activateLogSpecQuietingMSPIdentity(config.LocalConfig.NodeLocalConfig.GeneralConfig.LogSpec); err != nil {
			panic(fmt.Sprintf("error launching consensus, err: %s", err))
		}

		nodeConfig := config.ExtractConsenterConfig(lastConfigBlock)

		localmsp := msp.BuildLocalMSP(config.LocalConfig.NodeLocalConfig.GeneralConfig.LocalMSPDir, config.LocalConfig.NodeLocalConfig.GeneralConfig.LocalMSPID, config.LocalConfig.NodeLocalConfig.GeneralConfig.BCCSP)
		signer, err := localmsp.GetDefaultSigningIdentity()
		if err != nil {
			panic(fmt.Sprintf("Failed to get local MSP identity: %s", err))
		}

		localSignCert, err := signer.GetCertificatePEM()
		if err != nil {
			panic(fmt.Sprintf("Failed to get sign certificate from signing identity: %s", err))
		}

		if err := config.CheckIfConsenterNodeExistsInSharedConfig(localSignCert); err != nil {
			panic(err)
		}

		var consenterLogger *flogging.FabricLogger
		if testLogger != nil {
			consenterLogger = testLogger
		} else {
			consenterLogger = flogging.MustGetLogger(fmt.Sprintf("Consensus%d", nodeConfig.PartyId))
		}

		consensus := consensus.CreateConsensus(nodeConfig, config, lastConfigBlock, consenterLogger, stop, signer, &policy.DefaultConfigUpdateProposer{})
		consensus.StartConsensusService()
		consensus.Start()

		utils.StopSignalListen(consensus, consenterLogger, consensus.Address())

		consenterLogger.Infof("Consensus listening on %s", consensus.Address())
	}
}

func launchBatcher(stop chan struct{}) func(configFile *os.File) {
	return func(configFile *os.File) {
		config, lastConfigBlock, err := config.ReadConfig(configFile.Name(), flogging.MustGetLogger("ReadConfigBatcher"))
		if err != nil {
			panic(fmt.Sprintf("error launching batcher, err: %s", err))
		}

		if err := activateLogSpecQuietingMSPIdentity(config.LocalConfig.NodeLocalConfig.GeneralConfig.LogSpec); err != nil {
			panic(fmt.Sprintf("error launching batcher, err: %s", err))
		}

		nodeConfig := config.ExtractBatcherConfig(lastConfigBlock)

		localmsp := msp.BuildLocalMSP(config.LocalConfig.NodeLocalConfig.GeneralConfig.LocalMSPDir, config.LocalConfig.NodeLocalConfig.GeneralConfig.LocalMSPID, config.LocalConfig.NodeLocalConfig.GeneralConfig.BCCSP)
		signer, err := localmsp.GetDefaultSigningIdentity()
		if err != nil {
			panic(fmt.Sprintf("Failed to get local MSP identity: %s", err))
		}

		localSignCert, err := signer.GetCertificatePEM()
		if err != nil {
			panic(fmt.Sprintf("Failed to get sign certificate from signing identity: %s", err))
		}

		if err := config.CheckIfBatcherNodeExistsInSharedConfig(localSignCert); err != nil {
			panic(err)
		}

		var batcherLogger *flogging.FabricLogger
		if testLogger != nil {
			batcherLogger = testLogger
		} else {
			batcherLogger = flogging.MustGetLogger(fmt.Sprintf("Batcher%dShard%d", nodeConfig.PartyId, nodeConfig.ShardId))
		}

		batcher := batcher.CreateBatcher(nodeConfig, config, batcherLogger, stop, &batcher.ConsensusDecisionReplicatorFactory{}, &controlevent.SenderFactory{}, signer)
		batcher.StartBatcherService()
		batcher.Run()

		utils.StopSignalListen(batcher, batcherLogger, batcher.Address())

		batcherLogger.Infof("Batcher listening on %s", batcher.Address())
	}
}

func launchRouter(stop chan struct{}) func(configFile *os.File) {
	return func(configFile *os.File) {
		conf, lastConfigBlock, err := config.ReadConfig(configFile.Name(), flogging.MustGetLogger("ReadConfigRouter"))
		if err != nil {
			panic(fmt.Sprintf("error launching router, err: %s", err))
		}

		if err := activateLogSpec(conf.LocalConfig.NodeLocalConfig.GeneralConfig.LogSpec); err != nil {
			panic(fmt.Sprintf("error launching router, err: %s", err))
		}

		routerConf := conf.ExtractRouterConfig(lastConfigBlock)

		localmsp := msp.BuildLocalMSP(conf.LocalConfig.NodeLocalConfig.GeneralConfig.LocalMSPDir, conf.LocalConfig.NodeLocalConfig.GeneralConfig.LocalMSPID, conf.LocalConfig.NodeLocalConfig.GeneralConfig.BCCSP)
		signer, err := localmsp.GetDefaultSigningIdentity()
		if err != nil {
			panic(fmt.Sprintf("Failed to get local MSP identity: %s", err))
		}

		localSignCert, err := signer.GetCertificatePEM()
		if err != nil {
			panic(fmt.Sprintf("Failed to get sign certificate from signing identity: %s", err))
		}

		if err := conf.CheckIfRouterNodeExistsInSharedConfig(localSignCert); err != nil {
			panic(err)
		}

		var routerLogger *flogging.FabricLogger
		if testLogger != nil {
			routerLogger = testLogger
		} else {
			routerLogger = flogging.MustGetLogger(fmt.Sprintf("Router%d", routerConf.PartyID))
		}
		r := router.NewRouter(routerConf, conf, routerLogger, signer, stop, &policy.DefaultConfigUpdateProposer{}, &verify.DefaultOrdererRules{})
		r.StartRouterService()

		utils.StopSignalListen(r, routerLogger, r.Address())

		routerLogger.Infof("Router listening on %s", r.Address())
	}
}

func activateLogSpec(logSpec string) error {
	if err := flogging.Global.ActivateSpec(logSpec); err != nil {
		return fmt.Errorf("failed to activate General.LogSpec: %w", err)
	}
	return nil
}

// quietMSPIdentityLogSpec turns the MSP identity logger down to errors. The consenter and the batcher verify the
// signatures of other nodes through the MSP, which logs a warning with the signer's certificate for every invalid
// signature. When the signature is checked against a node's identity (BAFs, complaints, assembler reports,
// consensus messages, the cluster auth handshake), the caller also logs the failure and names the node, so a faulty
// node would otherwise get each failure logged twice. When it is checked through a policy (block signatures during
// sync, the request signature filter, Deliver access control), the policy logs only the signature's index in its set,
// so with this term the certificate of a bad signer is no longer logged there.
const quietMSPIdentityLogSpec = "msp.identity=error"

// activateLogSpecQuietingMSPIdentity activates logSpec, with quietMSPIdentityLogSpec in front of it when
// withQuietMSPIdentity adds it.
func activateLogSpecQuietingMSPIdentity(logSpec string) error {
	spec, err := withQuietMSPIdentity(logSpec)
	if err != nil {
		return fmt.Errorf("failed to activate General.LogSpec: %w", err)
	}
	return activateLogSpec(spec)
}

// withQuietMSPIdentity returns logSpec with quietMSPIdentityLogSpec in front of it when logSpec leaves msp.identity
// at a default level of info or warn. It returns logSpec unchanged when logSpec sets the level of msp.identity
// itself, when its default is debug, which must reach msp.identity too, or when its default is error or above,
// which is already as quiet. It validates logSpec before adding anything, so an error quotes only logSpec.
func withQuietMSPIdentity(logSpec string) (string, error) {
	levels := &flogging.LoggerLevels{}
	if err := levels.ActivateSpec(logSpec); err != nil {
		return "", err
	}
	defaultLevel := levels.DefaultLevel()
	if (defaultLevel != zapcore.InfoLevel && defaultLevel != zapcore.WarnLevel) || setsMSPIdentityLevel(logSpec) {
		return logSpec, nil
	}
	if logSpec == "" {
		return quietMSPIdentityLogSpec, nil
	}
	return quietMSPIdentityLogSpec + ":" + logSpec, nil
}

// setsMSPIdentityLevel reports whether the valid spec logSpec has a term for a name that flogging looks the level of
// msp.identity up by: "msp.identity." (the exact name), "msp.identity", or its parent "msp".
func setsMSPIdentityLevel(logSpec string) bool {
	for field := range strings.SplitSeq(logSpec, ":") {
		loggers, _, isLoggerTerm := strings.Cut(field, "=")
		if !isLoggerTerm {
			continue
		}
		for name := range strings.SplitSeq(loggers, ",") {
			switch name {
			case "msp", "msp.identity", "msp.identity.":
				return true
			}
		}
	}
	return false
}

func (cli *CLI) Run(args []string) <-chan struct{} {
	configFile := cli.app.Flag("config", "Specifies the config file to load the configuration from").File()
	command := kingpin.MustParse(cli.app.Parse(args))
	f, exists := cli.dispatchers[command]
	if !exists {
		fmt.Fprintf(os.Stderr, "command %s doesn't exist \n", command)
		os.Exit(2)
	}
	if *configFile == nil {
		fmt.Fprintf(os.Stderr, "config parameter missing \n")
		os.Exit(2)
	}
	f(*configFile)

	return cli.stop
}

func NewCLI() *CLI {
	app := kingpin.New("Arma", "Launches an Arma node (Router | Assembler | Batcher | Consensus)")
	cli := &CLI{
		app:         app,
		dispatchers: make(map[string]func(configFile *os.File)),
		stop:        make(chan struct{}),
	}
	cli.configureNodesCommands()
	return cli
}

type silentLogger struct{}

func (s *silentLogger) Info(args ...any) {
	// TODO implement me
}

func (s *silentLogger) Infoln(args ...any) {
	// TODO implement me
}

func (s *silentLogger) Infof(format string, args ...any) {
	// TODO implement me
}

func (s *silentLogger) Warning(args ...any) {
	// TODO implement me
}

func (s *silentLogger) Warningln(args ...any) {
	// TODO implement me
}

func (s *silentLogger) Warningf(format string, args ...any) {
	// TODO implement me
}

func (s *silentLogger) Error(args ...any) {
	// TODO implement me
}

func (s *silentLogger) Errorln(args ...any) {
	// TODO implement me
}

func (s *silentLogger) Errorf(format string, args ...any) {
	// TODO implement me
}

func (s *silentLogger) Fatal(args ...any) {
	// TODO implement me
}

func (s *silentLogger) Fatalln(args ...any) {
	// TODO implement me
}

func (s *silentLogger) Fatalf(format string, args ...any) {
	// TODO implement me
}

func (s *silentLogger) V(l int) bool {
	return false
}
