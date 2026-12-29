/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package arma

import (
	"fmt"
	"os"
	"slices"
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
	"gopkg.in/alecthomas/kingpin.v2"
)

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

		if err := activateLogSpec(configuration.LocalConfig.NodeLocalConfig.GeneralConfig.LogSpec, quietGRPC); err != nil {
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

		if err := activateLogSpec(config.LocalConfig.NodeLocalConfig.GeneralConfig.LogSpec, quietGRPC, quietMSPIdentity); err != nil {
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

		if err := activateLogSpec(config.LocalConfig.NodeLocalConfig.GeneralConfig.LogSpec, quietGRPC, quietMSPIdentity); err != nil {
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

		if err := activateLogSpec(conf.LocalConfig.NodeLocalConfig.GeneralConfig.LogSpec, quietGRPC); err != nil {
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

// activateLogSpec activates logSpec, with the term of each of quiet in front of it when withQuietLoggers adds it.
func activateLogSpec(logSpec string, quiet ...quietLogger) error {
	spec, err := withQuietLoggers(logSpec, quiet...)
	if err != nil {
		return fmt.Errorf("failed to activate General.LogSpec: %w", err)
	}
	if err := flogging.Global.ActivateSpec(spec); err != nil {
		return fmt.Errorf("failed to activate General.LogSpec: %w", err)
	}
	return nil
}

// quietLogger is a term that a node puts in front of General.LogSpec to turn a logger down to errors, with the names
// that flogging looks the level of that logger up by: the exact name with a trailing period, the name, and its parents.
type quietLogger struct {
	term  string
	names []string
}

// quietGRPC turns the gRPC logger down to errors, on every node. At info level gRPC logs about a dozen lines for the
// setup of every connection, and at warn level every failed connection attempt, which the node's own connection code
// already logs.
var quietGRPC = quietLogger{term: "grpc=error", names: []string{"grpc", "grpc."}}

// quietMSPIdentity turns the MSP identity logger down to errors. The consenter and the batcher verify the
// signatures of other nodes through the MSP, which logs a warning with the signer's certificate for every invalid
// signature. When the signature is checked against a node's identity (BAFs, complaints, assembler reports,
// consensus messages, the cluster auth handshake), the caller also logs the failure and names the node, so a faulty
// node would otherwise get each failure logged twice. When it is checked through a policy (block signatures during
// sync, the request signature filter, Deliver access control), the policy logs only the signature's index in its set,
// so with this term the certificate of a bad signer is no longer logged there.
var quietMSPIdentity = quietLogger{term: "msp.identity=error", names: []string{"msp", "msp.identity", "msp.identity."}}

// withQuietLoggers returns logSpec with the term of each of quiet in front of it, in the order given, when logSpec
// leaves the default level at info or warn. It leaves out the term of a logger whose level logSpec sets itself. It
// returns logSpec unchanged when its default is debug, which must reach those loggers too, or when its default is
// error or above, which is already as quiet. It validates logSpec before adding anything, so an error quotes only
// logSpec.
func withQuietLoggers(logSpec string, quiet ...quietLogger) (string, error) {
	levels := &flogging.LoggerLevels{}
	if err := levels.ActivateSpec(logSpec); err != nil {
		return "", err
	}
	defaultLevel := levels.DefaultLevel()
	if defaultLevel != zapcore.InfoLevel && defaultLevel != zapcore.WarnLevel {
		return logSpec, nil
	}
	var terms []string
	for _, q := range quiet {
		if !setsLevelOf(logSpec, q.names) {
			terms = append(terms, q.term)
		}
	}
	if logSpec != "" {
		terms = append(terms, logSpec)
	}
	return strings.Join(terms, ":"), nil
}

// setsLevelOf reports whether the valid spec logSpec has a term for one of names.
func setsLevelOf(logSpec string, names []string) bool {
	for field := range strings.SplitSeq(logSpec, ":") {
		loggers, _, isLoggerTerm := strings.Cut(field, "=")
		if !isLoggerTerm {
			continue
		}
		for name := range strings.SplitSeq(loggers, ",") {
			if slices.Contains(names, name) {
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
