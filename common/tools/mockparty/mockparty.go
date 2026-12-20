/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package mockparty emulates the batchers and routers of every party except one real party,
// so a single real Arma party can be benchmarked without deploying the full network.
// The consenters of the mocked parties are expected to be real `arma consensus` processes.
// See docs/single-party-evaluation.md.
package mockparty

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-x-orderer/common/types"
	"github.com/hyperledger/fabric-x-orderer/config"
	node_config "github.com/hyperledger/fabric-x-orderer/node/config"
	"github.com/hyperledger/fabric-x-orderer/node/consensus/state"
	"github.com/hyperledger/fabric-x-orderer/node/delivery"
	"github.com/pkg/errors"
)

// Options configures a mock party run.
type Options struct {
	// ConfigDir is the "config" directory produced by `armageddon generate` (holding party1, party2, ...).
	ConfigDir string
	// RealParty is the party that runs real nodes; every other party is mocked.
	RealParty types.PartyID
	// Roles maps a shard to whether the real batcher should be its primary.
	// The mock steers the shard's term (via complaints) until the role holds. Shards not listed are not steered.
	Roles map[types.ShardID]bool
	// CriticalPath makes the mocks contribute only f BAFs and acks per batch,
	// so the real batcher is always needed to reach the f+1 threshold.
	CriticalPath bool
	// Verify makes mock secondaries verify pulled batches (digest, primary signature and requests)
	// as a real secondary does. Off by default to keep the mock machine cheap.
	Verify bool
	// AckDelay delays every mock ack to the real primary, to imitate slower peers.
	AckDelay time.Duration
	// StorageDir holds the mocks' local state; each mocked node gets its own subdirectory,
	// because the generated configs of co-located nodes would otherwise share one store.
	// Defaults to "mockparty-storage" next to ConfigDir.
	StorageDir string
}

// MockParty runs the mocked batchers and routers.
type MockParty struct {
	logger     *flogging.FabricLogger
	shards     map[types.ShardID]*shard
	members    []*member
	ingresses  []*ingress
	replicator *delivery.ConsensusDecisionReplicator
	stop       chan struct{}
	wg         sync.WaitGroup
}

var partyDirRegex = regexp.MustCompile(`^party(\d+)$`)

// Start loads the configuration of all mocked parties and starts serving.
func Start(opts Options) (*MockParty, error) {
	logger := flogging.MustGetLogger("MockParty")
	if opts.StorageDir == "" {
		opts.StorageDir = filepath.Join(filepath.Dir(filepath.Clean(opts.ConfigDir)), "mockparty-storage")
	}
	mp := &MockParty{logger: logger, shards: map[types.ShardID]*shard{}, stop: make(chan struct{})}

	entries, err := os.ReadDir(opts.ConfigDir)
	if err != nil {
		return nil, errors.Wrapf(err, "failed reading config dir %s", opts.ConfigDir)
	}
	for _, e := range entries {
		m := partyDirRegex.FindStringSubmatch(e.Name())
		if !e.IsDir() || m == nil {
			continue
		}
		id, _ := strconv.Atoi(m[1])
		if types.PartyID(id) == opts.RealParty {
			continue
		}
		storage := filepath.Join(opts.StorageDir, e.Name())
		if err := mp.loadParty(filepath.Join(opts.ConfigDir, e.Name()), storage, opts); err != nil {
			return nil, err
		}
	}
	if len(mp.members) == 0 {
		return nil, errors.Errorf("no mocked batchers found in %s", opts.ConfigDir)
	}
	if _, exists := opts.Roles[0]; exists {
		return nil, errors.New("shard 0 is not a valid shard")
	}
	for shardID := range opts.Roles {
		if _, exists := mp.shards[shardID]; !exists {
			return nil, errors.Errorf("unknown shard %d", shardID)
		}
	}

	for _, m := range mp.members {
		m.start()
	}
	for _, in := range mp.ingresses {
		in.start()
	}

	// All mocked parties observe the same decisions; follow one of them to learn the shard terms.
	mp.replicator = newDecisionReplicator(mp.members[0].conf, logger)
	terms := mp.replicator.ReplicateDecision()
	for _, s := range mp.shards {
		mp.wg.Add(1)
		go func(s *shard) {
			defer mp.wg.Done()
			s.run(mp.stop)
		}(s)
	}
	mp.wg.Add(1)
	go func() {
		defer mp.wg.Done()
		mp.dispatchTerms(terms)
	}()

	return mp, nil
}

func (mp *MockParty) loadParty(partyDir, storage string, opts Options) error {
	batcherFiles, err := filepath.Glob(filepath.Join(partyDir, "local_config_batcher*.yaml"))
	if err != nil || len(batcherFiles) == 0 {
		return errors.Errorf("no batcher configs found in %s", partyDir)
	}
	sort.Strings(batcherFiles)

	for _, f := range batcherFiles {
		conf, err := loadBatcherConfig(f, storage)
		if err != nil {
			return err
		}
		m, err := newMember(conf)
		if err != nil {
			return err
		}
		mp.members = append(mp.members, m)
		s, exists := mp.shards[conf.ShardId]
		if !exists {
			s = newShard(conf, opts)
			mp.shards[conf.ShardId] = s
		}
		s.members[conf.PartyId] = m
		m.shard = s
	}

	routerConf, err := loadRouterConfig(filepath.Join(partyDir, "local_config_router.yaml"), storage)
	if err != nil {
		return err
	}
	mp.ingresses = append(mp.ingresses, newIngress(routerConf, mp.shards))
	return nil
}

func (mp *MockParty) dispatchTerms(headers <-chan *state.Header) {
	for {
		select {
		case <-mp.stop:
			return
		case h, ok := <-headers:
			if !ok {
				return
			}
			for _, st := range h.State.Shards {
				if s, exists := mp.shards[st.Shard]; exists {
					s.setTerm(st.Term)
				}
			}
		}
	}
}

// Steered reports whether the real party has the requested role in every steered shard.
// Start the load only once it does.
func (mp *MockParty) Steered() bool {
	for _, s := range mp.shards {
		if s.wantRealPrimary != nil && (s.currentPrimary() == s.real) != *s.wantRealPrimary {
			return false
		}
	}
	return true
}

// Stop stops all mocked nodes.
func (mp *MockParty) Stop() {
	close(mp.stop)
	mp.replicator.Stop()
	mp.wg.Wait()
	for _, in := range mp.ingresses {
		in.stop()
	}
	for _, m := range mp.members {
		m.stop()
	}
}

// withOwnStorage writes a copy of a node config whose file store is a subdirectory of storage, and returns its path.
func withOwnStorage(path, storage string) (string, error) {
	nodeConf, err := config.LoadLocalConfigYaml(path)
	if err != nil {
		return "", errors.Wrapf(err, "failed loading %s", path)
	}
	dir := filepath.Join(storage, strings.TrimSuffix(filepath.Base(path), ".yaml"))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	if nodeConf.FileStore == nil {
		nodeConf.FileStore = &config.FileStore{}
	}
	nodeConf.FileStore.Path = dir
	out := filepath.Join(dir, "node_config.yaml")
	return out, node_config.NodeConfigToYAML(nodeConf, out)
}

func loadBatcherConfig(path, storage string) (*node_config.BatcherNodeConfig, error) {
	path, err := withOwnStorage(path, storage)
	if err != nil {
		return nil, err
	}
	conf, lastConfigBlock, err := config.ReadConfig(path, flogging.MustGetLogger("MockPartyConfig"))
	if err != nil {
		return nil, errors.Wrapf(err, "failed reading batcher config %s", path)
	}
	return conf.ExtractBatcherConfig(lastConfigBlock), nil
}

func loadRouterConfig(path, storage string) (*node_config.RouterNodeConfig, error) {
	path, err := withOwnStorage(path, storage)
	if err != nil {
		return nil, err
	}
	conf, lastConfigBlock, err := config.ReadConfig(path, flogging.MustGetLogger("MockPartyConfig"))
	if err != nil {
		return nil, errors.Wrapf(err, "failed reading router config %s", path)
	}
	return conf.ExtractRouterConfig(lastConfigBlock), nil
}

func newDecisionReplicator(
	conf *node_config.BatcherNodeConfig, logger *flogging.FabricLogger,
) *delivery.ConsensusDecisionReplicator {
	for _, c := range conf.Consenters {
		if c.PartyID == conf.PartyId {
			channelID := conf.Bundle.ConfigtxValidator().ChannelID()
			return delivery.NewConsensusDecisionReplicator(channelID, c.TLSCACerts, conf.TLSPrivateKeyFile,
				conf.TLSCertificateFile, c.Endpoint, logger, delivery.NextSeekInfo(0))
		}
	}
	panic(fmt.Sprintf("no consenter for party %d", conf.PartyId))
}
