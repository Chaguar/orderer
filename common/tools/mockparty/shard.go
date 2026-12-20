/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mockparty

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-x-orderer/common/types"
	"github.com/hyperledger/fabric-x-orderer/node/batcher"
	node_config "github.com/hyperledger/fabric-x-orderer/node/config"
	"github.com/hyperledger/fabric-x-orderer/node/consensus/state"
)

const queueSize = 100_000

// shard drives the mocked batchers of one shard, switching between primary and secondary roles on term changes.
type shard struct {
	id       types.ShardID
	real     types.PartyID
	batchers []node_config.BatcherInfo // all parties, sorted by party ID
	members  map[types.PartyID]*member
	n, f     int
	logger   *flogging.FabricLogger

	wantRealPrimary *bool
	critical        bool
	verify          bool
	ackDelay        time.Duration

	batchMaxCount uint32
	batchMaxBytes uint32
	batchTimeout  time.Duration
	gap           types.BatchSequence

	queue chan []byte // requests from the mocked routers, batched while a mocked party is primary
	carry []byte      // a request that did not fit in the previous batch; only used by the primary loop

	termLock    sync.RWMutex
	term        uint64
	termChanged chan struct{}
}

func newShard(conf *node_config.BatcherNodeConfig, opts Options) *shard {
	n := len(conf.Consenters)
	s := &shard{
		id:            conf.ShardId,
		real:          opts.RealParty,
		batchers:      shardBatchers(conf),
		members:       map[types.PartyID]*member{},
		n:             n,
		f:             (n - 1) / 3,
		logger:        flogging.MustGetLogger("MockShard").With("shard", conf.ShardId),
		critical:      opts.CriticalPath,
		verify:        opts.Verify,
		ackDelay:      opts.AckDelay,
		batchMaxCount: conf.BatchMaxSize,
		batchMaxBytes: conf.BatchMaxBytes,
		batchTimeout:  conf.BatchCreationTimeout,
		gap:           conf.BatchSequenceGap,
		queue:         make(chan []byte, queueSize),
		termChanged:   make(chan struct{}, 1),
	}
	if want, exists := opts.Roles[conf.ShardId]; exists {
		s.wantRealPrimary = &want
	}
	return s
}

func shardBatchers(conf *node_config.BatcherNodeConfig) []node_config.BatcherInfo {
	var batchers []node_config.BatcherInfo
	for _, sh := range conf.Shards {
		if sh.ShardId == conf.ShardId {
			batchers = append(batchers, sh.Batchers...)
		}
	}
	sort.Slice(batchers, func(i, j int) bool { return batchers[i].PartyID < batchers[j].PartyID })
	return batchers
}

// primaryOf mirrors the batcher's primary selection: (shard + term) % N over the sorted batchers.
func (s *shard) primaryOf(term uint64) node_config.BatcherInfo {
	return s.batchers[(uint64(s.id)+term)%uint64(s.n)]
}

func (s *shard) setTerm(term uint64) {
	s.termLock.Lock()
	defer s.termLock.Unlock()
	if term == s.term {
		return
	}
	s.logger.Infof("Term changed from %d to %d; primary is now %d", s.term, term, s.primaryOf(term).PartyID)
	s.term = term
	select {
	case s.termChanged <- struct{}{}:
	default:
	}
}

func (s *shard) currentPrimary() types.PartyID {
	s.termLock.RLock()
	defer s.termLock.RUnlock()
	return s.primaryOf(s.term).PartyID
}

func (s *shard) currentTerm() uint64 {
	s.termLock.RLock()
	defer s.termLock.RUnlock()
	return s.term
}

// sortedMembers returns the mocked members, sorted by party ID, without the excluded party.
func (s *shard) sortedMembers(exclude types.PartyID) []*member {
	var res []*member
	for _, b := range s.batchers {
		if m, exists := s.members[b.PartyID]; exists && b.PartyID != exclude {
			res = append(res, m)
		}
	}
	return res
}

func (s *shard) enqueue(ctx context.Context, req []byte) {
	select {
	case s.queue <- req:
	case <-ctx.Done():
	}
}

func (s *shard) run(stop <-chan struct{}) {
	for {
		term := s.currentTerm()
		primary := s.primaryOf(term)
		s.steer(term, primary.PartyID)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			if primary.PartyID == s.real {
				s.followRealPrimary(ctx, primary)
			} else {
				s.runMockPrimary(ctx, s.members[primary.PartyID])
			}
		}()

		select {
		case <-stop:
			cancel()
			<-done
			return
		case <-s.termChanged:
			cancel()
			<-done
		}
	}
}

// steer complains about the current primary until the real party has the wanted role in this shard.
func (s *shard) steer(term uint64, primary types.PartyID) {
	if s.wantRealPrimary == nil || (primary == s.real) == *s.wantRealPrimary {
		return
	}
	complainers := s.sortedMembers(primary)
	if len(complainers) < s.f+1 {
		s.logger.Errorf("Cannot steer: need %d complainers, have %d", s.f+1, len(complainers))
		return
	}
	s.logger.Infof("Steering: complaining on term %d (primary %d)", term, primary)
	for _, m := range complainers[:s.f+1] {
		go func(m *member) {
			reason := fmt.Sprintf("mock party steering shard %d", s.id)
			c, err := batcher.CreateComplaint(m.signer, m.id, s.id, term, m.cfgSeq, reason)
			if err != nil {
				s.logger.Panicf("Failed creating complaint: %v", err)
			}
			m.broadcast(context.Background(), state.ControlEvent{Complaint: c})
		}(m)
	}
}

// followRealPrimary makes every mocked member pull from the real primary.
// In critical-path mode only f of them sign, so the BA also needs the real primary's own BAF.
func (s *shard) followRealPrimary(ctx context.Context, primary node_config.BatcherInfo) {
	s.drainQueue()
	var wg sync.WaitGroup
	for i, m := range s.sortedMembers(primary.PartyID) {
		sign := !s.critical || i < s.f
		wg.Add(1)
		go func(m *member) {
			defer wg.Done()
			m.follow(ctx, primary, sign)
		}(m)
	}
	wg.Wait()
}

func (s *shard) drainQueue() {
	s.carry = nil
	for {
		select {
		case <-s.queue:
		default:
			return
		}
	}
}

// runMockPrimary batches requests from the mocked routers, serves them to the real secondary,
// and sends the BAFs and acks of the mocked co-secondaries without making them pull.
// In critical-path mode the mocks provide only f BAFs and acks, so the real secondary is needed for f+1.
func (s *shard) runMockPrimary(ctx context.Context, pm *member) {
	seq := types.BatchSequence(pm.ledger.Height(pm.id))
	acker := batcher.NewAcker(seq, s.gap, uint16(s.n), uint16(s.f+1), pm.logger)
	pm.setAcker(acker)
	defer func() {
		pm.setAcker(nil)
		acker.Stop()
	}()

	co := s.sortedMembers(pm.id)
	if s.critical {
		co = co[:max(s.f-1, 0)]
	}
	s.logger.Infof("Mock party %d is primary from seq %d with %d mocked co-signers", pm.id, seq, len(co))

	for {
		select {
		case <-ctx.Done():
			return
		case <-acker.WaitForSecondaries(seq):
		}
		reqs := s.nextBatch(ctx)
		if len(reqs) == 0 {
			continue
		}

		digest := reqs.Digest()
		baf := pm.createBAF(seq, pm.id, digest, len(reqs), nil)
		pm.ledger.Append(pm.id, seq, pm.cfgSeq, reqs, digest, baf.Signature())

		var wg sync.WaitGroup
		send := func(m *member, b types.BatchAttestationFragment) {
			defer wg.Done()
			m.broadcast(ctx, state.ControlEvent{BAF: b})
		}
		wg.Add(1 + len(co))
		go send(pm, baf)
		for _, m := range co {
			go send(m, m.createBAF(seq, pm.id, digest, len(reqs), baf.Signature()))
		}
		wg.Wait()

		acker.HandleAck(seq, pm.id)
		for _, m := range co {
			acker.HandleAck(seq, m.id)
		}
		seq++
	}
}

// nextBatch collects requests until the batch is full or the batch timeout expires.
func (s *shard) nextBatch(ctx context.Context) types.BatchedRequests {
	timer := time.NewTimer(s.batchTimeout)
	defer timer.Stop()

	var batch types.BatchedRequests
	var size uint32
	for {
		req := s.carry
		s.carry = nil
		if req == nil {
			select {
			case req = <-s.queue:
			case <-timer.C:
				return batch
			case <-ctx.Done():
				return nil
			}
		}
		if len(batch) > 0 && size+uint32(len(req)) > s.batchMaxBytes {
			s.carry = req
			return batch
		}
		batch = append(batch, req)
		size += uint32(len(req))
		if uint32(len(batch)) >= s.batchMaxCount {
			return batch
		}
	}
}
