<!--
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
-->
# Single-Party Evaluation (Plan)

**Goal:** benchmark one real orderer party on production hardware, with every other party mocked
on cheap hardware, and still get numbers that match a full N-party deployment. This should work in
two modes, with the real consenter as the leader or as a follower, and the real batcher's role
should be selectable per shard (primary or secondary).

## 1. How the code shapes the design

- **Router and assembler need no mocks.** The router only forwards to its own party's batchers.
  The assembler pulls batches from its own party's batcher
  (`node/assembler/batch_fetcher.go`, `findShardID`) and only falls back to other parties'
  batchers when it can't find a batch.
- **Only batchers and consenters talk to other parties.**
- **Which batcher is primary depends only on config and term:**
  `Batchers[(shardID + term) % N]` (`node/batcher/batcher_role.go`, `getPrimaryIndex`). Every
  shard starts at term 0 (`node/consensus/consensus_builder.go`, `initialStateFromConfig`).
- **The consensus leader is fixed when leader rotation is off** (the default,
  `config/defaults.go`). The leader is the first node in the list, which is party 1.
- **f+1 complaints on a shard move its term forward.** A harness can use this to make the real
  batcher primary in any chosen shard without changing orderer code.
- **The real batcher sends each BAF to every consenter and needs a quorum of them**
  (`node/batcher/control_event_broadcaster.go`). So the other parties' consenters must actually
  run SmartBFT. A fake SmartBFT participant would mean writing SmartBFT again.

**The approach:** run one real party (router, consenter, assembler and S batchers) on
production-grade hardware. Run every other party as a single cheap "mock party" process: the real
consenter code plus lightweight mock batchers.

## 2. Components

### 2.1 Mock consenters: real code, packed onto one machine

Run the normal `arma consensus` binary for parties 2..N together on one or two machines.
Consenters only handle small messages (BAFs, SmartBFT traffic), so they are cheap. This needs no
new code and gives correct SmartBFT behaviour, signatures and view changes.

Only if the measurements later show these consenters are the bottleneck: add a build-tagged
option to skip BAF signature checks. Don't do that up front.

### 2.2 Mock batchers: new code, the main work

One process runs all N-1 mock parties × S shards. It reads the per-node YAML files that
`armageddon generate` already produces (`PartyX/batcher_node_Y_config.yaml`) to get endpoints,
keys and the shared config. No new config format is needed.

**Mock secondary (when the real batcher is primary):**

- Pulls batches from the real primary using the existing `Deliver` path. This keeps the real
  primary's outbound bandwidth realistic: it serves N-1 pullers.
- Does not verify the batch (an optional `--verify` is planned) and keeps nothing on
  disk.
- Signs a BAF with that party's key and sends it to all consenters. Reuse `CreateBAF` and
  `ControlEventBroadcaster`.
- Acks the primary through `NotifyAck`. Reuse `PrimaryAckConnector`.
- Optional `--ack-delay` setting to imitate slow peers.

**Mock primary (when the real batcher is secondary):**

- Takes in transactions through a minimal `Broadcast` endpoint and maps them to shards with the
  router's CRC64 mapper (`node/router/mapper.go`). The mock party's "router endpoint" in
  `user_config.yaml` points here.
- `armageddon load` already sends each transaction to every router. So the mock primary sees the
  same transactions as the real router, and the real secondary's mempool gets drained without
  first-strike or second-strike timeouts.
- Cuts batches using the batch size and timeout from the shared config, and signs as primary.
- Keeps recent batches in an in-memory ring buffer and serves them through `Deliver` to the real
  secondary. Reuse `node/ledger` batch encoding and the batcher deliver service where possible.
- Paces itself with the existing `Acker`. This throttles the mock primary when the real secondary
  falls behind, as a real primary would.
- Its sibling mock secondaries in the same process send their BAFs straight away, without
  pulling.

**Following the term:**

- Each mock batcher follows decisions from its own party's mock consenter, using the same
  decision replicator a real batcher uses. That way it switches between primary and secondary on
  term changes.

**Steering:**

- Before the load starts, a warm-up step has the mock secondaries in a shard send f+1 complaints,
  one round at a time, until the term puts the real party in the requested role for that shard.

### 2.3 Where the command lives

The mocks are in `common/tools/mockparty` and run as `armageddon mockParty`, so they stay out of
the production `arma` binary:

```bash
armageddon mockParty --configDir=<output>/config --realParty=1 --roles=1:primary,2:secondary [--criticalPath]
```

- `--configDir` is the `config` directory written by `armageddon generate`. The mock reads
  `partyN/local_config_batcher<shard>.yaml` and `partyN/local_config_router.yaml` for every party
  except the real one. Each mocked batcher and router listens on the endpoint those files give it.
- `--roles` sets the real batcher's role per shard. Shards that are not listed are not steered.
- `--criticalPath` is the strictness setting from section 3.

The mocked parties' consenters must already be running (real `arma consensus`), because the mock
follows the shard terms through its own party's consenter. Start the load only after the mock logs
show that steering has finished (`mockparty.MockParty.Steered()` in code).

## 3. Choosing the evaluation mode

| What you want | How to get it |
|---|---|
| Real consenter is the **leader** | Deploy the real party as party 1. |
| Real consenter is a **follower** | Deploy the real party as any other party ID. |
| Real batcher is **primary or secondary in a given shard** | Use the complaint steering during warm-up. Each shard is set separately, so mixed roles across shards work. |

Example with N=4, S=2: party 1 starts as leader and secondary in both shards. Steering shard 1 to
term 3 makes it leader and primary of shard 1.

There are two separate "strictness" settings:

- **Full peers (realistic load):** run all N-1 mock parties. This puts the right fan-out on the
  real node: the leader sends proposals to N-1 followers, and the primary serves N-1 pullers. The
  catch is that in follower or secondary mode, the mocks can reach quorum without the real node.
  So the real node's limit shows up as growing lag, not as lower throughput.
- **Critical path (pessimistic):** run only enough mocks that the real node's vote is needed. For
  consensus that is 2f mock consenters plus the real one. For BAs, only f mock BAFs per batch are
  sent. Any slowness in the real node then shows up directly in the throughput number.

## 4. Evaluation harness

1. **Setup:** run `armageddon generate` for a full N-party network as usual. Deploy the real
   party on real hardware, and run `mock-party` plus the packed consenters on one cheap machine.
2. **Load:** sweep fixed rates with `armageddon load`, and measure TPS and latency at the **real
   assembler** with `armageddon receive`. The real assembler only collates once both the real
   consenter and the real batcher have done their part, so this end-to-end number covers the
   whole real party.
3. **Validity checks: discard the run if any fail.**
   - The mock machine's CPU and network stay below about 70%.
   - No unplanned term changes or complaints (`roleChangesTotal`, `complaintsTotal`).
   - In full-peers mode, the gap between the real consenter's decision height and the mocks'
     height stays bounded.
   - The sustainable rate is the highest rate at which all of these hold.
4. **Network realism:** inject cross-organisation latency with `tc netem` on the mock machine. No
   code is needed for this.

## 5. Proving the numbers are reliable: do this before trusting them

Once, with N=4 and S=2: run a full real network and the mocked setup on the same per-node
hardware, in each role combination. The mocked numbers should match within a set tolerance, for
example 5-10%. Repeat this check after any big change to the mock code.

## 6. Order of work

1. **Packed baseline, no code:** run the other parties as real binaries (router, batchers,
   consenter) packed onto 1-2 machines, with ledgers on tmpfs. This shows quickly whether the
   idea holds and gives a reference to check the lightweight mock against. Its limit is that the
   mock machine does (N-1)×S full batcher work, so it bottlenecks at high TPS.
2. **Mock secondary**, which covers "real batcher is primary". Its test: a unit test that runs
   the real batcher as primary against mock secondaries and checks that BAs are formed.
3. **Mock primary and its ingress**, which covers "real batcher is secondary". Its test: the real
   secondary pulls and verifies batches with no strikes.
4. **Term following and steering.** Its test: steer shard 1 so a chosen party becomes primary.
5. **Scripts for the harness and validity checks, then the full-network comparison.**

## 7. Status

Done (steps 2-4): mock secondaries, mock primary with router ingress, term following, steering, and
`--criticalPath`.
`test/mockparty` runs real party 1 (consensus leader, steered to primary of shard 1 and secondary of
shard 2) and real party 2 (follower, critical path) against mocked parties. In both cases it checks
that the real assembler delivers every transaction exactly once, with the expected primaries and no
term changes during the load.

Differences from the plan:

- The mock primary keeps its batches in the normal batch ledger (on disk, so put it on tmpfs for
  long runs), not in an in-memory ring buffer. The ledger is reused so the real batcher's
  `Deliver` service can be reused unchanged.
- `--verify` and `--ack-delay` are not implemented yet. Mock secondaries do not check signatures
  and ack immediately.

Not done yet: step 1 (the packed baseline), step 5 (harness scripts, validity checks and the
comparison against a full network), and the `make` target for `test/mockparty`.

## 8. Left out for now

- **Mock assemblers and routers:** nothing on the real party's path uses them.
- **A fake SmartBFT:** packed real consenters cover it unless measurements show they are the
  bottleneck.
- **Byzantine or faulty mock behaviour:** add it when you want to test the real node under
  faults, not just measure throughput.
