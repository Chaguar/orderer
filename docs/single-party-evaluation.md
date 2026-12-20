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
- Does not verify the batch (unless `--verify` is set) and keeps nothing on
  disk.
- Signs a BAF with that party's key and sends it to all consenters. Reuse `CreateBAF` and
  `ControlEventBroadcaster`.
- Acks the primary through `NotifyAck`. Reuse `PrimaryAckConnector`.
- Optional `--ackDelay` setting to imitate slow peers.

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
the production `arma` binary. The command is registered in `cmd/armageddon/main.go`, not in the
armageddon package, because `testutil` imports that package and the mocks import node packages.

```bash
armageddon mockParty --configDir=<output>/config --realParty=1 --roles=1:primary,2:secondary \
  [--criticalPath] [--verify] [--ackDelay=5ms] [--storageDir=<dir>]
```

- `--configDir` is the `config` directory written by `armageddon generate`. The mock reads
  `partyN/local_config_batcher<shard>.yaml` and `partyN/local_config_router.yaml` for every party
  except the real one. Each mocked batcher and router listens on the endpoint those files give it.
- `--roles` sets the real batcher's role per shard. Shards that are not listed are not steered.
- `--criticalPath` is the strictness setting from section 3.
- `--verify` makes mock secondaries verify pulled batches (digest, primary signature, requests) as
  a real secondary does. It costs CPU on the mock machine, so it is off by default.
- `--ackDelay` delays every mock ack to the real primary, to imitate slower peers.
- `--storageDir` is where the mocks keep their state, one subdirectory per mocked node. The default
  is `mockparty-storage` next to `--configDir`; tmpfs is fine.

The mocked parties' consenters must already be running (real `arma consensus`), because the mock
follows the shard terms through a mocked party's consenter. Start the load only after the mock has
finished steering (its log shows the last `Term changed ... primary is now <real party>`;
`mockparty.MockParty.Steered()` in code). A consenter that started late catches up first, which
can delay steering by about 30 seconds.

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

`scripts/single_party_eval.sh` starts the processes of one machine, and `armageddon evaluate`
drives the load and applies the validity checks:

```bash
make binary
bin/armageddon generate --config=config.yaml --output=out    # the full N-party network, as usual

# real party machine(s): every node of the real party (or start each node on its own VM, as in deployment/README.md)
scripts/single_party_eval.sh party out 2
# peers machine: the real consenters of all other parties, plus the mocks
EVAL_STORE=/mnt/tmpfs scripts/single_party_eval.sh peers out 2 --roles=2:primary
# ... or the packed baseline instead of the mocks (step 1): every other node as a real binary
scripts/single_party_eval.sh baseline out 2
# peers machine, during the run: CPU use of everything started there (100 = one core)
scripts/single_party_eval.sh cpu out

# client machine, once steering is done
bin/armageddon evaluate --config=out/config/party2/user_config.yaml --party=2 \
  --rates="1000 2000 4000 8000" --duration=60s --drain=30s

scripts/single_party_eval.sh stop out
```

Each node the script starts gets its own copy of its config, with its store at
`${EVAL_STORE:-<output>/eval/store}/<node>`, because co-located nodes would otherwise share the
store path of the generated configs. Logs and pid files are in `<output>/eval/`.

`armageddon evaluate` sends txs open-loop at each rate, to all routers as a real client does, for
`--duration`. It measures them at the **real assembler**, which only collates once both the real
consenter and the real batcher have done their part, so this end-to-end number covers the whole
real party. Each step prints the delivered rate (over the span from the first to the last
delivery), p50 and p99 latency, and a verdict. A step is valid only if:

- every tx sent in the step is delivered within `--duration` plus `--drain`, exactly once;
- no shard primary changes during the step (from the primary recorded in each block), which rules
  out unplanned term changes caused by complaints;
- the delivered rate is at least 95% of the offered rate. In full-peers mode, a real node that
  falls behind delivers late, so this also catches it lagging behind the mocks.

The sweep stops at the first invalid step and prints the highest valid rate as the max sustained
rate. On top of that, check by hand that the peers machine stays below about 70% CPU
(`single_party_eval.sh cpu`) and network, or the mocks may be the bottleneck.

**Network realism:** inject cross-organisation latency with `tc netem` on the peers machine. No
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

All steps are implemented. The full-network comparison (section 5) needs real hardware and is
still to be run. On a single machine it is only a smoke check.

`test/mockparty` (run by `make integration-basic`) covers:

- real party 1 as consensus leader, steered to primary of shard 1 and secondary of shard 2, with
  `Verify` and `AckDelay`: every tx delivered exactly once, the expected primaries, no term change;
- real party 2 as follower in critical-path mode, with the same checks;
- `armageddon evaluate` against the mocked peers and against a full network of real nodes,
  measured at the same party.

Differences from the plan:

- The mock primary keeps its batches in the normal batch ledger (on disk, so put `--storageDir` on
  tmpfs for long runs), not in an in-memory ring buffer. The ledger is reused so the real batcher's
  `Deliver` service can be reused unchanged.
- Validity is checked from what the real assembler delivers (missing or duplicate txs, primary
  changes, delivered rate), not by scraping the nodes' metrics endpoints. It also works when the
  client cannot reach those endpoints.
- A mock secondary that fails `--verify` logs an error instead of complaining, because the real
  primary is the node under test.
- Reconfiguration is not followed: the mock reads the config once, at start.

## 8. Left out for now

- **Mock assemblers and routers:** nothing on the real party's path uses them.
- **A fake SmartBFT:** packed real consenters cover it unless measurements show they are the
  bottleneck.
- **Byzantine or faulty mock behaviour:** add it when you want to test the real node under
  faults, not just measure throughput.
