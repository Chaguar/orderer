# Fully Randomized Failure Test

Starts a local ARMA network (4 parties, 2 shards by default), sends transactions with `armageddon submit`,
and kills and restarts **randomly picked** nodes while it runs. There is no fixed order: any node of any
party can be killed at any point. Every node is killed once, in a random order, before any is killed
again, so the kills are even.
The test passes only if assembler 1 confirms every transaction that was sent.

## Running

From the repository root, on Linux or macOS (the `make` target builds the binaries first):

```bash
make fully-randomized-failure-test
make fully-randomized-failure-test DURATION_MINUTES=10 TX_RATE=500   # override any setting
```

The exit code is `0` if every transaction was confirmed, `1` otherwise.

## Settings

| Variable                       | Workflow input                 | Description                                             | Script | `make` / CI |
| ------------------------------ | ------------------------------ | ------------------------------------------------------- | ------ | ----------- |
| `DURATION_MINUTES`             | `duration_minutes`             | Test duration in minutes                                | `120`  | `5` / `120` |
| `TX_RATE`                      | `tx_rate`                      | Transactions per second                                 | `1000` | `1000`      |
| `TX_SIZE`                      | `tx_size`                      | Transaction size in bytes                               | `300`  | `300`       |
| `NUM_PARTIES`                  | `num_parties` (4, 7, 10)       | Number of parties                                       | `4`    | `4`         |
| `NUM_SHARDS`                   | `num_shards` (1, 2, 4)         | Number of shards                                        | `2`    | `2`         |
| `FAILURE_RUNNER_ENABLED`       | `failure_runner_enabled`       | Kill and restart nodes during the run                   | `true` | `true`      |
| `FAILURE_RUNNER_STOP_DURATION` | `failure_runner_stop_duration` | Seconds a node stays down                               | `60`   | `30` / `60` |
| `FAILURE_RUNNER_RESTART_WAIT`  | `failure_runner_restart_wait`  | Seconds to wait after restarting a node                 | `60`   | `30` / `60` |
| `FAILURE_RUNNER_START_DELAY`   | –                              | Seconds before the first kill, so submit can connect    | `10`   | `10`        |
| `SUBMIT_DRAIN_SECONDS`         | `submit_drain_seconds`         | Max seconds to wait for the last txs after sending ends | `120`  | `120`       |
| `FAILURE_MODES`                | `failure_modes`                | How nodes go down: `term` (graceful), `kill` (`kill -9`), `freeze` (`SIGSTOP`, then `SIGCONT`) | `term kill freeze` | same |
| `FAILURE_RUNNER_SHORT_STOP_DURATION` | `failure_runner_short_stop_duration` | Shorter downtime used with each mode, below a primary's ~22s term change; `0` for none | `10` | `10` |
| `RESOURCE_SAMPLE_INTERVAL`     | –                              | Seconds between readings of every node's memory, fds, goroutines and threads | `30` | `30` |
| `CATCH_UP_TIMEOUT`             | –                              | Seconds a restarted assembler has to reach the height of the others, or the run fails | `120` | `120` |
| `CATCH_UP_TOLERANCE`           | –                              | Blocks an assembler may be behind the others and still count as caught up | `10` | `10` |
| `RANDOM_SEED`                  | `random_seed`                  | Seed of the random kill order, digits only (max 18)     | new    | new         |

## How It Works

1. Generates the network config and crypto material (`armageddon generate`) in a temp directory.
2. Starts consenters, batchers, assemblers and routers, waiting for `/healthz` after each one.
   A node that is not healthy within 60s aborts the test and is named in `test/failure-tests/test-results/startup_failure.txt`.
3. Starts `armageddon submit`: it sends `DURATION_MINUTES × 60 × TX_RATE` txs to every router and checks
   off each one as it appears in **assembler 1**'s blocks.
4. Starts the failure runner: it builds a pool of all `NUM_PARTIES × (3 + NUM_SHARDS)` nodes and goes through
   it in a random order (`$RANDOM`), then again in another random order, so every node is killed as often as
   every other. For each pick it kills the node, keeps it down for `FAILURE_RUNNER_STOP_DURATION`,
   restarts it and waits `FAILURE_RUNNER_RESTART_WAIT`. Every run picks in a different random order; the seed
   is printed at the start and in `summary.txt`, and `make fully-randomized-failure-test RANDOM_SEED=<seed>`
   repeats the same order of picks (with the same NUM_PARTIES and NUM_SHARDS; the timing still differs).
   The seed is read as a decimal number, also with a leading 0. A seed printed by a run before this was
   fixed may replay differently if it started with 0.
5. Prints a status snapshot every `3 + NUM_SHARDS` kills (every 5 minutes without the runner).
6. When the duration ends, the runner starts no new kills, and the test waits up to `SUBMIT_DRAIN_SECONDS`
   for submit to confirm the last txs. This is a deadline, not a delay: on a healthy run it takes seconds.
   It must exceed `FAILURE_RUNNER_STOP_DURATION` plus ~25s of recovery (measured), because a node that is
   down at the end stays down until the runner restarts it.
7. Writes the results and exits.

**Pass / fail:** the test passes only if `submit.log` contains
`all N txs were sent to the routers and received by assembler 1`. Submit has no "failed" line: a lost tx
makes it wait until the drain deadline stops it, so the missing line is what fails the test.

**Only assembler 1 is verified.** `armageddon submit` pulls blocks from party 1 only (see the
`TODO: verify all assemblers' height` in `armageddon.go`); the other parties' assemblers are not checked.

**A node that does not come back stops the test.** After every restart the runner waits for the node's
`/healthz`. If it does not answer within 60s, or a node is found dead before its kill, the run stops
right away and the summary names the node.

**How a node goes down.** The kills rotate through three modes, each with the long downtime
(`FAILURE_RUNNER_STOP_DURATION`) and the short one (`FAILURE_RUNNER_SHORT_STOP_DURATION`): `term` is a
graceful stop (`SIGTERM`), which runs the node's `Stop()`; `kill` is a crash (`kill -9`), so the node
restarts from whatever it had on disk; `freeze` is `SIGSTOP` then `SIGCONT`, so the process stays up with its
sockets open and its peers have to notice it through timeouts. The short downtime ends before a primary's
term change (about 22s), so a node comes back while it is still the primary. Every kill is of one mode and
one downtime, in turn, and a node meets all of them over the rounds; `summary.txt` counts them under `Modes`.
Set `FAILURE_MODES=term` for the old behaviour.

**Every node must be alive at the end.** The runner is stopped when the run ends, maybe in the middle of a
kill. The test then restarts the node it left down and checks that every node is alive; a node that died
on its own fails the run, and the summary names it. A stop that does not finish within 10s is killed with
`kill -9`, and the summary lists it under `Force kills`, so a shutdown hang shows up even though the run
still passes.

**What is read from the nodes.** Every node's operations server is read for the whole run, and the pprof
endpoints are turned on in the generated configs (`Operations.Profile`) for it.

- *Resources:* memory, heap, open fds, goroutines and threads of every node, every `RESOURCE_SAMPLE_INTERVAL`
  seconds and just before each stop, in `resources.csv`. A restart resets them, so `resource-growth.txt` lists
  the growth of each process lifetime; one whose goroutines or fds ended 50% or more above their start is
  flagged and named in `Resources` of the summary. This only reports, as load and reconnects change them too.
- *Goroutine dumps:* the stacks of a node's goroutines are saved before the node is stopped, when a stop hangs
  (just before it is force-killed) and for every node at the end of the run, so a leak or a hang comes with
  its stacks.
- *Delivery:* a router answers SUCCESS once its send to a batcher returns, so a tx it forwarded and the batcher
  never received is lost although acknowledged. `delivery-paths.txt` lists, for each router and shard, what the
  router forwarded and what the batcher received; the gap is in the summary. Both count from zero at every
  restart, so the last reading of each process lifetime is added up. The last reading of a stopped node is
  taken just before the stop, so a few txs of the gap per kill are only that delay: this is a report, not a
  pass criterion.
- *Catch-up:* a restarted assembler must reach the height of the other assemblers (its
  `assembler_ledger_blocks_count_total`, which starts at its ledger height) within `CATCH_UP_TOLERANCE` blocks
  before the run goes on, in `CATCH_UP_TIMEOUT` seconds at most, or the run fails. The summary shows how long
  it took. The other roles have no height to compare, so for them healthy still only means started.

## Results

```text
test/failure-tests/test-results/
├── logs/                  # all node logs, submit.log, failure_runner.log (gzipped)
├── summary.txt            # load, network, kills, modes, batcher roles, catch-up, resources, delivery, nodes, blocks, verdict
├── summary-kills.txt      # kill count per node and total; shows nodes that were never picked
├── resources.csv          # memory, heap, fds, goroutines and threads of every node, every RESOURCE_SAMPLE_INTERVAL
├── resource-growth.txt    # growth of each node's process lifetime (the first 60s after a start left out), leaks flagged
├── delivery.csv           # what each router forwarded and each batcher received, per reading
├── delivery-paths.txt     # per path (router of a party to a shard): forwarded, received, gap
├── goroutine-dumps/       # pprof goroutine stacks (gzipped): before each stop, when a stop hangs, at the end
└── failure_reason.txt     # only on failure: one-line reason, used by the Slack notification
```

## Files

| File                                       | What it does                                              |
| ------------------------------------------ | --------------------------------------------------------- |
| `fully-randomized-failure-test.sh`         | this test: the random seed, its random failure runner and `main` |
| `../failure-test-lib/test-settings.sh`     | the settings above and their defaults                     |
| `../failure-test-lib/arma-network.sh`      | config generation, starting nodes, health checks          |
| `../failure-test-lib/kill-and-restart.sh`  | killing and restarting one node                           |
| `../failure-test-lib/node-metrics.sh`      | what is read from the nodes: resources, goroutine dumps, delivery, batcher role, assembler height |
| `../failure-test-lib/progress-monitor.sh`  | status snapshots and the wait for the last txs            |
| `../failure-test-lib/run-failure-test.sh` | the steps every failure test runs, from starting the network to the report |
| `../failure-test-lib/test-report.sh`       | the verdict, the results folder and the exit code            |

## GitHub Actions

`.github/workflows/fully-randomized-failure-test.yml` runs this script, shows `summary.txt` and
`summary-kills.txt` in the run's Summary tab, and uploads the results' `logs/` folder and the kill report.
It runs Mon/Wed/Fri at 03:00 UTC for 2 hours and Sat at 09:00 UTC for 5.5 hours (after the deterministic
test ends). It can also be started manually with the workflow inputs above. A failed run, scheduled or
manual, is reported to Slack with the run type.
