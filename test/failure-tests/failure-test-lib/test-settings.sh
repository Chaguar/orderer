# Copyright the Hyperledger Fabric contributors. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Settings of the failure tests: environment variables with their defaults.

# Same number and text format on every machine (e.g. "0.5", never "0,5"), and UTC like submit's log
export LC_ALL=C
export TZ=UTC

DURATION=${DURATION_MINUTES:-120}
TX_RATE=${TX_RATE:-1000}
TX_SIZE=${TX_SIZE:-300}
NUM_PARTIES=${NUM_PARTIES:-4}
NUM_SHARDS=${NUM_SHARDS:-2}
FAILURE_RUNNER_ENABLED=${FAILURE_RUNNER_ENABLED:-true}
STOP_DURATION=${FAILURE_RUNNER_STOP_DURATION:-60}
RESTART_WAIT=${FAILURE_RUNNER_RESTART_WAIT:-60}

# How a node is taken down: term is a graceful stop (SIGTERM), kill is a crash (SIGKILL), and freeze
# is SIGSTOP then SIGCONT, a process that stays up with its sockets open but does nothing. The
# kills use them in turn; set FAILURE_MODES=term to take nodes down as before
FAILURE_MODES=${FAILURE_MODES:-term kill freeze}
# Every mode is also used with this shorter downtime (seconds), shorter than the ~22s a primary
# needs for its term change, so a node comes back before it is replaced. 0 for no short downtime
SHORT_STOP_DURATION=${FAILURE_RUNNER_SHORT_STOP_DURATION:-10}
# Every this many seconds the monitor reads memory, fds, goroutines and threads of every node
RESOURCE_SAMPLE_INTERVAL=${RESOURCE_SAMPLE_INTERVAL:-30}
# A restarted assembler must reach the height of the other assemblers (within this many blocks, as
# they keep growing) before the next kill, in this many seconds at most, or the run fails
CATCH_UP_TOLERANCE=${CATCH_UP_TOLERANCE:-10}
CATCH_UP_TIMEOUT=${CATCH_UP_TIMEOUT:-120}
# The deterministic test alternates between killing the primary and a secondary of a shard, when true
ROLE_AWARE_BATCHER_KILLS=${ROLE_AWARE_BATCHER_KILLS:-true}
# Kills in one round over every node; the tests with another round length set it
ROUND_KILLS=$((NUM_PARTIES * (3 + NUM_SHARDS)))

# Let submit connect to every router and assembler 1 first; it exits if one is down at startup
FAILURE_RUNNER_START_DELAY=${FAILURE_RUNNER_START_DELAY:-10}

# Max wait (not a delay) for the last txs; must exceed STOP_DURATION + ~25s recovery (measured)
SUBMIT_DRAIN_SECONDS=${SUBMIT_DRAIN_SECONDS:-120}

TOTAL_TXS=$((DURATION * 60 * TX_RATE))
RESULTS_DIR=test/failure-tests/test-results

if [ "$SUBMIT_DRAIN_SECONDS" -lt $((STOP_DURATION + 30)) ]; then
  echo "SUBMIT_DRAIN_SECONDS (${SUBMIT_DRAIN_SECONDS}) must be at least FAILURE_RUNNER_STOP_DURATION + 30 ($((STOP_DURATION + 30)))"
  exit 1
fi
