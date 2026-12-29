#!/bin/bash
# Copyright the Hyperledger Fabric contributors. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Deterministic failure test: kills and restarts every node, one party at a time in a fixed
# order (the batchers alternate between primary and secondary), while armageddon submit sends txs. Passes only if assembler 1 confirms every tx.

set -e
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
source test/failure-tests/failure-test-lib/test-settings.sh
source test/failure-tests/failure-test-lib/arma-network.sh
source test/failure-tests/failure-test-lib/node-metrics.sh
source test/failure-tests/failure-test-lib/kill-and-restart.sh
source test/failure-tests/failure-test-lib/progress-monitor.sh
source test/failure-tests/failure-test-lib/test-report.sh
source test/failure-tests/failure-test-lib/run-failure-test.sh

TEST_NAME="Deterministic Failure Test"
STATUS_RULE="after each party's failure cycle"

# The kills of a party in a fixed order of parties would line up with the rotation of the primary,
# and almost always hit the primary, so the kills of a shard alternate: the current primary, then a
# secondary (the batcher of this party if it is one). The role is read from the batcher metrics; with
# ROLE_AWARE_BATCHER_KILLS=false, or when no role can be read, the batcher of this party is killed.
SHARD_KILLS=()
kill_batcher_of_shard() {
  local party=$1 shard=$2 want=primary target=$1 offset candidate
  if [ $(( ${SHARD_KILLS[$shard]:-0} % 2 )) -eq 1 ]; then
    want=secondary
  fi
  SHARD_KILLS[$shard]=$(( ${SHARD_KILLS[$shard]:-0} + 1 ))
  if [ "$ROLE_AWARE_BATCHER_KILLS" = "true" ]; then
    for offset in $(seq 0 $((NUM_PARTIES - 1))); do
      candidate=$(( (party - 1 + offset) % NUM_PARTIES + 1 ))
      if [ "$(batcher_role "$candidate" "$shard")" = "$want" ]; then
        target=$candidate
        break
      fi
    done
  fi
  kill_and_restart batcher "$target" "$shard"
}

run_failure_runner() {
  wait_before_first_kill
  while true; do
    for party in $(seq 1 "$NUM_PARTIES"); do
      if [ -f "$STOP_SIGNAL" ]; then
        return
      fi
      console_event "party ${party} failure sequence starting"
      kill_and_restart assembler "$party"
      kill_and_restart consensus "$party"
      kill_and_restart router "$party"
      for shard in $(seq 1 "$NUM_SHARDS"); do
        kill_batcher_of_shard "$party" "$shard"
      done
      if [ -f "$STOP_SIGNAL" ]; then
        return
      fi
      console_event "party ${party} failure sequence done"
      request_snapshot "Party ${party} failure cycle complete"
    done
  done
}

run_failure_test deterministic-failure-test
