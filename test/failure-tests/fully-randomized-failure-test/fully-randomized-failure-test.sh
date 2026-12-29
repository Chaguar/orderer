#!/bin/bash
# Copyright the Hyperledger Fabric contributors. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Fully randomized failure test: kills and restarts a randomly picked node, again and again,
# while armageddon submit sends txs. Passes only if assembler 1 confirms every tx.

set -e
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
source test/failure-tests/failure-test-lib/test-settings.sh
source test/failure-tests/failure-test-lib/arma-network.sh
source test/failure-tests/failure-test-lib/node-metrics.sh
source test/failure-tests/failure-test-lib/kill-and-restart.sh
source test/failure-tests/failure-test-lib/progress-monitor.sh
source test/failure-tests/failure-test-lib/test-report.sh
source test/failure-tests/failure-test-lib/run-failure-test.sh

TEST_NAME="Fully Randomized Failure Test"
KILLS_PER_SNAPSHOT=$((3 + NUM_SHARDS))
STATUS_RULE="every ${KILLS_PER_SNAPSHOT} kills"

RANDOM_SEED=${RANDOM_SEED:-$(date +%Y%m%d%H%M%S | tail -c 9)}
case "$RANDOM_SEED" in
  '' | *[!0-9]*) startup_failed "RANDOM_SEED must be a number, got '${RANDOM_SEED}'" ;;
esac
if [ "${#RANDOM_SEED}" -gt 18 ]; then
  startup_failed "RANDOM_SEED must have at most 18 digits, got ${#RANDOM_SEED}"
fi
echo "Random seed: ${RANDOM_SEED} (replay with RANDOM_SEED=${RANDOM_SEED})"
EXTRA_SUMMARY="Seed      : ${RANDOM_SEED}"

run_failure_runner() {
  # The runner runs in the background, which gets a new random seed, so set it here.
  # 10# reads the seed as a decimal number: bash reads a seed with a leading 0 as octal, and
  # fails on one with an 8 or 9, such as 07091153, which leaves the run unseeded.
  RANDOM=$((10#$RANDOM_SEED))
  wait_before_first_kill
  POOL=()
  local kills=0
  for party in $(seq 1 "$NUM_PARTIES"); do
    POOL+=("assembler $party" "consensus $party" "router $party")
    for shard in $(seq 1 "$NUM_SHARDS"); do
      POOL+=("batcher $party $shard")
    done
  done
  runner_log "Component pool size: ${#POOL[@]}, status snapshot every ${KILLS_PER_SNAPSHOT} kills"

  # Every node is killed once, in a random order, before any is killed again, so the kills are
  # even: a plain random pick can kill one node many times more often than another
  BAG=()
  local component party shard
  while [ ! -f "$STOP_SIGNAL" ]; do
    if [ "${#BAG[@]}" -eq 0 ]; then
      refill_bag
    fi
    read -r component party shard <<< "${BAG[0]}"
    BAG=("${BAG[@]:1}")
    console_event "pick: ${component} party ${party}${shard:+ shard ${shard}}"
    kill_and_restart "$component" "$party" "$shard"
    kills=$((kills + 1))
    if [ $((kills % KILLS_PER_SNAPSHOT)) -eq 0 ]; then
      request_snapshot "Randomized batch of ${KILLS_PER_SNAPSHOT} kills complete (total kills so far: ${kills})"
    fi
  done
}

# Puts every node of POOL into BAG in a random order (a Fisher-Yates shuffle)
refill_bag() {
  BAG=("${POOL[@]}")
  local i j swap
  for ((i = ${#BAG[@]} - 1; i > 0; i--)); do
    j=$((RANDOM % (i + 1)))
    swap=${BAG[i]}
    BAG[i]=${BAG[j]}
    BAG[j]=$swap
  done
}

run_failure_test fully-randomized-failure-test
