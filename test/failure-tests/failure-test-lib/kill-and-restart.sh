# Copyright the Hyperledger Fabric contributors. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Killing and restarting one node, used by the failure runner of both tests.

console_event() {
  echo "  $(date '+%H:%M:%S')  $*" >&3 || true
}

runner_log() {
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

# The kinds of kill, as "mode downtime" entries: every mode with the long and with the short downtime
build_failure_plan() {
  local mode durations=("$STOP_DURATION") duration
  if [ "$SHORT_STOP_DURATION" -gt 0 ]; then
    if [ "$SHORT_STOP_DURATION" -ge "$STOP_DURATION" ]; then
      startup_failed "FAILURE_RUNNER_SHORT_STOP_DURATION (${SHORT_STOP_DURATION}) must be below FAILURE_RUNNER_STOP_DURATION (${STOP_DURATION}), or 0 for none"
    fi
    durations+=("$SHORT_STOP_DURATION")
  fi
  FAILURE_PLAN=()
  for duration in "${durations[@]}"; do
    for mode in $FAILURE_MODES; do
      case "$mode" in
        term | kill | freeze) FAILURE_PLAN+=("${mode} ${duration}") ;;
        *) startup_failed "FAILURE_MODES: unknown mode '${mode}', use term, kill or freeze" ;;
      esac
    done
  done
  if [ "${#FAILURE_PLAN[@]}" -eq 0 ]; then
    startup_failed "FAILURE_MODES is empty"
  fi
  KILL_COUNT=0
}

# The next kill's mode and downtime. A node's kill is the position in its round plus the round
# number, so the nodes do not always get the same mode: every node meets every entry over time.
next_failure_plan_entry() {
  local position=$((KILL_COUNT % ROUND_KILLS)) round=$((KILL_COUNT / ROUND_KILLS))
  KILL_COUNT=$((KILL_COUNT + 1))
  read -r KILL_MODE KILL_DOWNTIME <<< "${FAILURE_PLAN[$(( (position + round) % ${#FAILURE_PLAN[@]} ))]}"
}

wait_before_first_kill() {
  runner_log "Failure runner started: modes ${FAILURE_MODES}, stop ${STOP_DURATION}s (and ${SHORT_STOP_DURATION}s), restart wait ${RESTART_WAIT}s, first kill in ${FAILURE_RUNNER_START_DELAY}s"
  console_event "waiting ${FAILURE_RUNNER_START_DELAY}s before the first kill"
  sleep "$FAILURE_RUNNER_START_DELAY"
}

kill_and_restart() {
  local component=$1 party=$2 shard=$3
  local name="${component} (party ${party}${shard:+ shard ${shard}})"
  if [ -f "$STOP_SIGNAL" ]; then
    return
  fi
  if ! check_all_nodes_alive; then
    return
  fi

  next_failure_plan_entry
  local mode=$KILL_MODE downtime=$KILL_DOWNTIME
  set_node_files "$component" "$party" "$shard"
  local pid attempt
  pid=$(cat "$NODE_PID_FILE")
  local key role
  key=$(basename "$NODE_PID_FILE" .pid)
  if [ "$component" = batcher ]; then
    role=$(batcher_role "$party" "$shard")
    if [ -n "$role" ]; then
      runner_log "${name} is the ${role} of its shard"
    fi
  fi
  # Its goroutines, and then its last reading, which is the last thing before the stop so that
  # almost no txs pass between the reading and the stop
  save_goroutine_dump "$key" "before-${mode}"
  sample_node "$key"
  # While this file exists the runner took the node down on purpose (its content is how), so the
  # end of the run can tell a node the runner left down from one that died on its own
  mkdir -p "${TEST_DIR}/down"
  echo "$mode" > "${TEST_DIR}/down/$(basename "$NODE_PID_FILE" .pid)"
  runner_log "Stopping ${name} [${mode}] - was PID ${pid}"
  case "$mode" in
    term)
      kill "$pid" 2>/dev/null || true
      for attempt in $(seq 1 10); do
        if ! kill -0 "$pid" 2>/dev/null; then
          break
        fi
        sleep 1
      done
      if kill -0 "$pid" 2>/dev/null; then
        runner_log "Force killing ${name}"
        save_goroutine_dump "$key" stop-hung
        echo "${name}" >> "${TEST_DIR}/force_kills"
        kill -9 "$pid" 2>/dev/null || true
      fi
      ;;
    kill)
      kill -9 "$pid" 2>/dev/null || true
      ;;
    freeze)
      kill -STOP "$pid" 2>/dev/null || true
      ;;
  esac

  runner_log "${name} DOWN [${mode}], waiting ${downtime} seconds"
  console_event "${component} party ${party}${shard:+ shard ${shard}} down [${mode}] for ${downtime}s"
  sleep "$downtime"

  local old_log_size
  if [ "$mode" = freeze ]; then
    # The same process goes on, with the same health URL, which is the last one in its log
    kill -CONT "$pid" 2>/dev/null || true
    NODE_PID=$pid
    rm -f "${TEST_DIR}/down/$(basename "$NODE_PID_FILE" .pid)"
    old_log_size=0
  else
    old_log_size=$(wc -c < "$NODE_LOG" 2>/dev/null | tr -d ' ') || old_log_size=0
    launch_node "$component" "$party" "$shard"
    rm -f "${TEST_DIR}/down/$(basename "$NODE_PID_FILE" .pid)"
  fi
  if ! wait_for_healthz "$NODE_LOG" "$name" "$old_log_size"; then
    report_node_failure "${name} was restarted by the test but did not start again (${HEALTH_ERROR})"
    return
  fi
  local healthy_at remaining
  healthy_at=$(date +%s)
  runner_log "${name} UP and healthy (PID ${NODE_PID}), waiting ${RESTART_WAIT} seconds"
  console_event "${component} party ${party}${shard:+ shard ${shard}} back up (healthy)"
  # Healthy only means the node started; an assembler must also have the height of the others
  if [ "$component" = assembler ]; then
    if ! wait_assembler_caught_up "$name" "$key"; then
      return
    fi
  fi
  remaining=$((RESTART_WAIT - ($(date +%s) - healthy_at)))
  if [ "$remaining" -gt 0 ]; then
    sleep "$remaining"
  fi
}

# At the end of the run the failure runner is stopped, maybe in the middle of a kill, which leaves
# its node down. Restart it, and check that every node is alive, so the run does not end with a
# node that was never restarted.
restore_nodes_left_down() {
  RESTORED_AT_END=0
  if [ -f "${TEST_DIR}/node_failure" ]; then
    return
  fi
  local marker key component party shard rest old_log_size
  for marker in "${TEST_DIR}"/down/*; do
    if [ ! -e "$marker" ]; then
      continue
    fi
    key=$(basename "$marker")
    case "$key" in
      consensus*) component=consensus; party=${key#consensus}; shard="" ;;
      assembler*) component=assembler; party=${key#assembler}; shard="" ;;
      router*) component=router; party=${key#router}; shard="" ;;
      batcher*) component=batcher; rest=${key#batcher}; party=${rest%-*}; shard=${rest#*-} ;;
    esac
    set_node_files "$component" "$party" "$shard"
    if kill -0 "$(cat "$NODE_PID_FILE")" 2>/dev/null; then
      echo "Resuming ${key}: the failure runner was stopped while it was frozen"
      kill -CONT "$(cat "$NODE_PID_FILE")" 2>/dev/null || true
      old_log_size=0
    else
      echo "Restarting ${key}: the failure runner was stopped while it was down"
      old_log_size=$(wc -c < "$NODE_LOG" 2>/dev/null | tr -d ' ') || old_log_size=0
      launch_node "$component" "$party" "$shard"
    fi
    rm -f "$marker"
    RESTORED_AT_END=$((RESTORED_AT_END + 1))
    if ! wait_for_healthz "$NODE_LOG" "$key" "$old_log_size"; then
      report_node_failure "${key} was restarted by the test after the run ended but did not start again (${HEALTH_ERROR})"
      return
    fi
  done
  check_all_nodes_alive || true
}

# A node that died on its own stops the run; its panic line, if any, says why
check_all_nodes_alive() {
  local pid_file node log_file panic_line
  for pid_file in "${TEST_DIR}"/pids/*.pid; do
    if ! kill -0 "$(cat "$pid_file")" 2>/dev/null; then
      node=$(basename "$pid_file" .pid)
      # The pid file of a consenter is named consensusN, but its log is consenterN.log
      log_file=$(echo "${node}.log" | sed 's/^consensus/consenter/')
      panic_line=$(grep "^panic:" "$log_file" 2>/dev/null | tail -1) || true
      report_node_failure "${node} stopped running on its own during the test${panic_line:+: ${panic_line}}"
      return 1
    fi
  done
}

# Tells the monitor to end the run: a node that can't come back means something is broken
report_node_failure() {
  runner_log "NODE FAILURE: $1"
  console_event "NODE FAILURE: $1"
  echo "$1" > "${TEST_DIR}/node_failure"
  touch "$STOP_SIGNAL"
}

request_snapshot() {
  echo "$1" > "${TEST_DIR}/snapshot_request"
}

# Also stops the sleep the runner is busy with, so nothing is left running. Only the sleep: the nodes
# the runner restarted are its children too, and they must go on running until the end of the run.
stop_failure_runner() {
  pkill -P "$FAILURE_RUNNER_PID" -x sleep 2>/dev/null || true
  kill "$FAILURE_RUNNER_PID" 2>/dev/null || true
}
