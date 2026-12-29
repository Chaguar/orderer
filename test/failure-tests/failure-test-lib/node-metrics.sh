# Copyright the Hyperledger Fabric contributors. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# What the failure tests read from the operations server of each node (/metrics and the pprof
# endpoints): resource tracking, goroutine dumps, per-path delivery, the role of a batcher and the
# height of an assembler. A node is named by its pid file name: consensus1, batcher1-2, assembler3.
# Every function here returns 0 even when the node does not answer, since a node can be down or frozen.

# The operations URL of a node without the path, e.g. http://127.0.0.1:33381. The port changes on
# every start, so it is the last one printed in the node's log.
node_ops_url() {
  local log_file
  # The pid file of a consenter is named consensusN, but its log is consenterN.log
  log_file=$(echo "${1}.log" | sed 's/^consensus/consenter/')
  sed -nE 's|.*Health check serving on URL:[[:space:]]+(https?://[^[:space:]]+)/healthz.*|\1|p' "$log_file" 2> /dev/null | tail -1 || true
}

# Prints the /metrics of a node; prints nothing when the node is down, frozen or not answering
scrape_node() {
  local url
  url=$(node_ops_url "$1")
  if [ -z "$url" ]; then
    return 0
  fi
  curl -sf -m 3 "${url}/metrics" 2> /dev/null || true
}

# metric_value <node> <metric name>: the first value of that metric as a whole number
metric_value() {
  scrape_node "$1" | awk -v name="$2" '
    index($0, name "{") == 1 || index($0, name " ") == 1 { printf "%.0f\n", $NF; exit }' || true
}

# The role of a batcher in its shard now, from batcher_current_role (1 primary, 2 secondary): primary,
# secondary, or nothing when it is down or its metrics do not answer
batcher_role() {
  local key="batcher${1}-${2}" value
  if [ -e "${TEST_DIR}/down/${key}" ]; then
    return 0
  fi
  value=$(metric_value "$key" batcher_current_role)
  case "$value" in
    1) echo primary ;;
    2) echo secondary ;;
  esac
}

# Reads one node and adds its numbers to the CSVs of the run: resources.csv (memory, heap, fds,
# goroutines, threads) and delivery.csv (what a router forwarded to a shard, what a batcher received)
sample_node() {
  local key=$1 text
  text=$(scrape_node "$key")
  if [ -z "$text" ]; then
    return 0
  fi
  echo "$text" | awk -v now="$(date +%s)" -v node="$key" \
    -v resources="${TEST_DIR}/resources.csv" -v delivery="${TEST_DIR}/delivery.csv" '
    function label(line, name,   rest) {
      rest = line
      if (index(rest, name "=\"") == 0) return ""
      sub(".*" name "=\"", "", rest)
      sub("\".*", "", rest)
      return rest
    }
    /^process_start_time_seconds / { start = $NF }
    /^process_resident_memory_bytes / { rss = $NF }
    /^go_memstats_heap_inuse_bytes / { heap = $NF }
    /^process_open_fds / { fds = $NF }
    /^go_goroutines / { goroutines = $NF }
    /^go_threads / { threads = $NF }
    /^router_requests_forwarded\{/ {
      if (label($0, "shard_id") != "consensus") {
        rows++; kind[rows] = "forwarded"; party[rows] = label($0, "party_id"); shard[rows] = label($0, "shard_id"); value[rows] = $NF
      }
    }
    /^batcher_router_txs_total\{/ {
      rows++; kind[rows] = "received"; party[rows] = label($0, "party_id"); shard[rows] = label($0, "shard_id"); value[rows] = $NF
    }
    END {
      if (start == "") exit
      printf "%d,%s,%.0f,%.0f,%.0f,%.0f,%.0f,%.0f\n", now, node, start, rss, heap, fds, goroutines, threads >> resources
      for (i = 1; i <= rows; i++) {
        printf "%d,%s,%.0f,%s,%s,%s,%.0f\n", now, node, start, kind[i], party[i], shard[i], value[i] >> delivery
      }
    }' || true
}

# Reads every node that is up, at most once every RESOURCE_SAMPLE_INTERVAL seconds
sample_all_nodes_if_due() {
  local now
  now=$(date +%s)
  if [ $((now - ${LAST_SAMPLE_TIME:-0})) -lt "$RESOURCE_SAMPLE_INTERVAL" ]; then
    return 0
  fi
  LAST_SAMPLE_TIME=$now
  sample_all_nodes
}

sample_all_nodes() {
  local pid_file key
  for pid_file in "${TEST_DIR}"/pids/*.pid; do
    key=$(basename "$pid_file" .pid)
    # A node the runner took down on purpose does not answer (a frozen one would only delay us)
    if [ -e "${TEST_DIR}/down/${key}" ] || ! kill -0 "$(cat "$pid_file")" 2> /dev/null; then
      continue
    fi
    sample_node "$key"
  done
}

# Saves the stacks of all goroutines of a node (pprof, needs Operations.Profile.Enabled), gzipped,
# in ${TEST_DIR}/goroutines. $2 says why: before-kill, stop-hung, end
save_goroutine_dump() {
  local key=$1 reason=$2 url file
  url=$(node_ops_url "$key")
  if [ -z "$url" ]; then
    return 0
  fi
  mkdir -p "${TEST_DIR}/goroutines"
  file="${TEST_DIR}/goroutines/${key}-$(date +%H%M%S)-${reason}.txt"
  if curl -sf -m 10 -o "$file" "${url}/debug/pprof/goroutine?debug=2" 2> /dev/null; then
    gzip -f "$file" || true
  else
    rm -f "$file"
  fi
}

# At the end of the run: one last reading of every node, which is exact since no txs flow any more,
# and the goroutine stacks of every node
collect_final_node_data() {
  local pid_file key
  sample_all_nodes
  for pid_file in "${TEST_DIR}"/pids/*.pid; do
    key=$(basename "$pid_file" .pid)
    if kill -0 "$(cat "$pid_file")" 2> /dev/null; then
      save_goroutine_dump "$key" end
    fi
  done
}

# Waits until a restarted assembler has the height of the other assemblers (within CATCH_UP_TOLERANCE
# blocks, as they keep growing). The assembler sets its block counter to its ledger height at start, so
# assembler_ledger_blocks_count_total is its height. A node that does not catch up in CATCH_UP_TIMEOUT
# seconds fails the run. Without a reading of the other assemblers there is nothing to compare with.
wait_assembler_caught_up() {
  local name=$1 key=$2 start now mine peers_max peer_key peer_height pid_file
  start=$(date +%s)
  while true; do
    mine=$(metric_value "$key" assembler_ledger_blocks_count_total)
    peers_max=""
    for pid_file in "${TEST_DIR}"/pids/assembler*.pid; do
      peer_key=$(basename "$pid_file" .pid)
      if [ "$peer_key" = "$key" ] || [ -e "${TEST_DIR}/down/${peer_key}" ]; then
        continue
      fi
      peer_height=$(metric_value "$peer_key" assembler_ledger_blocks_count_total)
      if [ -n "$peer_height" ] && { [ -z "$peers_max" ] || [ "$peer_height" -gt "$peers_max" ]; }; then
        peers_max=$peer_height
      fi
    done
    now=$(date +%s)
    if [ -z "$peers_max" ]; then
      runner_log "${name}: no other assembler to compare its height with, not waiting"
      return 0
    fi
    if [ -n "$mine" ] && [ "$mine" -ge $((peers_max - CATCH_UP_TOLERANCE)) ]; then
      echo "${key} $((now - start))" >> "${TEST_DIR}/catch_up_times"
      runner_log "${name} caught up in $((now - start))s (${mine} blocks, the others have up to ${peers_max})"
      return 0
    fi
    if [ $((now - start)) -ge "$CATCH_UP_TIMEOUT" ]; then
      report_node_failure "${name} did not catch up with the other assemblers within ${CATCH_UP_TIMEOUT}s (${mine:-no reading} blocks, the others have up to ${peers_max})"
      return 1
    fi
    sleep 2
  done
}

# Sets CATCH_UP_NOTE for the summary
catch_up_report() {
  CATCH_UP_NOTE="no assembler was restarted"
  if [ -s "${TEST_DIR}/catch_up_times" ]; then
    CATCH_UP_NOTE=$(awk '{ n++; sum += $2; if ($2 > max) max = $2 }
      END { printf "%d assembler restarts, average %.0fs, longest %ds", n, sum / n, max }' "${TEST_DIR}/catch_up_times")
  fi
}

# Writes ${RESULTS_DIR}/resource-growth.txt, one line per process lifetime (a restart resets the
# numbers) with how much memory, fds, goroutines and threads grew from its first to its last reading,
# (the first 60s of it left out), and sets RESOURCES_NOTE for the summary. A lifetime is flagged when its goroutines or fds ended
# at least 50% higher, and 100 / 50 more, than they started, after 6 or more readings. This is
# only a report: load and connections change these numbers too.
resource_growth_report() {
  local csv="${TEST_DIR}/resources.csv" table="${TEST_DIR}/resource-growth.tmp"
  RESOURCES_NOTE="no readings"
  if [ ! -s "$csv" ]; then
    return 0
  fi
  # The first 60s after a start are left out: a node that reconnects to its peers has more
  # goroutines and fds after a minute than at its start, which is no leak
  awk -F, 'NR > 1 {
      if ($1 - $3 < 60) next
      k = $2 SUBSEP $3
      if (!(k in n)) { order[++m] = k; node[k] = $2; t0[k] = $1; r0[k] = $4; h0[k] = $5; f0[k] = $6; g0[k] = $7; th0[k] = $8 }
      n[k]++; t1[k] = $1; r1[k] = $4; h1[k] = $5; f1[k] = $6; g1[k] = $7; th1[k] = $8
    }
    END {
      for (i = 1; i <= m; i++) {
        k = order[i]
        if (n[k] < 2 || t1[k] - t0[k] < 60) continue
        flag = ""
        if (n[k] >= 6 && ((g1[k] >= 1.5 * g0[k] && g1[k] - g0[k] >= 100) || (f1[k] >= 1.5 * f0[k] && f1[k] - f0[k] >= 50))) flag = "FLAG"
        printf "%s %d %d %.1f %.1f %d %d %d %d %d %d %d %s\n", node[k], t1[k] - t0[k], n[k], (r1[k] - r0[k]) / 1048576, (h1[k] - h0[k]) / 1048576, f1[k] - f0[k], g1[k] - g0[k], th1[k] - th0[k], f0[k], f1[k], g0[k], g1[k], flag
      }
    }' "$csv" > "$table"
  {
    echo "Growth of each process lifetime of each node, from its first to its last reading (a restart starts a new one)."
    echo "Only lifetimes of 60s or more are listed. FLAG: goroutines or fds ended 50% or more above their start (100 / 50 more at least)."
    printf '%-14s %9s %7s %9s %9s %6s %11s %8s %s\n' node lifetime_s reads rss_MB heap_MB fds goroutines threads "fds first->last, goroutines first->last"
    awk '{ printf "%-14s %9d %7d %9s %9s %6d %11d %8d fds %d->%d, goroutines %d->%d %s\n", $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13 }' "$table"
  } > "${TEST_DIR}/resource-growth.txt"
  local lifetimes worst_g worst_f worst_r flagged
  lifetimes=$(wc -l < "$table" | tr -d ' ')
  if [ "$lifetimes" -eq 0 ]; then
    RESOURCES_NOTE="too short to measure growth, readings in resources.csv"
    rm -f "$table"
    return 0
  fi
  worst_g=$(sort -k7,7 -n -r "$table" | head -1 | awk '{ printf "goroutines %+d (%s)", $7, $1 }')
  worst_f=$(sort -k6,6 -n -r "$table" | head -1 | awk '{ printf "fds %+d (%s)", $6, $1 }')
  worst_r=$(sort -k4,4 -n -r "$table" | head -1 | awk '{ printf "memory %+.0f MB (%s)", $4, $1 }')
  flagged=$(awk '$13 == "FLAG" { print $1 }' "$table" | sort | uniq -c | awk '{ printf "%s%s x%d", sep, $2, $1; sep = ", " }')
  RESOURCES_NOTE="${lifetimes} process lifetimes, largest growth in one: ${worst_g}, ${worst_f}, ${worst_r}; flagged: ${flagged:-none}"
  rm -f "$table"
}

# Writes ${RESULTS_DIR}/delivery-paths.txt and sets DELIVERY_NOTE: for every path (the router of a
# party to the batcher of a shard), what the router forwarded and what the batcher received. A
# router answers SUCCESS once its send returns, so a gap (forwarded above received) is a tx that
# was acknowledged and never arrived. A router and a batcher count from zero at every restart, so
# the last reading of each process lifetime is added up. The last reading of a process that was
# stopped is taken just before the stop, so a few txs of the gap per kill are only that delay: this
# is a report, not a pass criterion.
delivery_report() {
  local csv="${TEST_DIR}/delivery.csv"
  DELIVERY_NOTE="no readings"
  if [ ! -s "$csv" ]; then
    return 0
  fi
  awk -F, 'NR > 1 {
      k = $2 SUBSEP $3 SUBSEP $4 SUBSEP $5 SUBSEP $6
      last[k] = $7; kind[k] = $4; path[k] = $5 SUBSEP $6
    }
    END {
      for (k in last) {
        if (kind[k] == "forwarded") fwd[path[k]] += last[k]; else rcv[path[k]] += last[k]
        paths[path[k]] = 1
      }
      for (p in paths) {
        split(p, ps, SUBSEP)
        printf "%d %d %d %d %d\n", ps[1], ps[2], fwd[p], rcv[p], fwd[p] - rcv[p]
      }
    }' "$csv" | sort -n -k1,1 -k2,2 > "${TEST_DIR}/delivery.tmp"
  {
    echo "Per path: what the router of a party forwarded to a shard, and what the batcher of that party and shard received."
    echo "A gap above 0 is txs the router counted as sent that the batcher never counted (a few per kill are only the delay of the last reading)."
    awk '{ printf "router %d -> shard %d: forwarded %d, batcher %d-%d received %d, gap %+d\n", $1, $2, $3, $1, $2, $4, $5 }' "${TEST_DIR}/delivery.tmp"
  } > "${TEST_DIR}/delivery-paths.txt"
  DELIVERY_NOTE=$(awk '{ f += $3; r += $4; if ($5 > 0) { pos++ } if ($5 > max) { max = $5; maxp = $1 "->" $2 } }
    END { printf "forwarded %d, received %d, gap %+d (largest on router->shard %s: %d), see delivery-paths.txt", f, r, f - r, (maxp == "" ? "none" : maxp), max + 0 }' "${TEST_DIR}/delivery.tmp")
  rm -f "${TEST_DIR}/delivery.tmp"
}
