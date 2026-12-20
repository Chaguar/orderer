#!/usr/bin/env bash
#
# Copyright IBM Corp. All Rights Reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Starts the processes of a single-party evaluation on this machine.
# See docs/single-party-evaluation.md.
#
# usage: scripts/single_party_eval.sh <command> <armageddon output dir> [args]
#
#   party <id>                    start every node of party <id> (a real party, or one party of a full network)
#   peers <real id> [mock flags]  start the consenters of all other parties and `armageddon mockParty`;
#                                 extra flags go to mockParty, e.g. --roles=1:primary --criticalPath
#   baseline <real id>            start every node of all other parties as real binaries, without assemblers
#                                 (the packed baseline)
#   cpu                           sample the CPU use of the processes started here every 5s, until Ctrl-C
#   stop                          stop the processes started here
#
# The binaries are taken from ./bin (make binary), or from PATH.
# Logs and pid files go to <output dir>/eval/. Each node started here gets its own store under
# ${EVAL_STORE:-<output dir>/eval/store} (point it at an SSD or tmpfs), since co-located nodes would
# otherwise share the store path of the generated configs.
set -euo pipefail

PATH="$(cd "$(dirname "$0")/.." && pwd)/bin:${PATH}"

usage() {
  sed -n '9,23p' "$0" | sed 's/^# \{0,1\}//'
  exit 1
}

[[ $# -ge 2 ]] || usage
cmd="$1"
dir="$(cd "$2" && pwd)"
shift 2
evaldir="${dir}/eval"
store="${EVAL_STORE:-${evaldir}/store}"
mkdir -p "${evaldir}/conf"

# start <name> <command...>: run a command in the background with its own log and pid file.
start() {
  local name="$1"
  shift
  if [[ -f "${evaldir}/${name}.pid" ]] && kill -0 "$(cat "${evaldir}/${name}.pid")" 2>/dev/null; then
    echo "${name} is already running" >&2
    return
  fi
  "$@" >"${evaldir}/${name}.log" 2>&1 &
  echo $! >"${evaldir}/${name}.pid"
  echo "started ${name} (pid $!), log: ${evaldir}/${name}.log"
}

# parties: the party IDs found in the config directory.
parties() {
  find "${dir}/config" -maxdepth 1 -type d -name 'party*' | sed 's/.*party//' | sort -n
}

# start_node <party> <role> <config file>
start_node() {
  local party="$1" role="$2" conf="$3"
  local name
  name="party${party}-$(basename "${conf}" .yaml | sed 's/^local_config_//')"
  mkdir -p "${store}/${name}"
  sed -E -e "s#^([[:space:]]+Location:).*#\1 ${store}/${name}#" \
    -e "s#^([[:space:]]+WALDir:).*#\1 ${store}/${name}/wal#" "${conf}" >"${evaldir}/conf/${name}.yaml"
  start "${name}" arma "${role}" --config="${evaldir}/conf/${name}.yaml"
}

start_party_nodes() {
  local party="$1" with_assembler="$2"
  local pdir="${dir}/config/party${party}"
  [[ -d "${pdir}" ]] || { echo "no config for party ${party} in ${dir}/config" >&2; exit 1; }
  start_node "${party}" consensus "${pdir}/local_config_consenter.yaml"
  for b in "${pdir}"/local_config_batcher*.yaml; do
    start_node "${party}" batcher "${b}"
  done
  start_node "${party}" router "${pdir}/local_config_router.yaml"
  if [[ "${with_assembler}" == "yes" ]]; then
    start_node "${party}" assembler "${pdir}/local_config_assembler.yaml"
  fi
}

case "${cmd}" in
  party)
    [[ $# -eq 1 ]] || usage
    start_party_nodes "$1" yes
    ;;
  peers)
    [[ $# -ge 1 ]] || usage
    real="$1"
    shift
    for p in $(parties); do
      [[ "${p}" == "${real}" ]] && continue
      start_node "${p}" consensus "${dir}/config/party${p}/local_config_consenter.yaml"
    done
    start mockparty armageddon mockParty --configDir="${dir}/config" --realParty="${real}" \
      --storageDir="${store}/mockparty" "$@"
    ;;
  baseline)
    [[ $# -eq 1 ]] || usage
    for p in $(parties); do
      [[ "${p}" == "$1" ]] && continue
      start_party_nodes "${p}" no
    done
    ;;
  cpu)
    # CPU use over each 5s window, from the utime+stime ticks in /proc/<pid>/stat.
    cores="$(nproc)"
    hz="$(getconf CLK_TCK)"
    ticks() {
      cat "${evaldir}"/*.pid 2>/dev/null | while read -r pid; do
        [[ -r "/proc/${pid}/stat" ]] && awk '{print $14 + $15}' "/proc/${pid}/stat"
      done | awk '{s += $1} END {print s + 0}'
    }
    echo "time cpu% (100 = one core; this machine has ${cores} cores)"
    prev="$(ticks)"
    while true; do
      sleep 5
      now="$(ticks)"
      echo "$(date +%T) $(( (now - prev) * 100 / (5 * hz) ))"
      prev="${now}"
    done
    ;;
  stop)
    for f in "${evaldir}"/*.pid; do
      [[ -e "${f}" ]] || continue
      pid="$(cat "${f}")"
      kill "${pid}" 2>/dev/null && echo "stopped $(basename "${f}" .pid) (pid ${pid})"
      rm -f "${f}"
    done
    ;;
  *)
    usage
    ;;
esac
