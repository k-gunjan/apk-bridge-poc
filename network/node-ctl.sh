#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Stops, starts or restarts one node of a network started by start-network.sh, reusing its
# recorded arguments, database and node key (so its peer id stays the same).
# Usage: network/node-ctl.sh stop|start|restart|status NAME [--dir DIR]   (--dir after NAME)
#   e.g. network/node-ctl.sh stop eve
# `status` exits 1 when the node is stopped.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

[ $# -ge 2 ] || die "usage: $0 stop|start|restart|status NAME [--dir DIR]"
CMD="$1" NAME="$2"; shift 2
NET_DIR="$SCRIPT_DIR/run"
[ "${1:-}" = "--dir" ] && NET_DIR="$2"
STATE="$NET_DIR/network.json"
[ -f "$STATE" ] || die "no $STATE"
PID="$(state_field "$STATE" pid "$NAME")"
[ -n "$PID" ] || die "no node named $NAME in $STATE"

do_stop() {
	if pid_alive "$PID"; then
		stop_pid "$PID"
		log "stopped $NAME (pid $PID)"
	else
		log "$NAME is not running"
	fi
}

do_start() {
	pid_alive "$PID" && die "$NAME is already running (pid $PID)"
	local bin logf rpc
	bin="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["binary"])' "$STATE")"
	logf="$(state_field "$STATE" log "$NAME")"
	rpc="$(state_field "$STATE" rpc_port "$NAME")"
	mapfile -t args < <(python3 - "$STATE" "$NAME" <<'EOF'
import json, sys
for n in json.load(open(sys.argv[1]))["nodes"]:
    if n["name"] == sys.argv[2]:
        print("\n".join(n["args"]))
EOF
)
	port_free "$rpc" || die "rpc port $rpc is in use"
	PID="$(launch "$bin" "$logf" "${args[@]}")"
	set_pid "$STATE" "$NAME" "$PID"
	wait_rpc "$rpc" 60 "$PID" || die "$NAME did not come up; see $logf"
	log "started $NAME (pid $PID, rpc $rpc)"
}

case "$CMD" in
	stop) do_stop ;;
	start) do_start ;;
	restart) do_stop; do_start ;;
	status) if pid_alive "$PID"; then echo "running $PID"; else echo "stopped"; exit 1; fi ;;
	*) die "unknown command: $CMD" ;;
esac
