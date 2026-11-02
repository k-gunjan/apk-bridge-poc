#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Stops every node recorded in <dir>/network.json (default network/run).
# Usage: network/stop-network.sh [--dir DIR] [--clean]
#   --clean also deletes each node's directory (data, key, log) and network.json; the chain spec
#   is kept.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

NET_DIR="$SCRIPT_DIR/run"
CLEAN=false
while [ $# -gt 0 ]; do
	case "$1" in
		--dir) NET_DIR="$2"; shift 2 ;;
		--clean) CLEAN=true; shift ;;
		*) die "unknown argument: $1" ;;
	esac
done
STATE="$NET_DIR/network.json"
[ -f "$STATE" ] || die "no $STATE"

for name in $(state_field "$STATE" name); do
	pid="$(state_field "$STATE" pid "$name")"
	if pid_alive "$pid"; then
		stop_pid "$pid"
		log "stopped $name (pid $pid)"
	fi
done

if $CLEAN; then
	for base in $(state_field "$STATE" base_path); do rm -rf "$base"; done
	rm -f "$STATE"
	log "removed node data"
fi
