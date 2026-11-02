# SPDX-License-Identifier: Apache-2.0
# Helpers shared by start-network.sh, stop-network.sh and node-ctl.sh. Linux only (/proc, setsid);
# needs bash 4+, curl and python3 (no jq, ss or GNU-only grep flags).

log() { echo "[$(date +%H:%M:%S)] $*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# rpc PORT METHOD [JSON_PARAMS] -> JSON `result` (compact), empty on failure.
rpc() {
	local port="$1" method="$2" params="${3:-[]}"
	curl -s --max-time 5 -H 'Content-Type: application/json' \
		-d "{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"$method\",\"params\":$params}" \
		"http://127.0.0.1:$port" 2>/dev/null |
		python3 -c 'import json,sys
try: r = json.load(sys.stdin)["result"]
except Exception: sys.exit(1)
print(r if isinstance(r, str) else json.dumps(r))' 2>/dev/null || true
}

# Block number of BEEFY's finalized head (0 until the first BEEFY justification).
beefy_finalized_number() {
	local port="$1" hash
	hash="$(rpc "$port" beefy_getFinalizedHead)"
	[ -n "$hash" ] || { echo 0; return; }
	rpc "$port" chain_getHeader "[\"$hash\"]" |
		python3 -c 'import json,sys; print(int(json.load(sys.stdin)["number"], 16))' 2>/dev/null || echo 0
}

# wait_rpc PORT [TIMEOUT] [PID]: fails early if PID exits.
wait_rpc() {
	local port="$1" timeout="${2:-60}" pid="${3:-}" t
	for ((t = 0; t < timeout; t++)); do
		[ -n "$(rpc "$port" system_health)" ] && return 0
		[ -n "$pid" ] && ! pid_alive "$pid" && return 1
		sleep 1
	done
	return 1
}

# True if nothing listens on 127.0.0.1:PORT.
port_free() { ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# launch BIN LOG ARGS... -> prints the pid. The node is detached (own session, no tty, nohup),
# so it outlives this shell and the `docker exec` that started it.
launch() {
	local bin="$1" logf="$2"; shift 2
	setsid nohup "$bin" "$@" >>"$logf" 2>&1 </dev/null &
	echo $!
}

# state_field STATE FIELD [NAME] -> one value per node (or the named node's value).
state_field() {
	python3 - "$@" <<'EOF'
import json, sys
state, field, *name = sys.argv[1:]
for n in json.load(open(state))["nodes"]:
    if not name or n["name"] == name[0]:
        v = n[field]
        print(json.dumps(v) if isinstance(v, (list, dict)) else v)
EOF
}

# PIDs from STATE that are still running polkadot.
alive_pids() {
	local pid out=()
	for pid in $(state_field "$1" pid 2>/dev/null); do
		pid_alive "$pid" && out+=("$pid")
	done
	echo "${out[*]:-}"
}

pid_alive() { kill -0 "$1" 2>/dev/null && grep -q polkadot "/proc/$1/cmdline" 2>/dev/null; }

# stop_pid PID [TIMEOUT]: SIGTERM, then SIGKILL after TIMEOUT seconds.
stop_pid() {
	local pid="$1" timeout="${2:-20}" t
	pid_alive "$pid" || return 0
	kill "$pid" 2>/dev/null || true
	for ((t = 0; t < timeout * 5; t++)); do
		pid_alive "$pid" || return 0
		sleep 0.2
	done
	kill -9 "$pid" 2>/dev/null || true
}

# set_pid STATE NAME PID: record a node's new pid after a restart.
set_pid() {
	python3 - "$@" <<'EOF'
import json, sys
state, name, pid = sys.argv[1:]
s = json.load(open(state))
for n in s["nodes"]:
    if n["name"] == name:
        n["pid"] = int(pid)
json.dump(s, open(state, "w"), indent=2)
EOF
}
