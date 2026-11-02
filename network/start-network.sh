#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Starts a local westend-local network with N BLS-BEEFY validators (Alice..) and, optionally, a
# non-validator full node for the relayer. Based on polkadot-sdk's BLS-BEEFY zombienet test, but
# keeps the nodes running and records them in <dir>/network.json for stop-network.sh and
# node-ctl.sh.
#
# Usage: network/start-network.sh [-n N] [--full-node] [--polkadot BIN] [--dir DIR]
#                                 [--regen] [--wait-beefy SECS | --no-wait]
#
#   -n N            validators, 1..6 (default 5). The chain spec is generated for exactly N.
#   --full-node     also start a non-validator archive node ("full").
#   --polkadot BIN  node binary (default $POLKADOT_BIN or <repo>/../polkadot-sdk/target/release/polkadot),
#                   built with `--features bls-beefy-experimental,fast-runtime`.
#   --dir DIR       network directory (default network/run, git-ignored). Each node's directory
#                   in it (data, key, log) is recreated on start, so every start is a new chain.
#   --regen         always regenerate the chain spec (it is also regenerated when missing, when N
#                   changed, or when the binary is newer than the spec: the spec embeds its Wasm).
#   --wait-beefy SECS  wait up to SECS seconds for BEEFY to finalize a block (default 180).
#   --no-wait       return once RPC is up.
#
# Ports: validator i (0-based) uses p2p 30333+i, rpc 9944+i and prometheus 9615+i; the full node
# takes the next slot. Override the bases with P2P_BASE / RPC_BASE / PROM_BASE.
# Validators run with --insecure-validator-i-know-what-i-do: containers lack the PVF sandbox
# (seccomp/landlock/namespaces) that Secure Validator Mode requires. Local dev network only.
# EXTRA_NODE_ARGS is appended to every node's arguments.
# GEN_CHAINSPEC_BIN runs a built gen-chainspec instead of `cargo run` (the Docker image sets it).
# Stop with network/stop-network.sh; stop/start single nodes with network/node-ctl.sh.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

N=5
FULL_NODE=false
POLKADOT="${POLKADOT_BIN:-$REPO_DIR/../polkadot-sdk/target/release/polkadot}"
NET_DIR="$SCRIPT_DIR/run"
REGEN=false
WAIT_BEEFY=180
P2P_BASE="${P2P_BASE:-30333}"
RPC_BASE="${RPC_BASE:-9944}"
PROM_BASE="${PROM_BASE:-9615}"
read -r -a EXTRA <<<"${EXTRA_NODE_ARGS:-}"

while [ $# -gt 0 ]; do
	case "$1" in
		-n) N="$2"; shift 2 ;;
		--full-node) FULL_NODE=true; shift ;;
		--polkadot) POLKADOT="$2"; shift 2 ;;
		--dir) NET_DIR="$2"; shift 2 ;;
		--regen) REGEN=true; shift ;;
		--wait-beefy) WAIT_BEEFY="$2"; shift 2 ;;
		--no-wait) WAIT_BEEFY=0; shift ;;
		-h|--help) sed -n '3,28p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) die "unknown argument: $1" ;;
	esac
done

SEEDS=(alice bob charlie dave eve ferdie)
[[ "$N" =~ ^[1-6]$ ]] || die "-n must be 1..6 (dev seeds alice..ferdie), got $N"
[ -x "$POLKADOT" ] || die "polkadot binary not found at $POLKADOT
build it in ../polkadot-sdk with: cargo build -p polkadot --release --features bls-beefy-experimental,fast-runtime"
POLKADOT="$(cd "$(dirname "$POLKADOT")" && pwd)/$(basename "$POLKADOT")"
mkdir -p "$NET_DIR"
NET_DIR="$(cd "$NET_DIR" && pwd)"
STATE="$NET_DIR/network.json"

if [ -f "$STATE" ] && [ -n "$(alive_pids "$STATE")" ]; then
	die "a network from $STATE is still running (pids: $(alive_pids "$STATE")); run network/stop-network.sh first"
fi

# --- chain spec -------------------------------------------------------------------------------
SPEC_DIR="$NET_DIR/chainspec"
RAW="$SPEC_DIR/raw.json"
spec_n() { python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["validators"]))' "$SPEC_DIR/authorities.json" 2>/dev/null || echo 0; }
if $REGEN || [ ! -f "$RAW" ] || [ "$(spec_n)" != "$N" ] || [ "$POLKADOT" -nt "$RAW" ]; then
	log "generating chain spec for $N validators"
	if [ -n "${GEN_CHAINSPEC_BIN:-}" ]; then
		"$GEN_CHAINSPEC_BIN" --polkadot "$POLKADOT" -n "$N" --out "$SPEC_DIR" >/dev/null
	else
		cargo run -q --release --manifest-path "$SCRIPT_DIR/gen-chainspec/Cargo.toml" -- \
			--polkadot "$POLKADOT" -n "$N" --out "$SPEC_DIR" >/dev/null
	fi
else
	log "reusing chain spec $RAW"
fi

# --- nodes ------------------------------------------------------------------------------------
NODES_JSON="$NET_DIR/.nodes.jsonl"
: >"$NODES_JSON"
BOOTNODE=""

# start_node NAME ROLE INDEX [extra args...]
start_node() {
	local name="$1" role="$2" idx="$3"; shift 3
	local base="$NET_DIR/$name" p2p=$((P2P_BASE + idx)) rpc=$((RPC_BASE + idx)) prom=$((PROM_BASE + idx))
	port_free "$p2p" || die "p2p port $p2p is in use"
	port_free "$rpc" || die "rpc port $rpc is in use"
	rm -rf "$base"
	mkdir -p "$base"
	"$POLKADOT" key generate-node-key --file "$base/node-key" 2>/dev/null
	local peer
	peer="$("$POLKADOT" key inspect-node-key --file "$base/node-key")"

	local args=(--chain "$RAW" --base-path "$base/data" --node-key-file "$base/node-key"
		--name "$name" --port "$p2p" --rpc-port "$rpc" --prometheus-port "$prom" --rpc-cors all
		--no-telemetry --no-mdns --log "beefy=debug" "$@")
	[ -n "$BOOTNODE" ] && args+=(--bootnodes "$BOOTNODE")
	[ ${#EXTRA[@]} -gt 0 ] && args+=("${EXTRA[@]}")

	local pid
	pid="$(launch "$POLKADOT" "$base/node.log" "${args[@]}")"
	[ -z "$BOOTNODE" ] && BOOTNODE="/ip4/127.0.0.1/tcp/$p2p/p2p/$peer"
	python3 - "$name" "$role" "$pid" "$p2p" "$rpc" "$peer" "$base" "${args[@]}" >>"$NODES_JSON" <<'EOF'
import json, sys
name, role, pid, p2p, rpc, peer, base, *args = sys.argv[1:]
print(json.dumps({
    "name": name, "role": role, "pid": int(pid), "p2p_port": int(p2p), "rpc_port": int(rpc),
    "rpc_url": f"ws://127.0.0.1:{rpc}", "peer_id": peer,
    "multiaddr": f"/ip4/127.0.0.1/tcp/{p2p}/p2p/{peer}",
    "base_path": base, "log": f"{base}/node.log", "args": args,
}))
EOF
	log "started $name ($role) pid $pid rpc $rpc p2p $p2p peer $peer"
}

for ((i = 0; i < N; i++)); do
	start_node "${SEEDS[$i]}" validator "$i" "--${SEEDS[$i]}" --validator --insecure-validator-i-know-what-i-do
done
# Archive state so the relayer can call runtime APIs (validator set) at old blocks during backfill.
$FULL_NODE && start_node full full "$N" --state-pruning archive --blocks-pruning archive

python3 - "$NODES_JSON" "$STATE" "$POLKADOT" "$RAW" "$N" <<'EOF'
import json, sys
nodes_file, state, binary, spec, n = sys.argv[1:]
nodes = [json.loads(l) for l in open(nodes_file) if l.strip()]
json.dump({"binary": binary, "chain_spec": spec, "validators": int(n), "nodes": nodes},
          open(state, "w"), indent=2)
EOF
rm -f "$NODES_JSON"
log "wrote $STATE"

# --- readiness --------------------------------------------------------------------------------
for name in $(state_field "$STATE" name); do
	wait_rpc "$(state_field "$STATE" rpc_port "$name")" 60 "$(state_field "$STATE" pid "$name")" ||
		die "$name did not come up; see $(state_field "$STATE" log "$name")"
done
log "all RPC endpoints up"

if [ "$WAIT_BEEFY" -gt 0 ]; then
	RPC0="$(state_field "$STATE" rpc_port | head -1)"
	log "waiting up to ${WAIT_BEEFY}s for BEEFY finality (needs > 2/3 of $N validators online)"
	for ((t = 0; t < WAIT_BEEFY; t += 2)); do
		num="$(beefy_finalized_number "$RPC0")"
		if [ "${num:-0}" -gt 0 ]; then
			log "BEEFY finalized block #$num"
			exit 0
		fi
		sleep 2
	done
	die "BEEFY did not finalize within ${WAIT_BEEFY}s; nodes left running (network/stop-network.sh to stop)"
fi
