#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Publishes the source of every contract in deploy/<net>.json to an explorer, so that calls and events decode.
#
#   script/verify.sh <net> sourcify                                         e.g. Sepolia (no API key)
#   script/verify.sh <net> blockscout https://blockscout-testnet.polkadot.io/api/   Passeo Asset Hub
#
# Each contract is verified with the compiler profile it was built with (foundry.toml) and its library links. On
# Blockscout the constructor arguments are read from the creation transaction: forge's guess fails for linked contracts.
# The line tables of G2Lines/HubG2Lines are data contracts without source and are not verified.
set -uo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 2 ] || { sed -n 3,9p "$0"; exit 1; }
CFG=deploy/$1.json VER=$2 URL=${3:-}
[ "$VER" != blockscout ] || [ -n "$URL" ] || { echo "blockscout needs its API url" >&2; exit 1; }
RPC=$(jq -r .rpc "$CFG")
CHAIN=$(cast chain-id --rpc-url "$RPC")

addr() { jq -r "[paths(objects and has(\"address\")) as \$p | select(\$p[-1]==\"$1\") | getpath(\$p).address][0]" "$CFG"; }
src() { [ "$1" = BitmaskTables ] && echo src/core/poly/BitmaskSum.sol || find src -name "$1.sol" | head -1; }
profile() {
	case $(src "$1") in
	src/hub/bls12381/* | src/hub/bw6767/* | src/hub/PassetHubBlsAggSigVerifier.sol) echo passethub 1000000 ;;
	src/evm/ApkVerifier.sol) echo verifier 100 ;;
	*) echo default 600 ;;
	esac
}
# The verifiers are compiled against Pairing and Msm; on the Hub, HubPairing and HubMsm are linked in their place.
libs() {
	case $1 in
	Pairing) echo "src/core/bw6767/FinalExp.sol:FinalExp:$(addr FinalExp)" ;;
	HubPairing) echo "src/hub/bw6767/HubFinalExp.sol:HubFinalExp:$(addr HubFinalExp)" ;;
	PassetHubBlsAggSigVerifier) echo "src/hub/bls12381/Pairing381.sol:Pairing381:$(addr Pairing381)" ;;
	ApkVerifier) echo "src/core/bw6767/Pairing.sol:Pairing:$(addr Pairing) src/core/bw6767/Msm.sol:Msm:$(addr Msm)" ;;
	PassetHubApkVerifier) echo "src/core/bw6767/Pairing.sol:Pairing:$(addr HubPairing) src/core/bw6767/Msm.sol:Msm:$(addr HubMsm)" ;;
	esac
}
# Constructor arguments: the creation input after the creation code.
args() {
	local tx code
	tx=$(curl -s "${URL%/api/}/api/v2/addresses/$2" | jq -r .creation_transaction_hash)
	code=$(jq -r .bytecode.object "out/$(basename "$(src "$1")")/$1.json")
	local input
	input=$(cast tx "$tx" input --rpc-url "$RPC")
	echo "0x${input:${#code}}"
}

fail=0
for n in $(jq -r '[paths(objects and has("address"))[-1]] | .[]' "$CFG"); do
	a=$(addr "$n")
	read -r prof runs <<<"$(profile "$n")"
	opts=(--chain-id "$CHAIN" --rpc-url "$RPC" --compiler-version 0.8.30 --evm-version prague
		--compilation-profile "$prof" --num-of-optimizations "$runs" --verifier "$VER" --watch)
	[ -n "$URL" ] && opts+=(--verifier-url "$URL")
	for l in $(libs "$n"); do opts+=(--libraries "$l"); done
	if [ "$VER" = blockscout ]; then opts+=(--constructor-args "$(args "$n" "$a")"); else opts+=(--guess-constructor-args); fi
	out=$(forge verify-contract "$a" "$(src "$n"):$n" "${opts[@]}" 2>&1)
	if grep -qE 'successfully verified|already verified' <<<"$out"; then
		echo "ok    $n $a"
	else
		echo "FAIL  $n $a: $(grep -E 'Error' <<<"$out" | tail -1)"
		fail=1
	fi
done
exit $fail
