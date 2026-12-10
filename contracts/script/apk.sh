#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Deploys the contract tree of deploy/<net>.json, or checks or sends one relay transaction to its BeefyClient.
# The config's "chain" picks the verifiers: evm (EIP-2537 precompiles, ApkVerifier) or passethub (precompile-free,
# PassetHubApkVerifier); the tree under BeefyClient must use that chain's names.
#
#   script/apk.sh deploy <net>                                 nodes with "deploy": true, children first
#   script/apk.sh reset  <net>                                 every node back to "deploy": true (a new anvil)
#   script/apk.sh tx     <net> sig|apk|submit|keyset [--send]  with the config's txData file; keyset --send first builds
#                                                              the bitmask table of the keyset's domain size (BitmaskTables)
#   script/apk.sh tx     <net> apk-steps [--send]              apk in one transaction per step (chain evm), for chains
#                                                              that cap a transaction's gas, such as Ethereum (2^24)
#
# txData (required) is a generated fixture or a copy of a relayer tx_data file, kept in test/fixtures (forge may read
# there); fixtures and the relayer share one verifier key (the default seed). Without --send, tx is a call and a gas
# estimate on the node; with it, a transaction.
# Signer, from .env (ENV_FILE to use another file): PRIVATE_KEY, or MNEMONIC (MNEMONIC_INDEX), or a Foundry keystore
# (ETH_KEYSTORE_ACCOUNT; password file ETH_PASSWORD, asked for if unset), or SENDER=<unlocked anvil account>.
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -ge 2 ] || { sed -n 3,17p "$0"; exit 1; }
CMD=$1
NET=$2
export CONFIG=deploy/$NET.json
if [ -f "${ENV_FILE:-.env}" ]; then set -a; . "${ENV_FILE:-.env}"; set +a; fi
RPC=$(jq -r .rpc "$CONFIG")
FLAGS=($(jq -r '.forgeFlags[]' "$CONFIG"))
LOG=broadcast/apk-$NET.log
die() { echo "$*" >&2; exit 1; }

CHAIN=$(jq -r '.chain // empty' "$CONFIG")
case $CHAIN in
evm) V=ApkVerifier SIG=BlsAggSigVerifier LINES=G2Lines OTHER=PassetHubApkVerifier ;;
passethub) V=PassetHubApkVerifier SIG=PassetHubBlsAggSigVerifier LINES=HubG2Lines OTHER=ApkVerifier ;;
*) die "$CONFIG: chain must be evm or passethub, not '$CHAIN'" ;;
esac
VP=.BeefyClient.$V
jq -e "$VP.$SIG and $VP.$LINES and $VP.BitmaskTables and (.BeefyClient.$OTHER | not)" "$CONFIG" >/dev/null ||
	die "$CONFIG: chain $CHAIN needs BeefyClient.$V with $SIG, $LINES and BitmaskTables (and no $OTHER)"
if [ "$CMD" != reset ] && [ "$CHAIN" = evm ]; then
	# G1ADD of two points at infinity: 128 zero bytes where EIP-2537 exists, nothing (or an error) where it does not.
	r=$(cast call 0x000000000000000000000000000000000000000b "0x$(printf '%0512d' 0)" --rpc-url "$RPC" 2>/dev/null || true)
	[ ${#r} = 258 ] || die "no EIP-2537 precompiles at $RPC: use chain passethub"
fi

WALLET=()
if [ -z "${PRIVATE_KEY:-}${MNEMONIC:-}" ]; then
	if [ -n "${ETH_KEYSTORE_ACCOUNT:-}" ] && [ -z "${ETH_PASSWORD:-}" ]; then
		# Asked once instead of by every forge run; mktemp makes the file mode 600.
		ETH_PASSWORD=$(mktemp)
		trap 'rm -f "$ETH_PASSWORD"' EXIT
		read -rsp "Keystore password for $ETH_KEYSTORE_ACCOUNT: " pw
		echo
		printf '%s' "$pw" >"$ETH_PASSWORD"
		unset pw
		export ETH_PASSWORD
	elif [ -n "${SENDER:-}" ]; then
		WALLET=(--unlocked --sender "$SENDER")
	fi
fi

# Runs function $2 of contract $1 in script/Apk.s.sol with argument $3, broadcasting; prints the run's broadcast file.
run() {
	local out=broadcast/Apk.s.sol/$(cast chain-id --rpc-url "$RPC")/${2%%(*}-latest.json
	mkdir -p broadcast
	rm -f "$out"
	local tmp status try
	tmp=$(mktemp)
	# Passeo Asset Hub's RPC sometimes answers a state read of forge's local run with "Ethereum block not found". That run
	# comes before any broadcast, so nothing was sent: try again, up to 3 times.
	for try in 1 2 3; do
		status=0
		forge script script/Apk.s.sol --tc "$1" --sig "$2" "$3" --rpc-url "$RPC" --broadcast \
			"${FLAGS[@]+"${FLAGS[@]}"}" "${WALLET[@]+"${WALLET[@]}"}" >"$tmp" 2>&1 || status=$?
		{ echo "=== $(date -u +%FT%TZ) $1.$2 $3 (try $try)"; cat "$tmp"; } >>"$LOG"
		[ $status != 0 ] && grep -q 'Ethereum block not found' "$tmp" || break
		echo "$1.$2: the RPC lost a block during forge's local run; trying again" >&2
	done
	if [ $status != 0 ]; then
		# The lines that say why: forge's error, an RPC error, the reverts at the bottom of the trace.
		sed 's/\x1b\[[0-9;]*m//g' "$tmp" | grep -E '^Error|ERROR|← \[(Revert|FatalExternalError|OutOfGas)' |
			cut -c1-300 | tail -6 >&2 || true
		rm -f "$tmp"
		die "$1.$2 failed (all of forge's output: contracts/$LOG)"
	fi
	rm -f "$tmp"
	jq -e '[.receipts[].status] | all(. == "0x1")' "$out" >/dev/null || die "$1.$2: a transaction reverted ($out)"
	echo "$out"
}

addr() { jq -r "$1.address" "$CONFIG"; }

# The account that signed the run in broadcast file $1, with its balance; once per invocation. The key is only in .env
# (or the keystore), so the address is taken from what forge sent.
SHOWN=
account() {
	[ -z "$SHOWN" ] || return 0
	SHOWN=$(jq -r '.transactions[0].transaction.from' "$1")
	echo "account $SHOWN  balance $(cast balance "$SHOWN" --ether --rpc-url "$RPC")"
}
call() { cast call "$@" --rpc-url "$RPC"; }

deploy() {
	# The nodes with "deploy" true or false, as jq paths, deepest (children) first.
	nodes() { jq -c --argjson d "$1" '. as $r | [paths(objects | select(has("deploy")))] | sort_by(-length)[] | select(. as $p | $r | getpath($p) | .deploy == $d)' "$CONFIG"; }
	# A parent holds its children's addresses for good (constructor, links), so a parent kept while a child is
	# redeployed would keep using the old child.
	local bad
	bad=$(jq -r '. as $r | [paths(objects | select(has("deploy")))][] | select(length > 1)
		| select(. as $p | ($r | getpath($p) | .deploy) and ($r | getpath($p[:-1]) | .deploy | not)) | join(".")' "$CONFIG")
	[ -z "$bad" ] || die "deploy: true needs deploy: true on the parent too: $bad"
	local p a name out
	for p in $(nodes false); do
		a=$(jq -r "getpath($p).address" "$CONFIG")
		[ "$(cast code "$a" --rpc-url "$RPC")" != 0x ] || die "$(jq -r 'join(".")' <<<"$p"): no contract at '$a'"
	done
	for p in $(nodes true); do
		name=$(jq -r '.[-1]' <<<"$p")
		out=$(run Deploy "$name(string)" "$(jq -r '"." + join(".")' <<<"$p")")
		a=$(cast to-check-sum-address "$(jq -r '[.receipts[] | select(.contractAddress)][-1].contractAddress' "$out")")
		jq --argjson p "$p" --arg a "$a" 'setpath($p + ["address"]; $a) | setpath($p + ["deploy"]; false)' "$CONFIG" >"$CONFIG.tmp"
		mv "$CONFIG.tmp" "$CONFIG"
		account "$out"
		# The creation's gas, and the line-table builds the verifier's run may send before it.
		local g n=0 lines=0
		for g in $(jq -r '.receipts[] | select(.contractAddress | not) | .gasUsed' "$out"); do
			n=$((n + 1)) lines=$((lines + g))
		done
		g=$(jq -r '[.receipts[] | select(.contractAddress)][-1].gasUsed' "$out")
		echo "$name  $a  gas $((g))$([ $n = 0 ] || echo "  (+ $n line-table txs, gas $lines)")"
	done
	# The links each parent holds, against the tree; and the vk's line tables, written to the tree for reading.
	local v=$VP
	assert_addr() { [ "$(tr A-F a-f <<<"$2")" = "$(tr A-F a-f <<<"$3")" ] || die "$1 is $2 on chain, $3 in $CONFIG"; }
	assert_addr BeefyClient.apkVerifier "$(call "$(addr .BeefyClient)" 'apkVerifier()(address)')" "$(addr $v)"
	assert_addr verifier.sigVerifier "$(call "$(addr $v)" 'sigVerifier()(address)')" "$(addr $v.$SIG)"
	assert_addr verifier.g2Lines "$(call "$(addr $v)" 'g2Lines()(address)')" "$(addr $v.$LINES)"
	assert_addr verifier.bitmaskTables "$(call "$(addr $v)" 'bitmaskTables()(address)')" "$(addr $v.BitmaskTables)"
	local setup g2 tau
	setup=$(jq -r .setup "$CONFIG")
	g2=$(call "$(addr $v.$LINES)" 'linesOf(bytes32)(address[3])' "$(cast keccak "$(jq -r .verifier_key.g2 "$setup")")")
	tau=$(call "$(addr $v.$LINES)" 'linesOf(bytes32)(address[3])' "$(cast keccak "$(jq -r .verifier_key.tau_g2 "$setup")")")
	jq --arg g2 "$g2" --arg tau "$tau" "$v.$LINES.tables = {g2: (\$g2 | ltrimstr(\"[\") | rtrimstr(\"]\") | split(\", \")),
		tau_g2: (\$tau | ltrimstr(\"[\") | rtrimstr(\"]\") | split(\", \"))}" "$CONFIG" >"$CONFIG.tmp"
	mv "$CONFIG.tmp" "$CONFIG"
	echo "links and line tables checked; for the relayer: APK_CONTRACT_ADDRESS=$(addr .BeefyClient)"
}

tx() {
	local file=$1 action=$2 bc v
	bc=$(addr .BeefyClient)
	v=$(call "$bc" 'apkVerifier()(address)')
	[ "$action" != apk-steps ] || [ "$CHAIN" = evm ] || die "apk-steps needs chain evm"
	if [ "${3:-}" = --send ]; then
		local out
		[ "$action" != apk-steps ] || action=apkSteps
		out=$(run Tx "$action(string)" "$file")
		account "$out"
		jq -r '.receipts[] | "\(.transactionHash) \(.gasUsed) \(.status)"' "$out" | while read -r h g st; do
			echo "tx $h  gasUsed $(cast to-dec "$g")  status $st"
		done
		[ "$action" != submit ] || echo "beefyHead $(call "$bc" 'beefyHead()(uint32,bytes32)' | tr '\n' ' ')"
		return
	fi
	j() { jq -r ".$1" "$file"; }
	local to sig ret
	case $action in
	sig)
		to=$v sig='verifyAggSig(bytes,bytes,bytes,bytes)' ret='(bool)'
		set -- "$(j beefyCommitment)" "$(j apkG1)" "$(j apkG2)" "$(j asigG1)"
		;;
	apk)
		to=$v sig='verifyAggKey(bytes32,bytes,bytes,bytes)' ret='(bool)'
		set -- "$(cast keccak "$(j keysetCommitment)")" "$(j apkG1)" "$(j bitmask)" "$(j proof)"
		;;
	apk-steps)
		# The next step only: each later one needs the ones before it on chain.
		to=$v sig='checkAggKeyStep(bytes32,bytes,bytes,bytes)' ret='(bool)'
		set -- "$(cast keccak "$(j keysetCommitment)")" "$(j apkG1)" "$(j bitmask)" "$(j proof)"
		echo "next step $(call "$v" 'keyStep(bytes32)(uint256)' "$(call "$v" 'keyId(bytes32,bytes,bytes,bytes)(bytes32)' "$@")") of 6"
		;;
	submit)
		to=$bc sig='submit(bytes,bytes,bytes,bytes,bytes,bytes)' ret=''
		set -- "$(j beefyCommitment)" "$(j apkG1)" "$(j apkG2)" "$(j asigG1)" "$(j bitmask)" "$(j proof)"
		;;
	keyset)
		to=$bc sig='setKeysetCommitment(uint64,bytes)' ret=''
		set -- "$(j setId)" "$(j keysetCommitment)"
		# The bitmask table --send builds first: domain_size is the u64 at bytes 384..391 of the commitment.
		local kc n t built
		kc=$(j keysetCommitment)
		n=$((16#${kc:770:16}))
		if t=$(call "$v" 'bitmaskTables()(address)' 2>/dev/null); then
			built=$(call "$t" 'chunksOf(uint256)(address[])' "$n" | tr -cd ',x' | tr -d ',' | wc -c | tr -d ' ')
			echo "bitmask table n=$n: $built of $(((n + 510) / 511)) chunks built ($t)"
		else
			echo "the verifier has no bitmask tables (deployed before BitmaskTables)"
		fi
		;;
	*) die "unknown action $action" ;;
	esac
	# From the owner, as the relayer sends; a revert's custom error is named from the contract's ABI.
	local from r
	from=$(call "$bc" 'owner()(address)')
	echo "call from $from (the BeefyClient's owner)"
	if r=$(call "$to" "$sig$ret" "$@" --from "$from" 2>&1); then
		[ "$r" != 0x ] || r="ok (no return value)"
		echo "result  $r"
		echo "gas     $(cast estimate "$to" "$sig" "$@" --from "$from" --rpc-url "$RPC" 2>&1)"
	else
		local data e
		data=$(grep -o 'data: "0x[0-9a-fA-F]*' <<<"$r" | cut -c8-17 || true) # none for a node error, such as OutOfGas
		for e in $(jq -r '.abi[] | select(.type == "error") | .name + "(" + ([.inputs[].type] | join(",")) + ")"' \
			out/BeefyClient.sol/BeefyClient.json); do
			[ "$(cast sig "$e")" != "$data" ] || r="reverted: $e"
		done
		echo "result  $(head -1 <<<"$r" | sed 's/^Error: //')"
	fi
}

case $CMD in
deploy) deploy ;;
reset)
	jq '(.. | objects | select(has("deploy"))) |= (.deploy = true | .address = "") | del(.. | .tables?)' "$CONFIG" >"$CONFIG.tmp"
	mv "$CONFIG.tmp" "$CONFIG"
	;;
tx)
	[ $# -ge 3 ] || die "usage: script/apk.sh tx <net> sig|apk|apk-steps|submit|keyset [--send]"
	f=$(jq -r '.txData // empty' "$CONFIG")
	[ -n "$f" ] || die "$CONFIG has no txData (the tx data file, e.g. test/fixtures/apk.json)"
	[ -f "$f" ] || die "no $f (txData of $CONFIG)"
	tx "$PWD/$f" "$3" "${4:-}"
	;;
*) die "unknown command $CMD" ;;
esac
