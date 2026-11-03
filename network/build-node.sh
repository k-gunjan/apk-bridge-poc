#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Gets polkadot-sdk PR #11149 into ../polkadot-sdk (next to this repository) and builds the node
# that start-network.sh runs. Safe to re-run: an existing checkout at the pinned commit is used as
# is, and cargo rebuilds only what changed.
#
# Usage: network/build-node.sh
#
#   1. no ../polkadot-sdk: clone only branch skalman--enable-bls-beefy-on-westend;
#   2. check out commit a2a2e8216 on that branch, the commit the relayer's and gen-chainspec's
#      Cargo.lock pin. A checkout at another commit is switched only if it has no local changes;
#   3. cargo build -p polkadot --release --features bls-beefy-experimental,fast-runtime.
#
# Output: ../polkadot-sdk/target/release/{polkadot,polkadot-prepare-worker,polkadot-execute-worker}.
# Needs git and the polkadot-sdk build tools (rustup, clang, protoc, the wasm32 target, rust-src).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

URL=https://github.com/paritytech/polkadot-sdk
BRANCH=skalman--enable-bls-beefy-on-westend
REV=a2a2e8216e1f8f0df9916c1948158daaedc2f413
SDK="$(dirname "$REPO_DIR")/polkadot-sdk"

case "${1:-}" in
	"") ;;
	-h|--help) sed -n '3,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1" ;;
esac

command -v git >/dev/null || die "git not found"
command -v cargo >/dev/null || die "cargo not found (install Rust with rustup)"

# --- checkout ---------------------------------------------------------------------------------
if [ ! -e "$SDK" ]; then
	log "cloning $BRANCH into $SDK"
	git clone --single-branch --branch "$BRANCH" --depth 1 "$URL" "$SDK"
fi
[ -d "$SDK/.git" ] || die "$SDK exists but is not a git checkout"

head="$(git -C "$SDK" rev-parse HEAD)"
if [ "$head" != "$REV" ]; then
	[ -z "$(git -C "$SDK" status --porcelain --untracked-files=no)" ] ||
		die "$SDK is at $head with local changes; commit or stash them, or check out $REV yourself"
	if ! git -C "$SDK" cat-file -e "$REV^{commit}" 2>/dev/null; then
		log "fetching $REV"
		if [ -f "$(git -C "$SDK" rev-parse --git-dir)/shallow" ]; then
			git -C "$SDK" fetch --depth 1 "$URL" "$REV"
		else
			git -C "$SDK" fetch "$URL" "$REV"
		fi
	fi
	log "checking out $BRANCH at ${REV:0:9}"
	git -C "$SDK" checkout -q -B "$BRANCH" "$REV"
fi
log "polkadot-sdk at ${REV:0:9} ($SDK)"

# --- build ------------------------------------------------------------------------------------
log "building the node (the first build takes a while)"
(cd "$SDK" && cargo build --locked --release -p polkadot --features bls-beefy-experimental,fast-runtime)
log "built $SDK/target/release/polkadot"
