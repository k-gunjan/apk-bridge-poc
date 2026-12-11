#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs the relayer against a BeefyClient (on anvil or Passeo Asset Hub) until Ctrl-C, with its settings from relayer/.env
# (see .env.example; ENV_FILE names another file): the owner's key (PRIVATE_KEY or MNEMONIC), APK_CONTRACT_ADDRESS,
# APK_SINK_URL, APK_NODE_URL. Arguments go to apk-relayer.
#
# It runs in run/<APK_CONTRACT_ADDRESS>/ (RUN_DIR sets the parent), where it keeps its store (relayer.db) and tx_data/:
# a new BeefyClient starts from no stored state, the same one resumes.
#
# Usage: relayer/start-relayer.sh [apk-relayer arguments]
set -euo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
ENV=${ENV_FILE:-$DIR/.env}
if [ -f "$ENV" ]; then set -a; . "$ENV"; set +a; fi
: "${APK_CONTRACT_ADDRESS:?set it in $ENV: the BeefyClient to relay to}"
# A relative setup path is the relayer directory's: the relayer runs elsewhere.
SETUP=${APK_SETUP_FILE:-apk381_setup.json}
[[ $SETUP == /* ]] || SETUP=$DIR/$SETUP
export APK_SETUP_FILE=$SETUP
# The build here, or the one on PATH (the Docker image).
BIN=$DIR/target/release/apk-relayer
[ -x "$BIN" ] || BIN=apk-relayer
RUN=${RUN_DIR:-$DIR/run}/$APK_CONTRACT_ADDRESS
mkdir -p "$RUN"
cd "$RUN"
echo "relayer in $RUN" >&2
exec "$BIN" "$@"
