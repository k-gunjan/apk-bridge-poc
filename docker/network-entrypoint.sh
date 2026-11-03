#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Entrypoint of the network image: starts the local BLS-BEEFY network (5 validators and a full
# node, see network/start-network.sh), marks the container ready once BEEFY finalizes, then follows
# the full node's log. SIGTERM / SIGINT stop the nodes (once startup is done; during it, the
# signal waits for start-network.sh). Arguments go to start-network.sh.
#
# Every start is a fresh chain from genesis: start-network.sh wipes the node data.

set -euo pipefail

READY=/tmp/network-ready
rm -f "$READY"

stop() {
	rm -f "$READY"
	network/stop-network.sh || true
	exit 0
}
trap stop TERM INT

network/start-network.sh --full-node "$@"
touch "$READY"

tail -n 0 -F network/run/full/node.log &
wait $!
