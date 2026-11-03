# Local BLS-BEEFY network

Scripts that start a local `westend-local` network whose validators sign BEEFY commitments with
paired `ecdsa_bls381` keys. They need bash, curl and python3 on Linux (on macOS, run them in a Linux container).

## 1. Build the node

The node is polkadot-sdk PR #11149, checked out next to this repository. From the repository root:

```bash
network/build-node.sh
```

It clones only branch `skalman--enable-bls-beefy-on-westend` into `../polkadot-sdk` if it is
missing, checks out commit `a2a2e8216` (the one the relayer's and `gen-chainspec`'s `Cargo.lock`
pin), and runs:

```bash
cargo build -p polkadot --release --features bls-beefy-experimental,fast-runtime
```

Re-running it is quick: a checkout already at that commit is used as is, and cargo rebuilds only
what changed. A checkout at another commit is switched only if it has no local changes; otherwise
the script stops.

`fast-runtime` gives 2-minute sessions on Westend (`EpochDuration = 2 * MINUTES`, 20 slots of 6 s), so `validator_set_id` changes every ~20 blocks. Without it a session is an hour.

## 2. Chain spec: `gen-chainspec`

`westend-local` has only Alice and Bob, and neither `polkadot key` nor zombienet can produce the
177-byte `ecdsa_bls381` BEEFY key. [`gen-chainspec/`](gen-chainspec) is a small standalone crate
(its own `Cargo.lock` and `target/`) that derives the session keys in Rust, with the node's own
`sp-core`, and patches `session.keys` / `staking` for Alice..(N). `start-network.sh` runs it
automatically; by hand, from the repository root:

```bash
cargo run --release --manifest-path network/gen-chainspec/Cargo.toml -- \
  --polkadot ../polkadot-sdk/target/release/polkadot -n 5
```

It writes `network/run/chainspec/{plain,patched,raw,authorities}.json` (change with `--out`).
Before patching it checks that its derivation reproduces the base spec's Alice and Bob keys.
`authorities.json` lists each validator's keys, with the BEEFY key split into ecdsa (33 B) /
BLS pk_G1 (48 B) / pk_G2 (96 B).

The on-chain authority order is not Alice, Bob, ...: with 5 validators the runtime reports
Charlie, Eve, Alice, Dave, Bob. Always take the order from `BeefyApi_validator_set`.

The raw spec embeds the runtime Wasm, so it must be regenerated after rebuilding the node.
`start-network.sh` regenerates it when it is missing, when `-n` changed, when the binary is newer
than the spec, or with `--regen`.

## 3. Start and stop

```bash
network/start-network.sh --full-node          # 5 validators + archive full node
network/start-network.sh -n 3 --no-wait       # 3 validators, return once RPC is up
network/node-ctl.sh stop eve                  # stop / start / restart / status one node
network/stop-network.sh [--clean]             # stop everything (--clean deletes node data)
```

| node | rpc (ws/http) | p2p | prometheus |
|---|---|---|---|
| alice, bob, charlie, dave, eve, (ferdie) | 9944 + i | 30333 + i | 9615 + i |
| full (`--full-node`) | next slot (9949 with 5 validators) | next | next |

Override the bases with `RPC_BASE`, `P2P_BASE`, `PROM_BASE`. `EXTRA_NODE_ARGS` is appended to
every node, and `POLKADOT_BIN` selects the binary.

Everything the scripts generate (chain spec, node data, logs, `network.json`) goes to
`network/run/`, which is git-ignored.

The nodes are detached and keep running after the script exits. `network/run/network.json` records
each node's name, role, pid, ports, `rpc_url`, peer id, multiaddr, base path, log and full
argument list. `node-ctl.sh` uses it to restart a node with the same database and node key, so
the peer id doesn't change. Logs are in `network/run/<name>/node.log`, with `beefy=debug`.

The script waits (default 180 s, `--wait-beefy S`, or `--no-wait`) until
`beefy_getFinalizedHead` is past genesis.

The relayer reads from the full node (`ws://127.0.0.1:9949` with 5 validators); see
[relayer/README.md](../relayer/README.md).

Notes:
- Node keys are pre-generated with `polkadot key generate-node-key`, so peer ids are known
  without parsing logs and `--unsafe-force-node-key-generation` is not needed.
- Validators run with `--insecure-validator-i-know-what-i-do`. Containers lack the PVF sandbox
  (seccomp, landlock, namespaces) that Secure Validator Mode needs, and without the flag the
  validators exit with "Essential task failed". Local dev network only.
- The full node runs with archive state and archive blocks, so the relayer can call runtime APIs
  (validator set) at old blocks during backfill.
- With 5 validators the threshold is 4: justifications usually carry 4 of 5 signatures. Stopping
  one validator still finalizes; stopping two stalls BEEFY.
- Genesis keys are not PoP-checked (only `session.set_keys` is). That is fine for dev seeds.
