# apk-relayer

Relays BEEFY justifications from a Polkadot node as APK proofs, and verifies them in a light
client.

- **`apk-relayer`** (the binary): reads BLS-signed BEEFY justifications from a node, aggregates the
  signatures, proves the aggregate public key with `Apk381` (BLS12-381 keys, proofs over BW6-767)
  and submits each one to a sink: the light client over JSON-RPC, or the `BeefyClient` contract
  (anvil or Passeo Asset Hub) with `--contract-address`.
- **`rust-light-client`** (an example): that sink. A JSON-RPC server that holds a verifier key
  (read from the setup file at start) and a keyset commitment, verifies every submission
  (aggregate BLS signature, threshold, APK proof) and keeps the latest verified commitment.

What is signed, what is sent and what the light client checks are in the root README's
[Specification](../README.md#specification); the trust assumptions in its
[Security considerations](../README.md#security-considerations).

> **Proof of concept, insecure by design**: the setup seed is public and the light client trusts
> the verifier key in the setup file and whatever keysets it is given. See the root README's
> [Security considerations](../README.md#security-considerations).

## Build

The crate takes `sp-core` and `sp-consensus-beefy` from polkadot-sdk branch
`skalman--enable-bls-beefy-on-westend` (PR #11149), pinned to rev `a2a2e8216` by `Cargo.lock`.
Build on Linux, from `relayer/`:

```bash
cargo build --release --bin apk-relayer --example rust-light-client
```

## Run

Start the network first, from the repository root: `network/start-network.sh --full-node`. Then,
in `relayer/`, make the setup once (it writes `apk381_setup.json`):

```bash
target/release/apk-relayer generate-setup
```

and run, in two shells (both read `apk381_setup.json` from the current directory; `--setup-file`
picks another):

```bash
target/release/examples/rust-light-client --listen 127.0.0.1:9955
```

```bash
target/release/apk-relayer --node-url ws://127.0.0.1:9949 --sink-url ws://127.0.0.1:9955
```

The light client logs the verifier key it loaded (`verifier key loaded from the setup file`, with
the SHA-256 of the key). The relayer installs the keyset on it, then relays every justification,
about one every 48 s:

```
INFO apk_relayer::relay: keyset installed on the verifier set_id=0 validator_count=5 keyset_hash=0x4edfcd9780c97487…
INFO apk_relayer::relay: commitment relayed; APK proof verified block=1 set_id=0 signers=4/5 prove_ms=67 submit_ms=9
INFO apk_relayer::relay: session rollover (same keys): keyset re-installed on the verifier from_set_id=0 to_set_id=1 validator_count=5
```

Ask the light client what it holds (it also answers plain HTTP):

```bash
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"apk_getCommitment","params":[]}' http://127.0.0.1:9955
```

```json
{"jsonrpc":"2.0","id":1,"result":{"block":9,"setId":0,"signedCommitment":"0x046d6880…"}}
```

Stop either with Ctrl-C. The relayer exits 0 after a signal and 1 on a fatal error; it resumes
from its state when started again.

### Relaying to the BeefyClient contract (anvil or Passeo Asset Hub)

Deploy the contracts first (`contracts/script/apk.sh deploy <net>`, see `contracts/README.md`), then copy
[`.env.example`](.env.example) to `.env` and fill it in: the BeefyClient owner's key (`PRIVATE_KEY` or `MNEMONIC`, the
deployer's), `APK_CONTRACT_ADDRESS`, `APK_SINK_URL`. Then:

```bash
./start-relayer.sh
```

It runs in `run/<APK_CONTRACT_ADDRESS>/`: its store and `tx_data/`, one JSON file per transaction
(`<setId>-keyset.json`, `<setId>-<block>-submit.json`). Copy one into `contracts/test/fixtures/` and point a config's `txData` at it to check or send that
transaction alone with `contracts/script/apk.sh tx`.

The relayer keeps its state (the last block submitted, the validator set id and keyset hash last
installed) in `relayer.db`, a [redb](https://github.com/cberner/redb) file in the directory it runs
from. Each submission's outcome is only logged.

`network/start-network.sh` always starts a new chain from genesis. **Delete `relayer.db` before
relaying from a restarted network**; otherwise the relayer skips every block up to the old last
block and every set id below the old one ("older than what was relayed; skipped"). A `BeefyClient` also keeps the
latest block and set id on chain and refuses older ones, so relaying a restarted network to a contract needs a new
`BeefyClient` as well, which also gets a new, empty `run/<APK_CONTRACT_ADDRESS>/`.

With `--contract-address` the relayer sends one `keyset` transaction per validator set and one `submit` per
commitment. A Passeo Asset Hub `submit` holds up to 3,242 validators; on Ethereum and Sepolia it is above the 2²⁴ gas
cap, so the split transactions there are sent with `contracts/script/apk.sh`.

Logs go to stdout and stderr; to keep them, redirect both (colour codes are off when stdout is not
a terminal):

```bash
cargo run --release -- > relayer_log.log 2>&1
```

### Relayer options

All flags except `--log`, `--out` and `--force` also read the environment variable shown;
`RUST_LOG` overrides `--log`.

`apk-relayer generate-setup` makes the setup file and exits:

| Flag | Env | Default | |
|---|---|---|---|
| `--seed` | `APK_SEED` | `11127570` | seed of the insecure setup |
| `--max-keyset-size` | `APK_SETUP_MAX_KEYSET_SIZE` | `128` | the largest validator set supported (rounded up; 128 → 140, 1200 → 1550) |
| `--out` | | `apk381_setup.json` | where to write the setup |
| `--force` | | | overwrite `--out` if it exists |

`apk-relayer` (no subcommand) relays:

| Flag | Env | Default | |
|---|---|---|---|
| `--node-url` | `APK_NODE_URL` | `ws://127.0.0.1:9949` | the node; an archive node, so old blocks can be queried |
| `--sink-url` | `APK_SINK_URL` | `ws://127.0.0.1:9955` | the light client |
| `--setup-file` | `APK_SETUP_FILE` | `apk381_setup.json` | the setup made by `generate-setup` |
| `--max-backfill` | `APK_MAX_BACKFILL` | `1000` | at most this many of the latest blocks are scanned for stored justifications after a (re)connect (0: none) |
| `--contract-address` | `APK_CONTRACT_ADDRESS` | | relay to this `BeefyClient` on the EVM node at `--sink-url` instead of the light client |
| | `PRIVATE_KEY`, or `MNEMONIC` (+ `MNEMONIC_INDEX`, default 0) | | with `--contract-address`, required: the `BeefyClient` owner's key, from the environment only (`start-relayer.sh` reads `.env`); exactly one of the two |
| `--tx-data-dir` | `TX_DATA_DIR` | `tx_data` | with `--contract-address`: each transaction's arguments are written here as JSON, for `contracts/script/apk.sh tx` |
| `--log` | | `info` | log filter, e.g. `info,apk_relayer::node=debug` (both modes) |

The light client (`rust-light-client`):

| Flag | Env | Default | |
|---|---|---|---|
| `--listen` | | `127.0.0.1:9955` | the JSON-RPC server's address (WebSocket and HTTP) |
| `--setup-file` | `APK_SETUP_FILE` | `apk381_setup.json` | the setup made by `generate-setup`; only its `verifier_key` is read, and the light client does not start without it |
| `--log` | | `info` | log filter (`RUST_LOG` overrides it) |

> **Keep the light client local.** Its set-up methods (`apk_setVerifierKey`,
> `apk_setKeysetCommitment`) are not authenticated: any client that reaches `--listen` can install
> its own keyset, or install a keyset under set id `u64::MAX` so that every later keyset is refused
> until the light client restarts. (A different verifier key is refused: the one from the setup
> file is set at start.) It is a local test sink; don't expose `--listen` beyond `127.0.0.1`.

#### When the EVM RPC fails

The contract sink sorts each failed RPC call into one of five cases (lists in `src/sink/solidity.rs`):

| Error | Examples | What the relayer does |
|---|---|---|
| transient | "Ethereum block not found", "header not found", timeouts, dropped connections, 429, 502, 503 | tries the same call again, 5 tries in all, waiting 1, 2, 4, 8 s; then gives up on that message (`Rejected`, "rpc unavailable") and goes on with the next; a keyset install that gives up, or 3 messages in a row given up on, stop the relayer |
| revert | any contract error, a failed gas estimate, a mined transaction with status 0 | no retry; the message is `Rejected` and the relayer goes on |
| already sent | "already known", "nonce too low" on a resend | the earlier send got through: it waits for that transaction's receipt |
| not mined in time | no receipt within 300 s | left pending (`Accepted`); the next message goes on; its `eth_call` check stops a duplicate |
| anything else | wrong chain, insufficient funds, invalid sender, an answer that is not the expected JSON | the relayer stops |

A transaction is signed once; a retry resends the same bytes, so a lost reply cannot become a second transaction.

### What happens when something restarts

| What restarts | What happens |
|---|---|
| relayer | resumes after the last block in `relayer.db`, backfills, installs the keyset again |
| light client | it reads the verifier key from the setup file again; the relayer's next call fails and it exits 1; restart the relayer to install the keyset again |
| node | the relayer resubscribes with backoff (1 s → 30 s) and backfills the gap; a justification whose validator-set lookup failed because of the drop is retried with the same backoff, never skipped |
| BEEFY stalls | nothing to relay; the relayer waits |

## JSON-RPC methods

Bytes are `0x` hex strings.

| Method | Params | Result |
|---|---|---|
| `apk_setVerifierKey` | `["0x…"]` | `Outcome`: `success` or `rejected` (the relayer does not call it) |
| `apk_setKeysetCommitment` | `[setId, "0x…"]` | `Outcome`: `success` or `rejected` |
| `apk_submit` | `[{signedCommitment, publicInput, proof, apkG2, asigG1}]` | `Outcome`: `verified` or `rejected` |
| `apk_status` | `[]` | `{setId, keysetSize, lastBlock}` |
| `apk_getCommitment` | `[]` | `null` or `{block, setId, signedCommitment}` |

`Outcome` is `{"outcome": "success" | "verified"}` or `{"outcome": "rejected", "reason": "…"}`.
`{"outcome": "accepted"}` (taken, verdict pending) is for a sink that verifies later; the light
client never returns it. An answer the call cannot have (e.g. `verified` to a set-up call) stops
the relayer.

## Test

```bash
cargo test                       # unit tests and the light client's tests; no node needed
cargo clippy --all-targets -- -D warnings
```

With the network running:

```bash
cargo test --test node_live -- --ignored --test-threads=1
```

The second live test stops the full node for a minute and starts it again. It needs the network
started by `network/start-network.sh` on the same host (it uses `network/node-ctl.sh`), so it does
not work against the Docker stack. `NODE_URL` overrides the node (default `ws://127.0.0.1:9949`).

The tests run on real data captured from the network, in [fixtures/](fixtures/README.md).

## Internals

### The relayer

Two tasks: the **source** reads justifications from the node and queues them (up to 64); the
**relay** handles one at a time, in block order.

**Source** (`node::run_source`). The node connection reconnects by itself, but a dropped
subscription loses what was sent meanwhile, so the source loops:

1. subscribe to `beefy_subscribeJustifications`;
2. backfill: scan the blocks after the last one passed on, up to BEEFY's finalized head (at most
   the latest `--max-backfill` of them), for justifications stored in them (`chain_getBlock`,
   engine `BEEF`); every session's first block has one, and about one block in eight in practice;
3. stream live justifications until the subscription ends, then wait (backoff 1 s → 30 s, reset
   after 60 s connected) and start again.

Each justification is passed on once, in block order: anything at or below the last one passed on
is dropped. A node that is up but whose BEEFY is not ready yet is retried (a warning after 60 s of
that). The first connection gives up after 10 s.

**Relay** (`Relay::handle`), per justification:

1. decode it with the node's own `sp-consensus-beefy` types;
2. skip it if its block is not after the last one submitted, or its set id is below the one last
   installed on the light client (both are stored, so this holds across restarts);
3. when the set id changes: fetch the validator set at the justification's block
   (`BeefyApi_validator_set`; at a session-start block the state already holds the new set) and
   install its keyset commitment under the new set id. Same keys (a session rollover): the
   commitment in use is installed again. New keys: they are committed to first;
4. check the justification against the set: the same set id, one signature slot per validator;
5. aggregate the signatures (`bls::aggregate`): bitmask and signer count in one pass, stop below
   the threshold, sum σ, pk_G1 and pk_G2, then check the aggregate;
6. prove (`apk::prove`): the proved apk must equal the aggregated apk_G1 (debug builds also verify
   the encoded proof locally);
7. submit, then store the block as the last one submitted.

A justification that cannot be relayed (bad data, no such validator set at the block, an unusable
key, below threshold, a failed aggregate, a proving error) is logged and skipped. One whose
validator-set lookup failed because the node connection dropped is retried after a backoff, before
any later one, so none is lost. A rejection by the light client is logged and the relay moves
on. What stops the relayer (exit 1):

- a validator set larger than the setup (`generate-setup --max-keyset-size`);
- the light client unreachable, refusing a keyset, or answering a call with an outcome that call
  cannot have;
- the store not writable;
- the source task stopping on its own (it only does so by panicking).

On Ctrl-C or SIGTERM the relayer finishes the justification in hand and exits 0; a second signal
exits 1 at once.

**Setup.** `generate-setup` builds the insecure setup from `--seed`, for at most
`--max-keyset-size` validators, rounded up to the size the BW6-767 domain supports
(128 → 140, 1200 → 1550), and writes it to `apk381_setup.json` (1.8 MB for 1550 keys). The
relayer loads it at startup: every point must be
canonical, on its curve and in its subgroup, and the powers must be powers of one τ. The file's
`max_keyset_size` and `verifier_key` are recomputed from the powers; a mismatch is logged as a
warning. Points are big-endian `x ‖ y` (192 B), the layout EVM code reads; the format is in
`src/apk/bw6_767/setup.rs`. The verifier key depends only on the seed, not on the size. The light
client reads only the file's `verifier_key` (each point checked: on its curve, in its subgroup,
not the point at infinity) and never the powers. Proving runs off the async workers.

### The light client

`examples/rust_light_client.rs` behaves like a chain:

- at start it reads the verifier key from the setup file, and exits if it cannot;
- one owner thread holds the state (verifier key; keyset commitment with its set id and size;
  latest verified commitment) and applies the calls that change it one at a time, in arrival order.
  Each call is applied whole;
- the RPC handlers queue each call with a reply channel and wait for the answer;
- after every applied call the owner publishes a snapshot of the state, before it replies.
  `apk_status` and `apk_getCommitment` answer from that snapshot without queuing, and a caller that
  reads after its own write sees it;
- the same submission sent twice at once verifies once; the other is "not newer";
- if the owner thread stops (a panic), the process exits rather than serve a frozen state.

Its rules:

- `apk_setVerifierKey`: must decode as a verifier key; set once, and the key from the setup file
  is already set (the same key again is accepted, another one is rejected);
- `apk_setKeysetCommitment`: must decode as a keyset commitment; set ids never decrease, and the same
  set id again is accepted only with the same commitment (a relayer restart re-sends it);
- `apk_submit`: the checks in the root README's [What the verifier checks](../README.md#what-the-verifier-checks).
  A rejection names the check that failed (e.g. `#41 is not newer than #49`,
  `3 signers, below the threshold 4 of 5`, `APK proof does not verify`).

The state is kept in memory only: a restarted light client starts with the verifier key from the
setup file and nothing else.

## Layout

```
src/
  lib.rs          module list
  bls.rs          paired keys, threshold, aggregation and the aggregate check (arkworks 0.4)
  apk.rs          setup, keyset commitment, prove and verify (apk-proofs, arkworks 0.6)
  apk/bw6_767/    BW6-767 points as big-endian x ‖ y (encoding.rs) and the setup file (setup.rs)
  node.rs         justification decoding, node RPC, the subscribe/backfill source loop
  sink.rs         the Sink trait, wire types, RpcSink
  sink/solidity.rs  the BeefyClient sink: keyset and submit transactions, tx_data/ files
  store.rs        the state (relayer.db, redb)
  relay.rs        one justification: decode, validator set, aggregate, prove, submit
  supervisor.rs   source task, relay, signals
  main.rs         the apk-relayer binary
  {bls,apk,apk/bw6_767,node,relay}/tests.rs   those modules' unit tests (sink and store test inline)
examples/
  rust_light_client.rs         the light client
  rust_light_client/tests.rs   its tests
tests/
  node_live.rs    live tests against the network
fixtures/         captured justifications and the aggregate test vector
```
