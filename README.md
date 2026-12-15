# Polkadot → Kusama APK Bridge PoC

A proof of concept for a Polkadot → Kusama bridge built on **aggregated public key (APK) proofs**. 
Instead of checking every BEEFY validator signature, a verifier checks one aggregate BLS
signature and one succinct SNARK proving that the aggregate public key is the sum of the keys
of the validators who signed. Verification cost grows only marginally with the validator set: on Passeo Asset Hub,
`submit` costs 48,700–50,900 Hub gas for every set measured from 5 to 3,242 validators, and on Sepolia a full
verification grows by 2 % from 5 to 1,000 validators.

The relayer is not trusted by the recipient chain: a submission is accepted only if the signature and the proof
verify, so one honest relayer instance is enough to keep the bridge live.

The APK proof scheme is the work of the Parity Research team (formerly W3F Research):
[paritytech/apk-proofs](https://github.com/paritytech/apk-proofs).

This work is funded by the `Kusama Network` through the Zero Knowledge and Advanced Cryptography Bounty.

## What is here

- **The relayer** pulls BLS-signed BEEFY justifications from a Polkadot node, aggregates the
  signatures, generates the APK proof and submits it to a sink (the light client or the `BeefyClient` contract).
- **A light client** (Rust): a JSON-RPC server that verifies each submission and keeps the latest
  verified BEEFY commitment.
- **Solidity contracts**: `BeefyClient` and the APK verifier, in two stacks: one for Passeo Asset Hub (no BLS12-381
  precompiles there, so the pairing and curve code run in Solidity) and one for EVM chains with EIP-2537 (Sepolia,
  anvil). The relayer sends one `submit` per commitment, which fits one Passeo Asset Hub transaction for up to 3,242
  validators; see [contracts/README.md](contracts/README.md).
- **A local network**: scripts that start Westend with BLS BEEFY keys: 5 validators by default and
  an optional archive full node.

The proofs come from `Apk381` (BLS12-381 keys, proofs over BW6-767) in the curve-generic
[k-gunjan/apk-proofs](https://github.com/k-gunjan/apk-proofs) crate
([paritytech/apk-proofs#49](https://github.com/paritytech/apk-proofs/pull/49)).

## How it works

```
Polkadot node (archive full node)
  │  BEEFY justifications: a signed commitment + the signers' paired ecdsa_bls381 signatures
  ▼
relayer
  │  1. decode the justification; look up the validator set that signed it
  │  2. aggregate: Σσ (asig_G1), Σpk_G1 (apk_G1), Σpk_G2 (apk_G2), signer bitmask
  │  3. prove with Apk381 that apk_G1 is the sum of the keys the bitmask selects
  ▼
light client (verifier)
     checks the aggregate signature against apk_G1 / apk_G2, the BEEFY threshold, and the APK proof
     against the keyset commitment it holds; keeps the latest verified commitment
```

The verifier holds two things: a **verifier key** (fixed by the proof system's setup) and the
**keyset commitment** of the current validator set (a commitment to the validators' BLS keys, in
on-chain order). The setup is made once with `apk-relayer generate-setup` and saved to a **setup
file**: the relayer proves with its powers, and the light client reads only its verifier key at
start. The relayer installs each keyset commitment, then submits one payload per justification.

## Specification

### What the validators sign

The message is not the block header. It is the SCALE-encoded BEEFY `Commitment` of a finalized
block, 48 bytes with one MMR root in the payload:

| Bytes | Field |
|---|---|
| `0x04` | payload length, compact(1) |
| `6d 68` | payload id `"mh"` |
| `0x80` | value length, compact(32) |
| 32 B | MMR root |
| 4 B LE | block number (`u32`) |
| 8 B LE | validator set id (`u64`) |

The block's header is reachable from the MMR root (each leaf holds the parent hash and the next
authority set), with an MMR proof.

### Keys and signatures

The node signs with paired `ecdsa_bls381` keys (`sp_core`, polkadot-sdk PR #11149):

- **public key, 177 B** = ECDSA 33 ‖ BLS pk_G1 48 ‖ BLS pk_G2 96;
- **signature, 177 B** = ECDSA 65 ‖ BLS σ_G1 48 ‖ DLEQ proof 64;
- the ECDSA half signs `keccak256(commitment)`; **the BLS half signs the raw 48-byte commitment**.

The BLS scheme is w3f-bls `TinyBLS381`: signatures and the message hash `H(m)` in **G1**, public
keys in **G2**, each key with a G1 twin (pk_G1, the same secret). `H(m)` map to G1. The APK keyset is the list of **pk_G1** keys: the BLS12-381 G1 points `Apk381` commits to.

### Validator order and set ids

`BeefyApi_validator_set` returns an **ordered** list, and signature `i` of a justification belongs
to validator `i`. Bitmask bit `i`, signature `i` and keyset position `i` are the same validator, so
the order is never changed. With Alice..Eve the on-chain order is Charlie, Eve, Alice, Dave, Bob.

The validator set id grows **every session** (2 minutes with `fast-runtime`), even when the keys
stay the same. A new id with the same keys is a session rollover; new keys are a keyset change.
Either way the keyset commitment is installed on the verifier under the new set id; only a
keyset change needs a new commitment.

### What the relayer sends

| When | What |
|---|---|
| per validator set id | the set id and the keyset commitment |
| per justification | the 48-byte signed commitment, the public input (apk_G1 and the signer bitmask), the APK proof, apk_G2 (96 B) and asig_G1 (48 B) |

`H(m)` is never sent: the verifier computes it. The wire protocol (JSON-RPC) is in
[relayer/README.md](relayer/README.md#json-rpc-methods).

### What the verifier checks

A submission is accepted only if every check passes (cheapest first):

1. A verifier key and a keyset commitment are installed.
2. The commitment is 48 canonical SCALE bytes with exactly one `"mh"` entry of 32 bytes.
3. **Freshness**: its block number is newer than the latest verified one.
4. **Set id**: its validator set id is the installed keyset's set id.
5. **Threshold**: the bitmask has one bit per validator, and at least BEEFY's threshold
   `n − ⌊(n−1)/3⌋` (= `⌊2n/3⌋ + 1`) bits are set, where n is the number of validators.
6. **Aggregate signature** (BLS12-381): with `h = H(m)` computed from the commitment and
   `t = hash_to_field(h ‖ apk_G2 ‖ apk_G1 ‖ asig_G1)`,
   `e(asig_G1 + t·apk_G1, g2) == e(h + t·g1, apk_G2)`. apk_G1 and apk_G2 must not be the identity.
7. **APK proof** (BW6-767): `apk_G1 = Σ_{i ∈ bitmask} pk_G1[i]` against the installed keyset
   commitment. apk_G1 is read from the same public-input bytes as in step 6.

Every byte string must decode **canonically** (re-encode to the same bytes), and every point must
be on its curve and in its subgroup.

**Why apk_G2 needs no proof.** Write `asig = s·g1`, `apk_G1 = a·g1`, `apk_G2 = b·g2`, `h = η·g1`.
The check reads `s + t·a = (η + t)·b`, i.e. `s − η·b = t·(b − a)`. `t` is hashed from all four
points, so choosing `b ≠ a` passes only with negligible probability. The check therefore forces
`b = a` and `s = η·a`: asig is a valid aggregate signature under the **proven** apk_G1.

**Per-signature checks are not needed.** The node checks every vote before it goes into a
justification, and the aggregate check is all-or-nothing: one bad σ fails the whole commitment,
which is then not relayed. The per-signature DLEQ proofs and per-key G1/G2 checks are not run.

## Security considerations

This is a proof of concept. **Do not use it to secure value.**

- **Insecure setup.** The proof system's setup (SRS) comes from apk-proofs' `InsecureSetup`, drawn
  from a fixed, public seed (`generate-setup --seed`): whoever knows the seed can forge APK
  proofs. A real deployment needs a setup from a trusted ceremony.
- **Trusted verifier key and keysets.** The light client trusts the verifier key in the setup file
  it is given, and the keyset commitments the relayer installs. It only checks that they decode,
  and that set ids never decrease (the same id again only with the same commitment). In
  production the verifier key and the initial keyset commitment are set by an on-chain
  referendum, and each later keyset commitment is accepted only with an APK proof (like a BEEFY
  justification) that the current validator set approved the next one.
- **The light client is unauthenticated.** Anyone who can reach its port can install their own
  keyset, or install a keyset under set id `u64::MAX` so that every later keyset is refused. (A
  different verifier key is refused: the one from the setup file is set at start.) It listens on
  `127.0.0.1` by default, and Docker publishes its port on the host's loopback only. Keep it
  local.
- **Rogue keys** are ruled out by proofs of possession: `session.set_keys` checks the BLS
  `NuggetBLSnCPPoP`, which also shows that pk_G1 and pk_G2 share the secret.
- **The relayer's node is trusted for availability**: a wrong justification fails verification, and a node that
  withholds justifications only delays the bridge. 
- **Keysets are not yet proven**: in this PoC the relayer reads each
  new validator set from its node and installs it, as the `BeefyClient` owner or on the light client. In production
  the transition from current set to the next set with their commitment will be proven cryptographically, which removes the owner.
- **Keyset padding.** apk-proofs pads the keyset with a point drawn deterministically. Any other implementation that
  computes keyset commitments must use the same padding, this affects verification, not the soundness.
- **Local network.** Validators run with `--insecure-validator-i-know-what-i-do` (containers lack
  the PVF sandbox); under Docker the node RPCs serve safe methods only and are published on the
  host's loopback. Development use only.

## Repository layout

```
relayer/     the relayer and the light client (one crate; see relayer/README.md)
network/     scripts that launch a local BLS-BEEFY network (5 validators + optional full node),
             and gen-chainspec, the standalone crate that builds its chain spec
contracts/   BeefyClient and the APK verifiers (Passeo Asset Hub and EIP-2537 chains); script/apk.sh deploys them
docker/      the Dockerfile and the compose file that run everything
```

## Prerequisites

The node is polkadot-sdk [PR #11149](https://github.com/paritytech/polkadot-sdk/pull/11149)
(branch `skalman--enable-bls-beefy-on-westend`, commit `a2a2e8216`), which adds paired
`ecdsa_bls381` BEEFY signing to Westend. The relayer and `gen-chainspec` take the crates they need
from the same commit through git, pinned by their `Cargo.lock` files.

- **With Docker** nothing else is needed: the image fetches that commit, builds the node and keeps
  only its binaries.
- **Without Docker** the node is built from a checkout **next to this repository**:

  ```
  <parent>/
    apk-bridge-poc/    this repository
    polkadot-sdk/      polkadot-sdk at a2a2e8216
  ```

  [`network/build-node.sh`](network/build-node.sh) sets it up and builds the node. It clones only
  that branch if `../polkadot-sdk` is missing, checks out `a2a2e8216`, then runs
  `cargo build -p polkadot --release --features bls-beefy-experimental,fast-runtime`. It is safe
  to re-run: a checkout already at that commit is used as is, and cargo rebuilds only what
  changed.

## Build and run with Docker

Docker builds and runs everything in Linux containers, so this works the same on Linux, macOS and
Windows, with nothing to install on the host but git and Docker with Compose v2 (Docker Desktop on
macOS and Windows). The first build needs about 20 GB of free disk while it runs.

**1. Get this repository:**

```bash
git clone https://github.com/k-gunjan/apk-bridge-poc.git
cd apk-bridge-poc
```

**2. Build and start** everything:

```bash
docker compose -f docker/compose.yml up --build
```

This builds two images and starts four containers:

| Container | What runs in it |
|---|---|
| `network` | 5 BLS-BEEFY validators (Alice..Eve) and an archive full node; healthy once BEEFY finalizes |
| `setup` | `apk-relayer generate-setup`: writes the setup file (default seed, up to 128 validators) to a shared volume, then exits |
| `light-client` | the light client, on port 9955, with the verifier key from the setup file |
| `relayer` | the relayer, reading the full node and submitting to the light client |

**3. Watch the relay.** The network becomes healthy once BEEFY finalizes its first block (a minute
or two), then the light client and the relayer start. A justification is relayed about every 48 s
(every 8 blocks), and the validator set id grows every 2-minute session:

```bash
docker compose -f docker/compose.yml logs -f relayer light-client
```

```
relayer       | INFO apk_relayer::relay: keyset installed on the verifier set_id=0 validator_count=5 …
relayer       | INFO apk_relayer::relay: commitment relayed; APK proof verified block=1 set_id=0 signers=4/5 prove_ms=67 submit_ms=9
light-client  | INFO rust_light_client: bridge message received; APK proof verified block=1 set_id=0 signers=4/5
relayer       | INFO apk_relayer::relay: session rollover (same keys): keyset re-installed on the verifier from_set_id=0 to_set_id=1 validator_count=5
```

**4. Ask the light client** what it verified (JSON-RPC over plain HTTP or WebSocket):

```bash
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"apk_status","params":[]}' http://127.0.0.1:9955
curl -s -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"apk_getCommitment","params":[]}' http://127.0.0.1:9955
```

`apk_status` gives the installed set id, the validator count and the last verified block;
`apk_getCommitment` the latest verified signed commitment. The methods are listed in
[relayer/README.md](relayer/README.md#json-rpc-methods).

**5. Look at the network in polkadot.js Apps.** The node RPCs are published on the host's
127.0.0.1: Alice..Eve on 9944–9948 and the full node on 9949 (safe RPC methods only). Open
<https://polkadot.js.org/apps/?rpc=ws%3A%2F%2F127.0.0.1%3A9949#/explorer> in Chrome or Firefox:

- **Network → Explorer**: new blocks every 6 s, and the finalized block.
- **Developer → Chain state → `beefy` → `validatorSetId`**: the set id the relayer logs.
- **Developer → RPC calls → `beefy` → `getFinalizedHead`**: the latest BEEFY-finalized block.

If the page cannot connect, allow polkadot.js.org to access the local network (Chrome asks for
this permission; a blocked request fails with WebSocket error 1006).

**6. Stop** and remove everything:

```bash
docker compose -f docker/compose.yml down
```

### Relay to the Solidity contracts (anvil or Passeo Asset Hub)

The `contracts` image holds Foundry and the compiled contracts; the `contracts`
service runs [`contracts/script/apk.sh`](contracts/README.md#deploy-and-send-scriptapksh) and writes the addresses it
deploys back to `contracts/deploy/<net>.json`. Keys come from `contracts/.env` and `relayer/.env` (copy each
`.env.example`): the deployer owns the BeefyClient, so both hold the same key.

```bash
docker compose -f docker/compose.yml run --rm contracts deploy local         # or passethub
# relayer/.env: APK_CONTRACT_ADDRESS (printed by deploy), APK_SINK_URL wss://eth-rpc-testnet.polkadot.io/ (Hub)
docker compose -f docker/compose.yml --profile evm up --build relayer-evm        # Passeo Asset Hub, no anvil
docker compose -f docker/compose.yml --profile anvil up --build relayer-anvil    # local: anvil, sink ws://anvil:8545
```

One transaction from a fixture, without the relayer: set the config's `txData` (e.g. in `contracts/deploy/local.json`)
to a file in `contracts/test/fixtures/`, such as `test/fixtures/demo/3-apk-500.json`, then:

```bash
docker compose -f docker/compose.yml run --rm contracts tx local keyset --send
docker compose -f docker/compose.yml run --rm contracts tx local submit --send
```

`relayer-evm` and `relayer-anvil` share the network container's namespace like `relayer`; only the sink differs. Each
keeps its store and `tx_data/` on the host, in `relayer/run/<BeefyClient>/`, which `down` does not remove. anvil starts
empty on every `up`; then `run --rm contracts reset local` and deploy again.

Use `down` before `up`: every `up` after a `down` starts a fresh chain, and the light client's relayer starts with a
fresh state. After a plain stop (Ctrl-C), `up` restarts the network from genesis but reuses the relayer's old
state, so the relayer skips the new chain's early blocks. A `BeefyClient` keeps the latest block and set id on chain,
and `relayer-evm` keeps its store in `relayer/run/`, so a `BeefyClient` follows one run of the network: after a
`down`, deploy a new one (`"deploy": true` on `BeefyClient` in `contracts/deploy/<net>.json`) and put its address in
`relayer/.env`.

## Build and run without Docker

Needs Linux with git, bash, curl, python3 and the polkadot-sdk build tools (rustup, clang,
protobuf-compiler, the `wasm32-unknown-unknown` target and `rust-src`).

```bash
# The node, with BLS BEEFY and 2-minute sessions (clones ../polkadot-sdk if missing)
network/build-node.sh

# The network: 5 validators and an archive full node (builds gen-chainspec on first use)
network/start-network.sh --full-node

# The relayer and the light client
cd relayer
cargo build --release --bin apk-relayer --example rust-light-client
target/release/apk-relayer generate-setup        # once: writes apk381_setup.json
target/release/examples/rust-light-client &      # the light client on 127.0.0.1:9955
target/release/apk-relayer                       # reads the full node on 127.0.0.1:9949

# Stop
cd .. && network/stop-network.sh                 # --clean also deletes node data and logs
```

Every `start-network.sh` starts a new chain from genesis. Before relaying from a restarted
network, delete the relayer's state: `rm relayer/relayer.db`. The light client and polkadot.js
Apps are reached as in steps 4 and 5 above.

Tests:

```bash
cd relayer
cargo test                                                    # unit tests, no node needed
cargo test --test node_live -- --ignored --test-threads=1     # with the network running
```

The relayer's options, its JSON-RPC interface, restart behaviour and internals are in
[relayer/README.md](relayer/README.md); the network scripts in
[network/README.md](network/README.md).

## License

Apache-2.0, see [LICENSE](LICENSE).
