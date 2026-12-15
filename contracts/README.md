# Contracts

Solidity light client for a BEEFY chain whose validators sign with BLS12-381. `BeefyClient.submit` accepts a
commitment only with an aggregate BLS signature over it and an APK proof (BW6-767) that the signers are at least
BEEFY's threshold of the current validator set. The checks are the ones listed in the
[root README](../README.md#what-the-verifier-checks).

There are two verifier stacks with the same interface (`IApkVerifier`), one per kind of chain:

| | Passeo Asset Hub | EVM chains with EIP-2537 (anvil, Ethereum, Sepolia) |
|---|---|---|
| verifier | `PassetHubApkVerifier` | `ApkVerifier` |
| BLS12-381 signature | `PassetHubBlsAggSigVerifier`: field, curve, hash to G1 and pairing in Solidity (`src/hub/bls12381`) | `BlsAggSigVerifier`: the EIP-2537 precompiles |
| BW6-767 arithmetic | Montgomery multiplication on the EVM stack (`src/hub/bw6767`, `Hub*`) | products by `modexp` squarings (`src/core/bw6767`, `Kernel767`) |
| split across txs | `checkAggSig` / `checkAggKey` record a passed check; `submit` then looks it up | the same, and `checkAggKeyStep` runs the APK check in 6 transactions |

Both share `ApkVerifierBase` (the APK proof check, `src/core/apk`), `G2Lines`/`HubG2Lines` (the Miller loop lines of the
verifier key's two G2 points, built on-chain once and stored as contract code) and `BitmaskTables` (per domain size,
the ωⁱ tables that make the bitmask sum of `verifyAggKey` a loop of plain products). The Hub libraries are generated:
`script/gen-hub767.py`, `script/gen-field381.py`, `script/gen-kernel767.py`.

Layout: `src/core` is shared by both chains, `src/evm` is the EIP-2537 verifier stack, `src/hub` the precompile-free one;
`test/` follows the same split. The BW6-767 algorithms (`Msm`, `Pairing`, `FinalExp`, `G2Lines`, `Fq6Slots`) live once, in
`src/core/bw6767`; their `Hub*` copies in `src/hub/bw6767` are generated from them, so edit the core file and run
`script/gen-hub767.py` (CI fails on a stale copy, `--check`).

```
BeefyClient                        head, set id, keyset hash; owner installs keysets, anyone submits
└─ PassetHubApkVerifier            verifier key, registered keysets, recorded checks
   ├─ PassetHubBlsAggSigVerifier   aggregate BLS signature   ── Pairing381 (library)
   ├─ HubMsm, HubPairing           APK proof: KZG sums, Miller loop ── HubFinalExp (library)
   ├─ HubG2Lines                   line tables of g2 and τ·g2 (6 data contracts)
   └─ BitmaskTables                ωⁱ tables per domain size
```

## Build and test

```shell
git submodule update --init lib/forge-std
forge build
forge test
```

Test vectors come from the relayer crate: `cargo run --example fixtures_apk` (APK proof, transcript, serialisation)
and `cargo run --example fixtures` (BLS), from `relayer/`.

## Deploy and send: `script/apk.sh`

```shell
script/apk.sh deploy <net>                                  # deploy/<net>.json, children first
script/apk.sh tx <net> keyset|sig|apk|submit [--send]       # one transaction from a tx data file
script/apk.sh tx <net> apk-steps [--send]                   # chain evm: the APK check in 6 transactions
script/apk.sh reset <net>                                   # every node back to "deploy": true (a new anvil)
```

`deploy/<net>.json` is the contract tree. A node with `"deploy": false` is reused from its `address`; one with `true`
is deployed, then its address is written back and the flag set to `false`, so a rerun resumes. A parent holds its
children's addresses for good, so `true` under `false` is refused. `setup` is the file with the verifier key (the
relayer's `apk381_setup.json` or a fixture: both come from the same default seed).

| config | |
|---|---|
| `passethub.json` | the Passeo Asset Hub stack the relayer submits to |
| `sepolia.json` | the Ethereum Sepolia stack (`chain` `evm`) |
| `local.json` | everything on anvil |

`tx` sends the file in the config's `txData`: a fixture from `test/fixtures` or a relayer
`tx_data/` file copied there. Without `--send` it is a call plus a gas estimate. `keyset --send` first builds the
bitmask table of the keyset's domain size if missing (one transaction per 511-entry chunk). `sig` and `apk` are the
two halves of `submit` in their own transactions, for chains where one transaction cannot hold both. On Ethereum (2^24 gas per
transaction) `apk` does not fit either: `apk-steps` runs it in 6 transactions, each under the cap.

`test/fixtures/demo/` holds one BeefyClient's run over growing validator sets: 5, 5, 500, 500, 1000, 1000
validators at set ids 1..6 and blocks 101..106. Point `txData` at each in turn and send `keyset`, then `submit`, on a
BeefyClient that has not gone past them: a new one is a copy of the config with `"deploy": true` on `BeefyClient` only.
`test/fixtures/apk-3242.json` is the largest set whose `submit` fits one
Passeo Asset Hub transaction (set 7, block 107).

The signer comes from `.env` (see `.env.example`): `PRIVATE_KEY`, `MNEMONIC`, a Foundry keystore
(`ETH_KEYSTORE_ACCOUNT`) or `SENDER` (an unlocked anvil account). The deployer owns the BeefyClient, so the relayer
uses the same key. On Passeo Asset Hub forge skips its local simulation and takes the node's gas estimate
(`forgeFlags`).

anvil, for the Hub stack's gas sizes:

```shell
anvil --hardfork prague --code-size-limit 100000 --gas-limit 100000000000 --base-fee 0 --gas-price 0
```

With Docker, `docker compose -f docker/compose.yml run --rm contracts <apk.sh arguments>` (see `docker/compose.yml`).

## Verify on an explorer: `script/verify.sh`

Publishes the source of every contract in a deploy config, so that explorers show calls and events in plain text:

```bash
script/verify.sh sepolia sourcify
```

```bash
script/verify.sh passethub blockscout https://blockscout-testnet.polkadot.io/api/
```

Sourcify needs no API key; Sepolia's Blockscout (<https://eth-sepolia.blockscout.com>) shows its matches. The script
uses each contract's compiler profile from `foundry.toml` and its library links, so run it after `forge build`, on the
code that was deployed. It prints `ok` or `FAIL` per contract and exits non-zero if any failed.

