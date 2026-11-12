# Test fixtures

Real data captured from the local BLS-BEEFY network (5 validators Alice..Eve, `westend-local`,
paired `ecdsa_bls381` BEEFY keys, `fast-runtime`), so unit tests run without a node.

## `beefy-justifications.json`

| field | content |
|---|---|
| `rpc_url` | the node it was captured from (the archive full node) |
| `justifications[]` | 4 BEEFY justifications, block numbers increasing |
| `.block`, `.block_hash`, `.set_id` | the commitment's block, that block's hash, `validator_set_id` |
| `.mandatory` | `true` if the block is a session start (its header has the BEEFY `AuthoritiesChange` digest) |
| `.origin` | `chain_getBlock` (justification stored in the block, engine `BEEF`) or `beefy_subscribeJustifications` (live) |
| `.justification` | hex SCALE `VersionedFinalityProof::V1(SignedCommitment)`, exactly as the RPC returned it |
| `.encoded_commitment` | hex SCALE `Commitment` (48 B): the message the validators signed |
| `.signers` | per validator, in chain order: did it sign |
| `.validator_set` | `{ id, validators[] }`: `BeefyApi_validator_set` at the block, 177-B keys hex, **chain order** (Charlie, Eve, Alice, Dave, Bob) |
| `authorities_change` | one session-start header: `block`, `block_hash`, `digest_item` (hex SCALE `DigestItem::Consensus(*b"BEEF", ConsensusLog::AuthoritiesChange(set))`) and the decoded `validator_set` |

The first justification is the mandatory one of the `authorities_change` block. Each justification
carries 4 of 5 signatures (BEEFY stops collecting at the threshold).

## `aggregate-t-vector.json`

The aggregate signature check's Fiat-Shamir scalar `t` for the first justification, as w3f-bls
derives it, with the points it is hashed from. The `t_vector` test (`src/bls/tests.rs`) recomputes
it independently; other verifier implementations can test against it.

## Facts observed on the local network

- **Validator set at a session start.** At a session-start block B, `BeefyApi_validator_set` *at B*
  already returns the set that signs B's commitment, so the relayer reads the set at the block only
  (no parent-block fallback).
- **Stored justifications are not only on mandatory blocks.** The BEEFY worker stores the
  justification of every block it finalizes; about one block in eight has one. Only mandatory
  blocks are guaranteed.
- **Partial bitfields are normal.** With all 5 validators up, justifications usually carry 4 of 5
  signatures.
- **Rate.** About one live justification every 48 s (every ~8 blocks of 6 s).
- **JSON shape.** `chain_getBlock(hash).justifications` is an array of `[engine_id, data]` pairs,
  both **arrays of numbers** (e.g. `[66,69,69,70]` for `BEEF`). `beefy_subscribeJustifications`
  items are `0x` hex strings.
- **Node feature.** The Westend runtime always uses `ecdsa_bls_crypto` for BEEFY, even on a node
  built without `bls-beefy-experimental`; such a node never votes and `beefy_getFinalizedHead`
  keeps returning `EndpointNotReady`. The relayer assumes a node with the feature; against one without it
  the source loop keeps retrying and warns that BEEFY is not ready.
