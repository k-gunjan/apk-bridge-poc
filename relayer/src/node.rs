// SPDX-License-Identifier: Apache-2.0

//! The node side: BEEFY justifications and validator sets from one node, over raw JSON-RPC on a
//! reconnecting WebSocket, decoded with the node's own `sp-consensus-beefy` types.
//!
//! - [`decode_justification`]: a SCALE `VersionedFinalityProof` → the signed 48-byte commitment and
//!   one optional 177-byte paired signature per validator, in on-chain order.
//! - [`NodeClient`]: the few RPC calls the relayer needs.
//! - [`run_source`]: subscribe → backfill → stream, with reconnects; emits each justification once,
//!   in block order.

use std::time::{Duration, Instant};

use codec::{DecodeAll, Encode};
use futures::{StreamExt, TryStreamExt};
use serde::Deserialize;
use sp_consensus_beefy::{VersionedFinalityProof, ecdsa_bls_crypto, known_payloads::MMR_ROOT_ID};
use subxt_rpcs::{
	RpcClient,
	client::{ReconnectingRpcClient, reconnecting_rpc_client::ExponentialBackoff, rpc_params},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::bls::{PAIRED_PK_LEN, PAIRED_SIG_LEN};

/// Block hash of the relay chain.
pub type H256 = sp_core::H256;

/// Length of the SCALE `Commitment` with one `"mh"` payload: compact(1) 1 ‖ id 2 ‖ compact(32) 1 ‖
/// root 32 ‖ block `u32` 4 ‖ set id `u64` 8. These are the bytes the validators sign
/// (`client/consensus/beefy/src/worker.rs:851-854`).
pub const COMMITMENT_LEN: usize = 48;

const SUBSCRIBE: &str = "beefy_subscribeJustifications";
const UNSUBSCRIBE: &str = "beefy_unsubscribeJustifications";
/// Engine id of BEEFY justifications stored in blocks.
const BEEFY_ENGINE_ID: [u8; 4] = sp_consensus_beefy::BEEFY_ENGINE_ID;
/// Blocks fetched concurrently during backfill (results are still consumed in block order).
const BACKFILL_CONCURRENCY: usize = 8;

/// How long BEEFY may stay not ready (a fresh network) before it is logged as a warning.
const NOT_READY_WARN_AFTER: Duration = Duration::from_secs(60);
/// How long [`NodeClient::connect`] waits for the first connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors of this module.
#[derive(Debug, thiserror::Error)]
pub enum Error {
	/// Connecting to the node failed (the WebSocket client's error, as text).
	#[error("cannot connect to {url}: {reason}")]
	Connect { url: String, reason: String },
	/// An RPC call or subscription failed.
	#[error("{method}: {source}")]
	Rpc { method: &'static str, source: subxt_rpcs::Error },
	/// A subscription ended.
	#[error("{0} subscription ended")]
	SubscriptionEnded(&'static str),
	/// Bytes from the node that do not SCALE-decode.
	#[error("cannot decode {what}: {source}")]
	Decode { what: &'static str, source: codec::Error },
	/// A justification that decodes but does not re-encode to the same bytes.
	#[error("{0}: non-canonical encoding")]
	NonCanonical(&'static str),
	/// Not hex.
	#[error("invalid hex: {0}")]
	Hex(#[from] hex::FromHexError),
	/// The commitment's payload is not exactly one `"mh"` entry with a 32-byte MMR root.
	#[error("unexpected commitment payload: {0}")]
	Payload(String),
	/// A value of the wrong size or shape.
	#[error("malformed node data: {0}")]
	Malformed(String),
	/// The node does not know the block.
	#[error("block {0} not found")]
	BlockNotFound(String),
	/// BEEFY is not active at the block.
	#[error("no BEEFY validator set at {0:?}")]
	NoValidatorSet(H256),
	/// The block's state holds another validator set than the one the justification names.
	#[error("validator set {expected} not found at {block:?}, which has set {found}")]
	SetIdMismatch { block: H256, expected: u64, found: u64 },
}

impl Error {
	/// A connection problem the reconnecting client recovers from; worth retrying.
	pub fn is_transport(&self) -> bool {
		match self {
			Error::Rpc { source, .. } => matches!(
				source,
				subxt_rpcs::Error::DisconnectedWillReconnect(_) | subxt_rpcs::Error::Client(_)
			),
			Error::Connect { .. } | Error::SubscriptionEnded(_) => true,
			_ => false,
		}
	}

	#[inline]
	fn rpc(method: &'static str) -> impl FnOnce(subxt_rpcs::Error) -> Error {
		move |source| Error::Rpc { method, source }
	}

	#[inline]
	fn decode(what: &'static str) -> impl FnOnce(codec::Error) -> Error {
		move |source| Error::Decode { what, source }
	}
}

// ------------------------------------------------------------------------------------- decoding

/// A decoded BEEFY justification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedJustification {
	/// The block the commitment finalizes.
	pub block: u32,
	/// The validator set that signed it.
	pub set_id: u64,
	/// The SCALE-encoded commitment: exactly the bytes the BLS half signs.
	pub signed_commitment: [u8; COMMITMENT_LEN],
	/// One slot per validator, in on-chain order
	/// (`primitives/consensus/beefy/src/commitment.rs:165-167`).
	///
	/// The number of slots is what the proof itself states;
	/// [`DecodedJustification::check_against`] compares it with the real validator set.
	pub signatures: Vec<Option<[u8; PAIRED_SIG_LEN]>>,
}

impl DecodedJustification {
	/// Checks that `set` is the one this justification names: the same set id, and one signature
	/// slot per validator.
	pub fn check_against(&self, set: &ValidatorSet) -> Result<(), Error> {
		if set.id != self.set_id {
			return Err(Error::Malformed(format!(
				"justification is for set {}, validator set is {}",
				self.set_id, set.id
			)));
		}
		if self.signatures.len() != set.validators.len() {
			return Err(Error::Malformed(format!(
				"{} signature slots for {} validators",
				self.signatures.len(),
				set.validators.len()
			)));
		}
		Ok(())
	}
}

/// Decodes a SCALE `VersionedFinalityProof::V1(SignedCommitment)`, as
/// `beefy_subscribeJustifications` and the `BEEF` block justification carry it.
///
/// Checks: the bytes decode completely and re-encode to the same bytes (the compact encoding,
/// `commitment.rs:196`, silently accepts a signer bitfield that disagrees with the number of
/// signatures; the round trip rejects that); the payload is exactly one `"mh"` entry with a
/// 32-byte MMR root; the commitment is 48 bytes; every signature is 177 bytes.
pub fn decode_justification(bytes: &[u8]) -> Result<DecodedJustification, Error> {
	let VersionedFinalityProof::V1(signed) = decode_proof(bytes)?;
	let commitment = signed.commitment;
	check_payload(&commitment)?;
	let encoded = commitment.encode();
	let commitment_bytes = <[u8; COMMITMENT_LEN]>::try_from(encoded.as_slice()).map_err(|_| {
		Error::Malformed(format!(
			"commitment is {} bytes, expected {COMMITMENT_LEN}",
			encoded.len()
		))
	})?;

	let signatures = signed
		.signatures
		.iter()
		.map(|slot| {
			slot.as_ref()
				.map(|sig| {
					let bytes: &[u8] = sig.as_ref();
					<[u8; PAIRED_SIG_LEN]>::try_from(bytes).map_err(|_| {
						Error::Malformed(format!("signature is {} bytes", bytes.len()))
					})
				})
				.transpose()
		})
		.collect::<Result<Vec<_>, _>>()?;

	Ok(DecodedJustification {
		block: commitment.block_number,
		set_id: commitment.validator_set_id,
		signed_commitment: commitment_bytes,
		signatures,
	})
}

/// A signed commitment, decoded from its 48 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitmentInfo {
	/// The block it finalizes.
	pub block: u32,
	/// The validator set that signed it.
	pub set_id: u64,
	/// The MMR root in its `"mh"` payload.
	pub mmr_root: [u8; 32],
}

/// Decodes the 48 bytes a validator set signed, as a verifier receives them: exactly one SCALE
/// `Commitment<u32>` whose payload is one `"mh"` entry with a 32-byte MMR root, in its canonical
/// encoding (it must re-encode to the same bytes).
pub fn decode_commitment(bytes: &[u8]) -> Result<CommitmentInfo, Error> {
	const WHAT: &str = "Commitment";
	let commitment = sp_consensus_beefy::Commitment::<u32>::decode_all(&mut &bytes[..])
		.map_err(Error::decode(WHAT))?;
	if commitment.encode() != bytes {
		return Err(Error::NonCanonical(WHAT));
	}
	let mmr_root = check_payload(&commitment)?;
	Ok(CommitmentInfo {
		block: commitment.block_number,
		set_id: commitment.validator_set_id,
		mmr_root,
	})
}

/// Checks that the payload is exactly one `"mh"` entry with 32 bytes, and returns that root.
fn check_payload(commitment: &sp_consensus_beefy::Commitment<u32>) -> Result<[u8; 32], Error> {
	// `Payload`'s entries are private; its SCALE form is `Vec<([u8; 2], Vec<u8>)>`
	// (`payload.rs:55`), so decode that to see all of them.
	let entries = Vec::<([u8; 2], Vec<u8>)>::decode_all(&mut &commitment.payload.encode()[..])
		.map_err(Error::decode("Payload"))?;
	match entries.as_slice() {
		[(id, root)] if *id == MMR_ROOT_ID => <[u8; 32]>::try_from(root.as_slice()).map_err(|_| {
			Error::Payload(format!("\"mh\" entry of {} bytes, expected 32", root.len()))
		}),
		other => Err(Error::Payload(format!(
			"{} entries, expected exactly one \"mh\" with 32 bytes",
			other.len()
		))),
	}
}

/// Only the block number, without the payload checks: the source orders and dedupes by it.
pub fn justification_block(bytes: &[u8]) -> Result<u32, Error> {
	let VersionedFinalityProof::V1(signed) = decode_proof(bytes)?;
	Ok(signed.commitment.block_number)
}

fn decode_proof(
	bytes: &[u8],
) -> Result<VersionedFinalityProof<u32, ecdsa_bls_crypto::Signature>, Error> {
	const WHAT: &str = "VersionedFinalityProof";
	let proof =
		VersionedFinalityProof::<u32, ecdsa_bls_crypto::Signature>::decode_all(&mut &bytes[..])
			.map_err(Error::decode(WHAT))?;
	if proof.encode() != bytes {
		return Err(Error::NonCanonical(WHAT));
	}
	Ok(proof)
}

/// A BEEFY validator set: the 177-byte paired keys in on-chain order (never sorted) and its id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSet {
	/// `validator_set_id`.
	pub id: u64,
	/// Paired keys, in `Beefy::Authorities` order.
	pub validators: Vec<[u8; PAIRED_PK_LEN]>,
}

impl ValidatorSet {
	/// Decodes the output of the `BeefyApi_validator_set` runtime API
	/// (`Option<ValidatorSet<AuthorityId>>`, fields `validators` then `id`). `None` if BEEFY is not
	/// active at that block.
	pub fn decode_runtime_api(bytes: &[u8]) -> Result<Option<Self>, Error> {
		let set = Option::<(Vec<[u8; PAIRED_PK_LEN]>, u64)>::decode_all(&mut &bytes[..])
			.map_err(Error::decode("BeefyApi_validator_set output"))?;
		Ok(set.map(|(validators, id)| ValidatorSet { id, validators }))
	}
}

#[inline]
fn decode_hex(s: &str) -> Result<Vec<u8>, Error> {
	Ok(hex::decode(s.strip_prefix("0x").unwrap_or(s))?)
}

// ----------------------------------------------------------------------------------- the client

/// A JSON-RPC client over subxt's reconnecting WebSocket client, connected within
/// `CONNECT_TIMEOUT`.
///
/// The bound is needed: the first connection retries with an endless backoff (`subxt-rpcs`
/// `reconnecting_rpc_client/mod.rs:328-333`), so without it an endpoint that is down would make
/// this wait forever. The error is the client's message, as text.
async fn connect_ws(url: &str) -> Result<RpcClient, String> {
	let build = ReconnectingRpcClient::builder()
		.retry_policy(ExponentialBackoff::from_millis(10).max_delay(Duration::from_secs(10)))
		.request_timeout(Duration::from_secs(30))
		.build(url);
	let client = tokio::time::timeout(CONNECT_TIMEOUT, build)
		.await
		.map_err(|_| format!("no connection within {CONNECT_TIMEOUT:?}"))?
		.map_err(|e| e.to_string())?;
	Ok(RpcClient::new(client))
}

/// `chain_getHeader`, only what is read.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Header {
	/// Hex, e.g. `"0x2a"`.
	number: String,
}

impl Header {
	fn number(&self) -> Result<u32, Error> {
		let digits = self.number.strip_prefix("0x").unwrap_or(&self.number);
		u32::from_str_radix(digits, 16)
			.map_err(|_| Error::Malformed(format!("block number {:?}", self.number)))
	}
}

/// `chain_getBlock`, only the justifications: `Vec<(ConsensusEngineId, Vec<u8>)>`.
#[derive(Deserialize)]
struct SignedBlock {
	justifications: Option<Vec<(Bytes, Bytes)>>,
}

/// Bytes the node renders as a JSON array of numbers (what it does for justifications) or as hex.
#[derive(Deserialize)]
#[serde(untagged)]
enum Bytes {
	Raw(Vec<u8>),
	Hex(String),
}

impl Bytes {
	fn into_vec(self) -> Result<Vec<u8>, Error> {
		match self {
			Bytes::Raw(v) => Ok(v),
			Bytes::Hex(s) => decode_hex(&s),
		}
	}
}

/// A client for one node.
///
/// It runs on subxt's reconnecting WebSocket client: after a disconnect it reconnects by itself,
/// but calls and subscriptions in flight fail with `DisconnectedWillReconnect`, and subscriptions
/// are not restored. [`run_source`] handles that by resubscribing and backfilling.
#[derive(Clone)]
pub struct NodeClient {
	rpc: RpcClient,
}

impl NodeClient {
	/// Connects to `url` (`ws://` or `wss://`), giving up after `CONNECT_TIMEOUT`.
	pub async fn connect(url: &str) -> Result<Self, Error> {
		let rpc = connect_ws(url)
			.await
			.map_err(|reason| Error::Connect { url: url.to_string(), reason })?;
		Ok(Self { rpc })
	}

	/// A client over any `RpcClient` (tests use a mock).
	#[inline]
	pub fn from_rpc_client(rpc: RpcClient) -> Self {
		Self { rpc }
	}

	async fn request<R: serde::de::DeserializeOwned>(
		&self,
		method: &'static str,
		params: subxt_rpcs::client::RpcParams,
	) -> Result<R, Error> {
		self.rpc.request(method, params).await.map_err(Error::rpc(method))
	}

	async fn header(&self, hash: H256) -> Result<Header, Error> {
		self.request::<Option<Header>>("chain_getHeader", rpc_params![hash])
			.await?
			.ok_or_else(|| Error::BlockNotFound(format!("{hash:?}")))
	}

	/// Hash of the canonical block `number` (unambiguous for finalized blocks).
	pub async fn block_hash(&self, number: u32) -> Result<H256, Error> {
		self.request::<Option<H256>>("chain_getBlockHash", rpc_params![number])
			.await?
			.ok_or_else(|| Error::BlockNotFound(format!("#{number}")))
	}

	/// The latest BEEFY-finalized block: number and hash.
	pub async fn beefy_finalized_head(&self) -> Result<(u32, H256), Error> {
		let hash: H256 = self.request("beefy_getFinalizedHead", rpc_params![]).await?;
		Ok((self.header(hash).await?.number()?, hash))
	}

	/// The BEEFY justification stored in a block, if it has one. Session-start blocks always do;
	/// the node also stores the justification of every block it finalizes (`worker.rs:735`).
	pub async fn stored_justification(&self, hash: H256) -> Result<Option<Vec<u8>>, Error> {
		let block: SignedBlock = self
			.request::<Option<SignedBlock>>("chain_getBlock", rpc_params![hash])
			.await?
			.ok_or_else(|| Error::BlockNotFound(format!("{hash:?}")))?;
		for (engine, data) in block.justifications.unwrap_or_default() {
			if engine.into_vec()? == BEEFY_ENGINE_ID {
				return Ok(Some(data.into_vec()?));
			}
		}
		Ok(None)
	}

	/// The validator set with id `set_id`, as the `BeefyApi_validator_set` runtime API reports it
	/// at block `hash`, the block a justification finalizes; [`Error::SetIdMismatch`] if the state
	/// there holds another set.
	///
	/// The state of a block always holds the set that signs it, session boundaries included: the
	/// pallet deposits the new set's `AuthoritiesChange` digest in the first block of a session,
	/// with the new set already in its state, and the BEEFY worker starts that set's session at
	/// that very block (`client/consensus/beefy/src/worker.rs:561-563`), so the new set signs it.
	pub async fn validator_set(&self, hash: H256, set_id: u64) -> Result<ValidatorSet, Error> {
		let hex: String =
			self.request("state_call", rpc_params!["BeefyApi_validator_set", "0x", hash]).await?;
		let set = ValidatorSet::decode_runtime_api(&decode_hex(&hex)?)?
			.ok_or(Error::NoValidatorSet(hash))?;
		if set.id != set_id {
			return Err(Error::SetIdMismatch { block: hash, expected: set_id, found: set.id });
		}
		Ok(set)
	}
}

// ------------------------------------------------------------------------------ the source loop

/// Exponential backoff between resubscribes: `initial`, doubling up to `max`; a run that stayed
/// up for `healthy_after` resets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backoff {
	initial: Duration,
	max: Duration,
	healthy_after: Duration,
	next: Duration,
}

impl Default for Backoff {
	/// 1 s → 30 s, reset after 60 s healthy.
	fn default() -> Self {
		Self::new(Duration::from_secs(1), Duration::from_secs(30), Duration::from_secs(60))
	}
}

impl Backoff {
	/// A zero `initial` is raised to 1 ms, so a retry loop can never spin.
	pub fn new(initial: Duration, max: Duration, healthy_after: Duration) -> Self {
		let initial = initial.max(Duration::from_millis(1));
		Self { initial, max: max.max(initial), healthy_after, next: initial }
	}

	/// The delay to wait now; the next call returns twice as much, up to the cap.
	pub fn next_delay(&mut self) -> Duration {
		let delay = self.next;
		self.next = self.next.saturating_mul(2).min(self.max);
		delay
	}

	/// Reports how long the last run stayed up; resets after a healthy run.
	#[inline]
	pub fn record_run(&mut self, up_for: Duration) {
		if up_for >= self.healthy_after {
			self.next = self.initial;
		}
	}

	/// Waits for the next delay; `false` if `cancel` fired first.
	pub async fn wait(&mut self, cancel: &CancellationToken) -> bool {
		let delay = self.next_delay();
		tokio::select! {
			_ = cancel.cancelled() => false,
			_ = tokio::time::sleep(delay) => true,
		}
	}
}

/// Where a justification came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
	/// `beefy_subscribeJustifications`.
	Live,
	/// Stored in its block, fetched by the backfill.
	Backfill,
}

/// A justification as received: decode it with [`decode_justification`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Justification {
	/// The block it finalizes.
	pub block: u32,
	/// That block's hash (for the validator-set lookup).
	pub hash: H256,
	/// Live or backfilled.
	pub origin: Origin,
	/// SCALE `VersionedFinalityProof` bytes.
	pub proof: Vec<u8>,
}

/// Why one subscription ended.
enum Exit {
	/// Cancelled, or the receiver is gone.
	Stop,
	/// Disconnect, stream end or RPC error: back off and start again.
	Retry(Error),
}

/// The source loop. Emits each justification once, in increasing block order, to `tx`.
///
/// 1. Subscribe to `beefy_subscribeJustifications` first, so nothing finalized during the backfill
///    is lost (it waits on the subscription).
/// 2. Backfill: every justification stored in blocks `last_forwarded + 1 ..= BEEFY head`. Each block
///    costs two RPCs, and this runs after every resubscribe, so on a longer gap only the last
///    `max_backfill` blocks, `head - max_backfill + 1 ..= head`, are scanned (none for 0; older
///    justifications are not relayed; a validator-set change is still seen at the next
///    justification of the new set).
/// 3. Stream live items.
///
/// An item is sent only if its block is above `last_forwarded`, which then moves to it: no duplicates
/// across backfill, live and resubscribe. A live item that does not decode is skipped with a
/// warning: the node stores the same bytes in the block (`worker.rs:735,741`), so re-reading it
/// would not help. On any interruption it waits `backoff` and starts again. Every wait is on the
/// stream, an RPC, the channel, the backoff or `cancel`: no polling.
///
/// `last_forwarded` is the last block already handled (0 on a fresh start). Returns when `cancel`
/// fires or the receiver of `tx` is dropped.
pub async fn run_source(
	client: NodeClient,
	mut last_forwarded: u32,
	max_backfill: u32,
	tx: mpsc::Sender<Justification>,
	cancel: CancellationToken,
	mut backoff: Backoff,
) {
	// When BEEFY was first seen not ready, and whether the slow-start warning was logged.
	let mut not_ready_since: Option<Instant> = None;
	let mut not_ready_warned = false;
	loop {
		let started = Instant::now();
		let exit = tokio::select! {
			_ = cancel.cancelled() => Exit::Stop,
			exit = run_subscription(&client, &mut last_forwarded, max_backfill, &tx) => exit,
		};
		match exit {
			Exit::Stop => return,
			Exit::Retry(e) => {
				backoff.record_run(started.elapsed());
				// The BEEFY RPC answers with an error until BEEFY finalizes its first block; on a
				// node built without `bls-beefy-experimental` it never does.
				let not_ready = matches!(
					&e,
					Error::Rpc {
						method: "beefy_getFinalizedHead",
						source: subxt_rpcs::Error::User(_)
					}
				);
				if not_ready {
					// Normal on a fresh network: info once, a warning only if it lasts.
					let since = *not_ready_since.get_or_insert_with(|| {
						tracing::info!("waiting for BEEFY to finalize its first block");
						Instant::now()
					});
					if !not_ready_warned && since.elapsed() >= NOT_READY_WARN_AFTER {
						tracing::warn!(
							error = %e,
							waited_s = since.elapsed().as_secs(),
							"BEEFY still not ready (is the node built with the bls-beefy-experimental feature?); retrying"
						);
						not_ready_warned = true;
					} else {
						tracing::debug!(error = %e, "BEEFY not ready yet; retrying");
					}
				} else {
					not_ready_since = None;
					not_ready_warned = false;
					tracing::warn!(
						error = %e,
						last_forwarded_block = last_forwarded,
						"BEEFY subscription interrupted; resubscribing"
					);
				}
				if !backoff.wait(&cancel).await {
					return;
				}
			},
		}
	}
}

/// One subscription of [`run_source`]: subscribe, backfill, then stream until it ends.
async fn run_subscription(
	client: &NodeClient,
	last_forwarded: &mut u32,
	max_backfill: u32,
	tx: &mpsc::Sender<Justification>,
) -> Exit {
	let mut sub = match client.rpc.subscribe::<String>(SUBSCRIBE, rpc_params![], UNSUBSCRIBE).await
	{
		Ok(sub) => sub,
		Err(e) => return Exit::Retry(Error::rpc(SUBSCRIBE)(e)),
	};
	// Fails until BEEFY finalizes its first block, so "subscribed" is logged only after it.
	let head = match client.beefy_finalized_head().await {
		Ok((head, _)) => head,
		Err(e) => return Exit::Retry(e),
	};
	tracing::info!(
		last_forwarded_block = *last_forwarded,
		beefy_head = head,
		"subscribed to BEEFY justifications"
	);

	match backfill(client, head, last_forwarded, max_backfill, tx).await {
		Ok(true) => {},
		Ok(false) => return Exit::Stop,
		Err(e) => return Exit::Retry(e),
	}

	loop {
		let hex = match sub.next().await {
			None => return Exit::Retry(Error::SubscriptionEnded(SUBSCRIBE)),
			Some(Err(e)) => return Exit::Retry(Error::rpc(SUBSCRIBE)(e)),
			Some(Ok(hex)) => hex,
		};
		let (block, proof) =
			match decode_hex(&hex).and_then(|proof| Ok((justification_block(&proof)?, proof))) {
				Ok(decoded) => decoded,
				Err(e) => {
					tracing::warn!(error = %e, "live justification does not decode; skipped");
					continue;
				},
			};
		if block <= *last_forwarded {
			tracing::debug!(
				block,
				last_forwarded_block = *last_forwarded,
				"old justification dropped"
			);
			continue;
		}
		let hash = match client.block_hash(block).await {
			Ok(hash) => hash,
			Err(e) => return Exit::Retry(e),
		};
		if tx.send(Justification { block, hash, origin: Origin::Live, proof }).await.is_err() {
			return Exit::Stop;
		}
		*last_forwarded = block;
	}
}

/// Sends the stored justifications of `last_forwarded + 1 ..= head` (the BEEFY head), at most the
/// last `max_backfill` blocks of it. `Ok(false)` if the receiver is gone.
async fn backfill(
	client: &NodeClient,
	head: u32,
	last_forwarded: &mut u32,
	max_backfill: u32,
	tx: &mpsc::Sender<Justification>,
) -> Result<bool, Error> {
	if head <= *last_forwarded {
		return Ok(true);
	}
	let mut from = *last_forwarded + 1;
	// Exactly the last `max_backfill` blocks: `head - max_backfill + 1 ..= head` (none for 0).
	let lowest = head.saturating_add(1).saturating_sub(max_backfill).max(1);
	if from < lowest {
		tracing::warn!(
			last_forwarded_block = *last_forwarded,
			beefy_head = head,
			max_backfill,
			"backfill gap over the cap; older justifications are not relayed"
		);
		from = lowest;
	}
	if from > head {
		return Ok(true);
	}
	if from == head {
		tracing::info!(block = from, "backfilling the stored BEEFY justification");
	} else {
		tracing::info!(
			from_block = from,
			to_block = head,
			"backfilling stored BEEFY justifications"
		);
	}
	let mut forwarded = 0u32;
	let mut found = std::pin::pin!(
		futures::stream::iter(from..=head)
			.map(|n| stored_at(client, n))
			.buffered(BACKFILL_CONCURRENCY)
			.try_filter_map(|j| async move { Ok(j) })
	);
	while let Some(j) = found.try_next().await? {
		if j.block <= *last_forwarded {
			continue;
		}
		let block = j.block;
		if tx.send(j).await.is_err() {
			return Ok(false);
		}
		*last_forwarded = block;
		forwarded += 1;
	}
	// Blocks without a justification of their own are normal: BEEFY signs only some.
	tracing::info!(from_block = from, to_block = head, forwarded, "backfill done");
	Ok(true)
}

/// The stored justification of block `number`, if it has a usable one. One that does not decode,
/// or is for another block, is skipped with a warning: a validator-set change it might carry is
/// still seen at the next justification of the new set.
async fn stored_at(client: &NodeClient, number: u32) -> Result<Option<Justification>, Error> {
	let hash = client.block_hash(number).await?;
	let Some(proof) = client.stored_justification(hash).await? else { return Ok(None) };
	match justification_block(&proof) {
		Ok(block) if block == number => {
			Ok(Some(Justification { block, hash, origin: Origin::Backfill, proof }))
		},
		Ok(block) => {
			tracing::warn!(number, block, "stored justification is for another block; skipped");
			Ok(None)
		},
		Err(e) => {
			tracing::warn!(number, error = %e, "stored justification does not decode; skipped");
			Ok(None)
		},
	}
}

#[cfg(test)]
mod tests;
