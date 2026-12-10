// SPDX-License-Identifier: Apache-2.0

//! Where the relayer sends what it proves: the [`Sink`] trait, the JSON-RPC wire types it shares
//! with the light client, and [`RpcSink`], the JSON-RPC client for it.
//!
//! The sink is shaped like an on-chain verifier: it holds a verifier key, is given the keyset
//! commitment of each validator set with its set id ([`Sink::set_keyset_commitment`]), and then
//! one [`RelayPayload`] per justification ([`Sink::submit`]). The light client reads the verifier
//! key from the setup file at start; [`Sink::set_verifier_key`] can install one too.
//!
//! Every call answers with an [`Outcome`]:
//! - the two set-up calls with [`Outcome::Success`] or [`Outcome::Rejected`];
//! - a submission with [`Outcome::Verified`] or [`Outcome::Rejected`] (the light client verifies
//!   on the spot); [`Outcome::Accepted`] (taken, verdict pending) is for a sink that verifies
//!   later.
//!
//! Any other answer is off-protocol for that call.
//!
//! Wire format (JSON-RPC over WebSocket; all bytes are `0x` hex strings):
//! - `apk_setVerifierKey(["0x…"])` → `{"outcome": "success"}` or
//!   `{"outcome": "rejected", "reason": "…"}`;
//! - `apk_setKeysetCommitment([setId, "0x…"])` → the same. The sink holds only the latest
//!   keyset: a signed commitment verifies only if it names that keyset's set id (any other id is
//!   rejected), and set ids only grow;
//! - `apk_submit([{"signedCommitment", "publicInput", "proof", "apkG2", "asigG1"}])` →
//!   `{"outcome": "verified" | "accepted"}` or `{"outcome": "rejected", "reason": "…"}`;
//! - `apk_status([])` → `{"setId": n | null, "keysetSize": n | null, "lastBlock": n | null}`;
//! - `apk_getCommitment([])` → `null` or `{"block", "setId", "signedCommitment"}`, the latest
//!   verified.
//!
//! # Trusted set-up of the verifier (proof of concept only)
//!
//! Here the sink trusts the verifier key in the setup file, and the relayer sets every keyset
//! commitment on its own word. In production:
//! - the verifier key and the initial keyset commitment are set once by an on-chain referendum
//!   (governance), not by a relayer;
//! - every later keyset commitment is accepted only with an APK proof, like a BEEFY justification,
//!   showing that the current validator set approved the next one.

use std::future::Future;

use serde::{Deserialize, Serialize};
use subxt_rpcs::{RpcClient, client::rpc_params};

pub mod solidity;

/// How long [`RpcSink::connect`] and [`solidity::SoliditySink::connect`] wait for the connection.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// JSON-RPC method: set the verifier key (`(g1, g2, τ·g2)` on BW6-767). Params: `["0x…"]`, the key
/// (arkworks compressed) as one hex string. Result: [`Outcome::Success`] or [`Outcome::Rejected`].
/// Trusted in this PoC, see the [module docs](self).
pub const SET_VERIFIER_KEY: &str = "apk_setVerifierKey";
/// JSON-RPC method: set the keyset commitment of a validator set. Params: `[setId, "0x…"]`, the
/// validator set id and the commitment (arkworks compressed) as a hex string. Result:
/// [`Outcome::Success`] or [`Outcome::Rejected`]. Trusted in this PoC, see the
/// [module docs](self).
pub const SET_KEYSET_COMMITMENT: &str = "apk_setKeysetCommitment";
/// JSON-RPC method: submit one justification. Params: `[RelayPayload]`. Result:
/// [`Outcome::Verified`], [`Outcome::Accepted`] or [`Outcome::Rejected`].
pub const SUBMIT: &str = "apk_submit";
/// JSON-RPC method: what the sink holds. Params: `[]`. Result: [`Status`].
pub const STATUS: &str = "apk_status";
/// JSON-RPC method: the latest verified signed commitment. Params: `[]`. Result: `null` or
/// [`VerifiedCommitment`].
pub const GET_COMMITMENT: &str = "apk_getCommitment";

/// Everything the sink needs for one justification, as sent over the wire (bytes as `0x` hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelayPayload {
	/// The 48-byte SCALE BEEFY `Commitment` the validators signed: the message, without the
	/// signatures.
	#[serde(with = "hex_bytes")]
	pub signed_commitment: Vec<u8>,
	/// The APK proof's public input: apk_G1 and the signer bitmask (arkworks compressed).
	#[serde(with = "hex_bytes")]
	pub public_input: Vec<u8>,
	/// The APK proof (arkworks compressed).
	#[serde(with = "hex_bytes")]
	pub proof: Vec<u8>,
	/// Σ pk_G2 of the signers, compressed (96 bytes).
	#[serde(with = "hex_bytes")]
	pub apk_g2: Vec<u8>,
	/// Σσ of the signers, compressed (48 bytes).
	#[serde(with = "hex_bytes")]
	pub asig_g1: Vec<u8>,
}

/// A sink's answer to a call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
pub enum Outcome {
	/// A set-up call: installed (or already installed, the same).
	Success,
	/// A submission: taken, verdict pending (a transaction in the pool).
	Accepted,
	/// A submission: verified and recorded.
	Verified,
	/// Any call: refused.
	Rejected {
		/// Why.
		reason: String,
	},
}

/// What a sink holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
	/// The validator set id of the keyset commitment it has, if any.
	pub set_id: Option<u64>,
	/// The size of that validator set.
	pub keyset_size: Option<usize>,
	/// The last block it verified, if any.
	pub last_block: Option<u32>,
}

/// The latest signed commitment a sink verified, with its block and set id, so a reader never sees
/// one without the other.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedCommitment {
	/// The block it finalizes.
	pub block: u32,
	/// The validator set that signed it (the keyset installed for this set id).
	pub set_id: u64,
	/// The 48-byte SCALE BEEFY `Commitment` the validators signed (it carries the MMR root).
	#[serde(with = "hex_bytes")]
	pub signed_commitment: Vec<u8>,
}

/// Errors talking to a sink. An [`Outcome::Rejected`] is an answer, not an error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
	/// Connecting failed.
	#[error("cannot connect to the sink at {url}: {reason}")]
	Connect { url: String, reason: String },
	/// A call failed: the connection is gone, the sink answered with a JSON-RPC error, or its
	/// answer is not the expected JSON (off-protocol).
	#[error("sink {method}: {source}")]
	Rpc { method: &'static str, source: subxt_rpcs::Error },
}

/// Where proofs go. The relay is generic over it: [`RpcSink`] (the light client) or
/// [`solidity::SoliditySink`] (a contract).
pub trait Sink {
	/// Installs the verifier key the proofs are checked with.
	///
	/// PoC: trusted as given. In production it is set once by an on-chain referendum.
	fn set_verifier_key(
		&mut self,
		key: &[u8],
	) -> impl Future<Output = Result<Outcome, Error>> + Send;

	/// Installs the keyset commitment of validator set `set_id`, the set that signs from now on.
	/// A sink accepts set ids that only grow and holds only the latest keyset, so a submitted
	/// signed commitment verifies only if it names that keyset's set id; one naming any other set
	/// id is rejected.
	///
	/// PoC: set on the relayer's word. In production the initial one is set by an on-chain
	/// referendum, and each later one is accepted only with an APK proof (like a BEEFY
	/// justification) that the current validator set approved the next.
	fn set_keyset_commitment(
		&mut self,
		set_id: u64,
		commitment: &[u8],
	) -> impl Future<Output = Result<Outcome, Error>> + Send;

	/// Submits one justification.
	fn submit(
		&mut self,
		payload: &RelayPayload,
	) -> impl Future<Output = Result<Outcome, Error>> + Send;
}

/// A sink reached over JSON-RPC (WebSocket): the light client.
///
/// The connection deliberately does **not** reconnect. The light client keeps the keyset
/// commitment in memory, so if it restarts it has none; a silently reconnected relayer would go on
/// submitting proofs it rejects. Without reconnecting, a lost connection fails the next call, the
/// relayer stops, and its restart installs the keyset again with the first justification. A sink
/// whose host vanishes without closing the connection is noticed when a call times out (the
/// jsonrpsee default, 60 s).
#[derive(Clone)]
pub struct RpcSink {
	rpc: RpcClient,
}

impl RpcSink {
	/// Connects to `url` (`ws://` or `wss://`), giving up after 10 s.
	pub async fn connect(url: &str) -> Result<Self, Error> {
		let connect_error = |reason: String| Error::Connect { url: url.to_string(), reason };
		let rpc = tokio::time::timeout(CONNECT_TIMEOUT, RpcClient::from_insecure_url(url))
			.await
			.map_err(|_| connect_error(format!("no connection within {CONNECT_TIMEOUT:?}")))?
			.map_err(|e| connect_error(e.to_string()))?;
		Ok(Self { rpc })
	}

	/// A sink over any `RpcClient` (tests use a mock).
	#[inline]
	pub fn from_rpc_client(rpc: RpcClient) -> Self {
		Self { rpc }
	}

	/// What the sink holds.
	pub async fn status(&self) -> Result<Status, Error> {
		self.rpc
			.request(STATUS, rpc_params![])
			.await
			.map_err(|source| Error::Rpc { method: STATUS, source })
	}
}

impl Sink for RpcSink {
	async fn set_verifier_key(&mut self, key: &[u8]) -> Result<Outcome, Error> {
		// Trusted in this PoC; see the module docs for how production sets it.
		let hex = format!("0x{}", hex::encode(key));
		self.rpc
			.request(SET_VERIFIER_KEY, rpc_params![hex])
			.await
			.map_err(|source| Error::Rpc { method: SET_VERIFIER_KEY, source })
	}

	async fn set_keyset_commitment(
		&mut self,
		set_id: u64,
		commitment: &[u8],
	) -> Result<Outcome, Error> {
		// Trusted in this PoC; see the module docs for how production sets it.
		let hex = format!("0x{}", hex::encode(commitment));
		self.rpc
			.request(SET_KEYSET_COMMITMENT, rpc_params![set_id, hex])
			.await
			.map_err(|source| Error::Rpc { method: SET_KEYSET_COMMITMENT, source })
	}

	async fn submit(&mut self, payload: &RelayPayload) -> Result<Outcome, Error> {
		self.rpc
			.request(SUBMIT, rpc_params![payload])
			.await
			.map_err(|source| Error::Rpc { method: SUBMIT, source })
	}
}

/// `Vec<u8>` as a `0x` hex string.
pub mod hex_bytes {
	use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

	/// Serializes as `0x…`.
	pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
		s.serialize_str(&format!("0x{}", hex::encode(bytes)))
	}

	/// Accepts `0x…` or bare hex.
	pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
		let s = String::deserialize(d)?;
		hex::decode(s.strip_prefix("0x").unwrap_or(&s)).map_err(D::Error::custom)
	}
}

#[cfg(test)]
mod tests {
	use subxt_rpcs::client::{MockRpcClient, mock_rpc_client::Json};

	use super::*;

	fn payload() -> RelayPayload {
		RelayPayload {
			signed_commitment: vec![1; 48],
			public_input: vec![2; 72],
			proof: vec![3; 773],
			apk_g2: vec![4; 96],
			asig_g1: vec![5; 48],
		}
	}

	#[test]
	fn wire_format() {
		let json = serde_json::to_value(payload()).unwrap();
		assert_eq!(json["signedCommitment"], format!("0x{}", "01".repeat(48)));
		assert_eq!(json["apkG2"], format!("0x{}", "04".repeat(96)));
		assert_eq!(serde_json::from_value::<RelayPayload>(json).unwrap(), payload());
		assert_eq!(
			serde_json::to_value(Outcome::Rejected { reason: "x".into() }).unwrap(),
			serde_json::json!({ "outcome": "rejected", "reason": "x" })
		);
		assert_eq!(
			serde_json::to_value(Outcome::Verified).unwrap(),
			serde_json::json!({ "outcome": "verified" })
		);
		assert_eq!(
			serde_json::to_value(Outcome::Success).unwrap(),
			serde_json::json!({ "outcome": "success" })
		);
		assert!(
			serde_json::from_str::<RelayPayload>(r#"{"block":1,"commitment":"0xzz"}"#).is_err()
		);
	}

	#[tokio::test]
	async fn rpc_sink_sends_and_reads_back() {
		let mock = MockRpcClient::builder()
			.method_handler(SET_VERIFIER_KEY, |p| async move {
				let (hex,): (String,) = serde_json::from_str(p.expect("params").get()).unwrap();
				assert_eq!(hex, "0x0102");
				Json(Outcome::Success)
			})
			.method_handler(SET_KEYSET_COMMITMENT, |p| async move {
				let (set_id, hex): (u64, String) =
					serde_json::from_str(p.expect("params").get()).unwrap();
				assert_eq!((set_id, hex.as_str()), (3, "0x0a0b"));
				Json(Outcome::Rejected { reason: "older set".into() })
			})
			.method_handler(SUBMIT, |p| async move {
				let (got,): (RelayPayload,) =
					serde_json::from_str(p.expect("params").get()).unwrap();
				assert_eq!(got, payload());
				Json(Outcome::Rejected { reason: "bad proof".into() })
			})
			.method_handler(STATUS, |_| async {
				Json(Status { set_id: Some(3), keyset_size: Some(5), last_block: Some(7) })
			})
			.build();
		let mut sink = RpcSink::from_rpc_client(RpcClient::new(mock));
		assert_eq!(sink.set_verifier_key(&[1, 2]).await.unwrap(), Outcome::Success);
		assert_eq!(
			sink.set_keyset_commitment(3, &[10, 11]).await.unwrap(),
			Outcome::Rejected { reason: "older set".into() }
		);
		assert_eq!(
			sink.submit(&payload()).await.unwrap(),
			Outcome::Rejected { reason: "bad proof".into() }
		);
		assert_eq!(
			sink.status().await.unwrap(),
			Status { set_id: Some(3), keyset_size: Some(5), last_block: Some(7) }
		);
	}

	/// An answer that is not an `Outcome` is an error (the relay treats it as fatal), not a
	/// silently misread verdict.
	#[tokio::test]
	async fn off_protocol_answer_is_an_error() {
		let mock = MockRpcClient::builder()
			.method_handler(SUBMIT, |_| async { Json(serde_json::json!({ "outcome": "maybe" })) })
			.build();
		let mut sink = RpcSink::from_rpc_client(RpcClient::new(mock));
		assert!(matches!(sink.submit(&payload()).await, Err(Error::Rpc { method: SUBMIT, .. })));
	}
}
