// SPDX-License-Identifier: Apache-2.0

//! [`SoliditySink`]: a [`Sink`] that relays to the `BeefyClient` contract on an EVM node.
//!
//! - [`Sink::set_keyset_commitment`] is a `setKeysetCommitment(setId, keysetCommitment)`
//!   transaction, unless the contract already holds that commitment for that set id (a restarted
//!   relayer installs its keyset again).
//! - [`Sink::submit`] is a `submit(commitment, apkG1, apkG2, asigG1, bitmask, proof)` transaction:
//!   the contract checks the aggregate signature and the APK proof with its `IApkVerifier`, and
//!   stores the MMR root as its head. A mined transaction is [`Outcome::Verified`].
//! - [`Sink::set_verifier_key`] does nothing: the KZG verifier key is fixed when the `ApkVerifier`
//!   is deployed, and `BeefyClient` takes its verifier in its constructor.
//!
//! Transactions are signed here with the contract owner's key, who alone may call
//! `setKeysetCommitment`: `PRIVATE_KEY`, or `MNEMONIC` (`m/44'/60'/0'/0/MNEMONIC_INDEX`), from the
//! environment ([`signer_from_env`]). They are legacy EIP-155 transactions sent with
//! `eth_sendRawTransaction`; nonce, gas price and gas (`eth_estimateGas`, so the node's own
//! metering, which on Passeo Asset Hub is not the EVM's) come from the node.
//!
//! Each transaction is run with `eth_call` first. A revert there is an [`Outcome::Rejected`] with
//! the contract's error decoded (`InvalidProof`, `BelowThreshold(4, 5)`, …), and nothing is sent.
//!
//! RPC calls that fail with a [`TRANSIENT`] error are tried again ([`RETRIES`], doubling waits). A
//! submission that still fails is skipped as [`Outcome::Rejected`] ("rpc unavailable"), unless
//! [`MAX_SKIPPED_IN_A_ROW`] were in a row; then, like any other error, it stops the relayer.
//!
//! Before it is sent, each transaction's arguments are written as JSON to the tx data directory
//! (`<setId>-keyset.json`, `<setId>-<block>-submit.json`), so one can be run again alone with
//! `contracts/script/apk.sh tx`.
//!
//! # Encodings
//!
//! The relay hands over arkworks compressed values; the contract reads big-endian, uncompressed:
//! - BLS12-381 points in EIP-2537 layout: G1 128 B, G2 256 B;
//! - BW6-767 points as `x ‖ y`, 96 B each;
//! - the keyset commitment (400 B): `pks0 ‖ pks1 ‖ domain size u64 ‖ keyset size u64`;
//! - the proof (1248 B): `ps0 ‖ ps1 ‖ q ‖ keyset(ζ).x ‖ keyset(ζ).y ‖ partial sums(ζ).x ‖
//!   partial sums(ζ).y ‖ q(ζ) ‖ r(ζω) ‖ w proof ‖ r proof`, scalars 48 B;
//! - the bitmask: ⌈n / 8⌉ bytes, bit i (LSB first) for validator i.

use std::{
	path::PathBuf,
	time::{Duration, Instant},
};

use alloy::{
	consensus::{SignableTransaction, TxEnvelope, TxLegacy},
	eips::eip2718::Encodable2718,
	primitives::{Address, TxKind, U256},
	signers::{
		SignerSync,
		local::{MnemonicBuilder, PrivateKeySigner},
	},
};

use apk_proofs::{Bls12_381Config, KeysetCommitmentOf, SimpleProofOf};
use ark_bw6_767::{Fr, G1Affine};
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalDeserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use subxt_rpcs::{
	RpcClient, UserError,
	client::{RpcParams, rpc_params},
};

use super::{CONNECT_TIMEOUT, Error, Outcome, RelayPayload, Sink};
use crate::{
	G1_LEN, G2_LEN, OUTER_POINT_LEN, apk,
	apk::{
		bls_381::encoding::{g1_compressed_to_be, g2_compressed_to_be},
		bw6_767::encoding::ark_point_to_point_be,
	},
	node::Backoff,
};

const SUBMIT: &str = "submit(bytes,bytes,bytes,bytes,bytes,bytes)";
const SET_KEYSET_COMMITMENT: &str = "setKeysetCommitment(uint64,bytes)";
const CURRENT_KEYSET_COMMITMENT: &str = "currentKeysetCommitment()";
const OWNER: &str = "owner()";
const APK_VERIFIER: &str = "apkVerifier()";

/// `BeefyClient`'s custom errors, to name a revert.
const ERRORS: [&str; 13] = [
	"NotOwner()",
	"InvalidApkVerifier()",
	"KeysetCommitmentNotSet()",
	"InvalidKeysetCommitment()",
	"StaleSetId()",
	"SetIdConflict()",
	"InvalidCommitment()",
	"StaleCommitment()",
	"WrongSetId()",
	"InvalidBitmask()",
	"BelowThreshold(uint256,uint256)",
	"InvalidSignature()",
	"InvalidProof()",
];

const ETH_CALL: &str = "eth_call";
const ETH_CHAIN_ID: &str = "eth_chainId";
const ETH_ESTIMATE_GAS: &str = "eth_estimateGas";
const ETH_GAS_PRICE: &str = "eth_gasPrice";
const ETH_GET_CODE: &str = "eth_getCode";
const ETH_GET_TRANSACTION_COUNT: &str = "eth_getTransactionCount";
const ETH_GET_TRANSACTION_RECEIPT: &str = "eth_getTransactionReceipt";
const ETH_SEND_RAW_TRANSACTION: &str = "eth_sendRawTransaction";

/// Errors worth trying again, matched case-insensitively in the node's message or the
/// transport error. Passeo Asset Hub's RPC often answers a call with "Ethereum block not found" for a
/// block it has only just announced, and a public endpoint drops connections or rate-limits.
const TRANSIENT: [&str; 11] = [
	"ethereum block not found",
	"header not found",
	"timed out",
	"timeout",
	"connection",
	"restart",
	"502",
	"503",
	"429",
	"too many requests",
	"temporarily unavailable",
];
/// A resend of the same signed bytes answered with one of these: an earlier send got through
/// (its reply was lost), so the transaction is waited for, not signed again.
const ALREADY_SENT: [&str; 2] = ["already known", "nonce too low"];
/// Tries of one RPC call (the first included) before a transient error is given up on.
const RETRIES: u32 = 5;
/// Submissions given up on in a row for a transient error before the relayer stops: the
/// endpoint is then down, not flaky, and an exit says so better than more skipped messages.
const MAX_SKIPPED_IN_A_ROW: u32 = 3;
/// The first wait between tries; it doubles, up to 8 times this (1, 2, 4, 8 s: ~15 s in all).
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// How often a sent transaction's receipt is asked for.
const RECEIPT_POLL: Duration = Duration::from_millis(250);
/// How long a sent transaction may take to be mined before its verdict is left pending.
const RECEIPT_TIMEOUT: Duration = Duration::from_secs(300);

/// A scalar of BW6-767 (the base field of BLS12-381), big-endian.
const FR_LEN: usize = 48;
/// The contract's keyset commitment: two points and two u64 sizes.
pub const KEYSET_COMMITMENT_BE_LEN: usize = 2 * OUTER_POINT_LEN + 2 * 8;
/// The contract's `SimpleProof`: five points and six scalars.
pub const PROOF_BE_LEN: usize = 5 * OUTER_POINT_LEN + 6 * FR_LEN;

/// A sink that relays to the `BeefyClient` contract at `contract` on an EVM node (WebSocket RPC).
#[derive(Clone)]
pub struct SoliditySink {
	rpc: RpcClient,
	/// `0x` and 40 lowercase hex digits.
	contract: String,
	/// The contract's owner, who signs the transactions.
	signer: PrivateKeySigner,
	/// `signer`'s address, `0x` and 40 lowercase hex digits.
	from: String,
	chain_id: u64,
	/// Where each transaction's arguments are written as JSON.
	tx_data: PathBuf,
	/// The last keyset commitment handed over (contract encoding), for the submit files.
	keyset: Option<(u64, Vec<u8>)>,
	/// The first wait between tries of a call ([`RETRY_DELAY`]; tests shorten it).
	retry_delay: Duration,
	/// Submissions given up on in a row for a transient RPC error.
	skipped_in_a_row: u32,
}

/// The owner's key from the environment: `PRIVATE_KEY` (hex), or `MNEMONIC` with
/// `MNEMONIC_INDEX` (default 0). Exactly one of the two must be set.
pub fn signer_from_env() -> Result<PrivateKeySigner, String> {
	let var = |name| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
	match (var("PRIVATE_KEY"), var("MNEMONIC")) {
		(Some(key), None) => key.trim().parse().map_err(|e| format!("PRIVATE_KEY: {e}")),
		(None, Some(phrase)) => {
			let index = var("MNEMONIC_INDEX")
				.map_or(Ok(0), |i| i.trim().parse())
				.map_err(|e| format!("MNEMONIC_INDEX: {e}"))?;
			MnemonicBuilder::try_from_phrase_nth(phrase.trim(), index)
				.map_err(|e| format!("MNEMONIC: {e}"))
		},
		(Some(_), Some(_)) => Err("both PRIVATE_KEY and MNEMONIC are set in .env; keep one".into()),
		(None, None) => {
			Err("set PRIVATE_KEY or MNEMONIC in .env: the key of the BeefyClient's owner".into())
		},
	}
}

/// What became of a transaction.
#[derive(Debug, PartialEq, Eq)]
enum Tx {
	/// Mined and succeeded.
	Mined { hash: String, gas_used: Option<u64>, block: Option<u64> },
	/// Reverted in the `eth_call` run, refused by the node, or mined and reverted.
	Failed(String),
	/// Sent, but not mined within [`RECEIPT_TIMEOUT`].
	Pending(String),
}

impl SoliditySink {
	/// Connects to the EVM node at `url` (`ws://` or `wss://`), giving up after 10 s, and checks
	/// the `BeefyClient` at `contract` (`0x` and 40 hex digits): it has code, an `ApkVerifier`,
	/// and `signer` as its owner. Transactions' JSON goes to `tx_data`.
	pub async fn connect(
		url: &str,
		contract: &str,
		signer: PrivateKeySigner,
		tx_data: PathBuf,
	) -> Result<Self, Error> {
		let connect_error = |reason: String| Error::Connect { url: url.to_string(), reason };
		let digits = contract.strip_prefix("0x").unwrap_or(contract);
		if digits.len() != 40 || hex::decode(digits).is_err() {
			return Err(connect_error(format!("{contract:?} is not a contract address")));
		}
		let rpc = tokio::time::timeout(CONNECT_TIMEOUT, RpcClient::from_insecure_url(url))
			.await
			.map_err(|_| connect_error(format!("no connection within {CONNECT_TIMEOUT:?}")))?
			.map_err(|e| connect_error(e.to_string()))?;
		let probe =
			Self::from_rpc_client(rpc.clone(), contract, signer.clone(), 0, tx_data.clone());
		let contract = probe.contract.clone();

		let code: String =
			match probe.request(ETH_GET_CODE, rpc_params![&contract, "latest"], |_| None).await {
				Ok(Ok(code)) => code,
				Ok(Err(e)) => return Err(connect_error(format!("{ETH_GET_CODE}: {}", e.message))),
				Err(e) => return Err(connect_error(format!("{e} (is this an EVM node?)"))),
			};
		if code.trim_start_matches("0x").is_empty() {
			return Err(connect_error(format!("no contract at {contract}")));
		}
		let read_address = async |signature: &str| match probe.call(&calldata(signature, &[])).await
		{
			Ok(Ok(ret)) => decode_address(&ret).ok_or_else(|| {
				connect_error(format!(
					"{signature} returned 0x{}, not an address (is {contract} a BeefyClient?)",
					hex::encode(&ret)
				))
			}),
			Ok(Err(reason)) => Err(connect_error(format!(
				"{signature} reverted: {reason} (is {contract} a BeefyClient?)"
			))),
			Err(e) => Err(connect_error(e.to_string())),
		};
		let owner = read_address(OWNER).await?;
		let apk_verifier = read_address(APK_VERIFIER).await?;
		if apk_verifier == format!("0x{}", "00".repeat(20)) {
			return Err(connect_error(format!(
				"the BeefyClient at {contract} has no ApkVerifier (a BeefyClient takes one in its constructor)"
			)));
		}
		if !probe.from.eq_ignore_ascii_case(&owner) {
			return Err(connect_error(format!(
				"the contract's owner is {owner}, not {} (the key in .env)",
				probe.from
			)));
		}
		let chain_id: String = match probe.request(ETH_CHAIN_ID, rpc_params![], |_| None).await {
			Ok(Ok(id)) => id,
			Ok(Err(e)) => return Err(connect_error(format!("{ETH_CHAIN_ID}: {}", e.message))),
			Err(e) => return Err(connect_error(e.to_string())),
		};
		let chain_id = parse_quantity(&chain_id)
			.ok_or_else(|| connect_error(format!("{ETH_CHAIN_ID} returned {chain_id:?}")))?;
		tracing::info!(%owner, %apk_verifier, chain_id, tx_data = %tx_data.display(), "BeefyClient found; transactions are signed with the owner's key");
		Ok(Self::from_rpc_client(rpc, &contract, signer, chain_id, tx_data))
	}

	/// A sink over any `RpcClient` (tests use a mock) that signs with `signer` for `chain_id`.
	pub fn from_rpc_client(
		rpc: RpcClient,
		contract: &str,
		signer: PrivateKeySigner,
		chain_id: u64,
		tx_data: PathBuf,
	) -> Self {
		let contract = format!("0x{}", contract.trim_start_matches("0x").to_lowercase());
		let from = format!("{:#x}", signer.address());
		Self {
			rpc,
			contract,
			signer,
			from,
			chain_id,
			tx_data,
			keyset: None,
			retry_delay: RETRY_DELAY,
			skipped_in_a_row: 0,
		}
	}

	/// Calls `method`, trying again on a [`TRANSIENT`] error up to [`RETRIES`] times with a
	/// doubling wait. `Ok(Err)`: the node's answer to the call itself (a revert, a refusal). `Err`:
	/// any other failure, or a transient one that outlasted the tries ([`Error::is_transient`]).
	/// After a retry, a node error that `after_retry` maps to a value counts as that value.
	async fn request<T: DeserializeOwned>(
		&self,
		method: &'static str,
		params: RpcParams,
		after_retry: impl Fn(&UserError) -> Option<T>,
	) -> Result<Result<T, UserError>, Error> {
		let mut backoff = Backoff::new(self.retry_delay, 8 * self.retry_delay, Duration::MAX);
		for attempt in 1.. {
			let e = match self.rpc.request::<T>(method, params.clone()).await {
				Ok(v) => return Ok(Ok(v)),
				Err(e) => e,
			};
			if attempt > 1
				&& let subxt_rpcs::Error::User(u) = &e
				&& let Some(v) = after_retry(u)
			{
				return Ok(Ok(v));
			}
			let transient = is_transient(&e);
			if !transient || attempt == RETRIES {
				if transient {
					tracing::error!(method, attempts = attempt, error = %e, "RPC still failing; giving up");
				}
				return match e {
					subxt_rpcs::Error::User(u) if !transient => Ok(Err(u)),
					source => Err(Error::Rpc { method, source }),
				};
			}
			let delay = backoff.next_delay();
			tracing::warn!(method, attempt, error = %e, ?delay, "transient RPC error; trying again");
			tokio::time::sleep(delay).await;
		}
		unreachable!("the loop returns by its last try")
	}

	/// The `{from, to, data}` object of a call.
	fn call_object(&self, data: &[u8]) -> Value {
		serde_json::json!({
			"from": self.from,
			"to": self.contract,
			"data": format!("0x{}", hex::encode(data)),
		})
	}

	/// A JSON-RPC quantity from `method`, or why the node refused (a revert, for a gas estimate).
	async fn quantity(
		&self,
		method: &'static str,
		params: subxt_rpcs::client::RpcParams,
	) -> Result<Result<u128, String>, Error> {
		Ok(match self.request::<String>(method, params, |_| None).await? {
			Ok(q) => q
				.strip_prefix("0x")
				.and_then(|h| u128::from_str_radix(h, 16).ok())
				.ok_or_else(|| format!("{method} returned {q:?}")),
			Err(e) => Err(format!("{method}: {}", revert_reason(&e))),
		})
	}

	/// Writes `json` to `<tx data directory>/<name>.json`; a failure is only logged.
	fn save(&self, name: &str, json: Value) {
		let path = self.tx_data.join(format!("{name}.json"));
		let written = std::fs::create_dir_all(&self.tx_data).and_then(|()| {
			std::fs::write(&path, serde_json::to_vec_pretty(&json).expect("JSON value"))
		});
		match written {
			Ok(()) => tracing::debug!(file = %path.display(), "transaction data written"),
			Err(e) => tracing::warn!(file = %path.display(), "transaction data not written: {e}"),
		}
	}

	/// Runs `data` on the latest state with `eth_call`: its return data, or why it reverted.
	async fn call(&self, data: &[u8]) -> Result<Result<Vec<u8>, String>, Error> {
		let call = self.call_object(data);
		Ok(match self.request::<String>(ETH_CALL, rpc_params![&call, "latest"], |_| None).await? {
			Ok(result) => hex::decode(result.trim_start_matches("0x"))
				.map_err(|_| format!("{ETH_CALL} returned {result:?}, not hex")),
			// The node ran the call and it reverted.
			Err(e) => Err(revert_reason(&e)),
		})
	}

	/// Signs `data` as a transaction to the contract and sends it: its hash, or why it was refused.
	async fn send(&self, data: &[u8]) -> Result<Result<String, String>, Error> {
		let call = self.call_object(data);
		let gas = match self.quantity(ETH_ESTIMATE_GAS, rpc_params![&call]).await? {
			Ok(gas) => gas,
			Err(reason) => return Ok(Err(reason)),
		};
		let gas_price = match self.quantity(ETH_GAS_PRICE, rpc_params![]).await? {
			Ok(p) => p,
			Err(reason) => return Ok(Err(reason)),
		};
		let nonce = match self
			.quantity(ETH_GET_TRANSACTION_COUNT, rpc_params![&self.from, "pending"])
			.await?
		{
			Ok(n) => n,
			Err(reason) => return Ok(Err(reason)),
		};
		let to: Address = self.contract.parse().expect("checked in from_rpc_client's callers");
		let tx = TxLegacy {
			chain_id: Some(self.chain_id),
			nonce: nonce as u64,
			gas_price,
			gas_limit: gas as u64,
			to: TxKind::Call(to),
			value: U256::ZERO,
			input: data.to_vec().into(),
		};
		let signature = match self.signer.sign_hash_sync(&tx.signature_hash()) {
			Ok(s) => s,
			Err(e) => return Ok(Err(format!("signing: {e}"))),
		};
		// Signed once: a retry resends these same bytes, so a send whose reply was lost cannot
		// become a second transaction.
		let signed = tx.into_signed(signature);
		let hash = format!("{:#x}", signed.hash());
		let raw = format!("0x{}", hex::encode(TxEnvelope::from(signed).encoded_2718()));
		let already_sent =
			|e: &UserError| matches_any(&e.message, &ALREADY_SENT).then(|| hash.clone());
		Ok(self
			.request(ETH_SEND_RAW_TRANSACTION, rpc_params![raw], already_sent)
			.await?
			.map_err(|e| revert_reason(&e)))
	}

	/// Runs `data` with `eth_call`; if it does not revert, sends it as a transaction and waits
	/// for the receipt.
	async fn transact(&self, data: &[u8]) -> Result<Tx, Error> {
		if let Err(reason) = self.call(data).await? {
			return Ok(Tx::Failed(reason));
		}
		let hash = match self.send(data).await? {
			Ok(hash) => hash,
			Err(reason) => return Ok(Tx::Failed(format!("transaction refused: {reason}"))),
		};
		let sent = Instant::now();
		loop {
			// The transaction is out, so a transient error here only means asking again, until
			// the timeout leaves its verdict pending.
			let receipt = match self
				.rpc
				.request::<Option<Value>>(ETH_GET_TRANSACTION_RECEIPT, rpc_params![&hash])
				.await
			{
				Ok(receipt) => receipt,
				Err(e) if is_transient(&e) => {
					tracing::warn!(tx = %hash, error = %e, "transient RPC error asking for the receipt");
					None
				},
				Err(source) => {
					return Err(Error::Rpc { method: ETH_GET_TRANSACTION_RECEIPT, source });
				},
			};
			if let Some(receipt) = receipt {
				let quantity = |field: &str| receipt[field].as_str().and_then(parse_quantity);
				return Ok(match quantity("status") {
					Some(1) => Tx::Mined {
						hash,
						gas_used: quantity("gasUsed"),
						block: quantity("blockNumber"),
					},
					_ => Tx::Failed(format!("transaction {hash} reverted")),
				});
			}
			if sent.elapsed() >= RECEIPT_TIMEOUT {
				return Ok(Tx::Pending(hash));
			}
			tokio::time::sleep(RECEIPT_POLL).await;
		}
	}
}

impl Sink for SoliditySink {
	async fn set_verifier_key(&mut self, _key: &[u8]) -> Result<Outcome, Error> {
		tracing::debug!(
			"the verifier key is fixed in the deployed ApkVerifier; nothing to install"
		);
		Ok(Outcome::Success)
	}

	async fn set_keyset_commitment(
		&mut self,
		set_id: u64,
		commitment: &[u8],
	) -> Result<Outcome, Error> {
		let commitment = match keyset_commitment_be(commitment) {
			Ok(c) => c,
			Err(reason) => return Ok(Outcome::Rejected { reason }),
		};
		self.keyset = Some((set_id, commitment.clone()));
		// Already installed (the relayer restarted): no transaction.
		match self.call(&calldata(CURRENT_KEYSET_COMMITMENT, &[])).await? {
			Ok(ret) if ret == [word(set_id), keccak256(&commitment)].concat() => {
				tracing::info!(set_id, "keyset commitment already installed on the contract");
				return Ok(Outcome::Success);
			},
			Ok(_) => {},
			Err(reason) => {
				return Ok(Outcome::Rejected {
					reason: format!("{CURRENT_KEYSET_COMMITMENT} reverted: {reason}"),
				});
			},
		}
		let data = calldata(SET_KEYSET_COMMITMENT, &[Arg::U64(set_id), Arg::Bytes(&commitment)]);
		self.save(
			&format!("{set_id}-keyset"),
			serde_json::json!({ "setId": set_id, "keysetCommitment": hex0x(&commitment) }),
		);
		Ok(match self.transact(&data).await? {
			Tx::Mined { hash, gas_used, block } => {
				tracing::info!(set_id, tx = %hash, gas_used, evm_block = block, "keyset commitment installed on the contract");
				Outcome::Success
			},
			Tx::Failed(reason) => Outcome::Rejected { reason: format!("contract: {reason}") },
			Tx::Pending(hash) => Outcome::Rejected {
				reason: format!(
					"setKeysetCommitment transaction {hash} not mined within {RECEIPT_TIMEOUT:?}"
				),
			},
		})
	}

	async fn submit(&mut self, payload: &RelayPayload) -> Result<Outcome, Error> {
		let args = match submit_args(payload) {
			Ok(args) => args,
			Err(reason) => return Ok(Outcome::Rejected { reason }),
		};
		self.save_submit(&args);
		let data = submit_calldata_of(&args);
		// A transient error that outlasted the retries skips this message: the next one carries
		// a later MMR root anyway. Only a run of them stops the relayer. Any other error stops it.
		let tx = match self.transact(&data).await {
			Err(e) if e.is_transient() => {
				self.skipped_in_a_row += 1;
				if self.skipped_in_a_row >= MAX_SKIPPED_IN_A_ROW {
					return Err(e);
				}
				return Ok(Outcome::Rejected { reason: format!("rpc unavailable: {e}") });
			},
			tx => tx?,
		};
		self.skipped_in_a_row = 0;
		Ok(match tx {
			Tx::Mined { hash, gas_used, block } => {
				tracing::info!(tx = %hash, gas_used, evm_block = block, "signature and APK proof verified by the contract; MMR root stored");
				Outcome::Verified
			},
			Tx::Failed(reason) => Outcome::Rejected { reason: format!("contract: {reason}") },
			Tx::Pending(hash) => {
				tracing::warn!(tx = %hash, "submit transaction not mined within {RECEIPT_TIMEOUT:?}");
				Outcome::Accepted
			},
		})
	}
}

/// `submit`'s arguments in the contract's encoding: commitment, apkG1, apkG2, asigG1, bitmask,
/// proof.
type SubmitArgs = [Vec<u8>; 6];

impl SoliditySink {
	/// Writes `submit`'s arguments, with the keyset of their set when known, as
	/// `<setId>-<block>-submit.json`.
	fn save_submit(&self, a: &SubmitArgs) {
		// SCALE `Commitment`: … ‖ block number u32 LE at 36 ‖ set id u64 LE at 40.
		let le = |r: std::ops::Range<usize>| {
			a[0].get(r).map(|b| b.iter().rev().fold(0u64, |n, x| n << 8 | u64::from(*x)))
		};
		let (Some(block), Some(set_id)) = (le(36..40), le(40..48)) else {
			tracing::warn!("commitment is not 48 bytes; transaction data not written");
			return;
		};
		let mut json = serde_json::json!({ "setId": set_id });
		if let Some((id, kc)) = &self.keyset
			&& *id == set_id
		{
			json["keysetCommitment"] = hex0x(kc).into();
		}
		for (name, v) in
			["beefyCommitment", "apkG1", "apkG2", "asigG1", "bitmask", "proof"].iter().zip(a)
		{
			json[name] = hex0x(v).into();
		}
		self.save(&format!("{set_id}-{block}-submit"), json);
	}
}

fn hex0x(b: &[u8]) -> String {
	format!("0x{}", hex::encode(b))
}

/// The call data of `submit` for `payload`, or why the payload cannot be encoded.
#[cfg(test)]
fn submit_calldata(payload: &RelayPayload) -> Result<Vec<u8>, String> {
	submit_args(payload).map(|a| submit_calldata_of(&a))
}

fn submit_calldata_of(a: &SubmitArgs) -> Vec<u8> {
	calldata(SUBMIT, &a.each_ref().map(|b| Arg::Bytes(b)))
}

/// `submit`'s arguments for `payload`, or why the payload cannot be encoded.
fn submit_args(payload: &RelayPayload) -> Result<SubmitArgs, String> {
	let (apk_g1, bits) =
		apk::public_input_parts(&payload.public_input).map_err(|e| format!("public input: {e}"))?;
	let asig_g1 = <[u8; G1_LEN]>::try_from(payload.asig_g1.as_slice())
		.map_err(|_| format!("asig_G1 is {} bytes, expected {G1_LEN}", payload.asig_g1.len()))?;
	let apk_g2 = <[u8; G2_LEN]>::try_from(payload.apk_g2.as_slice())
		.map_err(|_| format!("apk_G2 is {} bytes, expected {G2_LEN}", payload.apk_g2.len()))?;
	let apk_g1 = g1_compressed_to_be("apk_G1", &apk_g1).map_err(|e| e.to_string())?;
	let apk_g2 = g2_compressed_to_be("apk_G2", &apk_g2).map_err(|e| e.to_string())?;
	let asig_g1 = g1_compressed_to_be("asig_G1", &asig_g1).map_err(|e| e.to_string())?;
	let proof = proof_be(&payload.proof)?;
	Ok([
		payload.signed_commitment.clone(),
		apk_g1.0.to_vec(),
		apk_g2.0.to_vec(),
		asig_g1.0.to_vec(),
		bitmask_bytes(&bits),
		proof,
	])
}

/// Decodes compressed bytes (validated, nothing left over).
fn decode<T: CanonicalDeserialize>(bytes: &[u8], what: &str) -> Result<T, String> {
	let mut reader = bytes;
	let value = T::deserialize_compressed(&mut reader).map_err(|e| format!("{what}: {e}"))?;
	if !reader.is_empty() {
		return Err(format!("{what}: {} trailing byte(s)", reader.len()));
	}
	Ok(value)
}

fn point(p: &G1Affine) -> [u8; OUTER_POINT_LEN] {
	ark_point_to_point_be(p).0
}

fn scalar(x: &Fr) -> Vec<u8> {
	x.into_bigint().to_bytes_be()
}

/// A compressed keyset commitment in the contract's encoding (see the [module docs](self)).
pub fn keyset_commitment_be(compressed: &[u8]) -> Result<Vec<u8>, String> {
	let c: KeysetCommitmentOf<Bls12_381Config> = decode(compressed, "keyset commitment")?;
	let out = [
		&point(&c.pks_comm.0.0)[..],
		&point(&c.pks_comm.1.0),
		&c.domain_size.to_be_bytes(),
		&c.keyset_size.to_be_bytes(),
	]
	.concat();
	debug_assert_eq!(out.len(), KEYSET_COMMITMENT_BE_LEN);
	Ok(out)
}

/// A compressed `SimpleProof` in the contract's encoding (see the [module docs](self)).
pub fn proof_be(compressed: &[u8]) -> Result<Vec<u8>, String> {
	let p: SimpleProofOf<Bls12_381Config> = decode(compressed, "proof")?;
	let e = &p.register_evaluations;
	let out = [
		&point(&p.register_commitments.0)[..],
		&point(&p.register_commitments.1),
		&point(&p.q_comm.0),
		&scalar(&e.keyset.0),
		&scalar(&e.keyset.1),
		&scalar(&e.partial_sums.0),
		&scalar(&e.partial_sums.1),
		&scalar(&p.q_zeta),
		&scalar(&p.r_zeta_omega),
		&point(&p.w_at_zeta_proof),
		&point(&p.r_at_zeta_omega_proof),
	]
	.concat();
	debug_assert_eq!(out.len(), PROOF_BE_LEN);
	Ok(out)
}

/// The bitmask as ⌈n / 8⌉ bytes, bit i (LSB first) for validator i.
fn bitmask_bytes(bits: &[bool]) -> Vec<u8> {
	let mut out = vec![0u8; bits.len().div_ceil(8)];
	for (i, _) in bits.iter().enumerate().filter(|(_, b)| **b) {
		out[i / 8] |= 1 << (i % 8);
	}
	out
}

/// One ABI argument.
enum Arg<'a> {
	U64(u64),
	Bytes(&'a [u8]),
}

/// ABI call data: the selector, one head word per argument (the value, or the offset of a
/// `bytes`), then each `bytes` as its length and its bytes, zero-padded to a multiple of 32.
fn calldata(signature: &str, args: &[Arg]) -> Vec<u8> {
	let mut head = Vec::with_capacity(32 * args.len());
	let mut tail = Vec::new();
	for arg in args {
		match arg {
			Arg::U64(n) => head.extend_from_slice(&word(*n)),
			Arg::Bytes(b) => {
				head.extend_from_slice(&word((32 * args.len() + tail.len()) as u64));
				tail.extend_from_slice(&word(b.len() as u64));
				tail.extend_from_slice(b);
				tail.resize(tail.len().next_multiple_of(32), 0);
			},
		}
	}
	[&selector(signature)[..], &head, &tail].concat()
}

fn selector(signature: &str) -> [u8; 4] {
	keccak256(signature.as_bytes())[..4].try_into().expect("4 of 32 bytes")
}

fn keccak256(data: &[u8]) -> [u8; 32] {
	<sp_core::KeccakHasher as sp_core::Hasher>::hash(data).0
}

/// `n` as a 32-byte big-endian ABI word.
fn word(n: u64) -> [u8; 32] {
	let mut w = [0u8; 32];
	w[24..].copy_from_slice(&n.to_be_bytes());
	w
}

/// ABI word `i` of `data`.
fn word_at(data: &[u8], i: usize) -> Option<&[u8]> {
	data.get(32 * i..32 * (i + 1))
}

/// An ABI word that holds a `u64`.
fn decode_u64(w: &[u8]) -> Option<u64> {
	let (high, low) = w.split_at_checked(24)?;
	if high.iter().any(|b| *b != 0) {
		return None;
	}
	Some(u64::from_be_bytes(low.try_into().ok()?))
}

/// An ABI-encoded `address`, `0x` and 40 lowercase hex digits.
fn decode_address(ret: &[u8]) -> Option<String> {
	let w = word_at(ret, 0)?;
	w[..12].iter().all(|b| *b == 0).then(|| format!("0x{}", hex::encode(&w[12..])))
}

/// Why a call reverted: the contract's error decoded from the error's `data`, or the node's
/// message.
fn revert_reason(e: &UserError) -> String {
	let data = e
		.data
		.as_ref()
		.and_then(|d| serde_json::from_str::<String>(d.get()).ok())
		.and_then(|s| hex::decode(s.trim_start_matches("0x")).ok());
	match data {
		Some(data) if data.len() >= 4 => decode_revert(&data),
		_ => e.message.clone(),
	}
}

/// Revert data: `Error(string)`, `Panic(uint256)`, one of [`ERRORS`], or the raw selector.
fn decode_revert(data: &[u8]) -> String {
	let (sel, args) = data.split_at(4);
	if sel == selector("Error(string)") {
		let text = (|| {
			let offset = usize::try_from(decode_u64(word_at(args, 0)?)?).ok()?;
			let len =
				usize::try_from(decode_u64(args.get(offset..offset.checked_add(32)?)?)?).ok()?;
			let start = offset + 32;
			String::from_utf8(args.get(start..start.checked_add(len)?)?.to_vec()).ok()
		})();
		return text.unwrap_or_else(|| format!("Error(string) 0x{}", hex::encode(args)));
	}
	if sel == selector("Panic(uint256)") {
		return match word_at(args, 0).and_then(decode_u64) {
			Some(code) => format!("panic 0x{code:02x}"),
			None => format!("panic 0x{}", hex::encode(args)),
		};
	}
	match ERRORS.iter().find(|e| selector(e) == sel) {
		Some(&"BelowThreshold(uint256,uint256)") => {
			let n = |i| word_at(args, i).and_then(decode_u64);
			match (n(0), n(1)) {
				(Some(signers), Some(threshold)) => {
					format!("BelowThreshold(signers: {signers}, threshold: {threshold})")
				},
				_ => "BelowThreshold".into(),
			}
		},
		Some(error) => error.trim_end_matches("()").to_string(),
		None => format!("custom error 0x{}", hex::encode(data)),
	}
}

/// Whether `text` holds one of `list`, case ignored.
fn matches_any(text: &str, list: &[&str]) -> bool {
	let text = text.to_lowercase();
	list.iter().any(|p| text.contains(p))
}

/// A failure worth trying again: a dropped connection, or a [`TRANSIENT`] message from the node
/// or the transport. A revert, a refusal or an off-protocol answer is not.
fn is_transient(e: &subxt_rpcs::Error) -> bool {
	match e {
		subxt_rpcs::Error::User(u) => matches_any(&u.message, &TRANSIENT),
		subxt_rpcs::Error::DisconnectedWillReconnect(_) => true,
		subxt_rpcs::Error::Client(c) => matches_any(&c.to_string(), &TRANSIENT),
		_ => false,
	}
}

impl Error {
	/// A transient RPC failure that outlasted [`SoliditySink`]'s retries.
	pub fn is_transient(&self) -> bool {
		matches!(self, Error::Rpc { source, .. } if is_transient(source))
	}
}

/// A JSON-RPC quantity: `0x` and hex digits.
fn parse_quantity(q: &str) -> Option<u64> {
	u64::from_str_radix(q.strip_prefix("0x")?, 16).ok()
}

#[cfg(test)]
mod tests;
