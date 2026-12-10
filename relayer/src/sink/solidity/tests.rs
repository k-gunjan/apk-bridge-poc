// SPDX-License-Identifier: Apache-2.0

use std::sync::{
	Arc, OnceLock,
	atomic::{AtomicUsize, Ordering},
};

use alloy::{
	consensus::{Transaction, transaction::SignerRecoverable},
	eips::eip2718::Decodable2718,
};
use ark_bw6_767::G1Affine;
use ark_ec::{AffineRepr, CurveGroup};
use ark_serialize::CanonicalSerialize;
use subxt_rpcs::client::{MockRpcClient, mock_rpc_client::Json};

use super::*;
use crate::apk::{
	Keyset, Setup,
	bw6_767::encoding::{PointBE, ark_point_from_point_be},
};

const CONTRACT: &str = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
const OWNER: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
/// anvil's first dev key, whose address is `OWNER`.
const OWNER_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const CHAIN_ID: u64 = 31337;
const TX_HASH: &str = "0x00000000000000000000000000000000000000000000000000000000000000aa";

fn fixture() -> serde_json::Value {
	let path =
		std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/aggregate-t-vector.json");
	serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn bytes(v: &serde_json::Value) -> Vec<u8> {
	hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

/// Five keys, a keyset and a real proof for signers 1..=4, made once.
struct Proved {
	commitment: Vec<u8>,
	public_input: Vec<u8>,
	proof: Vec<u8>,
}

fn proved() -> &'static Proved {
	static PROVED: OnceLock<Proved> = OnceLock::new();
	PROVED.get_or_init(|| {
		let setup = Setup::new(7, 5).unwrap();
		let pks: Vec<[u8; G1_LEN]> = (1..=5u64)
			.map(|i| {
				let p = (ark_bls12_381::G1Affine::generator() * ark_bls12_381::Fr::from(i))
					.into_affine();
				let mut b = [0u8; G1_LEN];
				p.serialize_compressed(&mut b[..]).unwrap();
				b
			})
			.collect();
		let keyset = Keyset::new(&setup, &pks).unwrap();
		let bits = [false, true, true, true, true];
		let apk: ark_bls12_381::G1Projective = (2..=5u64)
			.map(|i| ark_bls12_381::G1Affine::generator() * ark_bls12_381::Fr::from(i))
			.sum();
		let mut apk_g1 = [0u8; G1_LEN];
		apk.into_affine().serialize_compressed(&mut apk_g1[..]).unwrap();
		let proof = apk::prove(&setup, &keyset, &apk_g1, &bits).unwrap();
		Proved {
			commitment: keyset.commitment().to_vec(),
			public_input: proof.public_input,
			proof: proof.proof,
		}
	})
}

/// A real APK proof with the fixture's BEEFY aggregate points (the mock checks no pairing).
fn payload() -> RelayPayload {
	let f = fixture();
	RelayPayload {
		signed_commitment: bytes(&f["encoded_commitment"]),
		public_input: proved().public_input.clone(),
		proof: proved().proof.clone(),
		apk_g2: bytes(&f["apk_g2"]),
		asig_g1: bytes(&f["asig_g1"]),
	}
}

fn revert(error: &str, args: &[u64]) -> UserError {
	let data =
		[&selector(error)[..], &args.iter().flat_map(|a| word(*a)).collect::<Vec<_>>()].concat();
	UserError {
		code: 3,
		message: "execution reverted".into(),
		data: Some(serde_json::value::to_raw_value(&format!("0x{}", hex::encode(data))).unwrap()),
	}
}

fn receipt(status: u64) -> serde_json::Value {
	serde_json::json!({ "status": format!("0x{status:x}"), "gasUsed": "0x2a", "blockNumber": "0x7" })
}

/// A sink over `mock`, signing with `OWNER_KEY`, writing transaction data to a temporary directory.
fn over(mock: MockRpcClient) -> SoliditySink {
	let dir = tempfile::tempdir().unwrap().keep();
	SoliditySink::from_rpc_client(
		RpcClient::new(mock),
		CONTRACT,
		OWNER_KEY.parse().unwrap(),
		CHAIN_ID,
		dir,
	)
}

/// A mock node: `eth_call` answers with `call`, a sent transaction mines with `status`; counts
/// the transactions sent, each checked to be signed by `OWNER` for `CHAIN_ID` with the estimated gas.
fn sink(
	call: impl Fn(&[u8]) -> Result<Vec<u8>, UserError> + Send + Sync + 'static,
	status: u64,
) -> (SoliditySink, Arc<AtomicUsize>) {
	let call = Arc::new(call);
	let sent = Arc::new(AtomicUsize::new(0));
	let counter = sent.clone();
	let mock = MockRpcClient::builder()
		.method_handler(ETH_CALL, move |p| {
			let call = call.clone();
			async move {
				let (obj, block): (Value, String) =
					serde_json::from_str(p.expect("params").get()).unwrap();
				assert_eq!(
					(obj["to"].as_str(), obj["from"].as_str(), block.as_str()),
					(
						Some(CONTRACT.to_lowercase().as_str()),
						Some(OWNER.to_lowercase().as_str()),
						"latest"
					)
				);
				let data =
					hex::decode(obj["data"].as_str().unwrap().trim_start_matches("0x")).unwrap();
				call(&data)
					.map(|ret| Json(format!("0x{}", hex::encode(ret))))
					.map_err(subxt_rpcs::Error::User)
			}
		})
		.method_handler(ETH_ESTIMATE_GAS, |_| async { Json("0x5208") })
		.method_handler(ETH_GAS_PRICE, |_| async { Json("0x3b9aca00") })
		.method_handler(ETH_GET_TRANSACTION_COUNT, |_| async { Json("0x7") })
		.method_handler(ETH_SEND_RAW_TRANSACTION, move |p| {
			let (raw,): (String,) = serde_json::from_str(p.expect("params").get()).unwrap();
			let raw = hex::decode(raw.trim_start_matches("0x")).unwrap();
			let tx = TxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
			assert_eq!(format!("{:#x}", tx.recover_signer().unwrap()), OWNER.to_lowercase());
			assert_eq!((tx.chain_id(), tx.nonce(), tx.gas_limit()), (Some(CHAIN_ID), 7, 0x5208));
			counter.fetch_add(1, Ordering::SeqCst);
			async { Json(TX_HASH) }
		})
		.method_handler(ETH_GET_TRANSACTION_RECEIPT, move |_| async move { Json(receipt(status)) })
		.build();
	(over(mock), sent)
}

/// `currentKeysetCommitment()` returning `(set_id, keccak256(commitment))`.
fn current(set_id: u64, commitment: &[u8]) -> Vec<u8> {
	[word(set_id), keccak256(commitment)].concat()
}

#[test]
fn selectors() {
	// `cast sig …`
	assert_eq!(hex::encode(selector(SUBMIT)), "8a5a881f");
	assert_eq!(hex::encode(selector(SET_KEYSET_COMMITMENT)), "dde1816e");
	assert_eq!(hex::encode(selector("InvalidProof()")), "09bde339");
	assert_eq!(hex::encode(selector("BelowThreshold(uint256,uint256)")), "8b05c814");
}

#[test]
fn calldata_layout() {
	let data = calldata(SET_KEYSET_COMMITMENT, &[Arg::U64(9), Arg::Bytes(&[7; 40])]);
	let words: Vec<&[u8]> = data[4..].chunks(32).collect();
	let num = |w: &[u8]| decode_u64(w).unwrap();
	// u64 in place, then the offset of the bytes after the 2-word head; 40 bytes pad to 64.
	assert_eq!([num(words[0]), num(words[1]), num(words[2])], [9, 64, 40]);
	assert_eq!(&data[4 + 96..4 + 136], &[7; 40]);
	assert_eq!(data.len(), 4 + 64 + 32 + 64);
}

#[test]
fn bitmask_is_lsb_first() {
	assert_eq!(bitmask_bytes(&[false, true, true, true, true]), vec![0b1_1110]);
	let mut bits = vec![false; 9];
	bits[0] = true;
	bits[8] = true;
	assert_eq!(bitmask_bytes(&bits), vec![1, 1]);
}

fn point_back(b: &[u8]) -> G1Affine {
	ark_point_from_point_be(&PointBE(b.try_into().unwrap())).unwrap()
}

fn scalar_back(b: &[u8]) -> Fr {
	let x = Fr::from_be_bytes_mod_order(b);
	assert_eq!(scalar(&x), b, "canonical");
	x
}

/// The contract encodings decode back to the values the relayer proved, field by field.
#[test]
fn proof_and_keyset_encodings_round_trip() {
	let p = proved();
	let kc = keyset_commitment_be(&p.commitment).unwrap();
	assert_eq!(kc.len(), KEYSET_COMMITMENT_BE_LEN);
	let c: KeysetCommitmentOf<Bls12_381Config> = decode(&p.commitment, "kc").unwrap();
	assert_eq!(point_back(&kc[..192]), c.pks_comm.0.0);
	assert_eq!(point_back(&kc[192..384]), c.pks_comm.1.0);
	assert_eq!(u64::from_be_bytes(kc[384..392].try_into().unwrap()), c.domain_size);
	assert_eq!(u64::from_be_bytes(kc[392..].try_into().unwrap()), 5);

	let be = proof_be(&p.proof).unwrap();
	assert_eq!(be.len(), PROOF_BE_LEN);
	let q: SimpleProofOf<Bls12_381Config> = decode(&p.proof, "proof").unwrap();
	assert_eq!(point_back(&be[0..192]), q.register_commitments.0);
	assert_eq!(point_back(&be[192..384]), q.register_commitments.1);
	assert_eq!(point_back(&be[384..576]), q.q_comm.0);
	let s = |i: usize| scalar_back(&be[576 + 48 * i..624 + 48 * i]);
	let e = &q.register_evaluations;
	assert_eq!(
		[s(0), s(1), s(2), s(3), s(4), s(5)],
		[e.keyset.0, e.keyset.1, e.partial_sums.0, e.partial_sums.1, q.q_zeta, q.r_zeta_omega]
	);
	assert_eq!(point_back(&be[864..1056]), q.w_at_zeta_proof);
	assert_eq!(point_back(&be[1056..]), q.r_at_zeta_omega_proof);

	assert!(keyset_commitment_be(&p.commitment[1..]).is_err());
	assert!(proof_be(&[p.proof.as_slice(), &[0]].concat()).unwrap_err().contains("trailing"));
}

#[tokio::test]
async fn mined_submission_is_verified() {
	let expected = submit_calldata(&payload()).unwrap();
	let (mut sink, sent) = sink(
		move |data| {
			assert_eq!(data, expected);
			Ok(vec![])
		},
		1,
	);
	assert_eq!(sink.submit(&payload()).await.unwrap(), Outcome::Verified);
	assert_eq!(sent.load(Ordering::SeqCst), 1);

	// Its arguments were written, named by set id and block, ready for `apk.sh tx`.
	let c = &payload().signed_commitment;
	let le = |b: &[u8]| b.iter().rev().fold(0u64, |n, x| n << 8 | u64::from(*x));
	let file = sink.tx_data.join(format!("{}-{}-submit.json", le(&c[40..48]), le(&c[36..40])));
	let json: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
	assert_eq!(json["beefyCommitment"], hex0x(c));
	assert_eq!(bytes(&json["proof"]).len(), PROOF_BE_LEN);
}

#[test]
fn submit_calldata_args() {
	let data = submit_calldata(&payload()).unwrap();
	assert_eq!(data[..4], selector(SUBMIT));
	let args = &data[4..];
	let arg = |i: usize| {
		let offset = decode_u64(word_at(args, i).unwrap()).unwrap() as usize;
		let len = decode_u64(&args[offset..offset + 32]).unwrap() as usize;
		&args[offset + 32..offset + 32 + len]
	};
	let f = fixture();
	assert_eq!(arg(0), bytes(&f["encoded_commitment"]).as_slice());
	// The EVM encodings of the contract's own fixture (`contracts/test/fixtures/bls.json`).
	let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
		.join("../contracts/test/fixtures/bls.json");
	let bls: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
	let bls = &bls["beefy_aggregate"];
	assert_eq!(arg(2), bytes(&bls["apk_g2"]).as_slice());
	assert_eq!(arg(3), bytes(&bls["asig_g1"]).as_slice());
	assert_eq!((arg(1).len(), arg(4), arg(5).len()), (128, &[0b1_1110][..], PROOF_BE_LEN));
}

#[tokio::test]
async fn revert_is_rejected_without_a_transaction() {
	let (mut s, sent) = sink(|_| Err(revert("InvalidProof()", &[])), 1);
	let outcome = s.submit(&payload()).await.unwrap();
	assert_eq!(outcome, Outcome::Rejected { reason: "contract: InvalidProof".into() });
	assert_eq!(sent.load(Ordering::SeqCst), 0);

	let (mut s, _) = sink(|_| Err(revert("BelowThreshold(uint256,uint256)", &[3, 4])), 1);
	let outcome = s.submit(&payload()).await.unwrap();
	assert!(
		matches!(outcome, Outcome::Rejected { reason } if reason.contains("signers: 3, threshold: 4"))
	);
}

#[tokio::test]
async fn reverted_transaction_is_rejected() {
	let (mut sink, sent) = sink(|_| Ok(vec![]), 0);
	let outcome = sink.submit(&payload()).await.unwrap();
	assert!(matches!(outcome, Outcome::Rejected { reason } if reason.contains("reverted")));
	assert_eq!(sent.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn bad_point_is_rejected_without_a_call() {
	let mut p = payload();
	p.asig_g1 = vec![0xff; G1_LEN];
	let mut sink = over(MockRpcClient::builder().build());
	let outcome = sink.submit(&p).await.unwrap();
	assert!(matches!(outcome, Outcome::Rejected { reason } if reason.contains("asig_G1")));
}

#[tokio::test]
async fn keyset_is_installed_once() {
	let kc = keyset_commitment_be(&proved().commitment).unwrap();
	let get = selector(CURRENT_KEYSET_COMMITMENT);
	let set = calldata(SET_KEYSET_COMMITMENT, &[Arg::U64(3), Arg::Bytes(&kc)]);

	// Set 2 is installed: set 3 is sent.
	let installed = current(2, &kc);
	let (mut s, sent) = sink(
		move |data| {
			if data == get {
				Ok(installed.clone())
			} else {
				assert_eq!(data, set);
				Ok(vec![])
			}
		},
		1,
	);
	assert_eq!(s.set_keyset_commitment(3, &proved().commitment).await.unwrap(), Outcome::Success);
	assert_eq!(sent.load(Ordering::SeqCst), 1);

	// Set 3 with this commitment is installed: nothing is sent.
	let installed = current(3, &kc);
	let (mut s, sent) = sink(move |_| Ok(installed.clone()), 1);
	assert_eq!(s.set_keyset_commitment(3, &proved().commitment).await.unwrap(), Outcome::Success);
	assert_eq!(sent.load(Ordering::SeqCst), 0);

	// The contract refuses an older set.
	let installed = current(4, &kc);
	let (mut s, _) = sink(
		move |data| {
			if data == get { Ok(installed.clone()) } else { Err(revert("StaleSetId()", &[])) }
		},
		1,
	);
	assert_eq!(
		s.set_keyset_commitment(3, &proved().commitment).await.unwrap(),
		Outcome::Rejected { reason: "contract: StaleSetId".into() }
	);
}

#[test]
fn reverts_decode() {
	let error_string =
		[&selector("Error(string)")[..], &word(32), &word(16), b"ApkProof: length", &[0; 16]]
			.concat();
	assert_eq!(decode_revert(&error_string), "ApkProof: length");
	assert_eq!(
		decode_revert(&[&selector("Panic(uint256)")[..], &word(0x11)].concat()),
		"panic 0x11"
	);
	assert_eq!(decode_revert(&[1, 2, 3, 4]), "custom error 0x01020304");
	assert_eq!(decode_address(&word(0)), Some(format!("0x{}", "00".repeat(20))));
}

#[tokio::test]
async fn verifier_key_is_not_sent() {
	let mut sink = over(MockRpcClient::builder().build());
	assert_eq!(sink.set_verifier_key(&[1]).await.unwrap(), Outcome::Success);
}

/// A node error with `message`, as a JSON-RPC user error.
fn node_error(message: &str) -> subxt_rpcs::Error {
	subxt_rpcs::Error::User(UserError { code: -32000, message: message.into(), data: None })
}

/// A mock node whose `eth_call` fails with "Ethereum block not found" for the first `flaky_calls`
/// calls, and whose `eth_sendRawTransaction` answers the n-th send (from 0) with `send(n)`.
/// Returns the sink (retrying without waiting) and the counts of calls and sends.
fn flaky(
	flaky_calls: usize,
	send: impl Fn(usize) -> Result<&'static str, &'static str> + Send + Sync + 'static,
) -> (SoliditySink, Arc<AtomicUsize>, Arc<AtomicUsize>) {
	let (calls, sends) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
	let (c, s, send) = (calls.clone(), sends.clone(), Arc::new(send));
	let mock = MockRpcClient::builder()
		.method_handler(ETH_CALL, move |_| {
			let n = c.fetch_add(1, Ordering::SeqCst);
			async move {
				if n < flaky_calls {
					Err(node_error("Ethereum block not found"))
				} else {
					Ok(Json("0x"))
				}
			}
		})
		.method_handler(ETH_ESTIMATE_GAS, |_| async { Json("0x5208") })
		.method_handler(ETH_GAS_PRICE, |_| async { Json("0x3b9aca00") })
		.method_handler(ETH_GET_TRANSACTION_COUNT, |_| async { Json("0x7") })
		.method_handler(ETH_SEND_RAW_TRANSACTION, move |_| {
			let reply = send(s.fetch_add(1, Ordering::SeqCst));
			async move { reply.map(Json).map_err(node_error) }
		})
		.method_handler(ETH_GET_TRANSACTION_RECEIPT, |_| async { Json(receipt(1)) })
		.build();
	let mut sink = over(mock);
	sink.retry_delay = Duration::from_millis(1);
	(sink, calls, sends)
}

#[test]
fn transient_errors_are_classified() {
	for m in [
		"Ethereum block not found",
		"header not found",
		"request timed out",
		"503 Service Unavailable",
	] {
		assert!(is_transient(&node_error(m)), "{m}");
	}
	assert!(is_transient(&subxt_rpcs::Error::DisconnectedWillReconnect("gone".into())));
	for m in ["execution reverted", "insufficient funds for gas", "invalid sender"] {
		assert!(!is_transient(&node_error(m)), "{m}");
	}
	let off_protocol = serde_json::from_str::<u8>("x").unwrap_err();
	assert!(!is_transient(&subxt_rpcs::Error::Deserialization(off_protocol)));
}

#[tokio::test]
async fn transient_error_is_retried_then_succeeds() {
	let (mut sink, calls, sends) = flaky(RETRIES as usize - 1, |_| Ok(TX_HASH));
	assert_eq!(sink.submit(&payload()).await.unwrap(), Outcome::Verified);
	assert_eq!((calls.load(Ordering::SeqCst), sends.load(Ordering::SeqCst)), (RETRIES as usize, 1));
}

#[tokio::test]
async fn lasting_transient_error_skips_then_stops() {
	let (mut sink, calls, sends) = flaky(usize::MAX, |_| Ok(TX_HASH));
	for _ in 1..MAX_SKIPPED_IN_A_ROW {
		let outcome = sink.submit(&payload()).await.unwrap();
		assert!(
			matches!(outcome, Outcome::Rejected { reason } if reason.starts_with("rpc unavailable"))
		);
	}
	assert!(sink.submit(&payload()).await.unwrap_err().is_transient());
	let tries = (RETRIES * MAX_SKIPPED_IN_A_ROW) as usize;
	assert_eq!((calls.load(Ordering::SeqCst), sends.load(Ordering::SeqCst)), (tries, 0));
}

#[tokio::test]
async fn resend_answered_already_known_is_sent() {
	let (mut sink, _, sends) =
		flaky(0, |n| if n == 0 { Err("connection reset") } else { Err("already known") });
	assert_eq!(sink.submit(&payload()).await.unwrap(), Outcome::Verified);
	assert_eq!(sends.load(Ordering::SeqCst), 2);

	// On a first send it is the node's answer, not a lost reply: refused.
	let (mut sink, _, _) = flaky(0, |_| Err("nonce too low"));
	let outcome = sink.submit(&payload()).await.unwrap();
	assert!(matches!(outcome, Outcome::Rejected { reason } if reason.contains("nonce too low")));
}
