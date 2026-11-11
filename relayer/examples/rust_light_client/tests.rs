// SPDX-License-Identifier: Apache-2.0

//! Tests of the light client: the state transitions directly, then the JSON-RPC server end to end
//! with the relayer's own `RpcSink`. Payloads are built the way the relay builds them, from the
//! captured justifications and from synthetic signed commitments.

use std::sync::OnceLock;

use apk_relayer::{
	apk::{DEFAULT_SEED, Keyset, Setup},
	bls::Key,
	sink::{RpcSink, Sink},
};
use codec::Encode;
use serde_json::Value;
use sp_consensus_beefy::{Commitment, Payload, known_payloads::MMR_ROOT_ID};
use sp_core::{KeccakHasher, Pair as _, ecdsa_bls381};
use subxt_rpcs::{RpcClient, rpc_params};

use super::*;

// ------------------------------------------------------------------------------ helpers

fn setup() -> &'static Setup {
	static SETUP: OnceLock<Setup> = OnceLock::new();
	SETUP.get_or_init(|| Setup::new(DEFAULT_SEED, 10).unwrap())
}

fn unhex(v: &Value) -> Vec<u8> {
	hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

/// What the relay would submit for `commitment`, signed by `signatures` (in `keys`' order).
fn payload(
	keys: &[Key],
	keyset: &Keyset,
	signatures: &[Option<[u8; 177]>],
	commitment: &[u8],
) -> RelayPayload {
	let a = bls::aggregate(keys, signatures, commitment).unwrap();
	let proof = apk::prove(setup(), keyset, &a.apk_g1, &a.bitmask).unwrap();
	RelayPayload {
		signed_commitment: commitment.to_vec(),
		public_input: proof.public_input,
		proof: proof.proof,
		apk_g2: a.apk_g2.to_vec(),
		asig_g1: a.asig_g1.to_vec(),
	}
}

/// The captured chain: its keyset commitment and the payloads of its four justifications, in
/// block order. The validator set is the same five keys throughout; each justification is signed
/// by four of them, not always the same four.
fn fixture() -> &'static (Vec<u8>, Vec<RelayPayload>) {
	static FIXTURE: OnceLock<(Vec<u8>, Vec<RelayPayload>)> = OnceLock::new();
	FIXTURE.get_or_init(|| {
		let path = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/beefy-justifications.json");
		let f: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
		let js = f["justifications"].as_array().unwrap();
		let keys_of = |j: &Value| -> Vec<Key> {
			let keys = j["validator_set"]["validators"].as_array().unwrap();
			keys.iter().map(|k| Key::from_paired(&unhex(k)).unwrap()).collect()
		};
		let keys = keys_of(&js[0]);
		let pk_g1s: Vec<_> = keys.iter().map(Key::pk_g1).collect();
		let keyset = Keyset::new(setup(), &pk_g1s).unwrap();
		let payloads = js
			.iter()
			.map(|j| {
				let same: Vec<_> = keys_of(j).iter().map(Key::pk_g1).collect();
				assert_eq!(same, pk_g1s, "the fixture's sets share their keys");
				let d = node::decode_justification(&unhex(&j["justification"])).unwrap();
				payload(&keys, &keyset, &d.signatures, &d.signed_commitment)
			})
			.collect();
		(keyset.commitment().to_vec(), payloads)
	})
}

/// The validator set id `p` was signed by.
fn set_id(p: &RelayPayload) -> u64 {
	node::decode_commitment(&p.signed_commitment).unwrap().set_id
}

/// The block `p`'s signed commitment finalizes.
fn block(p: &RelayPayload) -> u32 {
	node::decode_commitment(&p.signed_commitment).unwrap().block
}

/// The verifier key and `commitment` as set `set_id`'s keyset.
fn with_keyset(set_id: u64, commitment: &[u8]) -> State {
	let mut state = State::default();
	assert_eq!(state.set_verifier_key(setup().verifier_key().to_vec()), Outcome::Success);
	assert_eq!(state.set_keyset_commitment(set_id, commitment.to_vec()), Outcome::Success);
	state
}

/// The captured keyset, installed for the first captured justification's set.
fn installed() -> State {
	with_keyset(set_id(&fixture().1[0]), &fixture().0)
}

#[track_caller]
fn assert_rejected(outcome: Outcome, contains: &str) {
	match outcome {
		Outcome::Rejected { reason } => {
			assert!(reason.contains(contains), "reason {reason:?} lacks {contains:?}")
		},
		other => panic!("expected a rejection containing {contains:?}, got {other:?}"),
	}
}

fn pairs(prefix: &str, n: usize) -> Vec<ecdsa_bls381::Pair> {
	(0..n)
		.map(|i| ecdsa_bls381::Pair::from_string(&format!("//{prefix}{i}"), None).unwrap())
		.collect()
}

fn keys_of(pairs: &[ecdsa_bls381::Pair]) -> Vec<Key> {
	pairs.iter().map(|p| Key::from_paired(AsRef::<[u8]>::as_ref(&p.public())).unwrap()).collect()
}

fn commitment(block: u32, set_id: u64) -> Vec<u8> {
	Commitment {
		payload: Payload::from_single_entry(MMR_ROOT_ID, [block as u8; 32].to_vec()),
		block_number: block,
		validator_set_id: set_id,
	}
	.encode()
}

fn sign(pair: &ecdsa_bls381::Pair, message: &[u8]) -> [u8; 177] {
	AsRef::<[u8]>::as_ref(&pair.sign_with_hasher::<KeccakHasher>(message)).try_into().unwrap()
}

// ------------------------------------------------------------------------------ the state

#[test]
fn captured_commitments_verify_in_order_and_not_again() {
	let mut state = installed();
	let payloads = &fixture().1;
	let (first, last) = (set_id(&payloads[0]), set_id(payloads.last().unwrap()));
	assert!(first < last, "the fixture spans a session rollover");
	for p in payloads {
		if set_id(p) != state.keyset.as_ref().unwrap().set_id {
			// The rollover: the relayer installs the same keyset commitment under the new set id.
			let outcome = state.set_keyset_commitment(set_id(p), fixture().0.clone());
			assert_eq!(outcome, Outcome::Success);
		}
		assert_eq!(state.submit(p.clone()), Outcome::Verified, "#{}", block(p));
		let latest = state.latest.as_ref().unwrap();
		assert_eq!((latest.block, &latest.signed_commitment), (block(p), &p.signed_commitment));
	}
	let last = payloads.last().unwrap();
	assert_eq!(state.latest.as_ref().unwrap().set_id, set_id(last));
	// A replay, and an older one, are not newer.
	assert_rejected(state.submit(last.clone()), "not newer");
	assert_rejected(state.submit(payloads[0].clone()), "not newer");
	assert_eq!(state.latest.as_ref().unwrap().block, block(last));
}

#[test]
fn nothing_verifies_before_the_key_and_the_keyset() {
	let p = &fixture().1[0];
	let mut state = State::default();
	assert_rejected(state.submit(p.clone()), "no verifier key");
	assert_eq!(state.set_verifier_key(setup().verifier_key().to_vec()), Outcome::Success);
	assert_rejected(state.submit(p.clone()), "no keyset commitment");
	assert!(state.latest.is_none());
}

#[test]
fn verifier_key_is_set_once() {
	let mut state = State::default();
	assert_rejected(state.set_verifier_key(vec![0; 10]), "not a verifier key");
	assert!(state.verifier_key.is_none());
	let key = setup().verifier_key().to_vec();
	assert_eq!(state.set_verifier_key(key.clone()), Outcome::Success);
	assert_eq!(state.set_verifier_key(key.clone()), Outcome::Success, "the same key again");
	let other = Setup::new(DEFAULT_SEED + 1, 2).unwrap();
	assert_rejected(state.set_verifier_key(other.verifier_key().to_vec()), "already installed");
	assert_eq!(state.verifier_key, Some(key));
}

/// Started with the key from the setup file: only the keyset is needed, and the key is fixed.
#[test]
fn a_key_loaded_at_start_is_used_and_fixed() {
	let key = setup().verifier_key().to_vec();
	let mut state = State::new(Some(key.clone()));
	let p = &fixture().1[0];
	assert_rejected(state.submit(p.clone()), "no keyset commitment");
	assert_eq!(state.set_keyset_commitment(set_id(p), fixture().0.clone()), Outcome::Success);
	assert_eq!(state.submit(p.clone()), Outcome::Verified);
	assert_eq!(state.set_verifier_key(key.clone()), Outcome::Success, "the same key again");
	let other = Setup::new(DEFAULT_SEED + 1, 2).unwrap();
	assert_rejected(state.set_verifier_key(other.verifier_key().to_vec()), "already installed");
	assert_eq!(state.verifier_key, Some(key));
}

/// Only `verifier_key` is read, and each of its points is checked.
#[test]
fn load_verifier_key_reads_only_the_key_and_checks_it() {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("setup.json");
	Setup::new(DEFAULT_SEED, 5).unwrap().save(&path).unwrap();
	let good: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
	let load = |edit: &dyn Fn(&mut Value)| {
		let mut value = good.clone();
		edit(&mut value);
		std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
		load_verifier_key(&path).map_err(|e| e.to_string())
	};
	// Powers are not read: dropping them still gives the key.
	assert_eq!(
		load(&|v| {
			v.as_object_mut().unwrap().remove("g1_monomial");
		})
		.unwrap(),
		setup().verifier_key()
	);
	let error = |edit: &dyn Fn(&mut Value)| load(edit).unwrap_err();
	assert!(error(&|v| v["format"] = "x".into()).contains("format"));
	assert!(error(&|v| v["curve"] = "bn254".into()).contains("curve"));
	assert!(
		error(&|v| {
			v.as_object_mut().unwrap().remove("verifier_key");
		})
		.contains("no verifier_key")
	);
	assert!(error(&|v| v["verifier_key"]["extra"] = 1.into()).contains("unknown field"));
	let zero = format!("0x{}", "00".repeat(192));
	assert!(error(&|v| v["verifier_key"]["g1"] = zero.clone().into()).contains("infinity"));
	assert!(
		error(&|v| v["verifier_key"]["tau_g2"] = v["verifier_key"]["g1"].clone())
			.contains("verifier_key.tau_g2")
	);
}

#[test]
fn keyset_commitments_are_checked_and_set_ids_only_grow() {
	let ours = fixture().0.clone();
	let pk_g1s: Vec<_> = keys_of(&pairs("Other", 7)).iter().map(Key::pk_g1).collect();
	let other = Keyset::new(setup(), &pk_g1s).unwrap().commitment().to_vec();
	let mut state = with_keyset(6, &ours);
	assert_rejected(state.set_keyset_commitment(7, vec![1, 2, 3]), "not a keyset commitment");
	assert_rejected(state.set_keyset_commitment(5, ours.clone()), "older than the installed set 6");
	assert_rejected(state.set_keyset_commitment(6, other.clone()), "another keyset commitment");
	assert_eq!(state.snapshot().keyset, Some((6, 5)), "refusals leave the installed one");
	// The same again (a relayer restart), then a new set.
	assert_eq!(state.set_keyset_commitment(6, ours), Outcome::Success);
	assert_eq!(state.set_keyset_commitment(9, other), Outcome::Success);
	assert_eq!(state.snapshot().keyset, Some((9, 7)));
}

/// A signed commitment verifies only against the keyset installed for the set id it names, even
/// when the keys are the same.
#[test]
fn a_commitment_of_another_set_id_is_rejected() {
	let p = &fixture().1[0];
	let mut state = with_keyset(set_id(p) + 1, &fixture().0);
	assert_rejected(state.submit(p.clone()), &format!("signed by set {}", set_id(p)));
	let mut state = with_keyset(set_id(p).saturating_sub(1), &fixture().0);
	assert_rejected(state.submit(p.clone()), "the keyset installed is for set");
	assert!(state.latest.is_none());
}

#[test]
fn tampered_payloads_are_rejected() {
	let ps = &fixture().1;
	let (p, q) = (&ps[0], &ps[1]);
	let mut state = installed();
	let with = |f: &dyn Fn(&mut RelayPayload)| {
		let mut p = p.clone();
		f(&mut p);
		p
	};
	let other_g2 = keys_of(&pairs("Other", 1))[0].pk_g2().to_vec();
	let mut identity_g2 = vec![0; 96];
	identity_g2[0] = 0xc0; // compressed, infinity

	// The same apk_G1 with a signer added to the bitmask: p is signed by validators 1..=4, so
	// setting bit 0 (the low bit of the bitmask's only limb, after the 48-byte apk and the 8-byte
	// vector length) claims all five.
	let (apk_g1, bits) = apk::public_input_parts(&p.public_input).unwrap();
	assert_eq!(bits, [false, true, true, true, true]);
	let mut all_five = p.public_input.clone();
	all_five[48 + 8] |= 1;
	assert_eq!(apk::public_input_parts(&all_five).unwrap(), (apk_g1, vec![true; 5]));

	let cases: Vec<(&str, RelayPayload, &str)> = vec![
		("short commitment", with(&|p| p.signed_commitment.truncate(47)), "signed commitment: "),
		("public input", with(&|p| p.public_input = vec![0; 5]), "public input: "),
		("short asig", with(&|p| p.asig_g1.truncate(47)), "asig_G1 is 47 bytes"),
		("short apk_G2", with(&|p| p.apk_g2.truncate(95)), "apk_G2 is 95 bytes"),
		("asig not compressed", with(&|p| p.asig_g1[0] ^= 0x80), "aggregate signature: "),
		("identity apk_G2", with(&|p| p.apk_g2 = identity_g2.clone()), "aggregate signature: "),
		("apk_G2 of another key", with(&|p| p.apk_g2 = other_g2.clone()), "check failed"),
		("asig over another commitment", with(&|p| p.asig_g1 = q.asig_g1.clone()), "check failed"),
		// q's public input and proof are valid together, for q's signers: the apk_G1 they prove
		// is not the one p's signature aggregates to.
		(
			"another signer set's proof",
			with(&|p| (p.public_input, p.proof) = (q.public_input.clone(), q.proof.clone())),
			"aggregate signature check failed",
		),
		// The aggregate holds (same apk_G1) but the bitmask claims a signer that did not sign.
		(
			"a signer added",
			with(&|p| p.public_input = all_five.clone()),
			"APK proof does not verify",
		),
		("another proof", with(&|p| p.proof = q.proof.clone()), "APK proof does not verify"),
		("garbage proof", with(&|p| p.proof = vec![7; 773]), "APK proof: "),
	];
	for (what, bad, contains) in cases {
		let outcome = state.submit(bad);
		assert!(matches!(outcome, Outcome::Rejected { .. }), "{what}: {outcome:?}");
		assert_rejected(outcome, contains);
	}
	assert!(state.latest.is_none(), "nothing tampered was recorded");
	assert_eq!(state.submit(p.clone()), Outcome::Verified, "the untampered one still verifies");
}

#[test]
fn another_sets_keyset_rejects_the_proof() {
	let p = &fixture().1[0];
	let pk_g1s: Vec<_> = keys_of(&pairs("Other", 5)).iter().map(Key::pk_g1).collect();
	let other = Keyset::new(setup(), &pk_g1s).unwrap();
	let mut state = with_keyset(set_id(p), other.commitment());
	assert_rejected(state.submit(p.clone()), "APK proof does not verify");
	// A keyset of another size fails earlier, on the bitmask.
	let pk_g1s: Vec<_> = keys_of(&pairs("Other", 7)).iter().map(Key::pk_g1).collect();
	let seven = Keyset::new(setup(), &pk_g1s).unwrap();
	let mut state = with_keyset(set_id(p), seven.commitment());
	assert_rejected(state.submit(p.clone()), "bitmask of 5 bits for 7 validators");
}

/// Four of seven validators sign: a valid aggregate and a valid APK proof, but below BEEFY's
/// threshold of five.
#[test]
fn below_threshold_is_rejected() {
	let ps = pairs("Seven", 7);
	let keys = keys_of(&ps);
	let pk_g1s: Vec<_> = keys.iter().map(Key::pk_g1).collect();
	let keyset = Keyset::new(setup(), &pk_g1s).unwrap();
	let message = commitment(40, 3);
	let signers = [0, 2, 3, 6];
	// `bls::aggregate` refuses fewer than the threshold, so aggregate over the four signers alone
	// and prove their selection from the full keyset.
	let subset: Vec<Key> = signers.iter().map(|&i| keys[i].clone()).collect();
	let sigs: Vec<_> = signers.iter().map(|&i| Some(sign(&ps[i], &message))).collect();
	let a = bls::aggregate(&subset, &sigs, &message).unwrap();
	let bitmask: Vec<bool> = (0..7).map(|i| signers.contains(&i)).collect();
	let proof = apk::prove(setup(), &keyset, &a.apk_g1, &bitmask).unwrap();
	let p = RelayPayload {
		signed_commitment: message,
		public_input: proof.public_input,
		proof: proof.proof,
		apk_g2: a.apk_g2.to_vec(),
		asig_g1: a.asig_g1.to_vec(),
	};
	let mut state = with_keyset(3, keyset.commitment());
	assert_rejected(state.submit(p.clone()), "4 signers, below the threshold 5 of 7");

	// Five signers verify.
	let all: Vec<_> =
		(0..7).map(|i| (i != 1 && i != 4).then(|| sign(&ps[i], &p.signed_commitment))).collect();
	assert_eq!(
		state.submit(payload(&keys, &keyset, &all, &p.signed_commitment)),
		Outcome::Verified
	);
}

// ------------------------------------------------------------------------------ the server

/// Runs on a single-threaded runtime: verifying happens on the owner thread, not on the runtime.
#[tokio::test]
async fn rpc_round_trip_with_the_relayers_sink() {
	// Started with the verifier key, as `main` starts it from the setup file.
	let vk = setup().verifier_key();
	let (addr, server, mut owner) =
		start("127.0.0.1:0".parse().unwrap(), Some(vk.to_vec())).await.unwrap();
	let url = format!("ws://{addr}");
	let mut sink = RpcSink::connect(&url).await.unwrap();
	let reader = RpcClient::from_insecure_url(&url).await.unwrap();
	let get_commitment = || async {
		reader.request::<Option<VerifiedCommitment>>(GET_COMMITMENT, rpc_params![]).await.unwrap()
	};

	assert_eq!(sink.status().await.unwrap(), Status::default());
	assert_eq!(get_commitment().await, None);
	let (keyset, payloads) = fixture();
	assert_rejected(sink.submit(&payloads[0]).await.unwrap(), "no keyset commitment");

	let first_set = set_id(&payloads[0]);
	assert_eq!(sink.set_keyset_commitment(first_set, keyset).await.unwrap(), Outcome::Success);
	assert_eq!(
		sink.status().await.unwrap(),
		Status { set_id: Some(first_set), keyset_size: Some(5), last_block: None }
	);

	// The same payload twice at once: the calls are applied one after the other, so exactly one
	// verifies and the other is not newer.
	let (mut a, mut b) = (sink.clone(), sink.clone());
	let (ra, rb) = tokio::join!(a.submit(&payloads[0]), b.submit(&payloads[0]));
	let mut outcomes = [ra.unwrap(), rb.unwrap()];
	outcomes.sort_by_key(|o| matches!(o, Outcome::Rejected { .. }));
	assert_eq!(outcomes[0], Outcome::Verified);
	assert_rejected(outcomes[1].clone(), "not newer");

	// Across the rollover, as the relayer does it: the same commitment under the new set id.
	let mut installed = first_set;
	for p in &payloads[1..] {
		if set_id(p) != installed {
			installed = set_id(p);
			let outcome = sink.set_keyset_commitment(installed, keyset).await.unwrap();
			assert_eq!(outcome, Outcome::Success);
		}
		assert_eq!(sink.submit(p).await.unwrap(), Outcome::Verified, "#{}", block(p));
	}
	let last = payloads.last().unwrap();
	assert!(installed > first_set, "the fixture spans a rollover");
	assert_eq!(
		sink.status().await.unwrap(),
		Status { set_id: Some(installed), keyset_size: Some(5), last_block: Some(block(last)) }
	);
	let latest = get_commitment().await.unwrap();
	assert_eq!((latest.block, &latest.signed_commitment), (block(last), &last.signed_commitment));

	// Hex with or without `0x`, as the relayer's `hex_bytes` reads it; empty bytes are a rejection,
	// not an RPC error.
	let r = reader.request::<Outcome>(SET_VERIFIER_KEY, rpc_params![hex::encode(vk)]).await;
	assert_eq!(r.unwrap(), Outcome::Success);
	let r = reader.request::<Outcome>(SET_VERIFIER_KEY, rpc_params!["0x"]).await;
	assert_rejected(r.unwrap(), "not a verifier key");

	// Malformed parameters are JSON-RPC "invalid params" errors, not outcomes, and change nothing.
	let mut extra = serde_json::to_value(last).unwrap();
	extra["extra"] = Value::from(1);
	let malformed = [
		(SET_VERIFIER_KEY, rpc_params!["0xzz"]),
		(SET_KEYSET_COMMITMENT, rpc_params![installed, "0x123"]),
		(SET_KEYSET_COMMITMENT, rpc_params!["0x0102"]),
		(SET_KEYSET_COMMITMENT, rpc_params![-1, "0x0102"]),
		(SET_KEYSET_COMMITMENT, rpc_params![]),
		(SUBMIT, rpc_params![42]),
		(SUBMIT, rpc_params![extra]),
	];
	for (method, params) in malformed {
		let e = reader.request::<Value>(method, params).await.unwrap_err().to_string();
		assert!(e.contains("-32602") || e.contains("nvalid params"), "{method}: {e}");
	}
	assert_eq!(get_commitment().await.unwrap(), latest);

	// Stopping the server ends the owner thread.
	server.stop().unwrap();
	server.stopped().await;
	drop((sink, a, b, reader));
	let ended = tokio::time::timeout(std::time::Duration::from_secs(10), async {
		while owner.changed().await.is_ok() {}
	});
	ended.await.expect("the owner thread ends once the server is gone");
}
