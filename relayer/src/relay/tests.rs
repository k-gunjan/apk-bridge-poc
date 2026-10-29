// SPDX-License-Identifier: Apache-2.0

//! Tests of [`crate::relay`] and [`crate::supervisor`], over a scripted node (`MockRpcClient`) and a
//! recording sink. Every submitted payload is checked independently with `apk::verify` and
//! `bls::verify_aggregate`.

use std::{
	collections::HashMap,
	sync::{
		Arc,
		atomic::{AtomicUsize, Ordering},
	},
	time::Duration,
};

use codec::{Decode, Encode};
use serde_json::{Value, json};
use sp_consensus_beefy::{
	Commitment, Payload, SignedCommitment, VersionedFinalityProof, ecdsa_bls_crypto,
	known_payloads::MMR_ROOT_ID,
};
use sp_core::{KeccakHasher, Pair as _, ecdsa_bls381};
use subxt_rpcs::{
	RpcClient,
	client::{
		MockRpcClient,
		mock_rpc_client::{AndThen, Json, MockRpcClientBuilder},
	},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::{
	apk::DEFAULT_SEED,
	node::{H256, Origin},
	sink::{self, RelayPayload},
	supervisor::{self, Stopped},
};

// ------------------------------------------------------------------------------ the sink

#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
	VerifierKey(Vec<u8>),
	Keyset(u64, Vec<u8>),
	Submit(RelayPayload),
}

/// Records every call on a channel and answers as configured.
struct RecordingSink {
	calls: mpsc::UnboundedSender<Call>,
	verifier_key_answer: Outcome,
	keyset_answer: Outcome,
	submit_answer: Outcome,
	unreachable: bool,
}

impl RecordingSink {
	fn new() -> (Self, mpsc::UnboundedReceiver<Call>) {
		let (calls, rx) = mpsc::unbounded_channel();
		(
			Self {
				calls,
				verifier_key_answer: Outcome::Success,
				keyset_answer: Outcome::Success,
				submit_answer: Outcome::Verified,
				unreachable: false,
			},
			rx,
		)
	}

	fn answer(&self, call: Call, outcome: Outcome) -> Result<Outcome, sink::Error> {
		if self.unreachable {
			return Err(sink::Error::Connect { url: "test".into(), reason: "unreachable".into() });
		}
		let _ = self.calls.send(call);
		Ok(outcome)
	}
}

impl Sink for RecordingSink {
	async fn set_verifier_key(&mut self, key: &[u8]) -> Result<Outcome, sink::Error> {
		self.answer(Call::VerifierKey(key.to_vec()), self.verifier_key_answer.clone())
	}

	async fn set_keyset_commitment(
		&mut self,
		set_id: u64,
		commitment: &[u8],
	) -> Result<Outcome, sink::Error> {
		self.answer(Call::Keyset(set_id, commitment.to_vec()), self.keyset_answer.clone())
	}

	async fn submit(&mut self, payload: &RelayPayload) -> Result<Outcome, sink::Error> {
		self.answer(Call::Submit(payload.clone()), self.submit_answer.clone())
	}
}

/// The calls in short: `vk`, `keyset <set id>`, or the submitted block.
fn shape(calls: &[Call]) -> Vec<String> {
	calls
		.iter()
		.map(|c| match c {
			Call::VerifierKey(_) => "vk".to_string(),
			Call::Keyset(id, _) => format!("keyset {id}"),
			Call::Submit(p) => p.block.to_string(),
		})
		.collect()
}

fn drain(rx: &mut mpsc::UnboundedReceiver<Call>) -> Vec<Call> {
	let mut calls = Vec::new();
	while let Ok(call) = rx.try_recv() {
		calls.push(call);
	}
	calls
}

/// Checks a submitted payload the way a verifier would, against the keyset commitment in force.
fn assert_verifies(setup: &Setup, commitment: &[u8], p: &RelayPayload) {
	let r = apk::verify(setup.verifier_key(), commitment, &p.public_input, &p.proof);
	assert!(matches!(r, Ok(true)), "#{}: APK proof {r:?}", p.block);
	let (apk_g1, _) = apk::public_input_parts(&p.public_input).unwrap();
	let asig: [u8; 48] = p.asig_g1.as_slice().try_into().unwrap();
	let apk_g2: [u8; 96] = p.apk_g2.as_slice().try_into().unwrap();
	assert_eq!(
		bls::verify_aggregate(&p.signed_commitment, &asig, &apk_g1, &apk_g2),
		Ok(true),
		"#{}",
		p.block
	);
	assert_eq!(p.signed_commitment[36..40], p.block.to_le_bytes());
}

// --------------------------------------------------------------------------- the node

/// A scripted chain: block `n` has hash `hashes[n]` (made up unless given), and the validator set
/// at block `n` is `sets_at(n)`. The BEEFY head is `head`; no block has a stored justification.
fn node_builder(
	hashes: HashMap<u32, H256>,
	sets_at: impl Fn(u32) -> (Vec<[u8; 177]>, u64) + Send + Sync + 'static,
	head: u32,
) -> MockRpcClientBuilder {
	let hash_of = {
		let hashes = hashes.clone();
		move |n: u32| {
			hashes.get(&n).copied().unwrap_or(H256::from_low_u64_be(u64::from(n) + 0x1000))
		}
	};
	let number_of = move |h: &H256| -> u32 {
		hashes
			.iter()
			.find(|(_, v)| *v == h)
			.map(|(k, _)| *k)
			.unwrap_or((h.to_low_u64_be() - 0x1000) as u32)
	};
	let param = |p: &Option<Box<serde_json::value::RawValue>>| -> Value {
		serde_json::from_str(p.as_ref().expect("params").get()).expect("params")
	};
	let (h1, h2, h3) = (hash_of.clone(), hash_of.clone(), hash_of);
	let (n1, n2) = (number_of.clone(), number_of);
	MockRpcClient::builder()
		.method_handler("beefy_getFinalizedHead", move |_| {
			let h = h1(head);
			async move { Json(h) }
		})
		.method_handler("chain_getBlockHash", move |p| {
			let n = param(&p)[0].as_u64().expect("number") as u32;
			let h = h2(n);
			async move { Json(h) }
		})
		.method_handler("chain_getHeader", move |p| {
			let h: H256 = serde_json::from_value(param(&p)[0].clone()).expect("hash");
			let n = n1(&h);
			let parent = h3(n.saturating_sub(1));
			async move { Json(json!({ "parentHash": parent, "number": format!("0x{n:x}") })) }
		})
		.method_handler("chain_getBlock", |_| async {
			Json(json!({ "block": {}, "justifications": null }))
		})
		.method_handler("state_call", move |p| {
			let v = param(&p);
			assert_eq!(v[0], "BeefyApi_validator_set");
			let h: H256 = serde_json::from_value(v[2].clone()).expect("hash");
			let set = Some(sets_at(n2(&h))).encode();
			async move { Json(format!("0x{}", hex::encode(set))) }
		})
}

/// [`node_builder`] whose `BeefyApi_validator_set` call drops the connection the first `drops`
/// times, then answers `keys` as set `set_id`.
fn node_dropping_lookups(
	keys: Vec<[u8; 177]>,
	set_id: u64,
	drops: usize,
	head: u32,
) -> MockRpcClientBuilder {
	let left = Arc::new(AtomicUsize::new(drops));
	let set = Some((keys.clone(), set_id)).encode();
	node_builder(HashMap::new(), move |_| (keys.clone(), set_id), head).method_handler(
		"state_call",
		move |_| {
			let drop = left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
			let set = format!("0x{}", hex::encode(&set));
			async move {
				if drop.is_ok() {
					return Err(subxt_rpcs::Error::DisconnectedWillReconnect(
						"node restarted".into(),
					));
				}
				Ok(Json(set))
			}
		},
	)
}

fn node(builder: MockRpcClientBuilder) -> NodeClient {
	NodeClient::from_rpc_client(RpcClient::new(builder.build()))
}

fn store() -> (tempfile::TempDir, Store) {
	let dir = tempfile::tempdir().unwrap();
	let store = Store::open(dir.path().join("state.json")).unwrap();
	(dir, store)
}

fn setup() -> Setup {
	Setup::new(DEFAULT_SEED, 10).unwrap()
}

// ------------------------------------------------------------------------ captured fixtures

fn fixture() -> Value {
	let path = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/beefy-justifications.json");
	serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
	hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

/// The fixture as a chain: real hashes, real validator sets, real justifications.
fn fixture_chain() -> (MockRpcClientBuilder, Vec<Justification>) {
	let f = fixture();
	let js = f["justifications"].as_array().unwrap().clone();
	let mut hashes = HashMap::new();
	let mut sets = HashMap::new();
	let mut justifications = Vec::new();
	for j in &js {
		let block = j["block"].as_u64().unwrap() as u32;
		let hash = H256::from_slice(&unhex(&j["block_hash"]));
		let keys: Vec<[u8; 177]> = j["validator_set"]["validators"]
			.as_array()
			.unwrap()
			.iter()
			.map(|k| unhex(k).try_into().unwrap())
			.collect();
		hashes.insert(block, hash);
		sets.insert(block, (keys, j["validator_set"]["id"].as_u64().unwrap()));
		justifications.push(Justification {
			block,
			hash,
			origin: Origin::Backfill,
			proof: unhex(&j["justification"]),
		});
	}
	let head = justifications.last().unwrap().block;
	let builder =
		node_builder(hashes, move |n| sets.get(&n).cloned().expect("fixture block"), head);
	(builder, justifications)
}

#[tokio::test(flavor = "multi_thread")]
async fn captured_justifications_are_relayed_and_verify() {
	let (builder, justifications) = fixture_chain();
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store) = store();
	let mut relay = Relay::new(node(builder), sink, setup(), store);
	for j in justifications.clone() {
		relay.handle(j).await.unwrap();
	}

	let calls = drain(&mut calls);
	// The verifier key, then before each set id its keyset, then that set's submissions. The
	// fixture spans a session rollover (set 6 → 7, same keys): the same commitment is installed
	// again under set id 7.
	let set_ids: Vec<u64> = justifications
		.iter()
		.map(|j| node::decode_justification(&j.proof).unwrap().set_id)
		.collect();
	assert_eq!((set_ids[0], *set_ids.last().unwrap()), (6, 7), "the fixture spans a rollover");
	let mut expected_shape = vec!["vk".to_string()];
	for (i, (j, id)) in justifications.iter().zip(&set_ids).enumerate() {
		if i == 0 || set_ids[i - 1] != *id {
			expected_shape.push(format!("keyset {id}"));
		}
		expected_shape.push(j.block.to_string());
	}
	assert_eq!(shape(&calls), expected_shape);
	assert_eq!(calls[0], Call::VerifierKey(setup().verifier_key().to_vec()));
	let Call::Keyset(_, commitment) = &calls[1] else { panic!("keyset second: {calls:?}") };
	let check = setup();
	let mut submitted = 0;
	for call in &calls[2..] {
		match call {
			Call::Keyset(_, c) => assert_eq!(c, commitment, "a rollover keeps the commitment"),
			Call::Submit(p) => {
				assert_eq!(p.block, justifications[submitted].block);
				assert_verifies(&check, commitment, p);
				submitted += 1;
			},
			Call::VerifierKey(_) => panic!("the verifier key twice: {calls:?}"),
		}
	}
	assert_eq!(submitted, justifications.len());
	assert_eq!(relay.last_block(), justifications.last().unwrap().block);
	assert!(relay.store.state().keyset_hash.is_some());
	assert_eq!(relay.store.state().recent.len(), justifications.len());
}

/// A justification whose aggregate does not verify, or that does not decode, is skipped and the
/// next one is still relayed.
#[tokio::test(flavor = "multi_thread")]
async fn bad_justifications_are_skipped() {
	let (builder, justifications) = fixture_chain();
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store) = store();
	let mut relay = Relay::new(node(builder), sink, setup(), store);

	let mut garbage = justifications[0].clone();
	garbage.proof = vec![1, 2, 3];
	relay.handle(garbage).await.unwrap();
	// Replace one signer's σ with another signer's: a valid point, but not this signer's
	// signature. (Swapping two signers' σ would not be caught, and need not be: the aggregate is
	// a sum, and it would still be a correct aggregate of the same signers.)
	let mut swapped = justifications[1].clone();
	let mut d = node::decode_justification(&swapped.proof).unwrap();
	let signed: Vec<usize> =
		(0..d.signatures.len()).filter(|i| d.signatures[*i].is_some()).collect();
	let (a, b) = (signed[0], signed[1]);
	let (sa, sb) = (d.signatures[a].unwrap(), d.signatures[b].unwrap());
	let mut wa = sa;
	wa[65..113].copy_from_slice(&sb[65..113]);
	d.signatures[a] = Some(wa);
	swapped.proof = reencode(&swapped.proof, &d.signatures);
	relay.handle(swapped).await.unwrap();
	assert_eq!(relay.last_block(), 0, "nothing recorded for the skipped ones");
	relay.handle(justifications[2].clone()).await.unwrap();

	let calls = drain(&mut calls);
	let submitted: Vec<u32> = calls
		.iter()
		.filter_map(|c| if let Call::Submit(p) = c { Some(p.block) } else { None })
		.collect();
	assert_eq!(submitted, vec![justifications[2].block]);
}

/// The proof with its signatures replaced.
fn reencode(proof: &[u8], signatures: &[Option<[u8; 177]>]) -> Vec<u8> {
	let VersionedFinalityProof::V1(signed) =
		VersionedFinalityProof::<u32, ecdsa_bls_crypto::Signature>::decode(&mut &proof[..])
			.unwrap();
	let signatures = signatures
		.iter()
		.map(|s| s.map(|s| ecdsa_bls_crypto::Signature::decode(&mut &s[..]).unwrap()))
		.collect();
	VersionedFinalityProof::V1(SignedCommitment { commitment: signed.commitment, signatures })
		.encode()
}

// ------------------------------------------------------------------------ synthetic chains

fn pairs(prefix: &str, n: usize) -> Vec<ecdsa_bls381::Pair> {
	(0..n)
		.map(|i| ecdsa_bls381::Pair::from_string(&format!("//{prefix}{i}"), None).unwrap())
		.collect()
}

fn keys_of(pairs: &[ecdsa_bls381::Pair]) -> Vec<[u8; 177]> {
	pairs.iter().map(|p| AsRef::<[u8]>::as_ref(&p.public()).try_into().unwrap()).collect()
}

/// A justification for `block`, signed by every pair (with the node's signing path), as the given
/// set id.
fn signed(block: u32, set_id: u64, pairs: &[ecdsa_bls381::Pair]) -> Justification {
	let commitment = Commitment {
		payload: Payload::from_single_entry(MMR_ROOT_ID, [block as u8; 32].to_vec()),
		block_number: block,
		validator_set_id: set_id,
	};
	let message = commitment.encode();
	let signatures = pairs
		.iter()
		.map(|p| {
			let sig = p.sign_with_hasher::<KeccakHasher>(&message);
			Some(ecdsa_bls_crypto::Signature::decode(&mut AsRef::<[u8]>::as_ref(&sig)).unwrap())
		})
		.collect();
	let proof = VersionedFinalityProof::V1(SignedCommitment { commitment, signatures }).encode();
	Justification {
		block,
		hash: H256::from_low_u64_be(u64::from(block) + 0x1000),
		origin: Origin::Live,
		proof,
	}
}

/// Set A (id 1) signs #10 and #18; set B (id 2) signs #26; at #34 a session rollover gives set id 3
/// with B's keys. The sink must see A's keyset, two submissions, B's keyset before #26, and B's
/// commitment again under set id 3 (not committed to afresh) before #34.
#[tokio::test(flavor = "multi_thread")]
async fn keyset_change_installs_the_new_keyset_first() {
	let (a, b) = (pairs("A", 5), pairs("B", 5));
	let (ka, kb) = (keys_of(&a), keys_of(&b));
	let builder = node_builder(
		HashMap::new(),
		move |n| match n {
			..=18 => (ka.clone(), 1),
			19..=26 => (kb.clone(), 2),
			_ => (kb.clone(), 3),
		},
		34,
	);
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store) = store();
	let mut relay = Relay::new(node(builder), sink, setup(), store);
	for j in [signed(10, 1, &a), signed(18, 1, &a), signed(26, 2, &b), signed(34, 3, &b)] {
		relay.handle(j).await.unwrap();
	}

	let calls = drain(&mut calls);
	// The verifier key once per run, before the first keyset only.
	assert_eq!(shape(&calls), ["vk", "keyset 1", "10", "18", "keyset 2", "26", "keyset 3", "34"]);

	let check = setup();
	let (Call::Keyset(_, ca), Call::Keyset(_, cb), Call::Keyset(_, cb3)) =
		(&calls[1], &calls[4], &calls[6])
	else {
		unreachable!()
	};
	assert_eq!(cb3, cb, "the rollover installs B's commitment again");
	let pk_g1s = |keys: &[ecdsa_bls381::Pair]| -> Vec<[u8; 48]> {
		keys_of(keys).iter().map(|k| bls::Key::from_paired(k).unwrap().pk_g1()).collect()
	};
	assert_eq!(ca, Keyset::new(&check, &pk_g1s(&a)).unwrap().commitment());
	assert_eq!(cb, Keyset::new(&check, &pk_g1s(&b)).unwrap().commitment());
	for (call, commitment) in [(&calls[2], ca), (&calls[3], ca), (&calls[5], cb), (&calls[7], cb)] {
		let Call::Submit(p) = call else { unreachable!() };
		assert_verifies(&check, commitment, p);
	}
	// A proof made under A does not verify against B's commitment.
	let Call::Submit(p10) = &calls[2] else { unreachable!() };
	assert!(!matches!(
		apk::verify(check.verifier_key(), cb, &p10.public_input, &p10.proof),
		Ok(true)
	));
}

/// A new set id whose pk_G1 keys are unchanged but one pk_G2 differs is a new set, not a rollover:
/// the keys are rebuilt, so the stale pk_G2 is not used. (A's signatures do not match the new
/// pk_G2, so #26's aggregate fails and it is skipped; with the stale keys it would pass.)
#[tokio::test(flavor = "multi_thread")]
async fn a_pk_g2_change_is_a_new_set_not_a_rollover() {
	let (a, b) = (pairs("A", 5), pairs("B", 1));
	let ka = keys_of(&a);
	let mut changed = ka.clone();
	changed[0][33 + 48..].copy_from_slice(&keys_of(&b)[0][33 + 48..]);
	let k2 = changed.clone();
	let builder = node_builder(
		HashMap::new(),
		move |n| if n <= 18 { (ka.clone(), 1) } else { (k2.clone(), 2) },
		26,
	);
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store) = store();
	let mut relay = Relay::new(node(builder), sink, setup(), store);
	relay.handle(signed(10, 1, &a)).await.unwrap();
	relay.handle(signed(26, 2, &a)).await.unwrap();

	assert_eq!(shape(&drain(&mut calls)), ["vk", "keyset 1", "10", "keyset 2"]);
	let active = relay.active.as_ref().unwrap();
	assert_eq!(active.set.id, 2);
	assert_eq!(active.keys[0].pk_g2().as_slice(), &changed[0][33 + 48..], "keys rebuilt");
}

/// A validator set lookup cut short by a dropped node connection hands the justification back
/// instead of skipping it, and nothing is sent or recorded; handed in again, it is relayed. A set
/// the node does not have (another id at that block) is skipped for good.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_lookup_is_handed_back_not_skipped() {
	let a = pairs("A", 5);
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store_a) = store();
	let mut relay =
		Relay::new(node(node_dropping_lookups(keys_of(&a), 1, 1, 10)), sink, setup(), store_a);
	let Handled::Retry(j) = relay.handle(signed(10, 1, &a)).await.unwrap() else {
		panic!("not handed back")
	};
	assert_eq!(j.block, 10);
	assert!(drain(&mut calls).is_empty(), "nothing sent");
	assert_eq!(relay.last_block(), 0, "nothing recorded");
	assert!(matches!(relay.handle(j).await.unwrap(), Handled::Done));
	assert_eq!(shape(&drain(&mut calls)), ["vk", "keyset 1", "10"]);

	let ka = keys_of(&a);
	let other_set = node(node_builder(HashMap::new(), move |_| (ka.clone(), 2), 10));
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store_b) = store();
	let mut relay = Relay::new(other_set, sink, setup(), store_b);
	assert!(matches!(relay.handle(signed(10, 1, &a)).await.unwrap(), Handled::Done));
	assert!(drain(&mut calls).is_empty(), "skipped");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_keyset_too_large_for_the_setup_is_fatal() {
	let big = pairs("Big", 11);
	let keys = keys_of(&big);
	let builder = node_builder(HashMap::new(), move |_| (keys.clone(), 1), 10);
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store) = store();
	// A setup for 5 keys supports 10; the set has 11.
	let mut relay = Relay::new(node(builder), sink, Setup::new(DEFAULT_SEED, 5).unwrap(), store);
	let r = relay.handle(signed(10, 1, &big)).await;
	assert!(matches!(r, Err(Fatal::SetupTooSmall { set_id: 1, n: 11, max: 10 })), "{r:?}");
	assert!(drain(&mut calls).is_empty(), "nothing sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn sink_refusing_the_keyset_or_unreachable_is_fatal() {
	let a = pairs("A", 5);
	let keys = keys_of(&a);
	let make =
		|keys: Vec<[u8; 177]>| node(node_builder(HashMap::new(), move |_| (keys.clone(), 1), 10));

	let (mut sink, _calls) = RecordingSink::new();
	sink.verifier_key_answer = Outcome::Rejected { reason: "no".into() };
	let (_dir0, store_0) = store();
	let mut relay = Relay::new(make(keys.clone()), sink, setup(), store_0);
	let r = relay.handle(signed(10, 1, &a)).await;
	assert!(matches!(r, Err(Fatal::VerifierKeyRefused { .. })), "{r:?}");

	let (mut sink, _calls) = RecordingSink::new();
	sink.keyset_answer = Outcome::Rejected { reason: "no".into() };
	let (_dir, store_a) = store();
	let mut relay = Relay::new(make(keys.clone()), sink, setup(), store_a);
	let r = relay.handle(signed(10, 1, &a)).await;
	assert!(matches!(r, Err(Fatal::KeysetRefused { set_id: 1, .. })), "{r:?}");

	let (mut sink, _calls) = RecordingSink::new();
	sink.unreachable = true;
	let (_dir2, store_b) = store();
	let mut relay = Relay::new(make(keys), sink, setup(), store_b);
	assert!(matches!(relay.handle(signed(10, 1, &a)).await, Err(Fatal::Sink(_))));
}

/// Nothing older than what was relayed is relayed again: neither an older block, nor a newer
/// block signed by an older set (which would make the sink go back to an old keyset).
#[tokio::test(flavor = "multi_thread")]
async fn older_blocks_and_older_sets_are_skipped() {
	let (a, b) = (pairs("A", 5), pairs("B", 5));
	let (ka, kb) = (keys_of(&a), keys_of(&b));
	let builder = node_builder(
		HashMap::new(),
		move |n| if n <= 18 { (ka.clone(), 1) } else { (kb.clone(), 2) },
		40,
	);
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store) = store();
	let mut relay = Relay::new(node(builder), sink, setup(), store);
	relay.handle(signed(10, 1, &a)).await.unwrap();
	relay.handle(signed(26, 2, &b)).await.unwrap();
	assert_eq!(drain(&mut calls).len(), 5, "verifier key, keyset A, #10, keyset B, #26");

	relay.handle(signed(18, 1, &a)).await.unwrap(); // an older block
	relay.handle(signed(26, 2, &b)).await.unwrap(); // the same block again
	relay.handle(signed(30, 1, &a)).await.unwrap(); // a newer block from the older set
	assert!(drain(&mut calls).is_empty(), "nothing sent, no keyset reinstalled");
	assert_eq!(relay.last_block(), 26);
}

/// After a restart the stored set id is the floor: a backfill replaying a justification of an
/// older set than the sink holds skips it rather than installing the older keyset (which the sink
/// would refuse, a fatal error on every restart).
#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_older_sets_are_still_skipped() {
	let (a, b) = (pairs("A", 5), pairs("B", 5));
	let (ka, kb) = (keys_of(&a), keys_of(&b));
	let sets = move |n: u32| if n <= 18 { (ka.clone(), 1) } else { (kb.clone(), 2) };
	let (dir, store) = store();

	// Run 1: #10 is relayed; #26 installs set 2, then is skipped (two signatures for five keys),
	// so the stored last block stays at #10 while the sink holds set 2.
	let (sink, mut calls) = RecordingSink::new();
	let mut relay =
		Relay::new(node(node_builder(HashMap::new(), sets.clone(), 40)), sink, setup(), store);
	relay.handle(signed(10, 1, &a)).await.unwrap();
	relay.handle(signed(26, 2, &b[..2])).await.unwrap();
	assert_eq!(shape(&drain(&mut calls)), ["vk", "keyset 1", "10", "keyset 2"]);
	assert_eq!((relay.last_block(), relay.store.state().set_id), (10, Some(2)));
	drop(relay);

	// Run 2 resumes after #10: #18 of set 1 is skipped, #34 of set 2 installs set 2 again.
	let store = Store::open(dir.path().join("state.json")).unwrap();
	let (sink, mut calls) = RecordingSink::new();
	let mut relay = Relay::new(node(node_builder(HashMap::new(), sets, 40)), sink, setup(), store);
	relay.handle(signed(18, 1, &a)).await.unwrap();
	assert!(drain(&mut calls).is_empty(), "set 1 is older than the sink's set 2");
	relay.handle(signed(34, 2, &b)).await.unwrap();
	assert_eq!(shape(&drain(&mut calls)), ["vk", "keyset 2", "34"]);
}

/// A sink refusing the keyset of a rollover is fatal, and the set id in use stays the old one.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_rollover_is_fatal_and_keeps_the_old_set() {
	let a = pairs("A", 5);
	let ka = keys_of(&a);
	let builder =
		node_builder(HashMap::new(), move |n| (ka.clone(), if n <= 18 { 1 } else { 2 }), 30);
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store) = store();
	let mut relay = Relay::new(node(builder), sink, setup(), store);
	relay.handle(signed(10, 1, &a)).await.unwrap();
	relay.sink.keyset_answer = Outcome::Rejected { reason: "no".into() };
	let r = relay.handle(signed(26, 2, &a)).await;
	assert!(matches!(r, Err(Fatal::KeysetRefused { set_id: 2, .. })), "{r:?}");
	assert_eq!(shape(&drain(&mut calls)), ["vk", "keyset 1", "10", "keyset 2"]);
	assert_eq!(relay.active.as_ref().map(|a| a.set.id), Some(1));
}

/// An answer the call cannot have is off-protocol and fatal: `verified` to the verifier key,
/// `accepted` to a keyset, `success` to a submission.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_the_call_cannot_have_is_fatal() {
	let a = pairs("A", 5);
	let keys = keys_of(&a);
	let make =
		|keys: Vec<[u8; 177]>| node(node_builder(HashMap::new(), move |_| (keys.clone(), 1), 10));
	let ok = || (Outcome::Success, Outcome::Success, Outcome::Verified);
	// (verifier key, keyset, submission) answers, and the call the relay should name.
	let cases = [
		((Outcome::Verified, ok().1, ok().2), "the verifier key"),
		((ok().0, Outcome::Accepted, ok().2), "the keyset commitment"),
		((ok().0, ok().1, Outcome::Success), "a submission"),
	];
	for ((verifier_key, keyset, submit), expected) in cases {
		let (mut sink, _calls) = RecordingSink::new();
		(sink.verifier_key_answer, sink.keyset_answer, sink.submit_answer) =
			(verifier_key, keyset, submit);
		let (_dir, store) = store();
		let mut relay = Relay::new(make(keys.clone()), sink, setup(), store);
		let r = relay.handle(signed(10, 1, &a)).await;
		assert!(
			matches!(&r, Err(Fatal::UnexpectedOutcome { call, .. }) if *call == expected),
			"{expected}: {r:?}"
		);
		assert_eq!(relay.last_block(), 0, "nothing recorded");
	}
}

/// A rejected submission is recorded and the relay moves on: resubmitting it would be rejected
/// again.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_submission_is_recorded_and_passed() {
	let (builder, justifications) = fixture_chain();
	let (mut sink, mut calls) = RecordingSink::new();
	sink.submit_answer = Outcome::Rejected { reason: "x".repeat(10_000) };
	let (_dir, store) = store();
	let mut relay = Relay::new(node(builder), sink, setup(), store);
	relay.handle(justifications[0].clone()).await.unwrap();
	assert_eq!(drain(&mut calls).len(), 3, "verifier key, keyset, submission");
	assert_eq!(relay.last_block(), justifications[0].block);
	let recorded = &relay.store.state().recent[0].outcome;
	assert!(
		matches!(recorded, Outcome::Rejected { reason } if reason.len() <= 256),
		"the reason is kept, capped"
	);
}

// ------------------------------------------------------------------------------ supervisor

/// The whole pipeline: the source streams the captured justifications live, the relay submits
/// them, a cancel stops it cleanly; a second run resumes from the store and submits nothing again.
#[tokio::test(flavor = "multi_thread")]
async fn supervisor_relays_stops_on_cancel_and_resumes() {
	let (builder, justifications) = fixture_chain();
	let items: Vec<Result<Json<String>, subxt_rpcs::Error>> =
		justifications.iter().map(|j| Ok(Json(format!("0x{}", hex::encode(&j.proof))))).collect();
	let (_keep_open, live_rx) = mpsc::channel::<Result<Json<String>, subxt_rpcs::Error>>(1);
	let builder = builder
		.subscription_handler_once("beefy_subscribeJustifications", move |_, _| async move {
			AndThen(items, live_rx)
		});
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("state.json");
	let (sink, mut calls) = RecordingSink::new();
	let client = node(builder);
	// Start below the first fixture block, so nothing is filtered as old.
	let relay = Relay::new(client.clone(), sink, setup(), Store::open(&path).unwrap());
	let cancel = CancellationToken::new();
	let run = tokio::spawn(supervisor::run(client, relay, 1000, cancel.clone()));

	let mut submitted = 0;
	while submitted < justifications.len() {
		let call =
			tokio::time::timeout(Duration::from_secs(30), calls.recv()).await.unwrap().unwrap();
		if matches!(call, Call::Submit(_)) {
			submitted += 1;
		}
	}
	cancel.cancel();
	let r = tokio::time::timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
	assert!(r.is_ok(), "{r:?}");
	let last = justifications.last().unwrap().block;
	assert_eq!(Store::open(&path).unwrap().state().last_block, last);

	// Resume: the same justifications arrive again and are all at or below the stored block.
	let (builder, _) = fixture_chain();
	let items: Vec<Result<Json<String>, subxt_rpcs::Error>> =
		justifications.iter().map(|j| Ok(Json(format!("0x{}", hex::encode(&j.proof))))).collect();
	let (_keep_open, live_rx) = mpsc::channel::<Result<Json<String>, subxt_rpcs::Error>>(1);
	let builder = builder
		.subscription_handler_once("beefy_subscribeJustifications", move |_, _| async move {
			AndThen(items, live_rx)
		});
	let (sink, mut calls) = RecordingSink::new();
	let client = node(builder);
	let relay = Relay::new(client.clone(), sink, setup(), Store::open(&path).unwrap());
	assert_eq!(relay.last_block(), last);
	let cancel = CancellationToken::new();
	let run = tokio::spawn(supervisor::run(client, relay, 1000, cancel.clone()));
	tokio::time::sleep(Duration::from_millis(500)).await;
	cancel.cancel();
	assert!(tokio::time::timeout(Duration::from_secs(5), run).await.unwrap().unwrap().is_ok());
	assert!(drain(&mut calls).is_empty(), "nothing relayed twice");
}

/// A justification the relay hands back (the node connection dropped during its validator set
/// lookup) is retried by the supervisor after its backoff (1 s) and relayed, not lost.
#[tokio::test(flavor = "multi_thread")]
async fn supervisor_retries_a_handed_back_justification() {
	let a = pairs("A", 5);
	let item = Ok(Json(format!("0x{}", hex::encode(&signed(10, 1, &a).proof))));
	let (_keep_open, live_rx) = mpsc::channel::<Result<Json<String>, subxt_rpcs::Error>>(1);
	let builder = node_dropping_lookups(keys_of(&a), 1, 1, 10)
		.subscription_handler_once("beefy_subscribeJustifications", move |_, _| async move {
			AndThen(vec![item], live_rx)
		});
	let (sink, mut calls) = RecordingSink::new();
	let (_dir, store) = store();
	let client = node(builder);
	let relay = Relay::new(client.clone(), sink, setup(), store);
	let cancel = CancellationToken::new();
	let run = tokio::spawn(supervisor::run(client, relay, 1000, cancel.clone()));

	let mut seen = Vec::new();
	while !seen.iter().any(|c| matches!(c, Call::Submit(_))) {
		seen.push(
			tokio::time::timeout(Duration::from_secs(30), calls.recv()).await.unwrap().unwrap(),
		);
	}
	assert_eq!(shape(&seen), ["vk", "keyset 1", "10"]);
	cancel.cancel();
	assert!(tokio::time::timeout(Duration::from_secs(5), run).await.unwrap().unwrap().is_ok());
}

/// A fatal error inside the relay stops the run with that error.
#[tokio::test(flavor = "multi_thread")]
async fn supervisor_stops_on_a_fatal_error() {
	let (builder, justifications) = fixture_chain();
	let item = Ok(Json(format!("0x{}", hex::encode(&justifications[0].proof))));
	let (_keep_open, live_rx) = mpsc::channel::<Result<Json<String>, subxt_rpcs::Error>>(1);
	let builder = builder
		.subscription_handler_once("beefy_subscribeJustifications", move |_, _| async move {
			AndThen(vec![item], live_rx)
		});
	let (mut sink, _calls) = RecordingSink::new();
	sink.unreachable = true;
	let (_dir, store) = store();
	let client = node(builder);
	let relay = Relay::new(client.clone(), sink, setup(), store);
	let r = tokio::time::timeout(
		Duration::from_secs(30),
		supervisor::run(client, relay, 1000, CancellationToken::new()),
	)
	.await
	.unwrap();
	assert!(matches!(r, Err(Stopped::Fatal(Fatal::Sink(_)))), "{r:?}");
}

/// If the source task dies (here: the node's mock panics), the run stops with `SourceEnded`
/// instead of waiting forever.
#[tokio::test(flavor = "multi_thread")]
async fn supervisor_reports_a_dead_source() {
	let (_keep_open, live_rx) = mpsc::channel::<Result<Json<String>, subxt_rpcs::Error>>(1);
	let builder = MockRpcClient::builder()
		.method_handler("beefy_getFinalizedHead", |_| async {
			panic!("node mock failure") as Json<H256>
		})
		.subscription_handler_once(
			"beefy_subscribeJustifications",
			move |_, _| async move { live_rx },
		);
	let (sink, _calls) = RecordingSink::new();
	let (_dir, store) = store();
	let client = node(builder);
	let relay = Relay::new(client.clone(), sink, setup(), store);
	let r = tokio::time::timeout(
		Duration::from_secs(10),
		supervisor::run(client, relay, 1000, CancellationToken::new()),
	)
	.await
	.unwrap();
	assert!(matches!(r, Err(Stopped::SourceEnded)), "{r:?}");
}
