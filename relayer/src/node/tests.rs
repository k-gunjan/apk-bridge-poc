// SPDX-License-Identifier: Apache-2.0

//! Tests of [`crate::node`]: decoding (synthetic and the captured fixtures), and the source loop
//! against a scripted chain on `subxt_rpcs`' `MockRpcClient`.

use std::{
	collections::HashMap,
	sync::{
		Arc,
		atomic::{AtomicUsize, Ordering},
	},
	time::Duration,
};

use codec::Decode;
use serde_json::{Value, json};
use sp_consensus_beefy::{BeefyAuthorityId, Commitment, Payload, SignedCommitment};
use subxt_rpcs::client::{
	MockRpcClient,
	mock_rpc_client::{AndThen, Json, MockRpcClientBuilder},
};

use super::*;

// ------------------------------------------------------------------------- synthetic proofs

fn commitment(block: u32, set_id: u64) -> Commitment<u32> {
	Commitment {
		payload: Payload::from_single_entry(MMR_ROOT_ID, [7u8; 32].to_vec()),
		block_number: block,
		validator_set_id: set_id,
	}
}

/// Dummy signature bytes: nothing here verifies them.
fn signature(fill: u8) -> ecdsa_bls_crypto::Signature {
	ecdsa_bls_crypto::Signature::decode(&mut &[fill; PAIRED_SIG_LEN][..]).expect("177 bytes")
}

fn justification_with(commitment: Commitment<u32>, signers: &[bool]) -> Vec<u8> {
	let signatures =
		signers.iter().enumerate().map(|(i, s)| s.then(|| signature(i as u8 + 1))).collect();
	VersionedFinalityProof::V1(SignedCommitment { commitment, signatures }).encode()
}

fn justification(block: u32, set_id: u64) -> Vec<u8> {
	justification_with(commitment(block, set_id), &[true, true, false, true, true])
}

fn signers(d: &DecodedJustification) -> Vec<bool> {
	d.signatures.iter().map(Option::is_some).collect()
}

#[test]
fn synthetic_round_trip() {
	let bytes = justification(42, 7);
	let d = decode_justification(&bytes).unwrap();
	assert_eq!((d.block, d.set_id), (42, 7));
	assert_eq!(d.signed_commitment[..], commitment(42, 7).encode()[..]);
	assert_eq!(signers(&d), vec![true, true, false, true, true]);
	assert_eq!(d.signatures[3], Some([4u8; PAIRED_SIG_LEN]));
	assert_eq!(justification_block(&bytes).unwrap(), 42);
}

#[test]
fn rejects_wrong_payloads() {
	let two = Commitment {
		payload: Payload::from_single_entry(MMR_ROOT_ID, [7u8; 32].to_vec())
			.push_raw(*b"zz", vec![1]),
		..commitment(1, 0)
	};
	let other_id = Commitment {
		payload: Payload::from_single_entry(*b"xx", [7u8; 32].to_vec()),
		..commitment(1, 0)
	};
	let short = Commitment {
		payload: Payload::from_single_entry(MMR_ROOT_ID, [7u8; 31].to_vec()),
		..commitment(1, 0)
	};
	for c in [two, other_id, short] {
		let err = decode_justification(&justification_with(c, &[true])).unwrap_err();
		assert!(matches!(err, Error::Payload(_)), "{err}");
	}
}

#[test]
fn rejects_garbage_without_panicking() {
	let good = justification(5, 1);
	for len in 0..good.len() {
		assert!(decode_justification(&good[..len]).is_err());
	}
	let mut trailing = good.clone();
	trailing.push(0);
	assert!(decode_justification(&trailing).is_err());
	let mut version = good.clone();
	version[0] = 2;
	assert!(decode_justification(&version).is_err());
	let noise: Vec<u8> = (0..400u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
	assert!(decode_justification(&noise).is_err());
	assert!(decode_hex("0xzz").is_err());
}

/// The node's decoder accepts a signer bitfield with more bits set than signatures (the missing
/// one becomes `None`); ours rejects it through the re-encoding check.
#[test]
fn rejects_bitfield_signature_count_mismatch() {
	// After the version byte and the 48-byte commitment: compact(len) ‖ bitfield ‖ …
	let mut bytes = justification(9, 3);
	let bitfield_at = 1 + COMMITMENT_LEN + 1;
	assert_eq!(bytes[bitfield_at], 0b1101_1000);
	bytes[bitfield_at] = 0b1111_1000;
	assert!(matches!(decode_justification(&bytes), Err(Error::NonCanonical(_))));
}

#[test]
fn validator_set_decoding_and_check() {
	let keys = vec![[1u8; PAIRED_PK_LEN], [2u8; PAIRED_PK_LEN]];
	// The runtime API's output is `Option<ValidatorSet>`: `validators` then `id`.
	let typed = sp_consensus_beefy::ValidatorSet::<ecdsa_bls_crypto::AuthorityId>::new(
		keys.iter().map(|k| ecdsa_bls_crypto::AuthorityId::decode(&mut &k[..]).unwrap()),
		4,
	)
	.unwrap();
	let set = ValidatorSet::decode_runtime_api(&Some(typed).encode()).unwrap().unwrap();
	assert_eq!(set, ValidatorSet { id: 4, validators: keys.clone() });
	assert_eq!(ValidatorSet::decode_runtime_api(&None::<()>.encode()).unwrap(), None);
	// 33-byte ECDSA keys (a node without BLS) do not decode as 177-byte keys.
	assert!(ValidatorSet::decode_runtime_api(&Some((vec![[1u8; 33]; 5], 0u64)).encode()).is_err());

	let d = decode_justification(&justification(5, 11)).unwrap();
	let five = ValidatorSet { id: 11, validators: vec![[0u8; PAIRED_PK_LEN]; 5] };
	assert!(d.check_against(&five).is_ok());
	assert!(
		d.check_against(&ValidatorSet { id: 11, validators: vec![[0u8; PAIRED_PK_LEN]; 4] })
			.is_err()
	);
	assert!(d.check_against(&ValidatorSet { id: 12, ..five }).is_err());
}

// --------------------------------------------------------------------------- captured fixtures

fn fixture() -> Value {
	let path = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/beefy-justifications.json");
	serde_json::from_str(&std::fs::read_to_string(path).expect("fixture file")).expect("JSON")
}

fn unhex(v: &Value) -> Vec<u8> {
	decode_hex(v.as_str().expect("hex string")).expect("hex")
}

/// The signer bits read straight from the bytes, independent of `sp-consensus-beefy`:
/// version (1) ‖ commitment (48) ‖ compact(len) ‖ bitfield ‖ u32 validator_set_len ‖ … (the
/// compact `SignedCommitment` encoding). Bits are MSB first.
fn raw_signer_bits(proof: &[u8]) -> Vec<bool> {
	let mut rest = &proof[1 + COMMITMENT_LEN..];
	let bitfield = Vec::<u8>::decode(&mut rest).unwrap();
	let n = u32::decode(&mut rest).unwrap() as usize;
	(0..n).map(|i| bitfield[i / 8] & (0x80 >> (i % 8)) != 0).collect()
}

#[test]
fn decodes_captured_justifications() {
	let f = fixture();
	let js = f["justifications"].as_array().unwrap();
	assert!(js.len() >= 3);
	for j in js {
		let proof = unhex(&j["justification"]);
		let d = decode_justification(&proof).unwrap();
		assert_eq!(u64::from(d.block), j["block"].as_u64().unwrap());
		assert_eq!(d.set_id, j["set_id"].as_u64().unwrap());

		// The signed message: the 48 bytes inside the proof, laid out as documented.
		assert_eq!(d.signed_commitment[..], proof[1..1 + COMMITMENT_LEN]);
		assert_eq!(d.signed_commitment[..], unhex(&j["encoded_commitment"])[..]);
		assert_eq!(d.signed_commitment[..4], [0x04, b'm', b'h', 0x80]);
		assert_eq!(d.signed_commitment[36..40], d.block.to_le_bytes());
		assert_eq!(d.signed_commitment[40..48], d.set_id.to_le_bytes());

		let recorded: Vec<bool> =
			j["signers"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect();
		assert_eq!(signers(&d), raw_signer_bits(&proof));
		assert_eq!(signers(&d), recorded);

		// Every signature verifies, with the node's own verifier, under the key at its index (and
		// not its neighbour's): the message and the order are right.
		let keys: Vec<Vec<u8>> =
			j["validator_set"]["validators"].as_array().unwrap().iter().map(unhex).collect();
		let set = ValidatorSet {
			id: j["validator_set"]["id"].as_u64().unwrap(),
			validators: keys.iter().map(|k| k.as_slice().try_into().unwrap()).collect(),
		};
		d.check_against(&set).unwrap();
		let mut signed = 0;
		for (i, sig) in d.signatures.iter().enumerate() {
			let Some(sig) = sig else { continue };
			let id = |k: &[u8]| ecdsa_bls_crypto::AuthorityId::decode(&mut &k[..]).unwrap();
			let s = ecdsa_bls_crypto::Signature::decode(&mut &sig[..]).unwrap();
			assert!(
				BeefyAuthorityId::verify(&id(&keys[i]), &s, &d.signed_commitment),
				"signature {i}"
			);
			assert!(!BeefyAuthorityId::verify(
				&id(&keys[(i + 1) % keys.len()]),
				&s,
				&d.signed_commitment
			));
			signed += 1;
		}
		assert!(signed >= 4, "the BEEFY threshold for 5 validators is 4");
	}
}

/// The fixture keys are the dev-seed keys, in the on-chain order the README states.
#[test]
fn fixture_keys_are_dev_seeds_in_chain_order() {
	use sp_core::Pair;
	let f = fixture();
	let keys: Vec<Vec<u8>> = f["justifications"][0]["validator_set"]["validators"]
		.as_array()
		.unwrap()
		.iter()
		.map(unhex)
		.collect();
	let order: Vec<&str> = keys
		.iter()
		.map(|k| {
			["Alice", "Bob", "Charlie", "Dave", "Eve"]
				.into_iter()
				.find(|name| {
					let pair = sp_core::ecdsa_bls381::Pair::from_string(&format!("//{name}"), None)
						.unwrap();
					AsRef::<[u8]>::as_ref(&pair.public()) == k.as_slice()
				})
				.expect("a dev seed key")
		})
		.collect();
	assert_eq!(order, ["Charlie", "Eve", "Alice", "Dave", "Bob"]);
}

// -------------------------------------------------------------------------------- backoff

#[test]
fn backoff_sequence_cap_and_reset() {
	let secs = Duration::from_secs;
	let mut b = Backoff::default();
	let got: Vec<_> = (0..8).map(|_| b.next_delay()).collect();
	assert_eq!(got, [1, 2, 4, 8, 16, 30, 30, 30].map(secs));
	b.record_run(secs(59));
	assert_eq!(b.next_delay(), secs(30), "a short run doesn't reset");
	b.record_run(secs(60));
	assert_eq!(b.next_delay(), secs(1), "a 60 s healthy run resets");
	let mut zero = Backoff::new(Duration::ZERO, Duration::ZERO, secs(1));
	assert_eq!(zero.next_delay(), Duration::from_millis(1), "never zero");
}

#[tokio::test]
async fn backoff_wait_is_cancellable() {
	let mut b =
		Backoff::new(Duration::from_secs(3600), Duration::from_secs(3600), Duration::from_secs(1));
	let cancel = CancellationToken::new();
	cancel.cancel();
	assert!(!b.wait(&cancel).await);
}

// ---------------------------------------------------------------------------- scripted chain

/// Synthetic hash of block `n`.
fn hash(n: u32) -> H256 {
	H256::from_low_u64_be(u64::from(n) + 0x1000)
}

fn number_of(h: &H256) -> u32 {
	(h.to_low_u64_be() - 0x1000) as u32
}

fn hex0x(b: &[u8]) -> String {
	format!("0x{}", hex::encode(b))
}

fn param<T: serde::de::DeserializeOwned>(params: &Option<Box<serde_json::value::RawValue>>) -> T {
	let p = params.as_ref().expect("params");
	serde_json::from_str::<(T,)>(p.get()).expect("param").0
}

/// Call counters by method.
#[derive(Clone, Default)]
struct Counters(Arc<HashMap<&'static str, AtomicUsize>>);

impl Counters {
	fn get(&self, name: &str) -> usize {
		self.0.get(name).map_or(0, |c| c.load(Ordering::SeqCst))
	}
	fn bump(&self, name: &str) {
		if let Some(c) = self.0.get(name) {
			c.fetch_add(1, Ordering::SeqCst);
		}
	}
}

/// A chain where `stored` maps block numbers to the justification stored in that block and
/// `beefy_heads` lists what successive `beefy_getFinalizedHead` calls return (the last repeats).
/// Subscriptions are added by each test.
fn chain(stored: HashMap<u32, Vec<u8>>, beefy_heads: Vec<u32>) -> (MockRpcClientBuilder, Counters) {
	chain_with(stored, beefy_heads, None)
}

/// [`chain`] where the first `chain_getBlock` of block `fail_once_at` fails with a disconnect.
fn chain_with(
	stored: HashMap<u32, Vec<u8>>,
	beefy_heads: Vec<u32>,
	fail_once_at: Option<u32>,
) -> (MockRpcClientBuilder, Counters) {
	let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
	let counters = Counters(Arc::new(
		["beefy_getFinalizedHead", "chain_getBlock", "chain_getBlockHash"]
			.into_iter()
			.map(|n| (n, AtomicUsize::new(0)))
			.collect(),
	));
	let (c1, c2, c3) = (counters.clone(), counters.clone(), counters.clone());
	let builder = MockRpcClient::builder()
		.method_handler("beefy_getFinalizedHead", move |_| {
			let i = c1.get("beefy_getFinalizedHead");
			c1.bump("beefy_getFinalizedHead");
			let n = beefy_heads[i.min(beefy_heads.len() - 1)];
			async move { Json(hash(n)) }
		})
		.method_handler("chain_getBlockHash", move |p| {
			c2.bump("chain_getBlockHash");
			let n: u32 = param(&p);
			async move { Json(hash(n)) }
		})
		.method_handler("chain_getHeader", move |p| {
			let n = number_of(&param::<H256>(&p));
			async move {
				Json(
					json!({ "parentHash": hash(n.saturating_sub(1)), "number": format!("0x{n:x}") }),
				)
			}
		})
		.method_handler("chain_getBlock", move |p| {
			c3.bump("chain_getBlock");
			let n = number_of(&param::<H256>(&p));
			let fail = fail_once_at == Some(n) && !failed.swap(true, Ordering::SeqCst);
			// As the node renders it: engine id and data as arrays of numbers.
			let justifications = stored.get(&n).map(|j| json!([[b"BEEF", j]]));
			async move {
				if fail {
					return Err(subxt_rpcs::Error::DisconnectedWillReconnect(
						"node restarted".into(),
					));
				}
				Ok(Json(json!({ "block": {}, "justifications": justifications })))
			}
		});
	(builder, counters)
}

fn client(builder: MockRpcClientBuilder) -> NodeClient {
	NodeClient::from_rpc_client(RpcClient::new(builder.build()))
}

type Item = Result<Json<String>, subxt_rpcs::Error>;

fn live(block: u32) -> Item {
	Ok(Json(hex0x(&justification(block, 1))))
}

fn disconnect() -> Item {
	Err(subxt_rpcs::Error::DisconnectedWillReconnect("node restarted".into()))
}

fn fast_backoff() -> Backoff {
	Backoff::new(Duration::from_millis(10), Duration::from_millis(40), Duration::from_secs(60))
}

async fn recv(rx: &mut mpsc::Receiver<Justification>) -> (u32, Origin) {
	let j = tokio::time::timeout(Duration::from_secs(5), rx.recv())
		.await
		.expect("item within 5 s")
		.expect("channel open");
	assert_eq!(j.hash, hash(j.block));
	assert_eq!(justification_block(&j.proof).unwrap(), j.block);
	(j.block, j.origin)
}

async fn assert_quiet(rx: &mut mpsc::Receiver<Justification>) {
	let extra = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await;
	assert!(extra.is_err(), "unexpected extra item: {extra:?}");
}

fn spawn(
	builder: MockRpcClientBuilder,
	last_forwarded: u32,
	max_backfill: u32,
	backoff: Backoff,
) -> (mpsc::Receiver<Justification>, CancellationToken, tokio::task::JoinHandle<()>) {
	let (tx, rx) = mpsc::channel(16);
	let cancel = CancellationToken::new();
	let task = tokio::spawn(run_source(
		client(builder),
		last_forwarded,
		max_backfill,
		tx,
		cancel.clone(),
		backoff,
	));
	(rx, cancel, task)
}

async fn stop(cancel: CancellationToken, task: tokio::task::JoinHandle<()>) {
	cancel.cancel();
	tokio::time::timeout(Duration::from_secs(1), task).await.expect("stops").expect("no panic");
}

#[tokio::test]
async fn disconnect_resubscribes_backfills_and_dedupes() {
	// Blocks 10 and 20 have stored justifications. The BEEFY head is 12 at the first backfill and
	// 20 at the second.
	let (builder, counters) = chain(
		HashMap::from([(10, justification(10, 1)), (20, justification(20, 2))]),
		vec![12, 20],
	);
	let subscribes = Arc::new(AtomicUsize::new(0));
	let (s1, s2) = (subscribes.clone(), subscribes.clone());
	let (_keep_open, live_rx) = mpsc::channel::<Item>(4);
	let builder = builder
		.subscription_handler_once(SUBSCRIBE, move |_, _| {
			s1.fetch_add(1, Ordering::SeqCst);
			async { vec![live(11), live(12), disconnect()] }
		})
		.subscription_handler_once(SUBSCRIBE, move |_, _| {
			s2.fetch_add(1, Ordering::SeqCst);
			// 12 was sent live and 13 is covered by the second backfill; 21 is new.
			async { AndThen(vec![live(12), live(13), live(21)], live_rx) }
		});
	let (mut rx, cancel, task) = spawn(builder, 9, 1000, fast_backoff());

	let mut got = Vec::new();
	for _ in 0..5 {
		got.push(recv(&mut rx).await);
	}
	assert_eq!(
		got,
		[
			(10, Origin::Backfill),
			(11, Origin::Live),
			(12, Origin::Live),
			(20, Origin::Backfill),
			(21, Origin::Live)
		]
	);
	assert_quiet(&mut rx).await;
	assert_eq!(subscribes.load(Ordering::SeqCst), 2, "resubscribed once");
	assert_eq!(counters.get("beefy_getFinalizedHead"), 2, "one backfill per subscription");
	// Backfill 1 scans 10..=12, backfill 2 scans 13..=20: no block is fetched twice.
	assert_eq!(counters.get("chain_getBlock"), 3 + 8);
	stop(cancel, task).await;
}

#[tokio::test]
async fn last_forwarded_drops_old_and_out_of_order_items() {
	let (builder, counters) = chain(HashMap::new(), vec![12]);
	let (_keep_open, live_rx) = mpsc::channel::<Item>(4);
	let builder = builder.subscription_handler_once(SUBSCRIBE, move |_, _| async move {
		AndThen(vec![live(10), live(15), live(16), live(14), live(16), live(17)], live_rx)
	});
	let (mut rx, cancel, task) = spawn(builder, 15, 1000, fast_backoff());
	assert_eq!(recv(&mut rx).await, (16, Origin::Live));
	assert_eq!(recv(&mut rx).await, (17, Origin::Live));
	assert_quiet(&mut rx).await;
	assert_eq!(counters.get("chain_getBlock"), 0, "head 12 <= last_forwarded 15: no backfill");
	stop(cancel, task).await;
}

#[tokio::test]
async fn backfill_is_capped() {
	let (builder, counters) =
		chain(HashMap::from([(50, justification(50, 1)), (95, justification(95, 2))]), vec![100]);
	let (_keep_open, live_rx) = mpsc::channel::<Item>(1);
	let builder = builder.subscription_handler_once(SUBSCRIBE, move |_, _| async move { live_rx });
	let (mut rx, cancel, task) = spawn(builder, 0, 10, fast_backoff());
	assert_eq!(recv(&mut rx).await, (95, Origin::Backfill));
	assert_quiet(&mut rx).await;
	assert_eq!(counters.get("chain_getBlock"), 10, "exactly the last 10 blocks: #91..=#100");
	stop(cancel, task).await;
}

#[tokio::test]
async fn backfill_cap_of_zero_scans_nothing() {
	let (builder, counters) = chain(HashMap::from([(100, justification(100, 1))]), vec![100]);
	let (_keep_open, live_rx) = mpsc::channel::<Item>(1);
	let builder = builder.subscription_handler_once(SUBSCRIBE, move |_, _| async move { live_rx });
	let (mut rx, cancel, task) = spawn(builder, 0, 0, fast_backoff());
	assert_quiet(&mut rx).await;
	assert_eq!(counters.get("chain_getBlock"), 0);
	stop(cancel, task).await;
}

/// A stored justification that does not decode is skipped; the next good one is still sent.
#[tokio::test]
async fn bad_stored_justification_is_skipped() {
	let (builder, _) =
		chain(HashMap::from([(15, vec![1, 2, 3]), (18, justification(18, 1))]), vec![20]);
	let (_keep_open, live_rx) = mpsc::channel::<Item>(1);
	let builder = builder.subscription_handler_once(SUBSCRIBE, move |_, _| async move { live_rx });
	let (mut rx, cancel, task) = spawn(builder, 10, 1000, fast_backoff());
	assert_eq!(recv(&mut rx).await, (18, Origin::Backfill));
	assert_quiet(&mut rx).await;
	stop(cancel, task).await;
}

/// A live item that does not decode is skipped; the subscription carries on.
#[tokio::test]
async fn undecodable_live_item_is_skipped() {
	let (builder, _) = chain(HashMap::new(), vec![10]);
	let subscribes = Arc::new(AtomicUsize::new(0));
	let s1 = subscribes.clone();
	let (_keep_open, live_rx) = mpsc::channel::<Item>(1);
	let builder = builder.subscription_handler_once(SUBSCRIBE, move |_, _| {
		s1.fetch_add(1, Ordering::SeqCst);
		async {
			AndThen(vec![Ok(Json("0x0102".to_string())), Ok(Json("zz".into())), live(13)], live_rx)
		}
	});
	let (mut rx, cancel, task) = spawn(builder, 10, 1000, fast_backoff());
	assert_eq!(recv(&mut rx).await, (13, Origin::Live));
	assert_quiet(&mut rx).await;
	assert_eq!(subscribes.load(Ordering::SeqCst), 1, "no resubscribe");
	stop(cancel, task).await;
}

/// The node disconnects in the middle of a backfill: what was already sent is not sent again,
/// and the rest follows after the resubscribe.
#[tokio::test]
async fn disconnect_during_backfill_resumes_where_it_stopped() {
	let stored = HashMap::from([
		(11, justification(11, 1)),
		(13, justification(13, 1)),
		(15, justification(15, 1)),
	]);
	let (builder, _) = chain_with(stored, vec![15], Some(14));
	let subscribes = Arc::new(AtomicUsize::new(0));
	let (s1, s2) = (subscribes.clone(), subscribes.clone());
	let (_keep_open_1, live_rx_1) = mpsc::channel::<Item>(1);
	let (_keep_open_2, live_rx_2) = mpsc::channel::<Item>(1);
	let builder = builder
		.subscription_handler_once(SUBSCRIBE, move |_, _| {
			s1.fetch_add(1, Ordering::SeqCst);
			async move { live_rx_1 }
		})
		.subscription_handler_once(SUBSCRIBE, move |_, _| {
			s2.fetch_add(1, Ordering::SeqCst);
			async move { live_rx_2 }
		});
	let (mut rx, cancel, task) = spawn(builder, 10, 1000, fast_backoff());
	assert_eq!(recv(&mut rx).await, (11, Origin::Backfill));
	assert_eq!(recv(&mut rx).await, (13, Origin::Backfill));
	assert_eq!(recv(&mut rx).await, (15, Origin::Backfill));
	assert_quiet(&mut rx).await;
	assert_eq!(subscribes.load(Ordering::SeqCst), 2, "one resubscribe after the failed fetch");
	stop(cancel, task).await;
}

#[tokio::test]
async fn cancellation_while_streaming_and_while_backing_off() {
	// An idle subscription.
	let (builder, _) = chain(HashMap::new(), vec![1]);
	let (_keep_open, live_rx) = mpsc::channel::<Item>(1);
	let builder = builder.subscription_handler_once(SUBSCRIBE, move |_, _| async move { live_rx });
	let (_rx, cancel, task) = spawn(builder, 5, 1000, fast_backoff());
	tokio::time::sleep(Duration::from_millis(50)).await;
	stop(cancel, task).await;

	// Every subscribe fails and the backoff is an hour: exactly one attempt, then a quiet wait.
	let attempts = Arc::new(AtomicUsize::new(0));
	let a = attempts.clone();
	let (builder, _) = chain(HashMap::new(), vec![1]);
	let builder = builder.subscription_handler(SUBSCRIBE, move |_, _| {
		a.fetch_add(1, Ordering::SeqCst);
		async { Err::<Vec<Item>, _>(subxt_rpcs::Error::DisconnectedWillReconnect("down".into())) }
	});
	let hour = Duration::from_secs(3600);
	let (_rx, cancel, task) =
		spawn(builder, 5, 1000, Backoff::new(hour, hour, Duration::from_secs(60)));
	tokio::time::sleep(Duration::from_millis(100)).await;
	assert_eq!(attempts.load(Ordering::SeqCst), 1, "no busy retry loop");
	stop(cancel, task).await;
}

#[tokio::test]
async fn backoff_spaces_out_failed_subscribes() {
	let attempts = Arc::new(AtomicUsize::new(0));
	let a = attempts.clone();
	let (builder, _) = chain(HashMap::new(), vec![1]);
	let builder = builder.subscription_handler(SUBSCRIBE, move |_, _| {
		a.fetch_add(1, Ordering::SeqCst);
		async { Vec::<Item>::new() } // ends at once
	});
	// 20, 40, 80, 160 ms …: about 5 attempts in 400 ms, not thousands.
	let b =
		Backoff::new(Duration::from_millis(20), Duration::from_secs(10), Duration::from_secs(60));
	let (_rx, cancel, task) = spawn(builder, 5, 1000, b);
	tokio::time::sleep(Duration::from_millis(400)).await;
	stop(cancel, task).await;
	let n = attempts.load(Ordering::SeqCst);
	assert!((3..=6).contains(&n), "{n} attempts");
}

#[tokio::test]
async fn returns_when_receiver_is_dropped() {
	let (builder, _) = chain(HashMap::from([(3, justification(3, 1))]), vec![3]);
	let (_keep_open, live_rx) = mpsc::channel::<Item>(1);
	let builder = builder.subscription_handler_once(SUBSCRIBE, move |_, _| async move { live_rx });
	let (rx, _cancel, task) = spawn(builder, 0, 1000, fast_backoff());
	drop(rx);
	tokio::time::timeout(Duration::from_secs(1), task).await.expect("returns").expect("no panic");
}

// ----------------------------------------------------------------- validator set and startup

/// `validator_set` reads the set at the given block only: a set id that block's state does not hold
/// is a `SetIdMismatch`.
#[tokio::test]
async fn validator_set_is_read_at_the_block_only() {
	let set = |id: u64| {
		Some(
			sp_consensus_beefy::ValidatorSet::<ecdsa_bls_crypto::AuthorityId>::new(
				[ecdsa_bls_crypto::AuthorityId::decode(&mut &[id as u8; PAIRED_PK_LEN][..])
					.unwrap()],
				id,
			)
			.unwrap(),
		)
	};
	let (builder, _) = chain(HashMap::new(), vec![1]);
	// Block 20 has set 3 in its state, its parent 19 has set 2.
	let builder = builder.method_handler("state_call", move |p| {
		let (method, _data, at): (String, String, H256) =
			serde_json::from_str(p.as_ref().expect("params").get()).expect("params");
		assert_eq!(method, "BeefyApi_validator_set");
		let id = if number_of(&at) == 20 { 3 } else { 2 };
		async move { Json(hex0x(&set(id).encode())) }
	});
	let c = client(builder);
	assert_eq!(c.validator_set(hash(20), 3).await.unwrap().id, 3);
	assert_eq!(c.validator_set(hash(19), 2).await.unwrap().id, 2);
	// Set 2 exists at block 19 but is not found at block 20.
	assert!(matches!(
		c.validator_set(hash(20), 2).await,
		Err(Error::SetIdMismatch { expected: 2, found: 3, .. })
	));
}
