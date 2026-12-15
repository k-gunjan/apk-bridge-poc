// SPDX-License-Identifier: Apache-2.0

//! Tests of [`crate::bls`], mostly with keys and signatures made by the node's own signing code
//! (`sp_core::ecdsa_bls381`). The arkworks 0.6 cross-checks recompute results independently of
//! w3f-bls.

use std::sync::OnceLock;

use ark_bls12_381_04::{Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec_04::AffineRepr;
use ark_ff_04::UniformRand;
use ark_serialize_04::{CanonicalDeserialize, CanonicalSerialize};
use codec::Encode;
use rand::{Rng, SeedableRng, seq::SliceRandom};
use rand_chacha::ChaCha20Rng;
use sp_consensus_beefy::{Commitment, Payload, known_payloads::MMR_ROOT_ID};
use sp_core::{H256, KeccakHasher, Pair as _, bls381, ecdsa_bls377, ecdsa_bls381};

use super::*;

const SIZES: [usize; 5] = [1, 2, 4, 33, 100];

/// SCALE `Commitment<u32>` with an MMR root payload, as the BEEFY worker signs it.
fn commitment(block: u32, set_id: u64, root: u8) -> Vec<u8> {
	Commitment {
		payload: Payload::from_single_entry(MMR_ROOT_ID, H256::repeat_byte(root).encode()),
		block_number: block,
		validator_set_id: set_id,
	}
	.encode()
}

/// 100 paired dev keys `//Validator{i}`, derived once, in parallel.
fn pairs() -> &'static [ecdsa_bls381::Pair] {
	static PAIRS: OnceLock<Vec<ecdsa_bls381::Pair>> = OnceLock::new();
	PAIRS.get_or_init(|| {
		par_map(&(0..100).collect::<Vec<_>>(), |i| {
			ecdsa_bls381::Pair::from_string(&format!("//Validator{i}"), None).expect("dev seed")
		})
	})
}

fn keys(n: usize) -> &'static [Key] {
	static KEYS: OnceLock<Vec<Key>> = OnceLock::new();
	&KEYS.get_or_init(|| par_map(pairs(), |p| Key::from_paired(p.public().as_ref()).unwrap()))[..n]
}

fn par_map<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> U + Sync) -> Vec<U> {
	let chunk = items.len().div_ceil(12).max(1);
	std::thread::scope(|s| {
		let handles: Vec<_> =
			items.chunks(chunk).map(|c| s.spawn(|| c.iter().map(&f).collect::<Vec<_>>())).collect();
		handles.into_iter().flat_map(|h| h.join().expect("worker")).collect()
	})
}

/// Signs like the node's keystore: `pair.sign_with_hasher::<KeccakHasher>(msg)`.
fn sign_all(pairs: &[ecdsa_bls381::Pair], message: &[u8]) -> Vec<[u8; PAIRED_SIG_LEN]> {
	par_map(pairs, |p| sign(p, message))
}

fn sign(pair: &ecdsa_bls381::Pair, message: &[u8]) -> [u8; PAIRED_SIG_LEN] {
	let sig = pair.sign_with_hasher::<KeccakHasher>(message);
	let bytes: &[u8] = sig.as_ref();
	bytes.try_into().expect("177 bytes")
}

fn masked(sigs: &[[u8; PAIRED_SIG_LEN]], mask: &[bool]) -> Vec<Option<[u8; PAIRED_SIG_LEN]>> {
	sigs.iter().zip(mask).map(|(s, b)| b.then_some(*s)).collect()
}

fn subset(rng: &mut ChaCha20Rng, n: usize, k: usize) -> Vec<bool> {
	let mut idx: Vec<usize> = (0..n).collect();
	idx.shuffle(rng);
	let mut mask = vec![false; n];
	for i in &idx[..k] {
		mask[*i] = true;
	}
	mask
}

fn sig_point(sig: &[u8; PAIRED_SIG_LEN]) -> [u8; G1_LEN] {
	take(sig, SIG_AT)
}

fn with_sig_point(sig: &[u8; PAIRED_SIG_LEN], point: [u8; G1_LEN]) -> [u8; PAIRED_SIG_LEN] {
	let mut out = *sig;
	out[SIG_AT..SIG_AT + G1_LEN].copy_from_slice(&point);
	out
}

fn paired_with(paired: &[u8], pk_g1: Option<[u8; G1_LEN]>, pk_g2: Option<[u8; G2_LEN]>) -> Vec<u8> {
	let mut out = paired.to_vec();
	if let Some(g1) = pk_g1 {
		out[PK_G1_AT..PK_G1_AT + G1_LEN].copy_from_slice(&g1);
	}
	if let Some(g2) = pk_g2 {
		out[PK_G1_AT + G1_LEN..].copy_from_slice(&g2);
	}
	out
}

fn inf_g1() -> [u8; G1_LEN] {
	let mut b = [0u8; G1_LEN];
	b[0] = 0xc0; // compressed + infinity
	b
}

fn inf_g2() -> [u8; G2_LEN] {
	let mut b = [0u8; G2_LEN];
	b[0] = 0xc0;
	b
}

/// An on-curve G1 point outside the prime-order subgroup, compressed.
fn off_subgroup_g1() -> [u8; G1_LEN] {
	(1u64..)
		.filter_map(|i| G1Affine::get_point_from_x_unchecked(Fq::from(i), false))
		.find(|p| !p.is_in_correct_subgroup_assuming_on_curve())
		.map(|p| g1_bytes(&p))
		.unwrap()
}

/// An on-curve G2 point outside the prime-order subgroup, compressed.
fn off_subgroup_g2() -> [u8; G2_LEN] {
	(1u64..)
		.filter_map(|i| {
			G2Affine::get_point_from_x_unchecked(Fq2::new(Fq::from(i), Fq::from(1u64)), false)
		})
		.find(|p| !p.is_in_correct_subgroup_assuming_on_curve())
		.map(|p| g2_bytes(&p))
		.unwrap()
}

/// A compressed G1 encoding whose x has no point on the curve.
fn off_curve_g1() -> [u8; G1_LEN] {
	let x = (1u64..)
		.find(|i| G1Affine::get_point_from_x_unchecked(Fq::from(*i), false).is_none())
		.unwrap();
	let mut out = [0u8; G1_LEN];
	out[40..].copy_from_slice(&x.to_be_bytes());
	out[0] |= 0x80; // zcash "compressed" flag
	out
}

// ---- arkworks 0.6, independent of w3f-bls

fn g1_06(bytes: &[u8; G1_LEN]) -> ark_bls12_381::G1Affine {
	use ark_serialize::CanonicalDeserialize as _;
	ark_bls12_381::G1Affine::deserialize_compressed(&bytes[..]).expect("valid G1")
}

fn g2_06(bytes: &[u8; G2_LEN]) -> ark_bls12_381::G2Affine {
	use ark_serialize::CanonicalDeserialize as _;
	ark_bls12_381::G2Affine::deserialize_compressed(&bytes[..]).expect("valid G2")
}

fn g1_06_bytes(p: ark_bls12_381::G1Projective) -> [u8; G1_LEN] {
	use ark_serialize::CanonicalSerialize as _;
	let mut out = [0u8; G1_LEN];
	ark_ec::CurveGroup::into_affine(p).serialize_compressed(&mut out[..]).unwrap();
	out
}

fn g2_06_bytes(p: ark_bls12_381::G2Projective) -> [u8; G2_LEN] {
	use ark_serialize::CanonicalSerialize as _;
	let mut out = [0u8; G2_LEN];
	ark_ec::CurveGroup::into_affine(p).serialize_compressed(&mut out[..]).unwrap();
	out
}

/// Recomputes the aggregate in arkworks 0.6 from the input bytes, compares it with ours, and
/// checks `e(asig, g2) == e(H(m), apk_G2)` directly (no `t`, no w3f-bls verifier).
fn check_aggregate_06(
	keys: &[Key],
	sigs: &[[u8; PAIRED_SIG_LEN]],
	mask: &[bool],
	msg: &[u8],
	agg: &Aggregate,
) {
	use ark_ec::{AffineRepr as _, pairing::Pairing as _};
	let mut asig = ark_bls12_381::G1Projective::default();
	let mut apk_g1 = ark_bls12_381::G1Projective::default();
	let mut apk_g2 = ark_bls12_381::G2Projective::default();
	for i in (0..keys.len()).filter(|i| mask[*i]) {
		asig += g1_06(&sig_point(&sigs[i]));
		apk_g1 += g1_06(&keys[i].pk_g1());
		apk_g2 += g2_06(&keys[i].pk_g2());
	}
	assert_eq!(agg.asig_g1, g1_06_bytes(asig));
	assert_eq!(agg.apk_g1, g1_06_bytes(apk_g1));
	assert_eq!(agg.apk_g2, g2_06_bytes(apk_g2));
	assert_eq!(
		ark_bls12_381::Bls12_381::pairing(
			g1_06(&agg.asig_g1),
			ark_bls12_381::G2Affine::generator()
		),
		ark_bls12_381::Bls12_381::pairing(g1_06(&hash_to_g1(msg)), g2_06(&agg.apk_g2))
	);
}

// ---- layout

#[test]
fn paired_layout_matches_the_node() {
	assert_eq!(PAIRED_PK_LEN, ecdsa_bls381::PUBLIC_KEY_LEN);
	assert_eq!(PAIRED_SIG_LEN, ecdsa_bls381::SIGNATURE_LEN);
	assert_eq!(G1_LEN + G2_LEN, bls381::PUBLIC_KEY_SERIALIZED_SIZE);

	// The paired key is the ECDSA key followed by the 144-byte BLS double key (pk_G1 ‖ pk_G2).
	let paired = ecdsa_bls381::Pair::from_string("//Alice", None).unwrap();
	let bls = bls381::Pair::from_string("//Alice", None).unwrap();
	let key = Key::from_paired(paired.public().as_ref()).unwrap();
	let double = bls.public();
	assert_eq!([&key.pk_g1()[..], &key.pk_g2()[..]].concat(), AsRef::<[u8]>::as_ref(&double));
}

/// The no-panic argument of `g1_bytes` / `g2_bytes`: compressed points are exactly 48 and 96
/// bytes, the identity included.
#[test]
fn compressed_point_sizes() {
	for p in [G1Affine::generator(), G1Affine::zero()] {
		assert_eq!(p.compressed_size(), G1_LEN);
	}
	for p in [G2Affine::generator(), G2Affine::zero()] {
		assert_eq!(p.compressed_size(), G2_LEN);
	}
}

#[test]
fn malformed_lengths_are_errors() {
	for len in [0, 1, 33, 144, 176, 178, 1000] {
		assert_eq!(
			Key::from_paired(&vec![0u8; len]).unwrap_err(),
			Error::Length { what: "paired public key", expected: 177, got: len }
		);
	}
}

/// Random bytes are (overwhelmingly) not valid points, so every entry point must reject them.
#[test]
fn random_bytes_are_rejected() {
	let mut rng = ChaCha20Rng::seed_from_u64(7);
	let msg = commitment(1, 0, 1);
	for _ in 0..200 {
		let mut paired = [0u8; 177];
		rng.fill(&mut paired[..]);
		assert!(Key::from_paired(&paired).is_err());
		assert!(aggregate(&keys(1)[..1], &[Some(paired)], &msg).is_err());
		let (mut asig, mut apk1, mut apk2) = ([0u8; G1_LEN], [0u8; G1_LEN], [0u8; G2_LEN]);
		rng.fill(&mut asig[..]);
		rng.fill(&mut apk1[..]);
		rng.fill(&mut apk2[..]);
		assert!(verify_aggregate(&msg, &asig, &apk1, &apk2).is_err());
	}
}

// ---- point validation

#[test]
fn invalid_points_are_rejected() {
	let paired = pairs()[0].public();
	let paired: &[u8] = paired.as_ref();
	assert!(Key::from_paired(paired).is_ok());
	let mut garbage_identity_g2 = inf_g2();
	garbage_identity_g2[95] = 1;
	let mut off_curve_g2 = [0u8; G2_LEN];
	off_curve_g2[0] = 0x80; // compressed flag, x = 0: no point with x = 0 on the twist
	off_curve_g2[95] = 1;
	assert!(G2Affine::deserialize_compressed(&off_curve_g2[..]).is_err());
	for (g1, g2, what) in [
		(Some(off_subgroup_g1()), None, "pk_G1"),
		(Some(off_curve_g1()), None, "pk_G1"),
		(None, Some(off_subgroup_g2()), "pk_G2"),
		(None, Some(off_curve_g2), "pk_G2"),
		(None, Some(garbage_identity_g2), "pk_G2"),
	] {
		assert_eq!(
			Key::from_paired(&paired_with(paired, g1, g2)).unwrap_err(),
			Error::InvalidPoint { what }
		);
	}

	// A signature whose σ is off the subgroup or off the curve.
	let msg = commitment(5, 1, 2);
	let sig = sign_all(&pairs()[..1], &msg)[0];
	assert!(aggregate(keys(1), &[Some(sig)], &msg).is_ok());
	for bad in [off_subgroup_g1(), off_curve_g1()] {
		assert_eq!(
			aggregate(keys(1), &[Some(with_sig_point(&sig, bad))], &msg),
			Err(Error::InvalidPoint { what: "signature" })
		);
	}
}

/// BLS12-377 points are 48/96 bytes too, and the paired `ecdsa_bls377` key is also 177 bytes, so
/// only the curve checks tell them apart.
#[test]
fn bls12_377_bytes_are_rejected() {
	let p377 = ecdsa_bls377::Pair::from_string("//Alice", None).unwrap();
	let pk377 = p377.public();
	let pk377: &[u8] = pk377.as_ref();
	assert_eq!(pk377.len(), PAIRED_PK_LEN);
	assert!(matches!(Key::from_paired(pk377), Err(Error::InvalidPoint { .. })));

	let msg = commitment(5, 1, 2);
	let sig377 = p377.sign_with_hasher::<KeccakHasher>(&msg);
	let sig377: [u8; PAIRED_SIG_LEN] = AsRef::<[u8]>::as_ref(&sig377).try_into().unwrap();
	assert_eq!(
		aggregate(keys(1), &[Some(sig377)], &msg),
		Err(Error::InvalidPoint { what: "signature" })
	);
}

#[test]
fn identity_key_is_rejected() {
	let paired = pairs()[0].public();
	let bytes = paired_with(paired.as_ref(), Some(inf_g1()), Some(inf_g2()));
	assert_eq!(Key::from_paired(&bytes).unwrap_err(), Error::Identity { what: "pk_G1" });
}

/// ark-bls12-381 0.4 decodes anything with the infinity flag as the identity; only the canonical
/// `0xc0‖0…` may pass, as in arkworks 0.6.
#[test]
fn non_canonical_identity_encodings_are_rejected() {
	let msg = commitment(3, 3, 3);
	let sigs = sign_all(&pairs()[..4], &msg);
	let honest = aggregate(keys(4), &masked(&sigs, &[true; 4]), &msg).unwrap();
	let ok = verify_aggregate(&msg, &honest.asig_g1, &honest.apk_g1, &honest.apk_g2);
	assert_eq!(ok, Ok(true));

	let mut sort_flag = inf_g1();
	sort_flag[0] = 0xe0;
	let mut garbage = inf_g1();
	garbage[17] = 0x5a;
	for bad in [sort_flag, garbage] {
		assert!(
			G1Affine::deserialize_compressed(&bad[..]).unwrap().is_zero(),
			"ark 0.4 alone accepts it"
		);
		assert_eq!(
			verify_aggregate(&msg, &bad, &honest.apk_g1, &honest.apk_g2),
			Err(Error::InvalidPoint { what: "asig_G1" })
		);
		assert_eq!(
			verify_aggregate(&msg, &honest.asig_g1, &bad, &honest.apk_g2),
			Err(Error::InvalidPoint { what: "apk_G1" })
		);
		let paired = pairs()[0].public();
		assert_eq!(
			Key::from_paired(&paired_with(paired.as_ref(), Some(bad), None)).unwrap_err(),
			Error::InvalidPoint { what: "pk_G1" }
		);
		assert_eq!(
			aggregate(keys(1), &[Some(with_sig_point(&sigs[0], bad))], &msg),
			Err(Error::InvalidPoint { what: "signature" })
		);
	}
	let mut garbage_g2 = inf_g2();
	garbage_g2[95] = 1;
	assert!(G2Affine::deserialize_compressed(&garbage_g2[..]).unwrap().is_zero());
	assert_eq!(
		verify_aggregate(&msg, &honest.asig_g1, &honest.apk_g1, &garbage_g2),
		Err(Error::InvalidPoint { what: "apk_G2" })
	);
}

// ---- known answer

#[test]
fn known_answer_alice_signature() {
	let msg = commitment(1234, 56, 0xab);
	assert_eq!(msg.len(), 48, "a SCALE commitment with one MMR root is 48 bytes");

	let paired = ecdsa_bls381::Pair::from_string("//Alice", None).unwrap();
	let sig = sign(&paired, &msg);

	// σ = sk·H(m) is deterministic: the paired signature's BLS half equals the plain BLS
	// signature over the raw message (not its keccak hash).
	let bls = bls381::Pair::from_string("//Alice", None).unwrap();
	let plain = bls.sign(&msg);
	let plain: &[u8] = plain.as_ref();
	assert_eq!(sig_point(&sig)[..], plain[..G1_LEN]);

	// e(σ, g2) == e(H(m), pk_G2), in arkworks 0.6.
	use ark_ec::{AffineRepr as _, pairing::Pairing as _};
	let key = Key::from_paired(paired.public().as_ref()).unwrap();
	assert_eq!(
		ark_bls12_381::Bls12_381::pairing(
			g1_06(&sig_point(&sig)),
			ark_bls12_381::G2Affine::generator()
		),
		ark_bls12_381::Bls12_381::pairing(g1_06(&hash_to_g1(&msg)), g2_06(&key.pk_g2()))
	);
	assert!(aggregate(std::slice::from_ref(&key), &[Some(sig)], &msg).is_ok());
	// The same signature does not verify for the keccak hash of the message.
	let keccak = <KeccakHasher as sp_core::Hasher>::hash(&msg).0;
	assert_eq!(aggregate(&[key], &[Some(sig)], &keccak), Err(Error::AggregateCheck));
}

// ---- aggregation

#[test]
fn threshold_rule() {
	for (n, t) in [(1, 1), (2, 2), (3, 3), (4, 3), (5, 4), (6, 5), (7, 5), (33, 23), (100, 67)] {
		assert_eq!(threshold(n), t, "n = {n}");
		assert_eq!(threshold(n), 2 * n / 3 + 1, "n = {n}");
	}
	assert_eq!(threshold(0), 0);
}

#[test]
fn aggregation() {
	let mut rng = ChaCha20Rng::seed_from_u64(42);
	for n in SIZES {
		let keys = keys(n);
		let msg = commitment(1000 + n as u32, n as u64, n as u8);
		let sigs = sign_all(&pairs()[..n], &msg);
		let t = threshold(n);

		// A random subset at or above the threshold.
		let k = rng.gen_range(t..=n);
		let mask = subset(&mut rng, n, k);
		let got = aggregate(keys, &masked(&sigs, &mask), &msg).unwrap();
		assert_eq!(got.bitmask, mask, "n = {n}");
		check_aggregate_06(keys, &sigs, &mask, &msg, &got);
		assert_eq!(verify_aggregate(&msg, &got.asig_g1, &got.apk_g1, &got.apk_g2), Ok(true));

		// Exactly at the threshold passes; one below fails.
		let mask = subset(&mut rng, n, t);
		let at = aggregate(keys, &masked(&sigs, &mask), &msg).unwrap();
		assert_eq!(at.bitmask, mask);
		let mut below = mask.clone();
		let first = below.iter().position(|b| *b).unwrap();
		below[first] = false;
		assert_eq!(
			aggregate(keys, &masked(&sigs, &below), &msg),
			Err(Error::BelowThreshold { signed: t - 1, n })
		);

		// apk_G2 + g2, or another message, fails the pairing check.
		let tampered = g2_06_bytes(
			g2_06(&at.apk_g2) + <ark_bls12_381::G2Affine as ark_ec::AffineRepr>::generator(),
		);
		assert_eq!(verify_aggregate(&msg, &at.asig_g1, &at.apk_g1, &tampered), Ok(false));
		let other = commitment(1001 + n as u32, n as u64, n as u8);
		assert_eq!(verify_aggregate(&other, &at.asig_g1, &at.apk_g1, &at.apk_g2), Ok(false));

		// Signatures over another message.
		let wrong = sign_all(&pairs()[..n], &other);
		assert_eq!(
			aggregate(keys, &masked(&wrong, &vec![true; n]), &msg),
			Err(Error::AggregateCheck)
		);
	}
}

/// Any single bad σ (a valid point, but not this signer's signature) rejects the whole
/// commitment: there is no per-signature check to drop it.
#[test]
fn one_bad_signature_fails_the_aggregate() {
	let n = 5;
	let msg = commitment(2000, 1, 0x11);
	let mut sigs = sign_all(&pairs()[..n], &msg);
	let donor = sign_all(&pairs()[..1], &commitment(1, 1, 1))[0];
	sigs[2] = with_sig_point(&sigs[2], sig_point(&donor));
	assert_eq!(aggregate(keys(n), &masked(&sigs, &[true; 5]), &msg), Err(Error::AggregateCheck));
	// Without that signer the rest still verifies.
	let got = aggregate(keys(n), &masked(&sigs, &[true, true, false, true, true]), &msg).unwrap();
	assert_eq!(got.bitmask, vec![true, true, false, true, true]);
}

/// Below the threshold nothing is parsed or summed: a garbage σ still gives `BelowThreshold`.
#[test]
fn below_threshold_returns_before_parsing() {
	let msg = commitment(12, 1, 1);
	let sigs = sign_all(&pairs()[..4], &msg);
	let garbage = with_sig_point(&sigs[0], off_curve_g1());
	let input = [Some(garbage), Some(sigs[1]), None, None];
	assert_eq!(aggregate(keys(4), &input, &msg), Err(Error::BelowThreshold { signed: 2, n: 4 }));
	// At the threshold the same garbage σ is parsed and rejected.
	let input = [Some(garbage), Some(sigs[1]), Some(sigs[2]), None];
	assert_eq!(aggregate(keys(4), &input, &msg), Err(Error::InvalidPoint { what: "signature" }));
}

#[test]
fn missing_signatures_are_zero_bits() {
	let msg = commitment(7, 7, 7);
	let sigs = sign_all(&pairs()[..4], &msg);
	let input = vec![Some(sigs[0]), None, Some(sigs[2]), Some(sigs[3])];
	assert_eq!(aggregate(keys(4), &input, &msg).unwrap().bitmask, vec![true, false, true, true]);
}

#[test]
fn order_is_kept() {
	// Reversed keys with signatures reversed alongside give the reversed bitmask: nothing sorts.
	let msg = commitment(8, 8, 8);
	let sigs = sign_all(&pairs()[..4], &msg);
	let keys: Vec<Key> = keys(4).iter().rev().cloned().collect();
	let input = [None, Some(sigs[2]), Some(sigs[1]), Some(sigs[0])];
	assert_eq!(aggregate(&keys, &input, &msg).unwrap().bitmask, vec![false, true, true, true]);
	// The aggregate is a sum, so permuting signatures among the same signers goes unnoticed; what
	// matters is that the bitmask selects exactly the keys that signed. Here slot 1 (key 2)
	// carries validator 3's signature, so the selected keys {2, 1, 0} are not the signers
	// {3, 1, 0}, and the check fails.
	let wrong_signers = [None, Some(sigs[3]), Some(sigs[1]), Some(sigs[0])];
	assert_eq!(aggregate(&keys, &wrong_signers, &msg), Err(Error::AggregateCheck));
}

#[test]
fn input_errors() {
	let msg = commitment(1, 1, 1);
	assert_eq!(aggregate(&[], &[], &msg), Err(Error::EmptyKeyset));
	assert_eq!(
		aggregate(keys(2), &[None], &msg),
		Err(Error::LengthMismatch { keys: 2, signatures: 1 })
	);
}

/// pk_G1 and pk_G2 from different secrets are not caught per key, but fail the aggregate check
/// as soon as the key signs.
#[test]
fn mismatched_double_key_fails_the_aggregate() {
	let paired = pairs()[0].public();
	let foreign_g2 = keys(2)[1].pk_g2();
	let forged = Key::from_paired(&paired_with(paired.as_ref(), None, Some(foreign_g2))).unwrap();
	let msg = commitment(9, 3, 4);
	let sig = sign_all(&pairs()[..1], &msg)[0];
	assert_eq!(aggregate(&[forged], &[Some(sig)], &msg), Err(Error::AggregateCheck));
}

#[test]
fn verify_aggregate_rejects_an_identity_apk() {
	let msg = commitment(4, 4, 4);
	let sigs = sign_all(&pairs()[..2], &msg);
	let a = aggregate(keys(2), &masked(&sigs, &[true, true]), &msg).unwrap();
	assert_eq!(
		verify_aggregate(&msg, &a.asig_g1, &a.apk_g1, &inf_g2()),
		Err(Error::Identity { what: "apk_G2" })
	);
	assert_eq!(
		verify_aggregate(&msg, &a.asig_g1, &inf_g1(), &a.apk_g2),
		Err(Error::Identity { what: "apk_G1" })
	);
	assert_eq!(
		verify_aggregate(&msg, &inf_g1(), &inf_g1(), &inf_g2()),
		Err(Error::Identity { what: "apk_G1" })
	);
}

/// Keys sk and −sk are each well formed, but sum to the identity; with σ = 0 the pairing equation
/// would then hold for any message. `aggregate` must refuse it.
#[test]
fn identity_aggregate_is_rejected() {
	use w3f_bls::{DoublePublicKeyScheme, SecretKeyVT, SerializableToBytes};
	let msg = commitment(6, 6, 6);
	let sk = Fr::rand(&mut ChaCha20Rng::seed_from_u64(9));
	let mut keys = Vec::new();
	let mut sigs = Vec::new();
	for scalar in [sk, -sk] {
		let mut secret = SecretKeyVT::<TinyBLS381>(scalar);
		let double = DoublePublicKeyScheme::into_double_public_key(&secret).to_bytes();
		keys.push(Key::from_paired(&[&[0u8; 33][..], &double].concat()).unwrap());
		let sig = DoublePublicKeyScheme::sign(&mut secret, &Message::new(b"", &msg)).to_bytes();
		sigs.push(Some::<[u8; PAIRED_SIG_LEN]>(
			[&[0u8; 65][..], &sig].concat().try_into().unwrap(),
		));
	}
	assert_eq!(aggregate(&keys, &sigs, &msg), Err(Error::Identity { what: "apk_G1" }));
}

// ---- module boundary

/// Only `src/bls.rs`, the files under `src/bls/` and the fixture generators `examples/fixtures.rs` and
/// `examples/fixtures_apk.rs` may use w3f-bls or the arkworks 0.4 crates.
#[test]
fn arkworks_04_stays_in_bls() {
	use std::path::{Path, PathBuf};
	const BLS_ONLY: [&str; 5] =
		["w3f_bls", "ark_bls12_381_04", "ark_ec_04", "ark_ff_04", "ark_serialize_04"];
	fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
		for entry in std::fs::read_dir(dir).expect("read dir") {
			let path = entry.expect("entry").path();
			if path.is_dir() {
				rust_files(&path, out);
			} else if path.extension().is_some_and(|e| e == "rs") {
				out.push(path);
			}
		}
	}
	let root = Path::new(env!("CARGO_MANIFEST_DIR"));
	let src = root.join("src");
	let fixtures = [root.join("examples/fixtures.rs"), root.join("examples/fixtures_apk.rs")];
	let mut files = Vec::new();
	for dir in ["src", "examples", "tests"] {
		if root.join(dir).is_dir() {
			rust_files(&root.join(dir), &mut files);
		}
	}
	assert!(files.len() >= 4, "found no sources");
	for file in &files {
		let in_bls = file == &src.join("bls.rs") || file.starts_with(src.join("bls"));
		if in_bls || fixtures.contains(file) {
			continue;
		}
		let text = std::fs::read_to_string(file).expect("read");
		for name in BLS_ONLY {
			assert!(
				!text.contains(name),
				"{} uses `{name}`; only `bls` and the fixture generators may",
				file.display()
			);
		}
	}
}

/// The captured t vector (`fixtures/aggregate-t-vector.json`): justification 0 of the fixture
/// aggregates to its points and `H(m)` matches; `t` is recomputed independently of w3f-bls
/// (arkworks 0.4 `DefaultFieldHasher<Sha256>`, empty DST), and the pairing equation, also computed
/// with arkworks directly, holds with that `t`.
#[test]
fn t_vector() {
	use ark_bls12_381_04::{Bls12_381, G1Projective, G2Projective};
	use ark_ec_04::pairing::Pairing;
	use ark_ff_04::field_hashers::{DefaultFieldHasher, HashToField};

	let read = |name: &str| -> serde_json::Value {
		let path = format!("{}/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
		serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
	};
	let unhex =
		|v: &serde_json::Value| hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap();
	let v = read("aggregate-t-vector.json");
	let j = &read("beefy-justifications.json")["justifications"][0];
	assert_eq!(v["block"], j["block"]);

	// The vector's points are what `aggregate` makes of justification 0.
	let d = crate::node::decode_justification(&unhex(&j["justification"])).unwrap();
	let keys: Vec<Key> = j["validator_set"]["validators"]
		.as_array()
		.unwrap()
		.iter()
		.map(|k| Key::from_paired(&unhex(k)).unwrap())
		.collect();
	let a = aggregate(&keys, &d.signatures, &d.signed_commitment).unwrap();
	let message = unhex(&v["encoded_commitment"]);
	assert_eq!(d.signed_commitment.as_slice(), message.as_slice());
	let bitmask: Vec<bool> =
		v["bitmask"].as_array().unwrap().iter().map(|b| b.as_bool().unwrap()).collect();
	assert_eq!(a.bitmask, bitmask);
	assert_eq!(a.asig_g1.to_vec(), unhex(&v["asig_g1"]));
	assert_eq!(a.apk_g1.to_vec(), unhex(&v["apk_g1"]));
	assert_eq!(a.apk_g2.to_vec(), unhex(&v["apk_g2"]));

	// H(m), the hash input and t.
	let h = hash_to_g1(&message);
	assert_eq!(h.to_vec(), unhex(&v["h"]));
	let input = [&h[..], &a.apk_g2, &a.apk_g1, &a.asig_g1].concat();
	assert_eq!(input, unhex(&v["hash_input"]));
	let t: Fr =
		<DefaultFieldHasher<Sha256> as HashToField<Fr>>::new(&[]).hash_to_field(&input, 1)[0];
	let mut t_le = Vec::new();
	t.serialize_compressed(&mut t_le).unwrap();
	assert_eq!(t_le, unhex(&v["t_le"]));
	assert_eq!(t_le.iter().rev().copied().collect::<Vec<_>>(), unhex(&v["t_be"]));
	assert_eq!(t.to_string(), v["t_decimal"].as_str().unwrap());

	// e(asig + t·apk_G1, g2) == e(H(m) + t·g1, apk_G2), and w3f-bls agrees.
	let g1 = |b: &[u8]| G1Affine::deserialize_compressed(b).unwrap();
	let g2 = |b: &[u8]| G2Affine::deserialize_compressed(b).unwrap();
	let lhs_g1: G1Projective = g1(&a.asig_g1) + g1(&a.apk_g1) * t;
	let rhs_g1: G1Projective = g1(&h) + G1Affine::generator() * t;
	assert_eq!(
		Bls12_381::pairing(lhs_g1, G2Affine::generator()),
		Bls12_381::pairing(rhs_g1, G2Projective::from(g2(&a.apk_g2)))
	);
	assert_eq!(verify_aggregate(&message, &a.asig_g1, &a.apk_g1, &a.apk_g2), Ok(true));
}
