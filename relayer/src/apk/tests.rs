// SPDX-License-Identifier: Apache-2.0

//! Tests of [`crate::apk`], with keys from the node's own code (`sp_core::bls381`).

use std::sync::OnceLock;

use ark_bls12_381::{G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sp_core::{Hasher as _, Pair as _};

use super::*;

const SEED: u64 = 42;

/// Big enough for the largest case (n = 100); rounds up to 140.
fn setup() -> &'static Setup {
	static SETUP: OnceLock<Setup> = OnceLock::new();
	SETUP.get_or_init(|| Setup::new(SEED, 100).expect("setup"))
}

fn vk() -> Vec<u8> {
	setup().verifier_key().to_vec()
}

/// `n` pk_G1 keys from `sp_core::bls381::Pair::from_string("//<prefix><i>")`, whose public key is
/// the 144-byte double key pk_G1 ‖ pk_G2 (`sp-core/src/bls.rs`).
fn keys(prefix: &str, n: usize) -> Vec<[u8; G1_LEN]> {
	(0..n)
		.map(|i| {
			let pair = sp_core::bls381::Pair::from_string(&format!("//{prefix}{i}"), None).unwrap();
			let public = pair.public();
			let public: &[u8] = public.as_ref();
			public[..G1_LEN].try_into().unwrap()
		})
		.collect()
}

fn g1_bytes(p: G1Projective) -> [u8; G1_LEN] {
	encode(&p.into_affine(), "test").unwrap().try_into().unwrap()
}

/// apk_G1 summed in arkworks 0.6, independently of apk-proofs.
fn apk_of(pk_g1s: &[[u8; G1_LEN]], bitmask: &[bool]) -> [u8; G1_LEN] {
	g1_bytes(
		pk_g1s
			.iter()
			.zip(bitmask)
			.filter(|(_, b)| **b)
			.map(|(pk, _)| decode_exact::<G1Affine>(pk, "pk").unwrap().into_group())
			.sum(),
	)
}

/// `apk + g1`: a valid point that is not the apk.
fn shifted(apk: &[u8; G1_LEN]) -> [u8; G1_LEN] {
	g1_bytes(decode_exact::<G1Affine>(apk, "apk").unwrap() + G1Affine::generator())
}

/// The canonical public-input encoding for any bits (to build lying inputs).
fn public_input(apk: &[u8; G1_LEN], bits: &[bool]) -> Vec<u8> {
	let pi = AccountablePublicInputOf::<Bls12_381Config> {
		apk: decode_exact(apk, "apk").unwrap(),
		bitmask: Bitmask::from_bits(bits),
	};
	encode(&pi, "public input").unwrap()
}

fn random_bitmask(n: usize, rng: &mut impl Rng) -> Vec<bool> {
	let mut bits: Vec<bool> = (0..n).map(|_| rng.r#gen()).collect();
	bits[rng.gen_range(0..n)] = true;
	bits
}

fn round_trip(n: usize) {
	let mut rng = ChaCha20Rng::seed_from_u64(n as u64);
	let pks = keys("Validator", n);
	let keyset = Keyset::new(setup(), &pks).unwrap();
	assert_eq!((keyset.validator_count(), keyset.hash), (n, keyset_hash(&pks)));
	assert_eq!(keyset_size(keyset.commitment()).unwrap(), n);

	let bits = random_bitmask(n, &mut rng);
	let apk = apk_of(&pks, &bits);
	let p = prove(setup(), &keyset, &apk, &bits).unwrap();
	assert!(matches!(verify(&vk(), keyset.commitment(), &p.public_input, &p.proof), Ok(true)));
	assert_eq!(public_input_parts(&p.public_input).unwrap(), (apk, bits.clone()));
	assert_eq!(p.proof.len(), 773);

	// One bit flipped, apk unchanged.
	let mut flipped = bits.clone();
	let j = rng.gen_range(0..n);
	flipped[j] = !flipped[j];
	let r = verify(&vk(), keyset.commitment(), &public_input(&apk, &flipped), &p.proof);
	assert!(matches!(r, Ok(false)), "flipped bit {j}: {r:?}");

	// apk + g1, bitmask unchanged.
	let r = verify(&vk(), keyset.commitment(), &public_input(&shifted(&apk), &bits), &p.proof);
	assert!(matches!(r, Ok(false)), "shifted apk: {r:?}");

	// The proof against another keyset of the same size.
	let other = Keyset::new(setup(), &keys("Other", n)).unwrap();
	let r = verify(&vk(), other.commitment(), &p.public_input, &p.proof);
	assert!(matches!(r, Ok(false)), "other keyset: {r:?}");

	// One bit too many or too few: rejected before the proof is looked at.
	for len in [n + 1, n - 1].into_iter().filter(|l| *l > 0) {
		let mut b = bits.clone();
		b.resize(len, true);
		let r = verify(&vk(), keyset.commitment(), &public_input(&apk, &b), &p.proof);
		assert!(matches!(r, Err(Error::Apk(ApkError::BitmaskLengthMismatch { .. }))), "{r:?}");
	}

	// An apk that disagrees with the bitmask is an error, not a proof.
	assert!(matches!(prove(setup(), &keyset, &shifted(&apk), &bits), Err(Error::ApkMismatch)));
}

#[test]
fn round_trip_n1() {
	round_trip(1);
}

#[test]
fn round_trip_n5() {
	round_trip(5);
}

#[test]
fn round_trip_n33() {
	round_trip(33);
}

#[test]
fn round_trip_n100() {
	round_trip(100);
}

#[test]
fn keyset_hash_is_blake2_in_the_given_order() {
	let pks = keys("Validator", 5);
	assert_eq!(keyset_hash(&pks), sp_core::Blake2Hasher::hash(&pks.concat()).0);
	let mut reversed = pks.clone();
	reversed.reverse();
	assert_ne!(keyset_hash(&pks), keyset_hash(&reversed));
}

#[test]
fn keyset_rejects_bad_keys() {
	let mut pks = keys("Validator", 4);
	assert!(matches!(Keyset::new(setup(), &[]), Err(Error::EmptyKeyset)));
	// 48 bytes of garbage: a length check alone proves nothing.
	pks[2] = [0x8f; 48];
	assert!(matches!(Keyset::new(setup(), &pks), Err(Error::Decode { what: "pk_G1", .. })));
	let mut infinity = [0u8; 48];
	infinity[0] = 0xc0;
	pks[2] = infinity;
	assert!(matches!(Keyset::new(setup(), &pks), Err(Error::IdentityKey { index: 2 })));
}

#[test]
fn prove_rejects_bad_inputs() {
	let pks = keys("Validator", 5);
	let keyset = Keyset::new(setup(), &pks).unwrap();
	let bits = [true, false, true, true, false];
	let apk = apk_of(&pks, &bits);
	assert!(matches!(
		prove(setup(), &keyset, &apk, &bits[..4]),
		Err(Error::BitmaskLength { bitmask: 4, n: 5 })
	));
	assert!(matches!(prove(setup(), &keyset, &apk, &[false; 5]), Err(Error::Apk(_))));
	assert!(matches!(prove(setup(), &keyset, &[0x8f; 48], &bits), Err(Error::Decode { .. })));
	assert!(prove(setup(), &keyset, &apk, &bits).is_ok());
}

#[test]
fn verify_rejects_bad_bytes_without_panicking() {
	let pks = keys("Validator", 5);
	let keyset = Keyset::new(setup(), &pks).unwrap();
	let bits = [true, true, true, true, false];
	let p = prove(setup(), &keyset, &apk_of(&pks, &bits), &bits).unwrap();
	let (vk, comm) = (vk(), keyset.commitment().to_vec());
	let (pi, proof) = (p.public_input.clone(), p.proof.clone());
	assert!(matches!(verify(&vk, &comm, &pi, &proof), Ok(true)));

	// Truncated, extended, random and empty, in every argument.
	let mut rng = ChaCha20Rng::seed_from_u64(9);
	for i in 0..4 {
		let args = [&vk, &comm, &pi, &proof];
		let arg = args[i];
		let random: Vec<u8> = (0..arg.len()).map(|_| rng.r#gen()).collect();
		for bad in [
			arg[..arg.len() - 1].to_vec(),
			arg[..arg.len() / 2].to_vec(),
			[&arg[..], &[0u8]].concat(),
			random,
			Vec::new(),
		] {
			let mut a = [vk.clone(), comm.clone(), pi.clone(), proof.clone()];
			a[i] = bad;
			assert!(
				verify(&a[0], &a[1], &a[2], &a[3]).is_err(),
				"argument {i} accepted when malformed"
			);
		}
	}

	// A padding bit set in the bitmask limb: the same bits, not the canonical encoding.
	// Layout: apk 48 ‖ limb count u64 ‖ limbs ‖ padding size u64; bit 63 of limb 0 is padding.
	let mut padded = pi.clone();
	padded[48 + 8 + 7] |= 0x80;
	assert!(matches!(verify(&vk, &comm, &padded, &proof), Err(Error::NonCanonical { .. })));

	// Spare bits: the low 6 bits of the last byte of each 97-byte BW6-767 point.
	// vk = g1 ‖ g2 ‖ τ·g2; commitment = x ‖ y ‖ sizes; proof = 2 register commitments ‖ q_comm ‖
	// 6 field elements (48 B) ‖ 2 opening proofs.
	let spare: [(usize, &[usize]); 3] =
		[(0, &[96, 193, 290]), (1, &[96, 193]), (3, &[96, 193, 290, 675, 772])];
	for (arg, offsets) in spare {
		for &at in offsets {
			let mut a = [vk.clone(), comm.clone(), pi.clone(), proof.clone()];
			a[arg][at] ^= 0x01;
			let r = verify(&a[0], &a[1], &a[2], &a[3]);
			assert!(matches!(r, Err(Error::NonCanonical { .. })), "arg {arg} byte {at}: {r:?}");
		}
	}
	// The spare top bits of a field element (381 bits in 48 B).
	for k in 0..6 {
		let mut bad = proof.clone();
		bad[291 + 48 * k + 47] ^= 0x80;
		assert!(verify(&vk, &comm, &pi, &bad).is_err(), "field element {k}");
	}

	// The proof under another seed's verifier key.
	let other_vk = Setup::new(SEED + 1, 5).unwrap().verifier_key().to_vec();
	assert!(!matches!(verify(&other_vk, &comm, &pi, &proof), Ok(true)));
}

#[test]
fn keyset_commitment_sizes_are_checked() {
	let keyset = Keyset::new(setup(), &keys("Validator", 5)).unwrap();
	let comm = keyset.commitment();
	// The commitment ends with domain_size u64 ‖ keyset_size u64 (little endian).
	let sizes_at = comm.len() - 16;
	for (domain, size) in [(11u64, 0u64), (11, 11), (11, 12), (12, 5), (47, 5)] {
		let mut bad = comm.to_vec();
		bad[sizes_at..sizes_at + 8].copy_from_slice(&domain.to_le_bytes());
		bad[sizes_at + 8..].copy_from_slice(&size.to_le_bytes());
		assert!(
			matches!(keyset_size(&bad), Err(Error::InvalidKeysetCommitment { .. })),
			"domain {domain}, size {size}"
		);
	}
	assert_eq!(keyset_size(comm).unwrap(), 5);
}

#[test]
fn setup_is_deterministic_in_the_seed() {
	let a = Setup::new(1, 5).unwrap();
	let b = Setup::new(1, 5).unwrap();
	assert_eq!(encode(&a.params, "params").unwrap(), encode(&b.params, "params").unwrap());
	assert_eq!(a.verifier_key(), b.verifier_key());
	assert_ne!(a.verifier_key(), Setup::new(2, 5).unwrap().verifier_key());
	assert!(matches!(Setup::new(1, 0), Err(Error::EmptyKeyset)));
}

/// For one seed a larger setup extends a smaller one, so the relayer and the light client can be
/// configured with different sizes: same verifier key, same keyset commitments, and a proof made
/// under one verifies against a commitment made under the other.
#[test]
fn setups_of_any_size_agree() {
	let small = Setup::new(SEED, 5).unwrap();
	let large = setup();
	assert_eq!(
		small.params.powers_in_g1[..],
		large.params.powers_in_g1[..small.params.powers_in_g1.len()]
	);
	assert_eq!(small.params.powers_in_g2, large.params.powers_in_g2);
	assert_eq!(small.verifier_key(), large.verifier_key());

	let pks = keys("Validator", 5);
	let under_small = Keyset::new(&small, &pks).unwrap();
	let under_large = Keyset::new(large, &pks).unwrap();
	assert_eq!(under_small.commitment(), under_large.commitment());

	let bits = [true, true, false, true, true];
	let p = prove(large, &under_large, &apk_of(&pks, &bits), &bits).unwrap();
	let r = verify(small.verifier_key(), under_small.commitment(), &p.public_input, &p.proof);
	assert!(matches!(r, Ok(true)), "{r:?}");
}

/// The setup is fixed for a run: a keyset beyond its maximum is an error that stops operation,
/// and exactly at the maximum it proves.
#[test]
fn max_keyset_size_is_exact_and_enforced() {
	let small = Setup::new(5, 5).unwrap();
	// BW6-767 domains: 6 rows round up to 11, which holds 10 keys.
	assert_eq!(small.max_keyset_size(), 10);
	assert_eq!(setup().max_keyset_size(), 140, "100 rounds up to the 141-row domain");
	let pks = keys("Validator", 11);
	let keyset = Keyset::new(&small, &pks[..10]).unwrap();
	let bits = [true; 10];
	assert!(prove(&small, &keyset, &apk_of(&pks[..10], &bits), &bits).is_ok());
	assert!(matches!(Keyset::new(&small, &pks), Err(Error::KeysetTooLarge { n: 11, max: 10 })));
}

/// Known answer for the default seed: if a dependency upgrade (e.g. `rand`'s `StdRng`, used inside
/// `InsecureSetup`) changes the generated parameters, this fails instead of the relayer and the
/// light client silently disagreeing. (The verifier key does not depend on the size, so a setup for
/// one key suffices.)
#[test]
fn default_seed_known_answer() {
	let setup = Setup::new(DEFAULT_SEED, 1).unwrap();
	let vk = setup.verifier_key();
	assert_eq!(vk.len(), 291);
	assert_eq!(
		sp_core::Blake2Hasher::hash(vk).0,
		hex_literal("d1e9f1f2142cdf767904910cb35e0811f265498f65bb761e93aae538f0811372")
	);
}

fn hex_literal(s: &str) -> [u8; 32] {
	let bytes: Vec<u8> =
		(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
	bytes.try_into().unwrap()
}
