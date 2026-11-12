// SPDX-License-Identifier: Apache-2.0

// use ark_bw6_767::{G1Affine, G2Affine};
// use ark_std::{test_rng};
// use ark_ff_06::UniformRand;

use std::sync::OnceLock;

use ark_bw6_767::{Fq, G1Affine, G2Affine, g1, g2};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField, UniformRand};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::{
	encoding::{EncodingError, PointBE, ark_point_from_point_be, ark_point_to_point_be},
	setup::{self, Urs, VerifierKeyBe},
};
use crate::apk::{Error, Setup};
use crate::{FQ_LEN as FQ_BE_LEN, OUTER_POINT_LEN};

fn rng() -> ChaCha20Rng {
	ChaCha20Rng::seed_from_u64(7)
}

/// A small setup, made once: tests change copies of it.
fn urs() -> &'static Urs {
	static URS: OnceLock<Urs> = OnceLock::new();
	URS.get_or_init(|| setup::generate_insecure_setup(1, 5).unwrap())
}

fn json(urs: &Urs) -> serde_json::Value {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("setup.json");
	setup::save(&path, urs, 5).unwrap();
	serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
}

fn load_json(value: &serde_json::Value) -> Result<(Urs, setup::FileClaims), Error> {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("setup.json");
	std::fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
	setup::load(&path)
}

#[test]
fn test_g1_and_g2_serialization_roundtrip() {
	let mut rng = rng();
	for _ in 0..8 {
		// Test G1 Roundtrip
		let p = G1Affine::rand(&mut rng);
		let point_be = ark_point_to_point_be(&p);
		let g1_reconstructed = ark_point_from_point_be(&point_be);
		assert_eq!(Ok(p), g1_reconstructed);
		// Test G2 Roundtrip
		let q = G2Affine::rand(&mut rng);
		let point_be = ark_point_to_point_be(&q);
		let g2_reconstructed = ark_point_from_point_be(&point_be);
		assert_eq!(Ok(q), g2_reconstructed);
	}

	let zero = ark_point_to_point_be(&G1Affine::zero());
	assert_eq!(zero.0, [0u8; OUTER_POINT_LEN]);
	assert_eq!(ark_point_from_point_be(&zero), Ok(G1Affine::zero()))
}

/// The layout is `x ‖ y`, big-endian, with nothing else.
#[test]
fn layout_is_big_endian_x_then_y() {
	let g = G1Affine::generator();
	let be = ark_point_to_point_be(&g);
	let (x, y) = g.xy().unwrap();
	assert_eq!(be.0[..FQ_BE_LEN], x.into_bigint().to_bytes_be()[..]);
	assert_eq!(be.0[FQ_BE_LEN..], y.into_bigint().to_bytes_be()[..]);
}
#[test]
fn rejects_bad_points() {
	let g = ark_point_to_point_be(&G1Affine::generator());

	// x + p encodes the same residue as x: must be rejected, not reduced.
	let mut big = g;
	let x = Fq::from_be_bytes_mod_order(&g.0[..FQ_BE_LEN]).into_bigint();
	let mut x_plus_p = x;
	assert!(!x_plus_p.add_with_carry(&Fq::MODULUS));
	big.0[..FQ_BE_LEN].copy_from_slice(&x_plus_p.to_bytes_be());
	assert_eq!(ark_point_from_point_be::<g1::Config>(&big), Err(EncodingError::NonCanonical("x")));

	let mut off_curve = g;
	off_curve.0[OUTER_POINT_LEN - 1] ^= 1;
	assert_eq!(ark_point_from_point_be::<g1::Config>(&off_curve), Err(EncodingError::NotOnCurve));

	// A G1 point is not on the G2 curve, and the other way round.
	assert_eq!(ark_point_from_point_be::<g2::Config>(&g), Err(EncodingError::NotOnCurve));

	// A point on the curve but outside the prime-order subgroup: not a multiple of the generator.
	let mut rng = rng();
	let outside = loop {
		let x = Fq::rand(&mut rng);
		if let Some(p) = G1Affine::get_point_from_x_unchecked(x, false)
			&& !p.is_in_correct_subgroup_assuming_on_curve()
		{
			break p;
		}
	};
	assert_eq!(
		ark_point_from_point_be::<g1::Config>(&ark_point_to_point_be(&outside)),
		Err(EncodingError::NotInSubgroup)
	);
}

#[test]
fn hex_serde() {
	let g = ark_point_to_point_be(&G1Affine::generator());
	let text = serde_json::to_string(&g).unwrap();
	assert_eq!(text.len(), 2 + 2 + 2 * OUTER_POINT_LEN); // quotes, 0x, digits
	assert_eq!(serde_json::from_str::<PointBE>(&text).unwrap(), g);
	assert!(serde_json::from_str::<PointBE>(&text.replace("0x", "")).is_err());
	assert!(serde_json::from_str::<PointBE>("\"0x00\"").is_err());
}

#[test]
fn save_load_round_trip() {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("setup.json");
	let setup = Setup::new(1, 5).unwrap();
	setup.save(&path).unwrap();
	assert!(!dir.path().join("setup.json.tmp").exists());
	let loaded = Setup::load(&path).unwrap();
	assert_eq!(loaded.max_keyset_size(), setup.max_keyset_size());
	assert_eq!(loaded.verifier_key(), setup.verifier_key());
	assert_eq!(loaded.verifier_key_uncompressed_be(), setup.verifier_key_uncompressed_be());
	assert_eq!(&loaded.verifier_key_uncompressed_be()[..], &VerifierKeyBe::of(urs()).to_bytes());
}

/// Wrong informational fields only warn: the powers decide.
#[test]
fn wrong_claims_are_recomputed() {
	let mut value = json(urs());
	value["max_keyset_size"] = 999.into();
	value["verifier_key"]["g1"] = value["g1_monomial"][1].clone();
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("setup.json");
	std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
	let loaded = Setup::load(&path).unwrap();
	let fresh = Setup::new(1, 5).unwrap();
	assert_eq!(loaded.max_keyset_size(), fresh.max_keyset_size());
	assert_eq!(loaded.verifier_key(), fresh.verifier_key());
}

#[test]
fn rejects_bad_files() {
	let good = json(urs());
	assert!(load_json(&good).is_ok());

	let bad = |edit: &dyn Fn(&mut serde_json::Value)| {
		let mut value = good.clone();
		edit(&mut value);
		load_json(&value).map(|_| ()).unwrap_err()
	};
	assert!(matches!(bad(&|v| v["format"] = "x".into()), Error::SetupFile { .. }));
	assert!(matches!(bad(&|v| v["curve"] = "bn254".into()), Error::SetupFile { .. }));
	assert!(matches!(bad(&|v| v["extra"] = 1.into()), Error::Json(_)));
	assert!(matches!(
		bad(&|v| v["g2_monomial"].as_array_mut().unwrap().truncate(1)),
		Error::SetupFile { .. }
	));
	assert!(matches!(
		bad(&|v| v["g1_monomial"].as_array_mut().unwrap().truncate(1)),
		Error::SetupFile { .. }
	));
	assert!(matches!(
		bad(&|v| v["g1_monomial"][3] = serde_json::to_value(PointBE([0; OUTER_POINT_LEN])).unwrap()),
		Error::SetupPoint { what: "g1_monomial", index: 3, source: EncodingError::Identity }
	));
	assert!(matches!(
		bad(&|v| v["g2_monomial"][0] = v["g1_monomial"][0].clone()),
		Error::SetupPoint { what: "g2_monomial", index: 0, source: EncodingError::NotOnCurve }
	));
	// Every point valid, but two powers swapped.
	assert!(matches!(
		bad(&|v| v["g1_monomial"].as_array_mut().unwrap().swap(2, 3)),
		Error::InconsistentPowers
	));
	// τ in G2 not the τ in G1.
	assert!(matches!(
		bad(&|v| {
			let other = json(&setup::generate_insecure_setup(2, 5).unwrap());
			v["g2_monomial"][1] = other["g2_monomial"][1].clone();
		}),
		Error::InconsistentPowers
	));
}

#[test]
fn consistency_catches_a_scaled_power() {
	let mut urs = urs().clone();
	urs.powers_in_g1[4] = (urs.powers_in_g1[4] * ark_bw6_767::Fr::from(2u8)).into_affine();
	assert!(matches!(setup::check_consistency(&urs), Err(Error::InconsistentPowers)));
	assert!(setup::check_consistency(self::urs()).is_ok());
}
