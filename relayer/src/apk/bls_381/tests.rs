// SPDX-License-Identifier: Apache-2.0

use super::encoding::{EncodingError, g1_compressed_to_be, g2_compressed_to_be};
use crate::{G1_LEN, G2_LEN};

fn json(path: &str) -> serde_json::Value {
	let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
	serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn bytes<const N: usize>(v: &serde_json::Value) -> [u8; N] {
	hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap()
}

/// The real BEEFY points, compressed as the node sends them, encode to the bytes the contract's
/// tests use.
#[test]
fn beefy_points_encode_as_the_contract_fixtures() {
	let compressed = json("fixtures/aggregate-t-vector.json");
	let expected = json("../contracts/test/fixtures/bls.json");
	let expected = &expected["beefy_aggregate"];
	for key in ["asig_g1", "apk_g1"] {
		let p = g1_compressed_to_be(key, &bytes::<G1_LEN>(&compressed[key])).unwrap();
		assert_eq!(p.0, bytes::<128>(&expected[key]), "{key}");
	}
	let p = g2_compressed_to_be("apk_g2", &bytes::<G2_LEN>(&compressed["apk_g2"])).unwrap();
	assert_eq!(p.0, bytes::<256>(&expected["apk_g2"]));
}

#[test]
fn identity_is_all_zeros() {
	let mut g1 = [0u8; G1_LEN];
	g1[0] = 0xc0;
	assert_eq!(g1_compressed_to_be("p", &g1).unwrap().0, [0u8; 128]);
	let mut g2 = [0u8; G2_LEN];
	g2[0] = 0xc0;
	assert_eq!(g2_compressed_to_be("p", &g2).unwrap().0, [0u8; 256]);
}

#[test]
fn invalid_point_is_an_error() {
	assert_eq!(g1_compressed_to_be("p", &[0xff; G1_LEN]), Err(EncodingError::InvalidPoint("p")));
	assert_eq!(g2_compressed_to_be("p", &[0xff; G2_LEN]), Err(EncodingError::InvalidPoint("p")));
}
