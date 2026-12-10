// SPDX-License-Identifier: Apache-2.0

//! BLS12-381 points as uncompressed big-endian bytes without flags, in the layout of the EIP-2537
//! precompiles: G1 = `x ‖ y`, G2 = `x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1`, each coordinate 16 zero bytes then
//! 48 big-endian bytes. The point at infinity is all zeros.
//!
//! The input is the compressed form the node and [`crate::bls`] use (zcash encoding, 48 / 96 B).

use ark_bls12_381::{Fq, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::{CanonicalDeserialize, Compress, Validate};

use crate::{G1_LEN, G2_LEN};

/// One coordinate: 16 zero bytes ‖ 48 big-endian bytes.
pub const FP_BE_LEN: usize = 64;
/// A G1 point: `x ‖ y`.
pub const G1_BE_LEN: usize = 2 * FP_BE_LEN;
/// A G2 point: `x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1`.
pub const G2_BE_LEN: usize = 4 * FP_BE_LEN;

/// Why bytes are not a point.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EncodingError {
	/// Not a compressed point on the curve and in the prime-order subgroup.
	#[error("{0}: not a valid compressed BLS12-381 point")]
	InvalidPoint(&'static str),
}

/// A G1 point as `x ‖ y`, big-endian; all zeros is the point at infinity.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct G1PointBE(pub [u8; G1_BE_LEN]);

/// A G2 point as `x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1`, big-endian; all zeros is the point at infinity.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct G2PointBE(pub [u8; G2_BE_LEN]);

impl std::fmt::Debug for G1PointBE {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "0x{}", hex::encode(self.0))
	}
}

impl std::fmt::Debug for G2PointBE {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "0x{}", hex::encode(self.0))
	}
}

/// Decodes a compressed G1 point (on the curve, in the subgroup) and encodes it as `x ‖ y`.
pub fn g1_compressed_to_be(
	what: &'static str,
	compressed: &[u8; G1_LEN],
) -> Result<G1PointBE, EncodingError> {
	let p = G1Affine::deserialize_with_mode(&compressed[..], Compress::Yes, Validate::Yes)
		.map_err(|_| EncodingError::InvalidPoint(what))?;
	let mut out = [0u8; G1_BE_LEN];
	if let Some((x, y)) = p.xy() {
		write_fp(&mut out[..FP_BE_LEN], &x);
		write_fp(&mut out[FP_BE_LEN..], &y);
	}
	Ok(G1PointBE(out))
}

/// Decodes a compressed G2 point (on the curve, in the subgroup) and encodes it as
/// `x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1`.
pub fn g2_compressed_to_be(
	what: &'static str,
	compressed: &[u8; G2_LEN],
) -> Result<G2PointBE, EncodingError> {
	let p = G2Affine::deserialize_with_mode(&compressed[..], Compress::Yes, Validate::Yes)
		.map_err(|_| EncodingError::InvalidPoint(what))?;
	let mut out = [0u8; G2_BE_LEN];
	if let Some((x, y)) = p.xy() {
		for (i, c) in [x.c0, x.c1, y.c0, y.c1].iter().enumerate() {
			write_fp(&mut out[i * FP_BE_LEN..(i + 1) * FP_BE_LEN], c);
		}
	}
	Ok(G2PointBE(out))
}

/// Writes `x` big-endian into the low 48 bytes of a 64-byte slot; the first 16 stay zero.
fn write_fp(slot: &mut [u8], x: &Fq) {
	let be = x.into_bigint().to_bytes_be();
	slot[FP_BE_LEN - be.len()..].copy_from_slice(&be);
}
