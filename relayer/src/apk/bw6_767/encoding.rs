// SPDX-License-Identifier: Apache-2.0

//! BW6-767 points (G1 or G2) as big-endian bytes, uncompressed and without flags: `x ‖ y`, each
//! coordinate 96 bytes. The point at infinity is all zeros, which is not a valid `x ‖ y` because
//! `(0, 0)` is on neither curve.
//!
//! Arkworks' own encoding is little-endian with a flag byte (193 B uncompressed), which EVM code
//! does not read. Both G1 and G2 of BW6-767 are over the base field Fq, so one codec does both.

use ark_ec::{
	AffineRepr,
	short_weierstrass::{Affine, SWCurveConfig},
};
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalDeserialize;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

use crate::{FQ_LEN, OUTER_POINT_LEN as POINT_LEN};

/// Why bytes are not a point.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EncodingError {
	/// A coordinate is not below the field modulus (every value has exactly one encoding).
	#[error("{0} coordinate is not below the field modulus")]
	NonCanonical(&'static str),
	#[error("not on the curve")]
	NotOnCurve,
	#[error("not in the prime-order subgroup")]
	NotInSubgroup,
	/// The point at infinity where a real point is needed. [`ark_point_from_point_be`] itself
	/// accepts it.
	#[error("the point at infinity")]
	Identity,
}

/// A point as `x ‖ y`, big-endian; all zeros is the point at infinity. In JSON: `"0x"` and 384
/// hex digits.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct PointBE(pub [u8; POINT_LEN]);

impl std::fmt::Debug for PointBE {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "0x{}", hex::encode(self.0))
	}
}

impl Serialize for PointBE {
	fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		serializer.serialize_str(&format!("0x{}", hex::encode(self.0)))
	}
}

impl<'de> Deserialize<'de> for PointBE {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: Deserializer<'de>,
	{
		let text = String::deserialize(deserializer)?;
		let digits =
			text.strip_prefix("0x").ok_or_else(|| D::Error::custom("point: missing 0x"))?;
		let mut out = [0u8; POINT_LEN];
		hex::decode_to_slice(digits, &mut out).map_err(|e| {
			D::Error::custom(format!("Point: {e} (want {} hex digits)", 2 * POINT_LEN))
		})?;
		Ok(Self(out))
	}
}

/// Encodes a point as `x ‖ y`, big-endian; the point at infinity becomes all zeros.
pub fn ark_point_to_point_be<P>(p: &Affine<P>) -> PointBE
where
	P: SWCurveConfig,
	P::BaseField: PrimeField,
{
	let mut bytes = [0u8; POINT_LEN];
	// The point at infinity is all zeros.
	let Some((x, y)) = p.xy() else {
		return PointBE(bytes);
	};
	let x_bytes = x.into_bigint().to_bytes_be();
	let y_bytes = y.into_bigint().to_bytes_be();
	bytes[..FQ_LEN].copy_from_slice(&x_bytes);
	bytes[FQ_LEN..POINT_LEN].copy_from_slice(&y_bytes);
	PointBE(bytes)
}

/// Decodes `x ‖ y`: each coordinate below the field modulus, the point on the curve and in the
/// prime-order subgroup. All zeros decodes to the point at infinity; callers that must not accept
/// it check for it.
pub fn ark_point_from_point_be<P>(point_be: &PointBE) -> Result<Affine<P>, EncodingError>
where
	P: SWCurveConfig,
	P::BaseField: PrimeField,
{
	if point_be.0 == [0u8; POINT_LEN] {
		return Ok(Affine::identity());
	}
	// BE to LE for arkworks; it rejects values >= p, so each point has one encoding.
	let coordinate = |be: &[u8], name: &'static str| {
		let mut le = [0u8; FQ_LEN];
		le.copy_from_slice(be);
		le.reverse();
		P::BaseField::deserialize_uncompressed(&le[..])
			.map_err(|_| EncodingError::NonCanonical(name))
	};
	let x = coordinate(&point_be.0[..FQ_LEN], "x")?;
	let y = coordinate(&point_be.0[FQ_LEN..POINT_LEN], "y")?;
	// Not `Affine::new`: it panics on a bad point.
	let point = Affine::<P>::new_unchecked(x, y);
	if !point.is_on_curve() {
		return Err(EncodingError::NotOnCurve);
	}
	if !point.is_in_correct_subgroup_assuming_on_curve() {
		return Err(EncodingError::NotInSubgroup);
	}
	Ok(point)
}
