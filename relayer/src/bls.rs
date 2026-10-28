// SPDX-License-Identifier: Apache-2.0

//! The BLS half of BEEFY's paired `ecdsa_bls381` keys and signatures: splitting, aggregation and
//! the aggregate signature check.
//!
//! The node signs with w3f-bls 0.1.9 `TinyBLS381` (through `sp_core::bls381`): signatures and
//! `H(m)` in G1, public keys in G2, and each key carries its G1 twin (`DoublePublicKey`). The APK
//! proof is over the G1 twins, so a commitment is checked with one pairing equation that ties the
//! proven apk_G1 to the signature through apk_G2 (see [`verify_aggregate`]).
//!
//! This is the only module that uses w3f-bls and arkworks 0.4. Everything it returns is compressed
//! bytes (zcash encoding, identical in arkworks 0.6).

use ark_bls12_381_04::{G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec_04::{AffineRepr, CurveGroup};
use ark_serialize_04::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use sha2::Sha256;
use w3f_bls::{
	Message, PublicKey, PublicKeyInSignatureGroup, Signature, TinyBLS381,
	single_pop_aggregator::SignatureAggregatorAssumingPoP,
};

use crate::{G1_LEN, G2_LEN};

/// Length of a paired `ecdsa_bls381` public key: ECDSA 33 ‖ pk_G1 48 ‖ pk_G2 96
/// (`sp-core/src/paired_crypto.rs:416-421`, `bls.rs:116`).
pub const PAIRED_PK_LEN: usize = 33 + G1_LEN + G2_LEN;
/// Length of a paired `ecdsa_bls381` signature: ECDSA 65 ‖ σ 48 ‖ DLEQ proof 64
/// (`paired_crypto.rs:220-224`, `bls.rs:120`).
pub const PAIRED_SIG_LEN: usize = 65 + G1_LEN + 64;

/// Where the BLS public key starts in a paired key (after the compressed secp256k1 key).
const PK_G1_AT: usize = 33;
/// Where σ starts in a paired signature (after the recoverable ECDSA signature).
const SIG_AT: usize = 65;

/// The w3f-bls message context the node signs with: `Message::new(b"", message)`
/// (`sp-core/src/bls.rs:224`).
const CONTEXT: &[u8] = b"";

/// Errors of this module. Bad bytes always end up here, never in a panic.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
	/// An input has the wrong length.
	#[error("{what}: expected {expected} bytes, got {got}")]
	Length { what: &'static str, expected: usize, got: usize },
	/// A point is not a canonical compressed encoding of a BLS12-381 point in the prime-order
	/// subgroup.
	#[error("{what}: not a valid BLS12-381 point")]
	InvalidPoint { what: &'static str },
	/// A point that must not be the identity is the identity.
	#[error("{what} is the point at infinity")]
	Identity { what: &'static str },
	/// Keys and signature slots differ in number.
	#[error("{keys} keys but {signatures} signature slots")]
	LengthMismatch { keys: usize, signatures: usize },
	/// No keys.
	#[error("empty key set")]
	EmptyKeyset,
	/// Fewer signatures than BEEFY's threshold.
	#[error("{signed} signatures, below the threshold {} of {n}", threshold(*n))]
	BelowThreshold { signed: usize, n: usize },
	/// The aggregate signature does not verify.
	#[error("aggregate signature check failed")]
	AggregateCheck,
}

/// A validator's BLS public key, validated: both halves are canonical points in the prime-order
/// subgroup, and pk_G1 is not the identity.
///
/// That pk_G1 and pk_G2 share one secret is not checked per key: providing valid keys is the
/// network's job, and the relayer relies on it. The chain checks a proof of possession binding both
/// halves whenever keys are set (`pallet_session::set_keys`, `frame/session/src/lib.rs:707`), and
/// the genesis keys of this PoC's network are derived from the node's own dev seeds with the node's
/// own key type (`network/gen-chainspec`), so both halves always share the secret.
///
/// What a key whose halves disagree would do (it can only enter through unchecked genesis keys):
/// the node would not catch it (it checks votes against pk_G1 only), and every commitment it signs
/// would fail [`aggregate`]'s pairing check, which cannot tell which signer is at fault. That
/// would stop relaying for its whole set (liveness), never let a bad aggregate through (safety).
/// It is not a concern here and is not worked around (no per-signer check and re-aggregation).
#[derive(Debug, Clone)]
pub struct Key {
	pk_g1: G1Affine,
	pk_g2: G2Affine,
	pk_g1_bytes: [u8; G1_LEN],
	pk_g2_bytes: [u8; G2_LEN],
}

impl Key {
	/// Validates the BLS part of a 177-byte paired key. The ECDSA part is ignored.
	pub fn from_paired(paired: &[u8]) -> Result<Self, Error> {
		check_len("paired public key", paired, PAIRED_PK_LEN)?;
		let pk_g1_bytes: [u8; G1_LEN] = take(paired, PK_G1_AT);
		let pk_g2_bytes: [u8; G2_LEN] = take(paired, PK_G1_AT + G1_LEN);
		let pk_g1 = parse_g1("pk_G1", &pk_g1_bytes)?;
		let pk_g2 = parse_g2("pk_G2", &pk_g2_bytes)?;
		if pk_g1.is_zero() {
			return Err(Error::Identity { what: "pk_G1" });
		}
		Ok(Self { pk_g1, pk_g2, pk_g1_bytes, pk_g2_bytes })
	}

	/// pk_G1, compressed: the element of the APK keyset.
	#[inline]
	pub fn pk_g1(&self) -> [u8; G1_LEN] {
		self.pk_g1_bytes
	}

	/// pk_G2, compressed.
	#[inline]
	pub fn pk_g2(&self) -> [u8; G2_LEN] {
		self.pk_g2_bytes
	}
}

/// The aggregate of one justification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aggregate {
	/// Bit `i` is set iff validator `i` (on-chain order) signed.
	pub bitmask: Vec<bool>,
	/// Σσ over the signers, compressed G1.
	pub asig_g1: [u8; G1_LEN],
	/// Σ pk_G1 over the signers: what the APK proof proves.
	pub apk_g1: [u8; G1_LEN],
	/// Σ pk_G2 over the signers: needed for the pairing check, not proven.
	pub apk_g2: [u8; G2_LEN],
}

/// BEEFY's signature threshold, `n - (n-1)/3` (`client/consensus/beefy/src/round.rs:141-144`),
/// which equals `⌊2n/3⌋ + 1`. 0 for `n = 0`.
#[inline]
pub fn threshold(n: usize) -> usize {
	n - n.saturating_sub(1) / 3
}

/// Aggregates one justification and checks the result.
///
/// `keys` and `signatures` are in on-chain authority order (never sorted); slot `i` is validator
/// `i`'s 177-byte paired signature, or `None` if it did not sign. `message` is the SCALE-encoded
/// `Commitment`: the BLS half signs it raw, not hashed (`paired_crypto.rs:224`).
///
/// The per-signature DLEQ proofs are not checked: the node verified every vote before putting it
/// into a justification, and any bad σ makes the aggregate check below fail, which rejects the
/// whole commitment (no signer is dropped and retried; see [`Key`]).
///
/// Errors: [`Error::EmptyKeyset`], [`Error::LengthMismatch`], [`Error::BelowThreshold`] (checked
/// before any point is parsed), [`Error::InvalidPoint`] (a σ), [`Error::Identity`] (the signers'
/// keys sum to the identity) and [`Error::AggregateCheck`].
pub fn aggregate(
	keys: &[Key],
	signatures: &[Option<[u8; PAIRED_SIG_LEN]>],
	message: &[u8],
) -> Result<Aggregate, Error> {
	if keys.len() != signatures.len() {
		return Err(Error::LengthMismatch { keys: keys.len(), signatures: signatures.len() });
	}
	let n = keys.len();
	if n == 0 {
		return Err(Error::EmptyKeyset);
	}

	// The threshold depends only on which slots hold a signature, so check it before parsing or
	// summing anything.
	let mut signed = 0;
	let bitmask: Vec<bool> = signatures
		.iter()
		.map(|sig| {
			signed += usize::from(sig.is_some());
			sig.is_some()
		})
		.collect();
	if signed < threshold(n) {
		return Err(Error::BelowThreshold { signed, n });
	}

	let mut asig = G1Projective::default();
	let mut apk_g1 = G1Projective::default();
	let mut apk_g2 = G2Projective::default();
	for (key, signature) in keys.iter().zip(signatures) {
		let Some(signature) = signature else { continue };
		asig += parse_g1("signature", &take(signature, SIG_AT))?;
		apk_g1 += key.pk_g1;
		apk_g2 += key.pk_g2;
	}

	let (asig, apk_g1, apk_g2) = (asig.into_affine(), apk_g1.into_affine(), apk_g2.into_affine());
	check_not_identity(&apk_g1, &apk_g2)?;
	if !aggregate_check(message, asig, apk_g1, apk_g2) {
		return Err(Error::AggregateCheck);
	}
	Ok(Aggregate {
		bitmask,
		asig_g1: g1_bytes(&asig),
		apk_g1: g1_bytes(&apk_g1),
		apk_g2: g2_bytes(&apk_g2),
	})
}

/// Checks an aggregate received as bytes: `e(asig + t·apk_G1, g2) == e(H(m) + t·g1, apk_G2)`.
///
/// With `asig = s·g1`, `apk_G1 = a·g1`, `apk_G2 = b·g2` and `H(m) = η·g1` this reads
/// `s − η·b = t·(b − a)`. `t` is hashed from all four points, so a prover who picks `b ≠ a`
/// passes only with negligible probability: the check forces `apk_G2` to match the proven
/// `apk_G1` and `asig` to be a signature under it. That is why apk_G2 needs no proof of its own.
///
/// `H(m)` is computed here from `message`, never taken from the sender.
///
/// `Err` if a point is not canonical and valid, or if apk_G1 or apk_G2 is the identity (with all
/// points at infinity both sides are 1, so the equation would hold trivially). `Ok(false)` if
/// the equation fails.
pub fn verify_aggregate(
	message: &[u8],
	asig_g1: &[u8; G1_LEN],
	apk_g1: &[u8; G1_LEN],
	apk_g2: &[u8; G2_LEN],
) -> Result<bool, Error> {
	let asig = parse_g1("asig_G1", asig_g1)?;
	let apk_g1 = parse_g1("apk_G1", apk_g1)?;
	let apk_g2 = parse_g2("apk_G2", apk_g2)?;
	check_not_identity(&apk_g1, &apk_g2)?;
	Ok(aggregate_check(message, asig, apk_g1, apk_g2))
}

/// TinyBLS381 `H(m)`, compressed: the WB map with `DefaultFieldHasher<Sha256, 128>` and DST `[1]`
/// (w3f-bls `engine.rs:417-427`) over `"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_" ‖ "" ‖ m`
/// (w3f-bls `lib.rs:212-236`).
pub fn hash_to_g1(message: &[u8]) -> [u8; G1_LEN] {
	let h = Message::new(CONTEXT, message).hash_to_signature_curve::<TinyBLS381>();
	g1_bytes(&h.into_affine())
}

/// The pairing equation through w3f-bls itself, so `t` is exactly w3f-bls's:
/// `DefaultFieldHasher<Sha256>` with an empty DST over `H(m) ‖ apk_G2 ‖ apk_G1 ‖ asig`, all
/// compressed (`verifiers.rs:205-275`).
fn aggregate_check(message: &[u8], asig: G1Affine, apk_g1: G1Affine, apk_g2: G2Affine) -> bool {
	let mut agg = SignatureAggregatorAssumingPoP::<TinyBLS381>::new(Message::new(CONTEXT, message));
	agg.add_signature(&Signature(asig.into_group()));
	agg.add_publickey(&PublicKey(apk_g2.into_group()));
	agg.add_auxiliary_public_key(&PublicKeyInSignatureGroup(apk_g1.into_group()));
	agg.verify_using_aggregated_auxiliary_public_keys::<Sha256>()
}

#[inline]
fn check_not_identity(apk_g1: &G1Affine, apk_g2: &G2Affine) -> Result<(), Error> {
	if apk_g1.is_zero() {
		return Err(Error::Identity { what: "apk_G1" });
	}
	if apk_g2.is_zero() {
		return Err(Error::Identity { what: "apk_G2" });
	}
	Ok(())
}

#[inline]
fn check_len(what: &'static str, bytes: &[u8], expected: usize) -> Result<(), Error> {
	if bytes.len() == expected {
		Ok(())
	} else {
		Err(Error::Length { what, expected, got: bytes.len() })
	}
}

/// Copies `bytes[from..from + N]`.
///
/// Never panics: every caller passes a slice whose length it has checked or that is a fixed
/// array, with `from + N` within it: `PK_G1_AT + 48` and `PK_G1_AT + 48 + 96` = 177 for a checked
/// paired key, `SIG_AT + 48` = 113 ≤ 177 for a paired signature.
#[inline]
fn take<const N: usize>(bytes: &[u8], from: usize) -> [u8; N] {
	let mut out = [0u8; N];
	out.copy_from_slice(&bytes[from..from + N]);
	out
}

/// Decodes a compressed G1 point with on-curve and subgroup checks, and accepts only the
/// canonical encoding (it must re-encode to the same bytes).
///
/// The canonical check matters for the identity: ark-bls12-381 0.4 returns the identity as soon
/// as the infinity flag is set, without looking at the other flag or the remaining bytes
/// (`ark-bls12-381-0.4.0/src/curves/util.rs:107-109`), so `0xe0…` or `0xc0‖garbage` would parse.
/// arkworks 0.6 accepts only `0xc0‖0…`.
fn parse_g1(what: &'static str, bytes: &[u8; G1_LEN]) -> Result<G1Affine, Error> {
	let p = G1Affine::deserialize_with_mode(&bytes[..], Compress::Yes, Validate::Yes)
		.map_err(|_| Error::InvalidPoint { what })?;
	if g1_bytes(&p) != *bytes {
		return Err(Error::InvalidPoint { what });
	}
	Ok(p)
}

/// [`parse_g1`] for G2 (same identity quirk).
fn parse_g2(what: &'static str, bytes: &[u8; G2_LEN]) -> Result<G2Affine, Error> {
	let p = G2Affine::deserialize_with_mode(&bytes[..], Compress::Yes, Validate::Yes)
		.map_err(|_| Error::InvalidPoint { what })?;
	if g2_bytes(&p) != *bytes {
		return Err(Error::InvalidPoint { what });
	}
	Ok(p)
}

/// Never panics: a compressed BLS12-381 G1 point, the identity included, is exactly
/// `G1_LEN` = 48 bytes (`ark-bls12-381-0.4.0/src/curves/g1.rs:136-142`, `serialized_size`), and
/// serializing into a slice fails only if the slice is shorter than that. A test checks both sizes.
#[inline]
fn g1_bytes(p: &G1Affine) -> [u8; G1_LEN] {
	let mut out = [0u8; G1_LEN];
	p.serialize_compressed(&mut out[..]).expect("a compressed G1 point is exactly 48 bytes");
	out
}

/// Never panics: as [`g1_bytes`], a compressed BLS12-381 G2 point is exactly `G2_LEN` = 96
/// bytes (`ark-bls12-381-0.4.0/src/curves/g2.rs:179`, `serialized_size`).
#[inline]
fn g2_bytes(p: &G2Affine) -> [u8; G2_LEN] {
	let mut out = [0u8; G2_LEN];
	p.serialize_compressed(&mut out[..]).expect("a compressed G2 point is exactly 96 bytes");
	out
}

#[cfg(test)]
mod tests;
