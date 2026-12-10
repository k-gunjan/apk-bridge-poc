// SPDX-License-Identifier: Apache-2.0

//! APK proofs over apk-proofs' `Apk381` (BLS12-381 keys, proofs over BW6-767, basic scheme).
//!
//! Inputs and outputs are bytes: keys and the apk as compressed BLS12-381 G1 points, and the
//! verifier key, keyset commitment, public input and proof as arkworks 0.6 compressed encodings.
//! Decoding validates every point and accepts only the canonical encoding.
//!
//! # INSECURE parameters
//!
//! [`Setup`] uses apk-proofs' `InsecureSetup`: the KZG trapdoor comes from a seeded RNG, so
//! **anyone who knows the seed can forge a proof** for any apk and bitmask. Proof of concept only.
//!
//! The setup is made once for a maximum keyset size ([`Setup::new`]), saved to a file
//! ([`Setup::save`], format in [`bw6_767::setup`]) and loaded from it at start ([`Setup::load`]).
//! A validator set larger than that is an error ([`Error::KeysetTooLarge`]): operation stops until
//! a larger setup is configured; the setup is never regenerated on the fly.
//!
//! For one seed the verifier key does not depend on that size: `InsecureSetup::params` draws
//! `(τ, g1, g2)` before any size-dependent work and computes the powers as a prefix. So setup
//! files of different sizes made from one seed share [`Setup::verifier_key`], and a light client
//! holding that key verifies proofs made under any of them.

use apk_proofs::{
	AccountablePublicInputOf, Apk381, ApkConfig, ApkError, Bitmask, Bls12_381Config,
	KeysetCommitmentOf, KeysetOf, PcsParamsOf, SimpleProofOf, VerifierOf,
};
use ark_bls12_381::G1Affine;
use ark_ec::AffineRepr;
use ark_serialize::{
	CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Validate,
};

use std::path::{Path, PathBuf};
use w3f_pcs::pcs::PcsParams;

use crate::{G1_LEN, VK_LEN};
use bw6_767::{encoding::EncodingError, setup::VerifierKeyBe};
pub mod bls_381;
pub mod bw6_767;

/// Errors of this module. Bad bytes and wrong sizes end up here, never in a panic.
#[derive(Debug, thiserror::Error)]
pub enum Error {
	/// Bytes that do not decode (length, curve or subgroup).
	#[error("cannot decode {what}: {source}")]
	Decode { what: &'static str, source: SerializationError },
	/// A value decoded but bytes were left over.
	#[error("{what}: {extra} trailing byte(s)")]
	TrailingBytes { what: &'static str, extra: usize },
	/// A value decoded but is not in its canonical encoding.
	#[error("{what}: non-canonical encoding")]
	NonCanonical { what: &'static str },
	/// Serializing failed (cannot happen for in-memory buffers; reported, not unwrapped).
	#[error("cannot encode {what}: {source}")]
	Encode { what: &'static str, source: SerializationError },
	/// Parameter generation failed.
	#[error("setup failed: {0}")]
	Setup(String),
	/// Reading or writing the setup file failed.
	#[error("{}: {source}", path.display())]
	Io { path: PathBuf, source: std::io::Error },
	/// The setup file is not JSON of the expected shape.
	#[error("setup file: {0}")]
	Json(#[from] serde_json::Error),
	/// The setup file parsed but is not a usable setup.
	#[error("setup file {}: {reason}", path.display())]
	SetupFile { path: PathBuf, reason: String },
	/// A point in the setup file is not a valid power.
	#[error("setup file: {what}[{index}]: {source}")]
	SetupPoint { what: &'static str, index: usize, source: EncodingError },
	/// The setup's powers are not powers of one τ.
	#[error("setup powers are not consistent powers of one τ")]
	InconsistentPowers,
	/// A keyset, or a setup, for zero keys.
	#[error("empty keyset")]
	EmptyKeyset,
	/// More keys than the setup can prove for. Operation must stop: it needs a larger setup.
	#[error("keyset of {n} keys exceeds the setup's maximum of {max}; a larger setup is needed")]
	KeysetTooLarge { n: usize, max: usize },
	/// A key is the point at infinity.
	#[error("pk_G1 of validator {index} is the point at infinity")]
	IdentityKey { index: usize },
	/// A keyset commitment whose sizes no `commit_keyset` call produces.
	#[error("keyset commitment sizes: keyset_size {keyset_size}, domain_size {domain_size}")]
	InvalidKeysetCommitment { keyset_size: u64, domain_size: u64 },
	/// The bitmask does not have one bit per validator.
	#[error("bitmask of {bitmask} bits for a keyset of {n}")]
	BitmaskLength { bitmask: usize, n: usize },
	/// The apk aggregated from the signers' keys is not the apk the proof is for. The two are
	/// computed independently, so this is a bug (wrong key half, wrong order), not a bad input.
	#[error("apk_G1 from the signatures does not match the apk the proof is for")]
	ApkMismatch,
	/// A proof just produced does not verify (debug builds only).
	#[error("freshly produced proof fails verification")]
	LocalVerifyFailed,
	/// apk-proofs rejected the keyset, bitmask, commitment or public input.
	#[error("apk-proofs: {0}")]
	Apk(#[from] ApkError),
}

/// The default seed of `generate-setup`. Public on purpose: the setup is insecure anyway.
pub const DEFAULT_SEED: u64 = 0x00a9_cb12;

/// **INSECURE** KZG parameters, made once from a seed for a maximum keyset size (or loaded from a
/// file), with what is derived from them.
pub struct Setup {
	params: PcsParamsOf<Bls12_381Config>,
	/// The largest keyset `params` can prove for (at least the size asked for, see
	/// [`supported_keyset_size`]).
	max_keyset_size: usize,
	/// `params.raw_vk()` = `(g1, g2, τ·g2)` on BW6-767, compressed.
	verifier_key: Vec<u8>,
}

impl Setup {
	/// Generates the parameters for keysets of up to `max_keyset_size` keys from a ChaCha20 RNG
	/// seeded with `seed`.
	///
	/// Deterministic for a given build. `InsecureSetup` reseeds a `rand` `StdRng`, whose output may
	/// change between `rand` releases, so only builds from the same lockfile make the same setup
	/// from one seed. A test pins the verifier key for [`DEFAULT_SEED`].
	pub fn new(seed: u64, max_keyset_size: usize) -> Result<Self, Error> {
		if max_keyset_size == 0 {
			return Err(Error::EmptyKeyset);
		}
		Self::from_params(bw6_767::setup::generate_insecure_setup(seed, max_keyset_size)?)
	}

	/// Derives everything else from the powers.
	fn from_params(params: PcsParamsOf<Bls12_381Config>) -> Result<Self, Error> {
		let max_keyset_size = supported_keyset_size(&params);
		if max_keyset_size == 0 {
			return Err(Error::Setup("too few powers for a keyset of one key".into()));
		}
		let verifier_key = encode(&params.raw_vk(), "verifier key")?;
		Ok(Self { params, max_keyset_size, verifier_key })
	}

	/// The largest keyset this setup can prove for. BW6-767 domains are sparse, so this is usually
	/// more than the size asked for: 128 → 140.
	#[inline]
	pub fn max_keyset_size(&self) -> usize {
		self.max_keyset_size
	}

	/// Saves the setup to `path`, replacing the file if it exists; [`Setup::load`] reads it back.
	pub fn save(&self, path: &Path) -> Result<(), Error> {
		bw6_767::setup::save(path, &self.params, self.max_keyset_size)
	}

	/// Loads a setup saved by [`Setup::save`], checking every point and that the powers are
	/// powers of one τ ([`bw6_767::setup::load`]).
	///
	/// The file's `max_keyset_size` and `verifier_key` are recomputed from the powers, not
	/// trusted. If either differs from the file, it logs a warning and uses the recomputed value.
	pub fn load(path: &Path) -> Result<Self, Error> {
		let (params, claims) = bw6_767::setup::load(path)?;
		let setup = Self::from_params(params)?;
		if claims.max_keyset_size != setup.max_keyset_size {
			tracing::warn!(
				file = %path.display(),
				in_file = claims.max_keyset_size,
				recomputed = setup.max_keyset_size,
				"setup file: max_keyset_size does not match the powers; using the recomputed value"
			);
		}
		let derived = VerifierKeyBe::of(&setup.params);
		for (name, in_file, recomputed) in [
			("g1", claims.verifier_key.g1, derived.g1),
			("g2", claims.verifier_key.g2, derived.g2),
			("tau_g2", claims.verifier_key.tau_g2, derived.tau_g2),
		] {
			if in_file != recomputed {
				tracing::warn!(
					file = %path.display(),
					in_file = ?in_file,
					recomputed = ?recomputed,
					"setup file: verifier_key.{name} does not match the powers; using the recomputed value"
				);
			}
		}
		Ok(setup)
	}

	/// The verifier key `(g1, g2, τ·g2)` on BW6-767, compressed: all a verifier needs.
	#[inline]
	pub fn verifier_key(&self) -> &[u8] {
		&self.verifier_key
	}

	/// The verifier key `g1 ‖ g2 ‖ τ·g2` on BW6-767, each point uncompressed big-endian `x ‖ y`
	/// (576 B).
	pub fn verifier_key_uncompressed_be(&self) -> [u8; VK_LEN] {
		VerifierKeyBe::of(&self.params).to_bytes()
	}
}

/// The largest keyset `params` can prove for, computed once per [`Setup`].
///
/// The prover commits to a quotient of degree `3d − 3` for a domain of size `d`, so `len` G1
/// powers allow `d ≤ ⌈len / 3⌉`; a domain of size `d` holds `d − 1` keys (the last row is the
/// accumulator's). BW6-767 domains are sparse (…, 47, 69, 141, 253, …).
fn supported_keyset_size(params: &PcsParamsOf<Bls12_381Config>) -> usize {
	let max_domain = params.powers_in_g1.len().div_ceil(3);
	let fits = |n: usize| Apk381::domain_size(n).is_ok_and(|d| d <= max_domain);
	if max_domain < 2 || !fits(1) {
		return 0;
	}
	// `domain_size` is monotone in n: binary search for the largest n that fits.
	let (mut lo, mut hi) = (1, max_domain - 1);
	while lo < hi {
		let mid = lo + (hi - lo).div_ceil(2);
		if fits(mid) { lo = mid } else { hi = mid - 1 }
	}
	lo
}

/// `blake2_256` of the concatenated compressed pk_G1 keys, in the order given. Identifies a
/// keyset; the order must be the on-chain authority order, so this never sorts.
#[inline]
pub fn keyset_hash(pk_g1s: &[[u8; G1_LEN]]) -> [u8; 32] {
	<sp_core::Blake2Hasher as sp_core::Hasher>::hash(&pk_g1s.concat()).0
}

/// One validator set, committed to: what proving needs, built once per set.
pub struct Keyset {
	/// [`keyset_hash`] of the keys.
	pub hash: [u8; 32],
	keyset: KeysetOf<Bls12_381Config>,
	commitment: KeysetCommitmentOf<Bls12_381Config>,
	commitment_bytes: Vec<u8>,
}

impl Keyset {
	/// Decodes the pk_G1 keys (canonical, on the curve, in the subgroup, not the identity), in
	/// on-chain order, and commits to them with `Apk381::commit_keyset`.
	///
	/// Fails if there are no keys, or more than `setup` can prove for ([`Error::KeysetTooLarge`],
	/// which needs a larger setup). The size check is explicit: `commit_keyset` needs fewer powers
	/// than proving does and would accept a keyset the setup cannot prove for.
	pub fn new(setup: &Setup, pk_g1s: &[[u8; G1_LEN]]) -> Result<Self, Error> {
		let n = pk_g1s.len();
		if n == 0 {
			return Err(Error::EmptyKeyset);
		}
		if n > setup.max_keyset_size {
			return Err(Error::KeysetTooLarge { n, max: setup.max_keyset_size });
		}
		let mut pks = Vec::with_capacity(n);
		for (index, pk) in pk_g1s.iter().enumerate() {
			let point: G1Affine = decode_exact(pk, "pk_G1")?;
			if point.is_zero() {
				return Err(Error::IdentityKey { index });
			}
			pks.push(point.into_group());
		}
		let (keyset, commitment) = Apk381::commit_keyset(&setup.params, pks)?;
		let commitment_bytes = encode(&commitment, "keyset commitment")?;
		Ok(Self { hash: keyset_hash(pk_g1s), keyset, commitment, commitment_bytes })
	}

	/// The number of validators, as the keyset commitment records it.
	///
	/// No panic or truncation: `commit_keyset` set it from the `usize` key count, which
	/// [`Keyset::new`] bounded by [`Setup::max_keyset_size`], so it converts back losslessly.
	#[inline]
	pub fn validator_count(&self) -> usize {
		self.commitment.keyset_size as usize
	}

	/// The keyset commitment, compressed: two BW6-767 G1 points, `domain_size`, `keyset_size`.
	/// This is what a verifier stores per validator set.
	#[inline]
	pub fn commitment(&self) -> &[u8] {
		&self.commitment_bytes
	}
}

/// An APK proof and its public input, compressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
	/// `AccountablePublicInput { apk, bitmask }`: apk_G1 (48 B), then the bitmask.
	pub public_input: Vec<u8>,
	/// `SimpleProof` of the basic scheme (773 B).
	pub proof: Vec<u8>,
}

/// Proves that `apk_g1` is the sum of the keys `bitmask` selects (bit `i` = validator `i`).
///
/// Before returning, it checks that the apk apk-proofs computed for the bitmask equals `apk_g1`
/// (which the caller summed from the signers' keys independently). In debug builds it also
/// verifies the encoded proof with [`verify`], the bytes-only path a verifier uses
/// ([`Error::LocalVerifyFailed`] if that fails).
pub fn prove(
	setup: &Setup,
	keyset: &Keyset,
	apk_g1: &[u8; G1_LEN],
	bitmask: &[bool],
) -> Result<Proof, Error> {
	let n = keyset.validator_count();
	if bitmask.len() != n {
		return Err(Error::BitmaskLength { bitmask: bitmask.len(), n });
	}
	let claimed: G1Affine = decode_exact(apk_g1, "apk_G1")?;
	let (proof, public_input) = Apk381::prove(
		&setup.params,
		keyset.keyset.clone(),
		&keyset.commitment,
		Bitmask::from_bits(bitmask),
	)?;
	if public_input.apk != claimed {
		return Err(Error::ApkMismatch);
	}
	let proved = Proof {
		public_input: encode(&public_input, "public input")?,
		proof: encode(&proof, "proof")?,
	};
	if cfg!(debug_assertions)
		&& !verify(
			&setup.verifier_key,
			&keyset.commitment_bytes,
			&proved.public_input,
			&proved.proof,
		)? {
		return Err(Error::LocalVerifyFailed);
	}
	Ok(proved)
}

/// Checks an APK proof from bytes: `Verifier<Apk381>::verify_simple` with the verifier key and
/// the stored keyset commitment.
///
/// `Ok(true)`: `apk_G1` in the public input is the sum of the keys its bitmask selects from the
/// committed keyset. `Ok(false)`: everything decodes but the proof does not verify. `Err`: some
/// bytes do not decode, or apk-proofs rejects the inputs before looking at the proof (a bitmask
/// whose length is not the keyset size). Treat anything but `Ok(true)` as a rejection.
pub fn verify(
	verifier_key: &[u8],
	keyset_commitment: &[u8],
	public_input: &[u8],
	proof: &[u8],
) -> Result<bool, Error> {
	let commitment = decode_keyset_commitment(keyset_commitment)?;
	let public_input = decode_public_input(public_input)?;
	let vk = decode_exact(verifier_key, "verifier key")?;
	let proof: SimpleProofOf<Bls12_381Config> = decode_exact(proof, "proof")?;
	let verifier =
		VerifierOf::<Bls12_381Config>::try_new(vk, commitment, Bls12_381Config::transcript())?;
	Ok(verifier.verify_simple(&public_input, &proof)?)
}

/// Checks that `bytes` are a verifier key: `(g1, g2, τ·g2)` on BW6-767, canonical, every point
/// on its curve and in its subgroup.
pub fn check_verifier_key(bytes: &[u8]) -> Result<(), Error> {
	decode_exact::<<PcsParamsOf<Bls12_381Config> as PcsParams>::RVK>(bytes, "verifier key")?;
	Ok(())
}

/// Decodes a public input into `(apk_G1, bitmask)`. Only the encoding [`prove`] produces is
/// accepted: `Bitmask` stores raw limbs and a padding size, so other byte strings decode to the
/// same bits.
pub fn public_input_parts(public_input: &[u8]) -> Result<([u8; G1_LEN], Vec<bool>), Error> {
	let pi = decode_public_input(public_input)?;
	let mut apk = [0u8; G1_LEN];
	pi.apk
		.serialize_compressed(&mut apk[..])
		.map_err(|source| Error::Encode { what: "apk_G1", source })?;
	Ok((apk, pi.bitmask.to_bits()))
}

/// The number of keys a keyset commitment commits to, after the commitment checks [`verify`] makes.
pub fn keyset_size(keyset_commitment: &[u8]) -> Result<usize, Error> {
	let commitment = decode_keyset_commitment(keyset_commitment)?;
	usize::try_from(commitment.keyset_size).map_err(|_| Error::InvalidKeysetCommitment {
		keyset_size: commitment.keyset_size,
		domain_size: commitment.domain_size,
	})
}

fn decode_public_input(bytes: &[u8]) -> Result<AccountablePublicInputOf<Bls12_381Config>, Error> {
	let pi: AccountablePublicInputOf<Bls12_381Config> = decode_exact(bytes, "public input")?;
	let canonical = AccountablePublicInputOf::<Bls12_381Config> {
		apk: pi.apk,
		bitmask: Bitmask::from_bits(&pi.bitmask.to_bits()),
	};
	if encode(&canonical, "public input")? != bytes {
		return Err(Error::NonCanonical { what: "public input" });
	}
	Ok(canonical)
}

/// Decodes a keyset commitment and checks its sizes: `keyset_size > 0` and
/// `domain_size == Apk381::domain_size(keyset_size)`, the domain `commit_keyset` uses (which is
/// always larger than the keyset).
///
/// Its sizes are not bounded here: the relayer's limit is [`Setup::max_keyset_size`], checked by
/// [`Keyset::new`], and the light client trusts whoever installs a commitment (proof of concept).
fn decode_keyset_commitment(bytes: &[u8]) -> Result<KeysetCommitmentOf<Bls12_381Config>, Error> {
	let commitment: KeysetCommitmentOf<Bls12_381Config> = decode_exact(bytes, "keyset commitment")?;
	let (keyset_size, domain_size) = (commitment.keyset_size, commitment.domain_size);
	let invalid = || Error::InvalidKeysetCommitment { keyset_size, domain_size };
	let n = usize::try_from(keyset_size).ok().filter(|n| *n > 0).ok_or_else(invalid)?;
	let expected = Apk381::domain_size(n).map_err(|_| invalid())?;
	if u64::try_from(expected).ok() != Some(domain_size) {
		return Err(invalid());
	}
	Ok(commitment)
}

#[inline]
fn encode<T: CanonicalSerialize>(value: &T, what: &'static str) -> Result<Vec<u8>, Error> {
	let mut out = Vec::with_capacity(value.compressed_size());
	value.serialize_compressed(&mut out).map_err(|source| Error::Encode { what, source })?;
	Ok(out)
}

/// Compressed decoding with full validation (on curve, in the prime-order subgroup) that accepts
/// only what [`encode`] produces: no trailing bytes, and the value must re-encode to `bytes`.
///
/// Arkworks ignores spare bits: a compressed BW6-767 point is 97 B (767 bits + 2 flags) and the
/// 6 unused bits of its top byte are dropped on read (ark-ff 0.6 `SerBuffer::to_bigint`). Without
/// the re-encoding check 64 byte strings would decode to the same point.
fn decode_exact<T: CanonicalDeserialize + CanonicalSerialize>(
	bytes: &[u8],
	what: &'static str,
) -> Result<T, Error> {
	let mut reader = bytes;
	let value = T::deserialize_with_mode(&mut reader, Compress::Yes, Validate::Yes)
		.map_err(|source| Error::Decode { what, source })?;
	if !reader.is_empty() {
		return Err(Error::TrailingBytes { what, extra: reader.len() });
	}
	if encode(&value, what)? != bytes {
		return Err(Error::NonCanonical { what });
	}
	Ok(value)
}

#[cfg(test)]
mod tests;
