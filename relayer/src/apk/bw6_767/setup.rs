// SPDX-License-Identifier: Apache-2.0

//! The setup file: KZG powers of τ on BW6-767 as JSON, every point a [`PointBE`] hex string.
//!
//! ```json
//! {
//!   "format": "apk381-kzg-urs/v1",
//!   "curve": "bw6-767",
//!   "max_keyset_size": 1550,
//!   "verifier_key": { "g1": "0x…", "g2": "0x…", "tau_g2": "0x…" },
//!   "g1_monomial": ["0x…", …],
//!   "g2_monomial": ["0x…", "0x…"]
//! }
//! ```
//!
//! `g1_monomial[i]` = τⁱ·g1 and `g2_monomial` = `[g2, τ·g2]`. `max_keyset_size` and
//! `verifier_key` are for readers: a verifier needs only the verifier key (the light client reads
//! only that field). [`load`] returns both as [`FileClaims`], and the caller compares them with
//! what it derives from the powers.

use apk_proofs::{Apk381, Bls12_381Config, PcsParamsOf, setup::InsecureSetup};
use ark_bw6_767::{BW6_767, Fq, Fr, G1Affine, G1Projective};
use ark_ec::{
	AffineRepr, VariableBaseMSM,
	pairing::Pairing,
	short_weierstrass::{Affine, SWCurveConfig},
};
use std::{
	fs,
	io::{BufWriter, Write},
	path::{Path, PathBuf},
};

use ark_ff::{One, UniformRand};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use w3f_pcs::pcs::{PcsParams, kzg::urs::URS};

use super::encoding::{EncodingError, PointBE, ark_point_from_point_be, ark_point_to_point_be};
use crate::{OUTER_POINT_LEN as POINT_LEN, VK_LEN, apk::Error};

/// The `format` this module writes and the only one it reads.
pub const FORMAT: &str = "apk381-kzg-urs/v1";
/// Where `generate-setup` writes the setup, and the relayer and the light client read it, by
/// default.
pub const DEFAULT_SETUP_FILE: &str = "apk381_setup.json";
/// The `curve` this module writes and the only one it reads.
pub const CURVE: &str = "bw6-767";
/// The KZG parameters: powers of τ on BW6-767.
pub type Urs = URS<BW6_767>;

// Fails to compile if apk-proofs ever changes the PCS of `Bls12_381Config`.
const _: fn(PcsParamsOf<Bls12_381Config>) -> Urs = |params| params;

/// The verifier key `(g1, g2, τ·g2)` as big-endian points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierKeyBe {
	pub g1: PointBE,
	pub g2: PointBE,
	pub tau_g2: PointBE,
}

impl VerifierKeyBe {
	/// The verifier key of `urs`.
	pub fn of(urs: &Urs) -> Self {
		let vk = urs.raw_vk();
		Self {
			g1: ark_point_to_point_be(&vk.g1),
			g2: ark_point_to_point_be(&vk.g2),
			tau_g2: ark_point_to_point_be(&vk.tau_in_g2),
		}
	}

	/// `g1 ‖ g2 ‖ τ·g2`.
	pub fn to_bytes(&self) -> [u8; VK_LEN] {
		let mut out = [0u8; VK_LEN];
		let (chunks, _) = out.as_chunks_mut::<POINT_LEN>();
		for (chunk, point) in chunks.iter_mut().zip([self.g1, self.g2, self.tau_g2]) {
			*chunk = point.0;
		}
		out
	}
}

/// What a file says about itself besides the powers. Not trusted: the caller compares it with
/// what it derives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileClaims {
	pub max_keyset_size: usize,
	pub verifier_key: VerifierKeyBe,
}

/// The file, as written and read.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupFile {
	format: String,
	curve: String,
	max_keyset_size: usize,
	verifier_key: VerifierKeyBe,
	g1_monomial: Vec<PointBE>,
	g2_monomial: Vec<PointBE>,
}

/// **INSECURE** powers of τ for keysets of up to `max_keyset_size` keys: τ comes from a ChaCha20
/// RNG seeded with `seed`, so anyone who knows the seed can forge proofs.
pub fn generate_insecure_setup(seed: u64, max_keyset_size: usize) -> Result<Urs, Error> {
	let mut rng = ChaCha20Rng::seed_from_u64(seed);
	Apk381::setup(&mut InsecureSetup::new(&mut rng), max_keyset_size)
		.map_err(|e| Error::Setup(e.to_string()))
}

/// Writes `urs` to `path`, replacing the file if it exists. Writes a temporary file next to it
/// and renames it into place, so a crash never leaves half a file at `path`.
pub fn save(path: &Path, urs: &Urs, max_keyset_size: usize) -> Result<(), Error> {
	let file = SetupFile {
		format: FORMAT.into(),
		curve: CURVE.into(),
		max_keyset_size,
		verifier_key: VerifierKeyBe::of(urs),
		g1_monomial: urs.powers_in_g1.iter().map(ark_point_to_point_be).collect(),
		g2_monomial: urs.powers_in_g2.iter().map(ark_point_to_point_be).collect(),
	};
	let tmp = tmp_path(path);
	let io = |source| Error::Io { path: tmp.clone(), source };
	let mut out = BufWriter::new(fs::File::create(&tmp).map_err(io)?);
	serde_json::to_writer_pretty(&mut out, &file)?;
	out.write_all(b"\n").map_err(io)?;
	out.into_inner().map_err(|e| io(e.into_error()))?.sync_all().map_err(io)?;
	fs::rename(&tmp, path).map_err(|source| Error::Io { path: path.to_owned(), source })
}

/// Reads a setup file and checks it: the format and curve, at least two powers in G1 and exactly
/// two in G2, every point canonical, on its curve, in its subgroup and not the point at infinity,
/// and all powers powers of one τ ([`check_consistency`]).
pub fn load(path: &Path) -> Result<(Urs, FileClaims), Error> {
	let bytes = fs::read(path).map_err(|source| Error::Io { path: path.to_owned(), source })?;
	let file: SetupFile = serde_json::from_slice(&bytes)?;
	let invalid = |reason: String| Error::SetupFile { path: path.to_owned(), reason };
	if file.format != FORMAT {
		return Err(invalid(format!("format:{}, expected format:{FORMAT:?}", file.format)));
	}
	if file.curve != CURVE {
		return Err(invalid(format!("curve {:?}, expected {CURVE:?}", file.curve)));
	}
	if file.g1_monomial.len() < 2 {
		return Err(invalid(format!("{} G1 powers, need at least 2", file.g1_monomial.len())));
	}
	if file.g2_monomial.len() != 2 {
		return Err(invalid(format!("{} G2 powers, expected 2", file.g2_monomial.len())));
	}
	let urs = Urs {
		powers_in_g1: decode_powers::<ark_bw6_767::g1::Config>(&file.g1_monomial, "g1_monomial")?,
		powers_in_g2: decode_powers::<ark_bw6_767::g2::Config>(&file.g2_monomial, "g2_monomial")?,
	};
	check_consistency(&urs)?;
	let claims =
		FileClaims { max_keyset_size: file.max_keyset_size, verifier_key: file.verifier_key };
	Ok((urs, claims))
}

/// Checks that the powers are powers of one τ: `g1[i] = τⁱ·g1[0]` for every i, and
/// `g2[1] = τ·g2[0]` for the same τ.
///
/// With random r and `A = Σ rⁱ·g1[i]`, `B = Σ rⁱ·g1[i+1]` (i < n − 1), the powers are right iff
/// `e(B, g2) = e(A, τ·g2)` (except with probability about n / |Fr| for a random r), plus
/// `e(g1[1], g2) = e(g1[0], τ·g2)` to tie τ in G2 to τ in G1 even when n = 2.
pub fn check_consistency(urs: &Urs) -> Result<(), Error> {
	let (g1, g2) = (&urs.powers_in_g1, &urs.powers_in_g2);
	let (Some(h), Some(tau_h)) = (g2.first(), g2.get(1)) else {
		return Err(Error::InconsistentPowers);
	};
	if g1.len() < 2 {
		return Err(Error::InconsistentPowers);
	}
	let r = Fr::rand(&mut rand::thread_rng());
	let scalars: Vec<Fr> =
		std::iter::successors(Some(Fr::one()), |s| Some(*s * r)).take(g1.len() - 1).collect();
	let msm = |bases: &[G1Affine]| {
		G1Projective::msm(bases, &scalars).map_err(|_| Error::InconsistentPowers)
	};
	let a = msm(&g1[..g1.len() - 1])?;
	let b = msm(&g1[1..])?;
	// e(B, h) · e(−A, τh) = 1, and e(g1[1], h) · e(−g1[0], τh) = 1.
	let ok =
		|p: G1Projective, q: G1Projective| BW6_767::multi_pairing([p, -q], [*h, *tau_h]).0.is_one();
	if !ok(b, a) || !ok(g1[1].into_group(), g1[0].into_group()) {
		return Err(Error::InconsistentPowers);
	}
	Ok(())
}

/// Decodes every point; the point at infinity is never a power of τ.
fn decode_powers<P: SWCurveConfig<BaseField = Fq>>(
	points: &[PointBE],
	what: &'static str,
) -> Result<Vec<Affine<P>>, Error> {
	points
		.iter()
		.enumerate()
		.map(|(index, bytes)| {
			let point = ark_point_from_point_be::<P>(bytes)
				.map_err(|source| Error::SetupPoint { what, index, source })?;
			if point.is_zero() {
				return Err(Error::SetupPoint { what, index, source: EncodingError::Identity });
			}
			Ok(point)
		})
		.collect()
}

/// `<path>.tmp`, in the same directory so the rename stays on one filesystem.
fn tmp_path(path: &Path) -> PathBuf {
	let mut name = path.file_name().unwrap_or_default().to_owned();
	name.push(".tmp");
	path.with_file_name(name)
}
