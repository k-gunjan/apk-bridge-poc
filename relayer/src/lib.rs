// SPDX-License-Identifier: Apache-2.0

//! APK bridge relayer: takes BEEFY justifications signed with the node's paired `ecdsa_bls381`
//! keys, aggregates the BLS signatures and proves the aggregate public key with an APK proof.
//!
//! The crate uses two arkworks versions side by side, and keeps them apart by module:
//! - [`bls`] is the only module that touches w3f-bls and arkworks 0.4 (what `sp_core::bls381`
//!   uses). Points cross its API only as compressed bytes.
//! - [`apk`] is arkworks 0.6 (what apk-proofs uses) and takes and returns bytes.
//!
//! The compressed (zcash) encoding of BLS12-381 points is the same in both versions, so bytes are
//! all that crosses between them. A test in `bls` (`arkworks_04_stays_in_bls`) fails if any file
//! outside `bls`, other than the fixture generators `examples/fixtures.rs` and `examples/fixtures_apk.rs`,
//! names w3f-bls or an arkworks 0.4 crate.

pub mod apk;
pub mod bls;
pub mod node;
pub mod relay;
pub mod sink;
pub mod store;
pub mod supervisor;

/// Compressed BLS12-381 G1 point: a pk_G1, an apk_G1 or a signature.
pub const G1_LEN: usize = 48;
/// Compressed BLS12-381 G2 point: a pk_G2 or an apk_G2.
pub const G2_LEN: usize = 96;

/// One BW6-767 base field element (Fq, 767 bits), big-endian.
pub const FQ_LEN: usize = 96;
/// One BW6-767 point (G1 or G2), uncompressed big-endian `x ‖ y`.
pub const OUTER_POINT_LEN: usize = 2 * FQ_LEN;
/// A verifier key as uncompressed big-endian points: `g1 ‖ g2 ‖ τ·g2`.
pub const VK_LEN: usize = 3 * OUTER_POINT_LEN;
