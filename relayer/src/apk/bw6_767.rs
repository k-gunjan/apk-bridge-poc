// SPDX-License-Identifier: Apache-2.0

//! BW6-767, the outer curve of `Apk381`, outside arkworks' own formats.
//!
//! - [`encoding`]: points as big-endian `x ‖ y` bytes.
//! - [`setup`]: the setup file (KZG powers of τ) in that encoding.

pub mod encoding;
pub mod setup;

#[cfg(test)]
mod tests;
