// SPDX-License-Identifier: Apache-2.0

//! BLS12-381, the curve of the keys and signatures, outside arkworks' own formats.
//!
//! - [`encoding`]: points as uncompressed big-endian bytes, the form a contract takes.

pub mod encoding;

#[cfg(test)]
mod tests;
