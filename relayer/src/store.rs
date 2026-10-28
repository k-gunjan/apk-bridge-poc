// SPDX-License-Identifier: Apache-2.0

//! The relayer's local store: where to resume, the keyset it last installed, and the outcomes of
//! its recent submissions. A small JSON file, rewritten atomically after every change.

use std::{
	io::Write,
	path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::sink::Outcome;

/// How many recent submissions the store keeps.
const RECENT: usize = 100;
/// The longest rejection reason kept (the sink's text is not trusted to be short).
const MAX_REASON: usize = 256;

/// Errors of the store.
#[derive(Debug, thiserror::Error)]
pub enum Error {
	/// Reading or writing the file failed.
	#[error("store {path}: {source}")]
	Io { path: PathBuf, source: std::io::Error },
	/// The file is not a store.
	#[error("store {path} is corrupt: {source}")]
	Corrupt { path: PathBuf, source: serde_json::Error },
	/// The state could not be serialized.
	#[error("cannot serialize the store: {0}")]
	Encode(serde_json::Error),
}

/// One submission and what the sink answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Submission {
	/// The block of the justification.
	pub block: u32,
	/// The sink's answer.
	pub outcome: Outcome,
}

/// What is stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
	/// The last block submitted; the relayer resumes after it. 0 if none.
	pub last_block: u32,
	/// [`crate::apk::keyset_hash`] of the keyset last installed on the sink, `0x` hex. For logs and
	/// operators only: the relayer installs the keyset again after every restart, because the
	/// sink may have restarted too.
	pub keyset_hash: Option<String>,
	/// The validator set id last installed on the sink (written just before installing it). The
	/// relay skips anything signed by an older set, also after a restart: the sink only takes set
	/// ids that grow, so installing an older one would be refused.
	pub set_id: Option<u64>,
	/// The latest submissions, oldest first, at most `RECENT`.
	pub recent: Vec<Submission>,
}

/// The store, backed by one file.
pub struct Store {
	path: PathBuf,
	state: State,
}

impl Store {
	/// Opens the store at `path`; a missing file is an empty store.
	pub fn open(path: impl Into<PathBuf>) -> Result<Self, Error> {
		let path = path.into();
		let state = match std::fs::read(&path) {
			Ok(bytes) => serde_json::from_slice(&bytes)
				.map_err(|source| Error::Corrupt { path: path.clone(), source })?,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
			Err(source) => return Err(Error::Io { path, source }),
		};
		Ok(Self { path, state })
	}

	/// What is stored.
	#[inline]
	pub fn state(&self) -> &State {
		&self.state
	}

	/// Records that the keyset with `hash` is being installed on the sink for set `set_id`.
	pub fn set_keyset(&mut self, hash: &[u8; 32], set_id: u64) -> Result<(), Error> {
		self.state.keyset_hash = Some(format!("0x{}", hex::encode(hash)));
		self.state.set_id = Some(set_id);
		self.save()
	}

	/// Records a submission: the relayer resumes after `block` whatever the outcome (a rejected
	/// justification would be rejected again). Returns the outcome as stored, its rejection reason
	/// capped.
	pub fn record(&mut self, block: u32, mut outcome: Outcome) -> Result<Outcome, Error> {
		if let Outcome::Rejected { reason } = &mut outcome {
			truncate(reason, MAX_REASON);
		}
		self.state.last_block = self.state.last_block.max(block);
		self.state.recent.push(Submission { block, outcome: outcome.clone() });
		let excess = self.state.recent.len().saturating_sub(RECENT);
		self.state.recent.drain(..excess);
		self.save()?;
		Ok(outcome)
	}

	/// Writes the state to a temporary file, syncs it and renames it over the store, so a crash
	/// leaves either the old or the new file, never half of one.
	fn save(&self) -> Result<(), Error> {
		let io = |source| Error::Io { path: self.path.clone(), source };
		let bytes = serde_json::to_vec_pretty(&self.state).map_err(Error::Encode)?;
		// `<file name>.tmp` next to the store: never the store itself, whatever its extension.
		let mut tmp_name = self.path.file_name().unwrap_or_default().to_os_string();
		tmp_name.push(".tmp");
		let tmp = self.path.with_file_name(tmp_name);
		let mut file = std::fs::File::create(&tmp).map_err(io)?;
		file.write_all(&bytes).map_err(io)?;
		file.sync_all().map_err(io)?;
		std::fs::rename(&tmp, &self.path).map_err(io)?;
		// Make the rename itself durable; a bare file name lives in the current directory.
		let dir = match self.path.parent() {
			Some(d) if !d.as_os_str().is_empty() => d,
			_ => Path::new("."),
		};
		std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
		Ok(())
	}

	/// The store's file.
	#[inline]
	pub fn path(&self) -> &Path {
		&self.path
	}
}

/// Cuts `s` to at most `max` bytes, at a character boundary.
fn truncate(s: &mut String, max: usize) {
	if s.len() > max {
		let mut end = max;
		while !s.is_char_boundary(end) {
			end -= 1;
		}
		s.truncate(end);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn missing_file_is_empty_and_state_round_trips() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("state.json");
		let mut store = Store::open(&path).unwrap();
		assert_eq!(store.state(), &State::default());

		store.set_keyset(&[0xab; 32], 4).unwrap();
		store.record(9, Outcome::Verified).unwrap();
		store.record(17, Outcome::Rejected { reason: "bad".into() }).unwrap();
		let reopened = Store::open(&path).unwrap();
		assert_eq!(reopened.state(), store.state());
		assert_eq!(reopened.state().last_block, 17);
		assert_eq!(
			reopened.state().keyset_hash.as_deref(),
			Some(format!("0x{}", "ab".repeat(32)).as_str())
		);
		assert_eq!(reopened.state().set_id, Some(4));
		assert!(!dir.path().join("state.json.tmp").exists(), "temporary file renamed away");
	}

	#[test]
	fn keeps_only_recent_submissions_and_never_moves_back() {
		let dir = tempfile::tempdir().unwrap();
		let mut store = Store::open(dir.path().join("s.json")).unwrap();
		for block in 1..=150 {
			store.record(block, Outcome::Verified).unwrap();
		}
		assert_eq!(store.state().recent.len(), RECENT);
		assert_eq!(store.state().recent[0].block, 51);
		store.record(3, Outcome::Verified).unwrap();
		assert_eq!(store.state().last_block, 150);
	}

	#[test]
	fn corrupt_file_is_an_error() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("s.json");
		std::fs::write(&path, b"{ not json").unwrap();
		assert!(matches!(Store::open(&path), Err(Error::Corrupt { .. })));
	}
}
