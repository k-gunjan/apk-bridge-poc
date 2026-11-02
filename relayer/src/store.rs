// SPDX-License-Identifier: Apache-2.0

//! The relayer's local store: where to resume, and the set id and keyset hash it last sent to the
//! sink. A small redb
//! key-value file; every change is one transaction, so a crash leaves the old or the new values,
//! never a mix.

use std::path::{Path, PathBuf};

use redb::{Database, ReadableTable, TableDefinition};

use crate::sink::Outcome;

/// The store's file, in the directory the relayer runs from.
pub const FILE: &str = "relayer.db";
/// The longest rejection reason kept (the sink's text is not trusted to be short).
const MAX_REASON: usize = 256;

/// The one table: key name → value bytes (integers little-endian).
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const LAST_BLOCK: &str = "last_block";
const SET_ID: &str = "set_id";
const KEYSET_HASH: &str = "keyset_hash";

/// Errors of the store.
#[derive(Debug, thiserror::Error)]
pub enum Error {
	/// The database could not be opened, read or written (a corrupt file included).
	#[error("store {path}: {source}")]
	Db { path: PathBuf, source: redb::Error },
	/// A stored value has the wrong size.
	#[error("store {path} is corrupt: {key} is {len} bytes")]
	Corrupt { path: PathBuf, key: &'static str, len: usize },
}

/// What is stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
	/// The last block submitted; the relayer resumes after it. 0 if none.
	pub last_block: u32,
	/// [`crate::apk::keyset_hash`] of the keyset last sent to the sink, written with `set_id` just
	/// before installing it. For logs and operators only: the relayer installs the keyset again
	/// after every restart, because the sink may have restarted too.
	pub keyset_hash: Option<[u8; 32]>,
	/// The validator set id last installed on the sink (written just before installing it). The
	/// relay skips anything signed by an older set, also after a restart: the sink only takes set
	/// ids that grow, so installing an older one would be refused.
	pub set_id: Option<u64>,
}

/// The store, backed by one redb file. The state is also kept in memory, so reads never touch
/// the disk.
pub struct Store {
	path: PathBuf,
	db: Database,
	state: State,
}

impl Store {
	/// Opens the store at `path`; a missing file is an empty store.
	pub fn open(path: impl Into<PathBuf>) -> Result<Self, Error> {
		let path = path.into();
		let db = Database::create(&path).map_err(|e| db_error(&path, e))?;
		let mut store = Self { path, db, state: State::default() };
		store.state = store.load()?;
		Ok(store)
	}

	/// What is stored.
	#[inline]
	pub fn state(&self) -> &State {
		&self.state
	}

	/// Records that the keyset with `hash` is being installed on the sink for set `set_id`.
	pub fn set_keyset(&mut self, hash: &[u8; 32], set_id: u64) -> Result<(), Error> {
		self.write(&[(KEYSET_HASH, hash), (SET_ID, &set_id.to_le_bytes())])?;
		self.state.keyset_hash = Some(*hash);
		self.state.set_id = Some(set_id);
		Ok(())
	}

	/// Records a submission: the relayer resumes after `block` whatever the outcome (a rejected
	/// justification would be rejected again). Returns the outcome with its rejection reason
	/// capped, for the log.
	pub fn record(&mut self, block: u32, mut outcome: Outcome) -> Result<Outcome, Error> {
		if let Outcome::Rejected { reason } = &mut outcome {
			truncate(reason, MAX_REASON);
		}
		let last_block = self.state.last_block.max(block);
		if last_block != self.state.last_block {
			self.write(&[(LAST_BLOCK, &last_block.to_le_bytes())])?;
			self.state.last_block = last_block;
		}
		Ok(outcome)
	}

	/// The store's file.
	#[inline]
	pub fn path(&self) -> &Path {
		&self.path
	}

	/// Reads the state; also creates the table in a new file.
	fn load(&self) -> Result<State, Error> {
		let db = |e: redb::Error| db_error(&self.path, e);
		let txn = self.db.begin_write().map_err(|e| db(e.into()))?;
		let state = {
			let table = txn.open_table(META).map_err(|e| db(e.into()))?;
			let get = |key: &'static str| -> Result<Option<Vec<u8>>, Error> {
				Ok(table.get(key).map_err(|e| db(e.into()))?.map(|v| v.value().to_vec()))
			};
			State {
				last_block: get(LAST_BLOCK)?
					.map(|v| self.fixed(LAST_BLOCK, v).map(u32::from_le_bytes))
					.transpose()?
					.unwrap_or(0),
				keyset_hash: get(KEYSET_HASH)?.map(|v| self.fixed(KEYSET_HASH, v)).transpose()?,
				set_id: get(SET_ID)?
					.map(|v| self.fixed(SET_ID, v).map(u64::from_le_bytes))
					.transpose()?,
			}
		};
		txn.commit().map_err(|e| db(e.into()))?;
		Ok(state)
	}

	/// Writes `entries` in one transaction.
	fn write(&self, entries: &[(&str, &[u8])]) -> Result<(), Error> {
		let db = |e: redb::Error| db_error(&self.path, e);
		let txn = self.db.begin_write().map_err(|e| db(e.into()))?;
		{
			let mut table = txn.open_table(META).map_err(|e| db(e.into()))?;
			for (key, value) in entries {
				table.insert(*key, *value).map_err(|e| db(e.into()))?;
			}
		}
		txn.commit().map_err(|e| db(e.into()))
	}

	/// A stored value as `N` bytes.
	fn fixed<const N: usize>(&self, key: &'static str, v: Vec<u8>) -> Result<[u8; N], Error> {
		let len = v.len();
		v.try_into().map_err(|_| Error::Corrupt { path: self.path.clone(), key, len })
	}
}

fn db_error(path: &Path, source: impl Into<redb::Error>) -> Error {
	Error::Db { path: path.to_path_buf(), source: source.into() }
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
		let path = dir.path().join(FILE);
		let mut store = Store::open(&path).unwrap();
		assert_eq!(store.state(), &State::default());

		store.set_keyset(&[0xab; 32], 4).unwrap();
		store.record(9, Outcome::Verified).unwrap();
		store.record(17, Outcome::Rejected { reason: "bad".into() }).unwrap();
		let state = store.state().clone();
		drop(store);
		let reopened = Store::open(&path).unwrap();
		assert_eq!(reopened.state(), &state);
		assert_eq!(state, State { last_block: 17, keyset_hash: Some([0xab; 32]), set_id: Some(4) });
	}

	#[test]
	fn never_moves_back_and_caps_reasons() {
		let dir = tempfile::tempdir().unwrap();
		let mut store = Store::open(dir.path().join(FILE)).unwrap();
		store.record(150, Outcome::Verified).unwrap();
		store.record(3, Outcome::Verified).unwrap();
		assert_eq!(store.state().last_block, 150);

		let long = "é".repeat(MAX_REASON);
		let Outcome::Rejected { reason } =
			store.record(151, Outcome::Rejected { reason: long }).unwrap()
		else {
			panic!("the outcome changed")
		};
		assert!(reason.len() <= MAX_REASON && reason.chars().all(|c| c == 'é'));
	}

	#[test]
	fn corrupt_file_is_an_error() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join(FILE);
		std::fs::write(&path, b"not a redb file, and long enough to not count as empty").unwrap();
		assert!(matches!(Store::open(&path), Err(Error::Db { .. })));
	}
}
