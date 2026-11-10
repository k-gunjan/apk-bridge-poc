// SPDX-License-Identifier: Apache-2.0

//! The relay: one justification at a time, from the node to the sink.
//!
//! For each justification, in block order:
//! 1. decode it;
//! 2. skip it if its block is not above the last one submitted, or its set id is below the
//!    stored one;
//! 3. if its set id is not the one in use, look the set up at its block and install its keyset
//!    commitment on the sink under that id (the verifier key first, once per run). Same keys as
//!    the set in use (a session rollover): the same commitment again; otherwise a new one;
//! 4. check it against the set, aggregate the signatures and check the aggregate (`bls`);
//! 5. prove the aggregate key (`apk`);
//! 6. submit, and store its block as the one to resume after.
//!
//! A justification that cannot be relayed (older than what was relayed, bad data, a set the node
//! does not have or with an unusable key, below threshold, a proving error) is logged and skipped;
//! the next one is tried. A lookup that fails
//! because the node connection dropped is not a reason to skip: [`Handled::Retry`] hands the
//! justification back, and the supervisor retries it after a backoff, before any later one. What
//! cannot be recovered from is [`Fatal`] and stops the relayer.
//!
//! # Trusted set-up of the verifier (proof of concept only)
//!
//! The relayer installs the verifier key and each keyset commitment on the sink on its own
//! authority; nothing proves to the sink that the keys are the chain's BEEFY authorities. In
//! production the verifier key and the initial keyset commitment are set once by an on-chain
//! referendum, and every later keyset commitment is accepted only with an APK proof, like a BEEFY
//! justification, that the current validator set approved the next one.

use crate::{
	apk::{self, Keyset, Setup},
	bls::{self, Key},
	node::{self, DecodedJustification, Justification, NodeClient, ValidatorSet},
	sink::{Outcome, RelayPayload, Sink},
	store::{self, Store},
};

/// What stops the relayer.
#[derive(Debug, thiserror::Error)]
pub enum Fatal {
	/// The validator set is larger than the setup supports. This needs a larger setup
	/// (`generate-setup --max-keyset-size`).
	#[error(
		"validator set {set_id} has {n} keys, the setup supports {max}; generate a larger setup (eg. generate-setup --max-keyset-size) and restart"
	)]
	SetupTooSmall { set_id: u64, n: usize, max: usize },
	/// The sink is unreachable, or answered off-protocol.
	#[error(transparent)]
	Sink(#[from] crate::sink::Error),
	/// The sink refused the verifier key: no proof can be verified.
	#[error("the verifier (sink) refused the verifier key: {reason}")]
	VerifierKeyRefused { reason: String },
	/// The sink refused the keyset commitment: nothing signed by this set can be verified.
	#[error("the verifier (sink) refused the keyset of validator set {set_id}: {reason}")]
	KeysetRefused { set_id: u64, reason: String },
	/// The store could not be written.
	#[error(transparent)]
	Store(#[from] store::Error),
	/// The sink answered a call with an outcome that call cannot have.
	#[error("the sink answered {call} with {outcome:?}, which that call cannot return")]
	UnexpectedOutcome { call: &'static str, outcome: Outcome },
}

/// What became of one justification.
#[derive(Debug)]
pub enum Handled {
	/// Relayed, or skipped for good (logged): go on with the next one.
	Done,
	/// Not handled because the node connection dropped. Hand this justification to
	/// [`Relay::handle`] again, after a backoff and before any later one; skipping it would lose
	/// it, since the source has already moved past it.
	Retry(Justification),
}

/// Whether the validator set that signed a justification is ready to use.
enum SetReady {
	Yes,
	/// Skip the justification (logged).
	Skip,
	/// The node connection dropped during the lookup: try again later.
	Retry,
}

/// The validator set in use.
struct Active {
	/// The set. On a rollover its id moves to the new one (ids change every session, keys only
	/// when the validators do).
	set: ValidatorSet,
	keys: Vec<Key>,
	keyset: Keyset,
}

/// The relay's state.
pub struct Relay<S: Sink> {
	node: NodeClient,
	sink: S,
	setup: Setup,
	store: Store,
	active: Option<Active>,
	/// Whether this run has installed the verifier key on the sink yet.
	verifier_key_installed: bool,
}

impl<S: Sink> Relay<S> {
	/// A relay with nothing installed yet: the first justification installs the verifier key and
	/// its keyset on the sink (the sink may have restarted and lost them).
	pub fn new(node: NodeClient, sink: S, setup: Setup, store: Store) -> Self {
		Self { node, sink, setup, store, active: None, verifier_key_installed: false }
	}

	/// The last block submitted, where the source resumes.
	#[inline]
	pub fn last_block(&self) -> u32 {
		self.store.state().last_block
	}

	/// Relays one justification: [`Handled::Done`] also when it was skipped, [`Handled::Retry`]
	/// when the node connection dropped before it could be handled.
	pub async fn handle(&mut self, j: Justification) -> Result<Handled, Fatal> {
		let d = match node::decode_justification(&j.proof) {
			Ok(d) => d,
			Err(e) => {
				tracing::warn!(block = j.block, error = %e, "justification does not decode; skipped");
				return Ok(Handled::Done);
			},
		};
		// Never go back: the source delivers blocks in increasing order, but after a restart a
		// backfill may replay a justification already relayed or skipped. The set id floor is the
		// stored one, so it holds across restarts (the sink only takes set ids that grow).
		let installed_set_id = self.store.state().set_id;
		if d.block <= self.last_block() || installed_set_id.is_some_and(|id| d.set_id < id) {
			tracing::warn!(
				block = d.block,
				set_id = d.set_id,
				last_block = self.last_block(),
				?installed_set_id,
				"older than what was relayed; skipped"
			);
			return Ok(Handled::Done);
		}
		match self.use_set_of(&j, &d).await? {
			SetReady::Yes => {},
			SetReady::Skip => return Ok(Handled::Done),
			SetReady::Retry => return Ok(Handled::Retry(j)),
		}
		// `use_set_of` returned `Yes`, so `active` is set; the `else` cannot happen.
		let Some(active) = &self.active else { return Ok(Handled::Done) };
		if let Err(e) = d.check_against(&active.set) {
			tracing::warn!(block = d.block, error = %e, "justification does not match its validator set; skipped");
			return Ok(Handled::Done);
		}

		let aggregate = match bls::aggregate(&active.keys, &d.signatures, &d.signed_commitment) {
			Ok(a) => a,
			Err(e) => {
				tracing::warn!(block = d.block, error = %e, "aggregate signature rejected; skipped");
				return Ok(Handled::Done);
			},
		};
		// Proving is CPU work: keep it off the async workers.
		let started = std::time::Instant::now();
		let proved = tokio::task::block_in_place(|| {
			apk::prove(&self.setup, &active.keyset, &aggregate.apk_g1, &aggregate.bitmask)
		});
		let proof = match proved {
			Ok(p) => p,
			Err(e) => {
				// The aggregate checked out, so this is a bug (or a setup problem), not bad data.
				tracing::error!(block = d.block, error = %e, "proving failed; skipped");
				return Ok(Handled::Done);
			},
		};
		let prove_ms = started.elapsed().as_millis();

		let payload = RelayPayload {
			signed_commitment: d.signed_commitment.to_vec(),
			public_input: proof.public_input,
			proof: proof.proof,
			apk_g2: aggregate.apk_g2.to_vec(),
			asig_g1: aggregate.asig_g1.to_vec(),
		};
		let submitted = std::time::Instant::now();
		let outcome = match self.sink.submit(&payload).await? {
			Outcome::Success => {
				return Err(Fatal::UnexpectedOutcome {
					call: "a submission",
					outcome: Outcome::Success,
				});
			},
			outcome => outcome,
		};
		let submit_ms = submitted.elapsed().as_millis();
		// Recorded before logging: the store caps a rejection reason, and the log shows the
		// capped copy.
		let outcome = self.store.record(d.block, outcome)?;
		let signers = format!(
			"{}/{}",
			aggregate.bitmask.iter().filter(|b| **b).count(),
			aggregate.bitmask.len()
		);
		match &outcome {
			Outcome::Rejected { reason } => tracing::warn!(
				block = d.block,
				set_id = d.set_id,
				%signers,
				%reason,
				"commitment relayed; the verifier rejected it"
			),
			Outcome::Accepted => tracing::info!(
				block = d.block,
				set_id = d.set_id,
				%signers,
				prove_ms,
				submit_ms,
				"commitment relayed; APK proof verdict pending"
			),
			_ => tracing::info!(
				block = d.block,
				set_id = d.set_id,
				%signers,
				prove_ms,
				submit_ms,
				"commitment relayed; APK proof verified"
			),
		}
		Ok(Handled::Done)
	}

	/// Makes the validator set that signed `d` the active one, installing the verifier key (once
	/// per run) and its keyset on the sink. [`SetReady::Skip`] if the
	/// justification has to be skipped (the node has no such set, or the keys are unusable),
	/// [`SetReady::Retry`] if the node connection dropped during the lookup.
	async fn use_set_of(
		&mut self,
		j: &Justification,
		d: &DecodedJustification,
	) -> Result<SetReady, Fatal> {
		if self.active.as_ref().is_some_and(|a| a.set.id == d.set_id) {
			return Ok(SetReady::Yes);
		}
		let set = match self.node.validator_set(j.hash, d.set_id).await {
			Ok(set) => set,
			Err(e) if e.is_transport() => {
				tracing::warn!(block = d.block, set_id = d.set_id, error = %e, "validator set lookup interrupted; will retry");
				return Ok(SetReady::Retry);
			},
			Err(e) => {
				tracing::warn!(block = d.block, set_id = d.set_id, error = %e, "validator set lookup failed; skipped");
				return Ok(SetReady::Skip);
			},
		};

		// A session rollover: a new set id, the same paired keys in the same order. The sink binds
		// a keyset to its set id, so the same commitment is installed again under the new id. The
		// whole paired keys are compared, not the keyset hash (pk_G1 only), so a change in any
		// pk_G2 is a new set and `keys` is rebuilt.
		if let Some(mut active) = self.active.take_if(|a| a.set.validators == set.validators) {
			let installed = self.install_keyset(set.id, &active.keyset).await;
			// Only an installed set becomes the active one.
			if installed.is_ok() {
				tracing::info!(
					from_set_id = active.set.id,
					to_set_id = set.id,
					validator_count = active.keys.len(),
					"session rollover (same keys): keyset re-installed on the verifier"
				);
				active.set = set;
			}
			self.active = Some(active);
			installed?;
			return Ok(SetReady::Yes);
		}

		let keys = match set_keys(&set) {
			Ok(keys) => keys,
			Err(e) => {
				tracing::warn!(set_id = set.id, error = %e, "validator set has an unusable key; skipped");
				return Ok(SetReady::Skip);
			},
		};
		let pk_g1s: Vec<_> = keys.iter().map(Key::pk_g1).collect();
		// Committing interpolates and commits to the keys: CPU work, kept off the async workers.
		let keyset = match tokio::task::block_in_place(|| Keyset::new(&self.setup, &pk_g1s)) {
			Ok(keyset) => keyset,
			Err(apk::Error::KeysetTooLarge { n, max }) => {
				return Err(Fatal::SetupTooSmall { set_id: set.id, n, max });
			},
			Err(e) => {
				tracing::warn!(set_id = set.id, error = %e, "cannot commit to the validator set; skipped");
				return Ok(SetReady::Skip);
			},
		};
		// Trusted in this PoC (see the module docs): the verifier key once per run, then the
		// keyset commitment, both on the relayer's word. In production the verifier key and the
		// first commitment come from an on-chain referendum and later ones need an APK proof that
		// the current set approved them.
		if !self.verifier_key_installed {
			match self.sink.set_verifier_key(self.setup.verifier_key()).await? {
				Outcome::Success => tracing::info!("verifier key installed on the verifier"),
				Outcome::Rejected { reason } => {
					return Err(Fatal::VerifierKeyRefused { reason });
				},
				outcome => {
					return Err(Fatal::UnexpectedOutcome { call: "the verifier key", outcome });
				},
			}
			self.verifier_key_installed = true;
		}
		self.install_keyset(set.id, &keyset).await?;
		tracing::info!(
			set_id = set.id,
			validator_count = keys.len(),
			keyset_hash = %short_hash(&keyset.hash),
			"keyset installed on the verifier"
		);
		self.active = Some(Active { set, keys, keyset });
		Ok(SetReady::Yes)
	}

	/// Installs `keyset`'s commitment on the sink for set `set_id`; the caller logs it. Trusted in
	/// this PoC (see the module docs): in production the first one comes from an on-chain
	/// referendum and each later one needs an APK proof that the current set approved it.
	///
	/// The set id is stored first, so the stored floor is never below the sink's (a crash between
	/// the two leaves the floor one set ahead, which only skips older justifications).
	async fn install_keyset(&mut self, set_id: u64, keyset: &Keyset) -> Result<(), Fatal> {
		self.store.set_keyset(&keyset.hash, set_id)?;
		match self.sink.set_keyset_commitment(set_id, keyset.commitment()).await? {
			Outcome::Success => Ok(()),
			Outcome::Rejected { reason } => Err(Fatal::KeysetRefused { set_id, reason }),
			outcome => Err(Fatal::UnexpectedOutcome { call: "the keyset commitment", outcome }),
		}
	}
}

/// The first 8 bytes of a keyset hash, `0x` hex: enough to tell keysets apart in the logs (the
/// store keeps the whole hash).
fn short_hash(hash: &[u8; 32]) -> String {
	format!("0x{}…", hex::encode(&hash[..8]))
}

fn set_keys(set: &ValidatorSet) -> Result<Vec<Key>, bls::Error> {
	set.validators.iter().map(|k| Key::from_paired(k)).collect()
}

#[cfg(test)]
mod tests;
