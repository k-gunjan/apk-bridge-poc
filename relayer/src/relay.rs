// SPDX-License-Identifier: Apache-2.0

//! The relay: one justification at a time, from the node to the sink.
//!
//! For each justification, in block order:
//! 1. decode it;
//! 2. if its validator set id differs from the one in use, look the set up at its block, and
//!    install its keyset commitment on the sink under the new set id. If the keys differ, the
//!    keyset is committed to afresh; if they are the same (a session rollover), the commitment in
//!    use is installed again under the new id. Before the first keyset of a run, the verifier key
//!    is installed;
//! 3. aggregate the signatures and check the aggregate (`bls`);
//! 4. prove the aggregate key (`apk`);
//! 5. submit, and record the outcome in the store.
//!
//! A justification that cannot be relayed (bad data, a failed lookup, below threshold, a proving
//! error) is logged and skipped; the next one is tried. What cannot be recovered from is
//! [`Fatal`] and stops the relayer.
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
	node::{self, Decoded, Justification, NodeClient, ValidatorSet},
	sink::{Outcome, RelayPayload, Sink},
	store::{self, Store},
};

/// What stops the relayer.
#[derive(Debug, thiserror::Error)]
pub enum Fatal {
	/// The validator set is larger than the setup supports. This needs a larger setup
	/// (`--setup-max-keyset-size`).
	#[error(
		"validator set {set_id} has {n} keys, the setup supports {max}; restart with a larger --setup-max-keyset-size"
	)]
	SetupTooSmall { set_id: u64, n: usize, max: usize },
	/// The sink is unreachable, or answered off-protocol.
	#[error(transparent)]
	Sink(#[from] crate::sink::Error),
	/// The sink refused the verifier key: no proof can be verified.
	#[error("the sink refused the verifier key: {reason}")]
	VerifierKeyRefused { reason: String },
	/// The sink refused the keyset commitment: nothing signed by this set can be verified.
	#[error("the sink refused the keyset of validator set {set_id}: {reason}")]
	KeysetRefused { set_id: u64, reason: String },
	/// The store could not be written.
	#[error(transparent)]
	Store(#[from] store::Error),
	/// The sink answered a call with an outcome that call cannot have.
	#[error("the sink answered {call} with {outcome:?}, which that call cannot return")]
	UnexpectedOutcome { call: &'static str, outcome: Outcome },
}

/// The validator set in use.
struct Active {
	/// The set, with the id of the latest justification that used it (the id changes every
	/// session, the keys only when the validators do).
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
	/// A relay with nothing installed yet: the first justification installs its keyset on the
	/// sink (the sink may have restarted and lost it).
	pub fn new(node: NodeClient, sink: S, setup: Setup, store: Store) -> Self {
		Self { node, sink, setup, store, active: None, verifier_key_installed: false }
	}

	/// The last block submitted, where the source resumes.
	#[inline]
	pub fn last_block(&self) -> u32 {
		self.store.state().last_block
	}

	/// Relays one justification. `Ok` also when it was skipped.
	pub async fn handle(&mut self, j: Justification) -> Result<(), Fatal> {
		let d = match node::decode_justification(&j.proof) {
			Ok(d) => d,
			Err(e) => {
				tracing::warn!(block = j.block, error = %e, "justification does not decode; skipped");
				return Ok(());
			},
		};
		// The source delivers blocks in increasing order; this keeps the relay (and the sink) from
		// ever going back to an older commitment or validator set even if that changed. The set id
		// floor is the stored one, so it holds across restarts (a backfill may replay a skipped
		// justification of a set older than the one the sink has).
		let installed_set = self.store.state().set_id;
		if d.block <= self.last_block() || installed_set.is_some_and(|id| d.set_id < id) {
			tracing::warn!(
				block = d.block,
				set_id = d.set_id,
				last_block = self.last_block(),
				?installed_set,
				"older than what was relayed; skipped"
			);
			return Ok(());
		}
		if !self.use_set_of(&j, &d).await? {
			return Ok(());
		}
		// `use_set_of` returned true, so `active` is set; the `else` cannot happen.
		let Some(active) = &self.active else { return Ok(()) };
		if let Err(e) = d.check_against(&active.set) {
			tracing::warn!(block = d.block, error = %e, "justification does not match its validator set; skipped");
			return Ok(());
		}

		let aggregate = match bls::aggregate(&active.keys, &d.signatures, &d.commitment) {
			Ok(a) => a,
			Err(e) => {
				tracing::warn!(block = d.block, error = %e, "aggregate signature rejected; skipped");
				return Ok(());
			},
		};
		// Proving takes 60–90 ms of CPU in a release build (more in debug): keep it off the async workers.
		let started = std::time::Instant::now();
		let proved = tokio::task::block_in_place(|| {
			apk::prove(&self.setup, &active.keyset, &aggregate.apk_g1, &aggregate.bitmask)
		});
		let proof = match proved {
			Ok(p) => p,
			Err(e) => {
				// The aggregate checked out, so this is a bug (or a setup problem), not bad data.
				tracing::error!(block = d.block, error = %e, "proving failed; skipped");
				return Ok(());
			},
		};
		let prove_ms = started.elapsed().as_millis();

		let payload = RelayPayload {
			block: d.block,
			commitment: d.commitment.to_vec(),
			public_input: proof.public_input,
			proof: proof.proof,
			apk_g2: aggregate.apk_g2.to_vec(),
			asig_g1: aggregate.asig_g1.to_vec(),
		};
		let outcome = match self.sink.submit(&payload).await? {
			Outcome::Success => {
				return Err(Fatal::UnexpectedOutcome {
					call: "a submission",
					outcome: Outcome::Success,
				});
			},
			outcome => outcome,
		};
		// Recorded first: the store caps a rejection reason, and the log shows the capped copy.
		self.store.record(d.block, outcome)?;
		let outcome = self.store.state().recent.last().map(|s| &s.outcome);
		let signers = aggregate.bitmask.iter().filter(|b| **b).count();
		match outcome {
			Some(Outcome::Rejected { reason }) => {
				tracing::warn!(block = d.block, set_id = d.set_id, %reason, "sink rejected the commitment")
			},
			_ => tracing::info!(
				block = d.block,
				set_id = d.set_id,
				signers,
				validators = aggregate.bitmask.len(),
				prove_ms,
				?outcome,
				"commitment relayed"
			),
		}
		Ok(())
	}

	/// Makes the validator set that signed `d` the active one. `Ok(false)` if the justification
	/// has to be skipped (the lookup failed or the keys are unusable).
	async fn use_set_of(&mut self, j: &Justification, d: &Decoded) -> Result<bool, Fatal> {
		if self.active.as_ref().is_some_and(|a| a.set.id == d.set_id) {
			return Ok(true);
		}
		let set = match self.node.validator_set(j.hash, d.set_id).await {
			Ok(set) => set,
			Err(e) => {
				tracing::warn!(block = d.block, set_id = d.set_id, error = %e, "validator set lookup failed; skipped");
				return Ok(false);
			},
		};
		let keys = match set_keys(&set) {
			Ok(keys) => keys,
			Err(e) => {
				tracing::warn!(set_id = set.id, error = %e, "validator set has an unusable key; skipped");
				return Ok(false);
			},
		};
		let pk_g1s: Vec<_> = keys.iter().map(Key::pk_g1).collect();
		let hash = apk::keyset_hash(&pk_g1s);

		// A session rollover: a new set id, the same keys in the same order. The sink binds a
		// keyset to its set id, so the same commitment is installed again under the new id.
		if let Some(mut active) = self.active.take_if(|a| a.keyset.hash == hash) {
			tracing::info!(
				from = active.set.id,
				to = set.id,
				"validator set id changed, same keys"
			);
			let installed = self.install_keyset(set.id, &active.keyset, active.keys.len()).await;
			// Only an installed set becomes the active one.
			if installed.is_ok() {
				active.set = set;
			}
			self.active = Some(active);
			installed?;
			return Ok(true);
		}

		// Committing interpolates and commits to the keys: CPU work, kept off the async workers.
		let keyset = match tokio::task::block_in_place(|| Keyset::new(&self.setup, &pk_g1s)) {
			Ok(keyset) => keyset,
			Err(apk::Error::KeysetTooLarge { n, max }) => {
				return Err(Fatal::SetupTooSmall { set_id: set.id, n, max });
			},
			Err(e) => {
				tracing::warn!(set_id = set.id, error = %e, "cannot commit to the validator set; skipped");
				return Ok(false);
			},
		};
		// Trusted in this PoC (see the module docs): the verifier key once per run, then the
		// keyset commitment, both on the relayer's word. In production the verifier key and the
		// first commitment come from an on-chain referendum and later ones need an APK proof that
		// the current set approved them.
		if !self.verifier_key_installed {
			match self.sink.set_verifier_key(self.setup.verifier_key()).await? {
				Outcome::Success => {
					tracing::warn!(insecure_handover = true, "verifier key installed on the sink")
				},
				Outcome::Rejected { reason } => {
					return Err(Fatal::VerifierKeyRefused { reason });
				},
				outcome => {
					return Err(Fatal::UnexpectedOutcome { call: "the verifier key", outcome });
				},
			}
			self.verifier_key_installed = true;
		}
		self.install_keyset(set.id, &keyset, keys.len()).await?;
		self.active = Some(Active { set, keys, keyset });
		Ok(true)
	}

	/// Installs `keyset`'s commitment on the sink for set `set_id`. Trusted in this PoC (see the
	/// module docs): in production the first one comes from an on-chain referendum and each later
	/// one needs an APK proof that the current set approved it.
	///
	/// The set id is stored first, so the stored floor is never below the sink's (a crash between
	/// the two leaves the floor one set ahead, which only skips older justifications).
	async fn install_keyset(
		&mut self,
		set_id: u64,
		keyset: &Keyset,
		validators: usize,
	) -> Result<(), Fatal> {
		self.store.set_keyset(&keyset.hash, set_id)?;
		match self.sink.set_keyset_commitment(set_id, keyset.commitment()).await? {
			Outcome::Success => {
				tracing::warn!(
					set_id,
					validators,
					keyset_hash = %hex::encode(keyset.hash),
					insecure_handover = true,
					"keyset installed on the sink"
				);
				Ok(())
			},
			Outcome::Rejected { reason } => Err(Fatal::KeysetRefused { set_id, reason }),
			outcome => Err(Fatal::UnexpectedOutcome { call: "the keyset commitment", outcome }),
		}
	}
}

fn set_keys(set: &ValidatorSet) -> Result<Vec<Key>, bls::Error> {
	set.validators.iter().map(|k| Key::from_paired(k)).collect()
}

#[cfg(test)]
mod tests;
