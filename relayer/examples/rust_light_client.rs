// SPDX-License-Identifier: Apache-2.0

//! The light client: the sink the relayer submits to in this proof of concept. It verifies each
//! relayed BEEFY signed commitment the way an on-chain verifier would, and keeps the latest
//! verified one.
//!
//! ```bash
//! cargo run --release --example rust-light-client -- --listen 127.0.0.1:9955 \
//!     --setup-file apk381_setup.json
//! ```
//!
//! # Execution model: like a chain
//!
//! One thread, the owner, holds the state and applies the calls that change it
//! (`apk_setVerifierKey`, `apk_setKeysetCommitment`, `apk_submit`) one at a time, in arrival order:
//! each is a transaction, applied whole. It is a plain thread, not an async task, so verifying (CPU
//! work) never blocks the server's async workers. The RPC handlers only forward a call with a
//! one-shot reply channel and wait for the answer. After every applied call the owner publishes a
//! snapshot of the committed state on a `watch` channel, and the read methods (`apk_status`,
//! `apk_getCommitment`) answer from it without waiting: they see the last committed state, as a
//! query against a chain's latest state would. If the owner ever stops (a panic), the process exits
//! rather than serve a frozen state.
//!
//! # What `apk_submit` checks (cheapest first)
//!
//! 1. A verifier key and a keyset commitment are installed.
//! 2. The signed commitment is 48 canonical SCALE bytes with one `"mh"` MMR root.
//! 3. Its block is newer than the latest verified one, and its validator set id is the installed
//!    keyset's.
//! 4. The public input's bitmask has one bit per validator, and at least BEEFY's threshold are set.
//! 5. The aggregate signature: `e(asig + t·apk_G1, g2) == e(H(m) + t·g1, apk_G2)`, with `H(m)`
//!    computed here from the signed commitment, never taken from the payload.
//! 6. The APK proof that `apk_G1` (the same point as in 5) is the sum of the keys the bitmask
//!    selects from the installed keyset commitment.
//!
//! # Trusted set-up (proof of concept only)
//!
//! The verifier key is read at start from the setup file's `verifier_key` field (`--setup-file`,
//! the file `apk-relayer generate-setup` writes) and trusted; the powers in the file are not read.
//! If it cannot be read, the light client does not start. The keyset commitments are installed by
//! whoever calls the methods, here the relayer, and trusted. In production the verifier key and
//! the initial keyset commitment are set by an on-chain referendum, and each later keyset
//! commitment is accepted only with an APK proof (like a BEEFY justification) that the current
//! validator set approved the next one.
//!
//! Each keyset commitment is installed with its validator set id. Set ids only grow: an older id is
//! refused, and the same id again only with the same commitment (a relayer restart re-sends it).
//! A session rollover (a new id, the same keys) installs the same commitment under the new id.
//!
//! **The set-up methods are not authenticated.** `apk_setVerifierKey` and
//! `apk_setKeysetCommitment` take calls from any client that can reach `--listen`, so whoever
//! reaches the port can do what the relayer does:
//! - install a keyset of its own and so get forged proofs verified (the setup seed is public
//!   anyway; a different verifier key is refused, since the one from the setup file is set);
//! - install a keyset under a very large set id (`u64::MAX`): set ids only grow, so the relayer's
//!   keysets are refused from then on, until the light client restarts.
//!
//! That is why it listens on `127.0.0.1` by default: keep it local, for testing only. An on-chain
//! verifier takes these calls only from governance (the verifier key, the first keyset) or with a
//! proof (later keysets).

use std::{
	net::SocketAddr,
	path::{Path, PathBuf},
};

use apk_relayer::{
	apk::{
		self,
		bw6_767::{
			encoding::{PointBE, ark_point_from_point_be},
			setup::{CURVE, DEFAULT_SETUP_FILE, FORMAT, VerifierKeyBe},
		},
	},
	bls, node,
	sink::{
		GET_COMMITMENT, Outcome, RelayPayload, SET_KEYSET_COMMITMENT, SET_VERIFIER_KEY, STATUS,
		SUBMIT, Status, VerifiedCommitment,
	},
};
use ark_bw6_767::{BW6_767, Fq, g1, g2};
use ark_ec::{
	AffineRepr,
	short_weierstrass::{Affine, SWCurveConfig},
};
use ark_serialize::CanonicalSerialize;
use clap::Parser;
use jsonrpsee::{
	RpcModule,
	server::{Server, ServerHandle},
	types::ErrorObjectOwned,
};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot, watch};
use w3f_pcs::pcs::kzg::params::RawKzgVerifierKey;

/// Verifies relayed BEEFY signed commitments (APK proof + aggregate BLS signature).
#[derive(Parser, Debug)]
#[command(
	about = "Light client: verifies relayed BEEFY signed commitments (aggregate BLS signature + APK proof)"
)]
struct Args {
	/// Address of the JSON-RPC (WebSocket and HTTP) server.
	#[arg(long, default_value = "127.0.0.1:9955")]
	listen: SocketAddr,
	/// The setup file `apk-relayer generate-setup` writes; only its `verifier_key` is read.
	#[arg(long, value_name = "FILE", env = "APK_SETUP_FILE", default_value = DEFAULT_SETUP_FILE)]
	setup_file: PathBuf,
	/// Log filter (`RUST_LOG` overrides it).
	#[arg(long, default_value = "info")]
	log: String,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
	let args = Args::parse();
	let filter = tracing_subscriber::EnvFilter::try_from_default_env()
		.or_else(|_| tracing_subscriber::EnvFilter::try_new(&args.log));
	match filter {
		Ok(filter) => tracing_subscriber::fmt().with_env_filter(filter).init(),
		Err(e) => {
			eprintln!("invalid --log filter {:?}: {e}", args.log);
			return std::process::ExitCode::FAILURE;
		},
	}
	let verifier_key = match load_verifier_key(&args.setup_file) {
		Ok(key) => {
			let hash = Sha256::digest(&key);
			tracing::info!(
				file = %args.setup_file.display(),
				verifier_key = %format!("0x{}…", hex::encode(&hash[..8])),
				"verifier key loaded from the setup file"
			);
			Some(key)
		},
		Err(e) => {
			tracing::error!(
				file = %args.setup_file.display(),
				error = %e,
				"cannot load the verifier key; not starting (make the file with `apk-relayer \
				 generate-setup`)"
			);
			return std::process::ExitCode::FAILURE;
		},
	};
	let (addr, server, mut owner) = match start(args.listen, verifier_key).await {
		Ok(started) => started,
		Err(e) => {
			tracing::error!(listen = %args.listen, error = %e, "cannot start the server");
			return std::process::ExitCode::FAILURE;
		},
	};
	tracing::info!(%addr, "light client listening");
	let code = tokio::select! {
		signal = tokio::signal::ctrl_c() => {
			if let Err(e) = signal {
				tracing::error!(error = %e, "cannot listen for Ctrl-C");
			}
			std::process::ExitCode::SUCCESS
		},
		// `changed` fails only once the owner has dropped its sender, i.e. it has stopped.
		_ = async { while owner.changed().await.is_ok() {} } => {
			tracing::error!("the owner thread stopped; exiting");
			std::process::ExitCode::FAILURE
		},
	};
	let _ = server.stop();
	server.stopped().await;
	code
}

// ------------------------------------------------------------------------------ the state

/// What the light client holds, like a verifier contract's storage.
#[derive(Default)]
struct State {
	/// Read from the setup file at start. Set once: the same key again is accepted, another one
	/// is not.
	verifier_key: Option<Vec<u8>>,
	/// The keyset commitment of the validator set that signs.
	keyset: Option<Keyset>,
	/// The latest verified signed commitment.
	latest: Option<VerifiedCommitment>,
}

/// An installed keyset commitment.
struct Keyset {
	/// The validator set it belongs to.
	set_id: u64,
	commitment: Vec<u8>,
	/// The number of validators, read from the commitment.
	size: usize,
}

/// What readers see: the committed state, published after every applied call.
#[derive(Clone, Default)]
struct Snapshot {
	/// The installed keyset's set id and size.
	keyset: Option<(u64, usize)>,
	latest: Option<VerifiedCommitment>,
}

impl State {
	/// The state at start, holding the verifier key from the setup file.
	fn new(verifier_key: Option<Vec<u8>>) -> Self {
		Self { verifier_key, ..Self::default() }
	}

	fn snapshot(&self) -> Snapshot {
		Snapshot {
			keyset: self.keyset.as_ref().map(|k| (k.set_id, k.size)),
			latest: self.latest.clone(),
		}
	}

	/// Trusted in this PoC (see the crate docs); only checked to be a verifier key, set once.
	fn set_verifier_key(&mut self, key: Vec<u8>) -> Outcome {
		if let Err(e) = apk::check_verifier_key(&key) {
			return rejected(format!("not a verifier key: {e}"));
		}
		match &self.verifier_key {
			Some(installed) if *installed != key => {
				rejected("a different verifier key is already installed".into())
			},
			_ => {
				self.verifier_key = Some(key);
				Outcome::Success
			},
		}
	}

	/// Trusted in this PoC (see the crate docs); only checked to be a keyset commitment, with set
	/// ids that never decrease (the same id again only with the same commitment).
	fn set_keyset_commitment(&mut self, set_id: u64, commitment: Vec<u8>) -> Outcome {
		let size = match apk::keyset_size(&commitment) {
			Ok(n) => n,
			Err(e) => return rejected(format!("not a keyset commitment: {e}")),
		};
		if let Some(installed) = &self.keyset {
			if set_id < installed.set_id {
				return rejected(format!(
					"set {set_id} is older than the installed set {}",
					installed.set_id
				));
			}
			if set_id == installed.set_id && commitment != installed.commitment {
				return rejected(format!("set {set_id} already has another keyset commitment"));
			}
		}
		self.keyset = Some(Keyset { set_id, commitment, size });
		Outcome::Success
	}

	fn submit(&mut self, payload: RelayPayload) -> Outcome {
		match self.verify(&payload) {
			Ok(info) => {
				self.latest = Some(VerifiedCommitment {
					block: info.block,
					set_id: info.set_id,
					signed_commitment: payload.signed_commitment,
				});
				Outcome::Verified
			},
			Err(reason) => rejected(reason),
		}
	}

	/// The bridge check, cheapest first (see the crate docs). `Err` is the rejection reason.
	/// `Ok` carries the decoded signed commitment.
	fn verify(&self, p: &RelayPayload) -> Result<node::CommitmentInfo, String> {
		let vk = self.verifier_key.as_deref().ok_or("no verifier key installed")?;
		let keyset = self.keyset.as_ref().ok_or("no keyset commitment installed")?;
		let n = keyset.size;

		let info = node::decode_commitment(&p.signed_commitment)
			.map_err(|e| format!("signed commitment: {e}"))?;
		if let Some(latest) = self.latest.as_ref().filter(|l| info.block <= l.block) {
			return Err(format!("#{} is not newer than #{}", info.block, latest.block));
		}
		if info.set_id != keyset.set_id {
			return Err(format!(
				"signed by set {}, the keyset installed is for set {}",
				info.set_id, keyset.set_id
			));
		}

		let (apk_g1, bitmask) =
			apk::public_input_parts(&p.public_input).map_err(|e| format!("public input: {e}"))?;
		if bitmask.len() != n {
			return Err(format!("bitmask of {} bits for {n} validators", bitmask.len()));
		}
		let signers = bitmask.iter().filter(|b| **b).count();
		let threshold = bls::threshold(n);
		if signers < threshold {
			return Err(format!("{signers} signers, below the threshold {threshold} of {n}"));
		}

		let asig_g1 = <[u8; 48]>::try_from(p.asig_g1.as_slice())
			.map_err(|_| format!("asig_G1 is {} bytes, expected 48", p.asig_g1.len()))?;
		let apk_g2 = <[u8; 96]>::try_from(p.apk_g2.as_slice())
			.map_err(|_| format!("apk_G2 is {} bytes, expected 96", p.apk_g2.len()))?;
		match bls::verify_aggregate(&p.signed_commitment, &asig_g1, &apk_g1, &apk_g2) {
			Ok(true) => {},
			Ok(false) => return Err("aggregate signature check failed".into()),
			Err(e) => return Err(format!("aggregate signature: {e}")),
		}

		match apk::verify(vk, &keyset.commitment, &p.public_input, &p.proof) {
			Ok(true) => Ok(info),
			Ok(false) => Err("APK proof does not verify".into()),
			Err(e) => Err(format!("APK proof: {e}")),
		}
	}
}

#[inline]
fn rejected(reason: String) -> Outcome {
	Outcome::Rejected { reason }
}

// ----------------------------------------------------------------------------- the owner thread

/// A call that changes the state, with where to send the answer.
enum Request {
	SetVerifierKey(Vec<u8>, oneshot::Sender<Outcome>),
	SetKeysetCommitment(u64, Vec<u8>, oneshot::Sender<Outcome>),
	Submit(Box<RelayPayload>, oneshot::Sender<Outcome>),
}

/// The owner thread: applies the calls one at a time, in arrival order, and publishes the state
/// after each. Ends when every sender is gone (the server stopped).
fn owner(
	mut requests: mpsc::Receiver<Request>,
	snapshots: watch::Sender<Snapshot>,
	verifier_key: Option<Vec<u8>>,
) {
	let mut state = State::new(verifier_key);
	while let Some(request) = requests.blocking_recv() {
		match request {
			Request::SetVerifierKey(key, reply) => {
				let outcome = state.set_verifier_key(key);
				match &outcome {
					Outcome::Rejected { reason } => {
						tracing::warn!(%reason, "verifier key installation failed")
					},
					_ => tracing::info!("verifier key installed"),
				}
				commit(&state, &snapshots, reply, outcome);
			},
			Request::SetKeysetCommitment(set_id, commitment, reply) => {
				let outcome = state.set_keyset_commitment(set_id, commitment);
				match (&outcome, &state.keyset) {
					(Outcome::Rejected { reason }, _) => {
						tracing::warn!(set_id, %reason, "keyset commitment installation failed")
					},
					// Installed, so `keyset` is the one just set.
					(_, Some(k)) => tracing::info!(
						set_id,
						validator_count = k.size,
						"keyset commitment installed"
					),
					(_, None) => tracing::info!(set_id, "keyset commitment installed"),
				}
				commit(&state, &snapshots, reply, outcome);
			},
			Request::Submit(payload, reply) => {
				// For the log only; a commitment or public input that does not decode is rejected
				// by `submit`.
				let block =
					node::decode_commitment(&payload.signed_commitment).ok().map(|i| i.block);
				let signers = apk::public_input_parts(&payload.public_input)
					.map_or(0, |(_, bitmask)| bitmask.iter().filter(|b| **b).count());
				let outcome = state.submit(*payload);
				match &outcome {
					Outcome::Rejected { reason } => {
						tracing::warn!(block, %reason, "bridge message received; rejected")
					},
					_ => {
						// Verified, so `latest` and `keyset` are set: the set that signed it.
						let set_id = state.latest.as_ref().map_or(0, |l| l.set_id);
						let n = state.keyset.as_ref().map_or(0, |k| k.size);
						tracing::info!(
							block,
							set_id,
							signers = %format!("{signers}/{n}"),
							"bridge message received; APK proof verified"
						)
					},
				}
				commit(&state, &snapshots, reply, outcome);
			},
		}
	}
}

/// Ends an applied call: publishes the state, then answers. Published first, so a caller that
/// reads after its write sees the write. The caller may have gone; the call is applied either way.
fn commit(
	state: &State,
	snapshots: &watch::Sender<Snapshot>,
	reply: oneshot::Sender<Outcome>,
	outcome: Outcome,
) {
	snapshots.send_replace(state.snapshot());
	let _ = reply.send(outcome);
}

// ---------------------------------------------------------------------------------- the server

struct Context {
	requests: mpsc::Sender<Request>,
	snapshot: watch::Receiver<Snapshot>,
}

/// Starts the owner thread, holding `verifier_key`, and the JSON-RPC server on `listen`. Returns
/// the bound address, the server, and a snapshot receiver whose `changed()` fails once the owner
/// has stopped.
async fn start(
	listen: SocketAddr,
	verifier_key: Option<Vec<u8>>,
) -> Result<(SocketAddr, ServerHandle, watch::Receiver<Snapshot>), Box<dyn std::error::Error>> {
	let (requests, rx) = mpsc::channel(64);
	let (snapshots, snapshot) = watch::channel(Snapshot::default());
	std::thread::Builder::new()
		.name("owner".into())
		.spawn(move || owner(rx, snapshots, verifier_key))?;
	let owner_alive = snapshot.clone();

	let mut module = RpcModule::new(Context { requests, snapshot });
	module.register_async_method(SET_VERIFIER_KEY, |params, ctx, _| async move {
		let key = decode_hex(&params.one::<String>()?)?;
		call(&ctx, |reply| Request::SetVerifierKey(key, reply)).await
	})?;
	module.register_async_method(SET_KEYSET_COMMITMENT, |params, ctx, _| async move {
		let (set_id, hex): (u64, String) = params.parse()?;
		let commitment = decode_hex(&hex)?;
		call(&ctx, |reply| Request::SetKeysetCommitment(set_id, commitment, reply)).await
	})?;
	module.register_async_method(SUBMIT, |params, ctx, _| async move {
		let payload: RelayPayload = params.one()?;
		call(&ctx, |reply| Request::Submit(Box::new(payload), reply)).await
	})?;
	// Reads answer from the last published snapshot, without queuing behind the owner thread.
	module.register_method(STATUS, |_, ctx, _| {
		let s = ctx.snapshot.borrow();
		Ok::<_, ErrorObjectOwned>(Status {
			set_id: s.keyset.map(|(id, _)| id),
			keyset_size: s.keyset.map(|(_, n)| n),
			last_block: s.latest.as_ref().map(|l| l.block),
		})
	})?;
	module.register_method(GET_COMMITMENT, |_, ctx, _| {
		Ok::<_, ErrorObjectOwned>(ctx.snapshot.borrow().latest.clone())
	})?;

	let server = Server::builder().build(listen).await?;
	let addr = server.local_addr()?;
	Ok((addr, server.start(module), owner_alive))
}

/// Queues a call for the owner thread and waits for its answer.
async fn call(
	ctx: &Context,
	request: impl FnOnce(oneshot::Sender<Outcome>) -> Request,
) -> Result<Outcome, ErrorObjectOwned> {
	let (reply, answer) = oneshot::channel();
	let stopped = || ErrorObjectOwned::owned(-32603, "light client stopped", None::<()>);
	ctx.requests.send(request(reply)).await.map_err(|_| stopped())?;
	answer.await.map_err(|_| stopped())
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, ErrorObjectOwned> {
	// `0x…` or bare hex, as the relayer's own `hex_bytes` accepts.
	hex::decode(hex.strip_prefix("0x").unwrap_or(hex)).map_err(|e| {
		ErrorObjectOwned::owned(-32602, format!("invalid params: bad hex: {e}"), None::<()>)
	})
}

/// The compressed verifier key (what `apk::verify` takes) from a setup file, read from its
/// `verifier_key` field only: the powers are neither read nor checked. Checks the format and the
/// curve, and that each point is on its curve, in its subgroup and not the point at infinity.
fn load_verifier_key(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
	let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
	if value["format"] != FORMAT {
		return Err(format!("format {}, expected {FORMAT:?}", value["format"]).into());
	}
	if value["curve"] != CURVE {
		return Err(format!("curve {}, expected {CURVE:?}", value["curve"]).into());
	}
	let field = value.get_mut("verifier_key").ok_or("no verifier_key")?;
	let vk: VerifierKeyBe = serde_json::from_value(field.take())?;
	let vk = RawKzgVerifierKey::<BW6_767> {
		g1: decode_point::<g1::Config>(&vk.g1, "g1")?,
		g2: decode_point::<g2::Config>(&vk.g2, "g2")?,
		tau_in_g2: decode_point::<g2::Config>(&vk.tau_g2, "tau_g2")?,
	};
	let mut key = Vec::with_capacity(vk.compressed_size());
	vk.serialize_compressed(&mut key)?;
	apk::check_verifier_key(&key)?;
	Ok(key)
}

/// Decodes `verifier_key.<what>`, refusing the point at infinity.
fn decode_point<P: SWCurveConfig<BaseField = Fq>>(
	bytes: &PointBE,
	what: &str,
) -> Result<Affine<P>, String> {
	let point =
		ark_point_from_point_be::<P>(bytes).map_err(|e| format!("verifier_key.{what}: {e}"))?;
	if point.is_zero() {
		return Err(format!("verifier_key.{what}: the point at infinity"));
	}
	Ok(point)
}

#[cfg(test)]
#[path = "rust_light_client/tests.rs"]
mod tests;
