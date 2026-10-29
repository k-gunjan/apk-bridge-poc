// SPDX-License-Identifier: Apache-2.0

//! Runs the relayer: the source task feeding the relay, until a signal or a fatal error.
//!
//! - The source ([`node::run_source`]) runs as its own task and reconnects by itself.
//! - The relay handles one justification at a time on this task. One it hands back
//!   ([`Handled::Retry`], the node connection dropped) is retried after a backoff (1 s → 30 s)
//!   before any later one, so none is lost and the order holds.
//! - Ctrl-C or SIGTERM cancel [`run`]'s token: the source stops, the relay finishes the
//!   justification in hand (its store write included) and [`run`] returns `Ok`. A cancel during a
//!   retry's backoff stops at once; that justification is not recorded, so the next start
//!   backfills it. (During startup, before the handler is installed, a signal has its default
//!   effect and ends the process.)
//! - A [`Fatal`] error from the relay stops the source and is returned. If the source task stops
//!   on its own (it only does so by panicking), that is [`Stopped::SourceEnded`].

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
	node::{self, Backoff, NodeClient},
	relay::{Fatal, Handled, Relay},
	sink::Sink,
};

/// How many received justifications may wait for the relay. Proving is far faster than BEEFY
/// finalizes (one every ~48 s), so this only absorbs a backfill burst.
const QUEUE: usize = 64;

/// Why [`run`] stopped with an error.
#[derive(Debug, thiserror::Error)]
pub enum Stopped {
	/// The relay hit an unrecoverable error.
	#[error(transparent)]
	Fatal(#[from] Fatal),
	/// The source task ended without being cancelled.
	#[error("the BEEFY source task stopped unexpectedly")]
	SourceEnded,
}

/// Relays from `node` until `cancel` fires (`Ok`) or an error stops it.
pub async fn run<S: Sink>(
	node: NodeClient,
	mut relay: Relay<S>,
	max_backfill: u32,
	cancel: CancellationToken,
) -> Result<(), Stopped> {
	let (tx, mut rx) = mpsc::channel(QUEUE);
	let source_cancel = cancel.child_token();
	let source = tokio::spawn(node::run_source(
		node,
		relay.last_block(),
		max_backfill,
		tx,
		source_cancel.clone(),
		Backoff::default(),
	));

	let result = loop {
		// The cancellation is checked between justifications and during a retry's backoff, never
		// while one is being handled: that one is finished first.
		let next = tokio::select! {
			biased;
			_ = cancel.cancelled() => break Ok(()),
			next = rx.recv() => next,
		};
		match next {
			Some(j) => match handle_with_retry(&mut relay, j, &cancel).await {
				Ok(true) => {},
				Ok(false) => break Ok(()),
				Err(e) => break Err(Stopped::Fatal(e)),
			},
			// The source holds the sender and only returns when cancelled. Cancelling `cancel`
			// cancels the source too (a child token), so a closed channel after a cancel is a
			// normal stop.
			None if cancel.is_cancelled() => break Ok(()),
			None => break Err(Stopped::SourceEnded),
		}
	};

	source_cancel.cancel();
	if let Err(e) = source.await {
		tracing::error!(error = %e, "BEEFY source task failed");
	}
	tracing::info!(
		last_block = relay.last_block(),
		"relay loop ended; a restart resumes after last_block"
	);
	result
}

/// Hands `j` to the relay until it is done with it, waiting a backoff between attempts while it
/// hands it back. `Ok(false)` if `cancel` fired during a wait.
async fn handle_with_retry<S: Sink>(
	relay: &mut Relay<S>,
	mut j: node::Justification,
	cancel: &CancellationToken,
) -> Result<bool, Fatal> {
	let mut backoff = Backoff::default();
	loop {
		match relay.handle(j).await? {
			Handled::Done => return Ok(true),
			Handled::Retry(again) => {
				if !backoff.wait(cancel).await {
					return Ok(false);
				}
				j = again;
			},
		}
	}
}

/// Waits for Ctrl-C or SIGTERM. If a handler cannot be installed, that is logged and the other
/// signal still works.
pub async fn shutdown_signal() {
	let ctrl_c = async {
		if let Err(e) = tokio::signal::ctrl_c().await {
			tracing::error!(error = %e, "cannot listen for Ctrl-C");
			std::future::pending::<()>().await;
		}
	};
	#[cfg(unix)]
	let terminate = async {
		match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
			Ok(mut sigterm) => {
				sigterm.recv().await;
			},
			Err(e) => {
				tracing::error!(error = %e, "cannot listen for SIGTERM");
				std::future::pending::<()>().await;
			},
		}
	};
	#[cfg(not(unix))]
	let terminate = std::future::pending::<()>();
	tokio::select! {
		_ = ctrl_c => tracing::info!("Ctrl-C received; shutting down"),
		_ = terminate => tracing::info!("SIGTERM received; shutting down"),
	}
}
