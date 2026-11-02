// SPDX-License-Identifier: Apache-2.0

//! The relayer binary: reads BEEFY justifications from a node, proves them and submits them to a
//! sink (the light client). Exit status 0 after Ctrl-C/SIGTERM; 1 on any error (at startup or
//! while relaying) or on a second signal.

use std::{io::IsTerminal, process::ExitCode};

use apk_relayer::{
	apk::{DEFAULT_SEED, Setup},
	node::NodeClient,
	relay::Relay,
	sink::RpcSink,
	store::{self, Store},
	supervisor,
};
use clap::Parser;
use tokio_util::sync::CancellationToken;

/// Relays BEEFY BLS justifications as APK proofs.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Args {
	/// The node's WebSocket RPC endpoint (an archive node, so old blocks can be queried).
	#[arg(long, env = "APK_NODE_URL", default_value = "ws://127.0.0.1:9949")]
	node_url: String,
	/// The sink's WebSocket RPC endpoint (the light client).
	#[arg(long, env = "APK_SINK_URL", default_value = "ws://127.0.0.1:9955")]
	sink_url: String,
	/// Seed of the INSECURE setup. The verifier key comes from it and is installed on the sink on
	/// the relayer's word; in production a real setup will be used instead of creating using seed.
	#[arg(long, env = "APK_SEED", default_value_t = DEFAULT_SEED)]
	seed: u64,
	/// The largest validator set the setup is made for (rounded up to the next supported size).
	/// A larger set stops the relayer: restart it with a larger value.
	#[arg(long, env = "APK_SETUP_MAX_KEYSET_SIZE", default_value_t = 128)]
	setup_max_keyset_size: usize,
	/// At most this many of the latest blocks are scanned for stored justifications after a
	/// (re)connect (0: none).
	#[arg(long, env = "APK_MAX_BACKFILL", default_value_t = 1000)]
	max_backfill: u32,
	/// Log filter, e.g. `info` or `info,apk_relayer::node=debug` (`RUST_LOG` overrides it).
	#[arg(long, default_value = "info")]
	log: String,
}

#[tokio::main]
async fn main() -> ExitCode {
	let args = Args::parse();
	let filter = tracing_subscriber::EnvFilter::try_from_default_env()
		.or_else(|_| tracing_subscriber::EnvFilter::try_new(&args.log));
	match filter {
		Ok(filter) => tracing_subscriber::fmt()
			.with_env_filter(filter)
			// No colour codes when stdout is redirected to a file.
			.with_ansi(std::io::stdout().is_terminal())
			.init(),
		Err(e) => {
			eprintln!("invalid --log filter {:?}: {e}", args.log);
			return ExitCode::FAILURE;
		},
	}
	match run(args).await {
		Ok(()) => ExitCode::SUCCESS,
		Err(e) => {
			tracing::error!("{e}");
			ExitCode::FAILURE
		},
	}
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
	// CPU work, kept off the async workers.
	let setup = tokio::task::block_in_place(|| Setup::new(args.seed, args.setup_max_keyset_size))?;
	tracing::warn!(
		seed = args.seed,
		max_keyset_size = setup.max_keyset_size(),
		"INSECURE PoC: anyone who knows the seed can forge proofs, and the verifier key and \
		 keysets are installed on the relayer's word (no governance or APK-proof handover)"
	);
	let store = Store::open(store::FILE)?;
	tracing::info!(store = %store.path().display(), last_block = store.state().last_block, "store opened");
	let node = NodeClient::connect(&args.node_url).await?;
	let sink = RpcSink::connect(&args.sink_url).await?;
	tracing::info!(node = %args.node_url, verifier = %args.sink_url, "connected to the node and the verifier (sink):");

	let cancel = CancellationToken::new();
	// The first signal stops after the justification in hand; a second one stops at once.
	let signal = tokio::spawn({
		let cancel = cancel.clone();
		async move {
			supervisor::shutdown_signal().await;
			cancel.cancel();
			supervisor::shutdown_signal().await;
			tracing::warn!("second signal: exiting without waiting");
			std::process::exit(1);
		}
	});
	let relay = Relay::new(node.clone(), sink, setup, store);
	let result = supervisor::run(node, relay, args.max_backfill, cancel).await;
	signal.abort();
	result?;
	tracing::info!("relayer stopped");
	Ok(())
}
