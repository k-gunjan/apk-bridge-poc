// SPDX-License-Identifier: Apache-2.0

//! The relayer binary: reads BEEFY justifications from a node, proves them and submits them to a
//! sink: the light client, or with `--contract-address` the Solidity verifier on an EVM node. Exit
//! status 0 after Ctrl-C/SIGTERM; 1 on any error (at startup or
//! while relaying) or on a second signal.

use std::{io::IsTerminal, path::PathBuf, process::ExitCode};

use apk_relayer::{
	apk::{DEFAULT_SEED, Setup, bw6_767::setup::DEFAULT_SETUP_FILE},
	node::NodeClient,
	relay::Relay,
	sink::{
		RpcSink, Sink,
		solidity::{self, SoliditySink},
	},
	store::{self, Store},
	supervisor,
};
use clap::Parser;
use tokio_util::sync::CancellationToken;

/// Arguments of the relayer.
#[derive(clap::Args, Debug)]
struct RelayArgs {
	/// The node's WebSocket RPC endpoint (an archive node, so old blocks can be queried).
	#[arg(long, env = "APK_NODE_URL", default_value = "ws://127.0.0.1:9949")]
	node_url: String,
	/// The sink's WebSocket RPC endpoint: the light client, or the EVM node with
	/// `--contract-address`.
	#[arg(long, env = "APK_SINK_URL", default_value = "ws://127.0.0.1:9955")]
	sink_url: String,
	/// The verifier contract on the EVM node at `--sink-url`. When given, the relayer submits to
	/// it instead of the light client.
	#[arg(long, env = "APK_CONTRACT_ADDRESS")]
	contract_address: Option<String>,
	/// Where the Solidity sink writes each transaction's arguments as JSON. The owner's key is
	/// not an argument: it is `PRIVATE_KEY` or `MNEMONIC` from `.env`.
	#[arg(long, env = "TX_DATA_DIR", default_value = "tx_data")]
	tx_data_dir: PathBuf,
	/// At most this many of the latest blocks are scanned for stored justifications after a
	/// (re)connect (0: none).
	#[arg(long, env = "APK_MAX_BACKFILL", default_value_t = 1000)]
	max_backfill: u32,
	/// The setup file, made by `generate-setup`.
	#[arg(long, env = "APK_SETUP_FILE", default_value = DEFAULT_SETUP_FILE)]
	setup_file: PathBuf,
}

#[derive(clap::Args, Debug)]
struct GenerateArgs {
	/// Seed of the setup.
	#[arg(long, env = "APK_SEED", default_value_t = DEFAULT_SEED)]
	seed: u64,
	/// The largest validator set the setup is made for (rounded up to what the domain holds).
	#[arg(long, env = "APK_SETUP_MAX_KEYSET_SIZE", default_value_t = 128)]
	max_keyset_size: usize,
	/// Where to write the setup.
	#[arg(long, default_value = DEFAULT_SETUP_FILE)]
	out: PathBuf,
	/// Overwrite `out` if it exists.
	#[arg(long)]
	force: bool,
}

/// Relays BEEFY BLS justifications as APK proofs.
#[derive(Parser, Debug)]
#[command(version, about, args_conflicts_with_subcommands = true)]
struct Cli {
	#[command(subcommand)]
	command: Option<Command>,
	#[command(flatten)]
	relay: RelayArgs,
	/// Log filter, e.g. `info` or `info,apk_relayer::node=debug` (`RUST_LOG` overrides it).
	#[arg(long, global = true, default_value = "info")]
	log: String,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
	/// Generate a seeded setup, save it, and exit.
	GenerateSetup(GenerateArgs),
}

#[tokio::main]
async fn main() -> ExitCode {
	let cli = Cli::parse();
	let filter = tracing_subscriber::EnvFilter::try_from_default_env()
		.or_else(|_| tracing_subscriber::EnvFilter::try_new(&cli.log));
	match filter {
		Ok(filter) => tracing_subscriber::fmt()
			.with_env_filter(filter)
			// No colour codes when stdout is redirected to a file.
			.with_ansi(std::io::stdout().is_terminal())
			.init(),
		Err(e) => {
			eprintln!("invalid --log filter {:?}: {e}", cli.log);
			return ExitCode::FAILURE;
		},
	}
	let result = match cli.command {
		Some(Command::GenerateSetup(args)) => generate_setup(args),
		None => run(cli.relay).await,
	};
	match result {
		Ok(()) => ExitCode::SUCCESS,
		Err(e) => {
			tracing::error!("{e}");
			ExitCode::FAILURE
		},
	}
}

/// `generate-setup`: makes the setup, saves it, and prints what a verifier needs.
fn generate_setup(args: GenerateArgs) -> Result<(), Box<dyn std::error::Error>> {
	if args.out.exists() && !args.force {
		return Err(format!("{} exists; pass --force to overwrite it", args.out.display()).into());
	}
	tracing::warn!(
		seed = args.seed,
		"INSECURE setup: anyone who knows the seed can forge proofs; proof of concept only"
	);
	// CPU work, kept off the async workers.
	let setup = tokio::task::block_in_place(|| Setup::new(args.seed, args.max_keyset_size))?;
	setup.save(&args.out)?;
	tracing::info!(
		file = %args.out.display(),
		max_keyset_size = setup.max_keyset_size(),
		verifier_key = %format!("0x{}", hex::encode(setup.verifier_key())),
		verifier_key_uncompressed_be =
			%format!("0x{}", hex::encode(setup.verifier_key_uncompressed_be())),
		"setup written"
	);
	Ok(())
}

/// Relaying: loads the setup, then runs until a signal or an error.
async fn run(args: RelayArgs) -> Result<(), Box<dyn std::error::Error>> {
	if !args.setup_file.exists() {
		return Err(format!(
			"no setup file at {0}; make one with `apk-relayer generate-setup --out {0}`",
			args.setup_file.display()
		)
		.into());
	}

	// CPU work (subgroup and consistency checks), kept off the async workers.
	let setup = tokio::task::block_in_place(|| Setup::load(&args.setup_file))?;

	tracing::warn!(
		file = %args.setup_file.display(),
		max_keyset_size = setup.max_keyset_size(),
		"INSECURE PoC: the setup comes from a seed, so anyone who knows it can forge proofs; the \
		 light client trusts the verifier key in the setup file, and keysets are installed on \
		 the relayer's word (no governance or APK-proof handover)"
	);
	// The contract owner's key, checked before anything connects.
	let signer = args.contract_address.as_ref().map(|_| solidity::signer_from_env()).transpose()?;
	let store = Store::open(store::FILE)?;
	tracing::info!(store = %store.path().display(), last_block = store.state().last_block, "store opened");
	let node = NodeClient::connect(&args.node_url).await?;
	match &args.contract_address {
		Some(contract) => {
			let signer = signer.expect("set with the contract address");
			let sink =
				SoliditySink::connect(&args.sink_url, contract, signer, args.tx_data_dir).await?;
			tracing::info!(node = %args.node_url, verifier = %args.sink_url, %contract, "connected to the node and the verifier contract (sink):");
			relay(node, sink, setup, store, args.max_backfill).await
		},
		None => {
			let sink = RpcSink::connect(&args.sink_url).await?;
			tracing::info!(node = %args.node_url, verifier = %args.sink_url, "connected to the node and the verifier (sink):");
			relay(node, sink, setup, store, args.max_backfill).await
		},
	}
}

/// Relays to `sink` until a signal or an error.
async fn relay<S: Sink>(
	node: NodeClient,
	sink: S,
	setup: Setup,
	store: Store,
	max_backfill: u32,
) -> Result<(), Box<dyn std::error::Error>> {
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
	let result = supervisor::run(node, relay, max_backfill, cancel).await;
	signal.abort();
	result?;
	tracing::info!("relayer stopped");
	Ok(())
}
