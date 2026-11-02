// SPDX-License-Identifier: Apache-2.0

//! gen-chainspec: westend-local chain spec with N dev validators and BLS BEEFY keys.
//!
//! 1. `polkadot build-spec --chain <base> --disable-default-bootnode` -> plain.json
//! 2. check our derivation against the base spec's own session keys (Alice, Bob)
//! 3. patch session.keys and staking for Alice..<N> -> patched.json
//! 4. `polkadot build-spec --chain patched.json --raw --disable-default-bootnode` -> raw.json
//! 5. write authorities.json (per-validator keys, BEEFY key split into ecdsa/pk_G1/pk_G2)
//!
//! Run each node with `--chain raw.json --<name>` so its keystore holds the same keys.

use std::{
	fs,
	path::{Path, PathBuf},
	process::Command,
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde_json::{Value, json};

#[derive(Parser)]
#[command(about = "Generate a westend-local chain spec with N dev validators (Alice..Ferdie)")]
struct Args {
	/// Path to the polkadot binary (built with `bls-beefy-experimental`).
	#[arg(long, env = "POLKADOT_BIN", default_value = "polkadot")]
	polkadot: PathBuf,
	/// Number of validators, taken in order from Alice, Bob, Charlie, Dave, Eve, Ferdie.
	#[arg(short = 'n', long, default_value_t = 5)]
	validators: usize,
	/// Base chain to patch.
	#[arg(long, default_value = "westend-local")]
	chain: String,
	/// Output directory for plain.json, patched.json, raw.json and authorities.json (a relative
	/// path is from the current directory; the default suits running from the repository root).
	#[arg(short, long, default_value = "network/run/chainspec")]
	out: PathBuf,
}

fn build_spec(polkadot: &Path, chain: &str, raw: bool) -> Result<Vec<u8>> {
	let mut cmd = Command::new(polkadot);
	cmd.args(["build-spec", "--chain", chain, "--disable-default-bootnode"]);
	if raw {
		cmd.arg("--raw");
	}
	let out = cmd.output().with_context(|| format!("failed to run {}", polkadot.display()))?;
	ensure!(
		out.status.success(),
		"{cmd:?} failed ({}):\n{}",
		out.status,
		String::from_utf8_lossy(&out.stderr)
	);
	Ok(out.stdout)
}

fn write_json(path: &Path, v: &Value) -> Result<()> {
	fs::write(path, serde_json::to_vec_pretty(v)?)
		.with_context(|| format!("writing {}", path.display()))
}

fn main() -> Result<()> {
	let args = Args::parse();
	let auths = gen_chainspec::validators(args.validators)?;
	fs::create_dir_all(&args.out)?;
	let plain_path = args.out.join("plain.json");
	let patched_path = args.out.join("patched.json");
	let raw_path = args.out.join("raw.json");

	let plain = build_spec(&args.polkadot, &args.chain, false)?;
	fs::write(&plain_path, &plain)?;
	let mut spec: Value = serde_json::from_slice(&plain).context("plain spec is not JSON")?;

	let checked = gen_chainspec::check_existing_keys(&mut spec)?;
	eprintln!("base spec {}: {checked} existing authorities match our derivation", args.chain);

	gen_chainspec::patch_spec(&mut spec, &auths)?;
	write_json(&patched_path, &spec)?;

	let raw = build_spec(&args.polkadot, patched_path.to_str().context("non-UTF-8 path")?, true)?;
	let raw_spec: Value = serde_json::from_slice(&raw).context("raw spec is not JSON")?;
	ensure!(raw_spec.pointer("/genesis/raw/top").is_some(), "raw spec has no genesis.raw.top");
	fs::write(&raw_path, &raw)?;

	write_json(
		&args.out.join("authorities.json"),
		&json!({
			"chain": args.chain,
			"chain_spec": raw_path,
			"validators": auths.iter().map(|a| a.summary_json()).collect::<Vec<_>>(),
		}),
	)?;

	for a in &auths {
		eprintln!("  {:<8} stash {}", a.seed, a.stash);
	}
	println!("{}", raw_path.display());
	Ok(())
}
