// SPDX-License-Identifier: Apache-2.0

//! Dev-validator key derivation and chain-spec patching for a westend-local network with
//! N validators.
//!
//! `polkadot key inspect` and zombienet cannot produce the 177-byte `ecdsa_bls381` BEEFY key,
//! so genesis session keys are derived here, in Rust, the same way
//! `get_authority_keys_from_seed` does in the Westend runtime's genesis presets.
//! The node started with `--<name>` derives the same keys into its keystore from `dev_key_seed`.
//!
//! The on-chain BEEFY authority order is NOT the order given here: the genesis election does not
//! keep it, so with Alice..Eve the runtime reports Charlie, Eve, Alice, Dave, Bob. Consumers must
//! take the order from `BeefyApi_validator_set` and match keys by value.

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::{Value, json};
use sp_core::{Pair, crypto::Ss58Codec, ecdsa_bls381, ed25519, hexdisplay::HexDisplay, sr25519};

/// Dev seeds the node understands as `--alice` .. `--ferdie`, in the order they are put in genesis.
/// Their `//<Seed>//stash` accounts are endowed by the westend-local preset.
pub const SEEDS: [&str; 6] = ["Alice", "Bob", "Charlie", "Dave", "Eve", "Ferdie"];

/// Byte layout of the paired BEEFY public key: ecdsa ‖ bls pk_G1 ‖ bls pk_G2.
pub const BEEFY_ECDSA_LEN: usize = 33;
pub const BEEFY_BLS_G1_LEN: usize = 48;
pub const BEEFY_BLS_G2_LEN: usize = 96;

/// Session keys and stash of one dev validator.
#[derive(Clone, Debug)]
pub struct AuthorityKeys {
	pub seed: &'static str,
	pub stash: sr25519::Public,
	pub babe: sr25519::Public,
	pub grandpa: ed25519::Public,
	pub para_validator: sr25519::Public,
	pub para_assignment: sr25519::Public,
	pub authority_discovery: sr25519::Public,
	pub beefy: ecdsa_bls381::Public,
}

fn public<P: Pair>(suri: &str) -> P::Public {
	P::from_string(suri, None).expect("dev seeds are valid SURIs; qed").public()
}

/// Mirrors `get_authority_keys_from_seed(seed)` of the Westend genesis presets.
pub fn authority_keys(seed: &'static str) -> AuthorityKeys {
	let suri = format!("//{seed}");
	AuthorityKeys {
		seed,
		stash: public::<sr25519::Pair>(&format!("//{seed}//stash")),
		babe: public::<sr25519::Pair>(&suri),
		grandpa: public::<ed25519::Pair>(&suri),
		para_validator: public::<sr25519::Pair>(&suri),
		para_assignment: public::<sr25519::Pair>(&suri),
		authority_discovery: public::<sr25519::Pair>(&suri),
		beefy: public::<ecdsa_bls381::Pair>(&suri),
	}
}

/// Keys of the first `n` dev validators.
pub fn validators(n: usize) -> Result<Vec<AuthorityKeys>> {
	ensure!(
		(1..=SEEDS.len()).contains(&n),
		"validator count must be 1..={} (the node only has --alice..--ferdie dev seeds), got {n}",
		SEEDS.len()
	);
	Ok(SEEDS[..n].iter().map(|s| authority_keys(s)).collect())
}

fn hex(bytes: &[u8]) -> String {
	format!("0x{}", HexDisplay::from(&bytes))
}

impl AuthorityKeys {
	fn session_keys_json(&self) -> Value {
		json!({
			"authority_discovery": self.authority_discovery.to_ss58check(),
			"babe": self.babe.to_ss58check(),
			"beefy": self.beefy.to_ss58check(),
			"grandpa": self.grandpa.to_ss58check(),
			"para_assignment": self.para_assignment.to_ss58check(),
			"para_validator": self.para_validator.to_ss58check(),
		})
	}

	/// The `session.keys` entry: (stash, stash, keys), as the preset builds it.
	pub fn session_entry_json(&self) -> Value {
		let stash = self.stash.to_ss58check();
		json!([stash, stash, self.session_keys_json()])
	}

	/// Human/test-readable summary, including the BEEFY key split into its components.
	pub fn summary_json(&self) -> Value {
		let b: &[u8] = self.beefy.as_ref();
		let (ecdsa, bls) = b.split_at(BEEFY_ECDSA_LEN);
		let (g1, g2) = bls.split_at(BEEFY_BLS_G1_LEN);
		json!({
			"name": self.seed,
			"cli_flag": format!("--{}", self.seed.to_lowercase()),
			"stash": self.stash.to_ss58check(),
			"session_keys": self.session_keys_json(),
			"beefy": {
				"public": hex(b),
				"ecdsa": hex(ecdsa),
				"bls_pk_g1": hex(g1),
				"bls_pk_g2": hex(g2),
			},
		})
	}
}

/// The genesis patch (or full config) object of a plain chain spec.
fn genesis_config(spec: &mut Value) -> Result<&mut serde_json::Map<String, Value>> {
	let rg = spec.pointer_mut("/genesis/runtimeGenesis").context(
		"plain chain spec expected (no genesis.runtimeGenesis; did you pass a raw spec?)",
	)?;
	let key = if rg.get("patch").is_some() { "patch" } else { "config" };
	rg.get_mut(key)
		.and_then(Value::as_object_mut)
		.ok_or_else(|| anyhow!("genesis.runtimeGenesis has neither `patch` nor `config` object"))
}

fn section<'a>(
	cfg: &'a mut serde_json::Map<String, Value>,
	name: &str,
) -> Result<&'a mut serde_json::Map<String, Value>> {
	cfg.get_mut(name)
		.and_then(Value::as_object_mut)
		.ok_or_else(|| anyhow!("genesis has no `{name}` section"))
}

/// Checks that the spec's existing session keys are the ones we derive for the same seeds.
/// westend-local ships Alice and Bob, so this pins our derivation to the runtime's.
pub fn check_existing_keys(spec: &mut Value) -> Result<usize> {
	let cfg = genesis_config(spec)?;
	let keys = section(cfg, "session")?
		.get("keys")
		.and_then(Value::as_array)
		.context("session.keys missing")?;
	ensure!(keys.len() <= SEEDS.len(), "unexpected session.keys length {}", keys.len());
	for (i, entry) in keys.iter().enumerate() {
		let ours = authority_keys(SEEDS[i]).session_entry_json();
		if *entry != ours {
			bail!(
				"derived keys for {} differ from the base spec's session.keys[{i}]:\n spec: {entry}\n ours: {ours}",
				SEEDS[i]
			);
		}
	}
	Ok(keys.len())
}

/// Replaces the session keys and the staking validators (stakers, validatorCount, invulnerables)
/// with `auths`.
pub fn patch_spec(spec: &mut Value, auths: &[AuthorityKeys]) -> Result<()> {
	let n = auths.len();
	ensure!(n > 0, "no validators");
	let cfg = genesis_config(spec)?;

	// Every stash must be endowed, or genesis staking panics.
	let endowed: Vec<&str> = section(cfg, "balances")?
		.get("balances")
		.and_then(Value::as_array)
		.context("balances.balances missing")?
		.iter()
		.filter_map(|b| b.get(0).and_then(Value::as_str))
		.collect();
	for a in auths {
		let stash = a.stash.to_ss58check();
		ensure!(endowed.contains(&stash.as_str()), "stash of {} ({stash}) is not endowed", a.seed);
	}

	section(cfg, "session")?
		.insert("keys".into(), auths.iter().map(AuthorityKeys::session_entry_json).collect());

	let staking = section(cfg, "staking")?;
	// Keep the preset's bond so we don't depend on the runtime's currency constants.
	let bond = staking
		.get("stakers")
		.and_then(|s| s.get(0))
		.and_then(|s| s.get(2))
		.cloned()
		.context("staking.stakers[0] bond missing")?;
	let stashes: Vec<String> = auths.iter().map(|a| a.stash.to_ss58check()).collect();
	staking.insert("validatorCount".into(), json!(n));
	staking.insert(
		"stakers".into(),
		stashes.iter().map(|s| json!([s, s, bond, "Validator"])).collect(),
	);
	staking.insert("invulnerables".into(), json!(stashes));

	if let Some(name) = spec.get_mut("name") {
		*name = json!(format!("Westend Local Testnet ({n} validators)"));
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	fn base_spec() -> Value {
		let alice = authority_keys("Alice");
		let bob = authority_keys("Bob");
		let endowed: Vec<Value> =
			SEEDS.iter().map(|s| json!([authority_keys(s).stash.to_ss58check(), 1u64])).collect();
		json!({
			"name": "Westend Local Testnet",
			"genesis": { "runtimeGenesis": { "code": "0x00", "patch": {
				"balances": { "balances": endowed },
				"session": { "keys": [alice.session_entry_json(), bob.session_entry_json()] },
				"staking": {
					"validatorCount": 2,
					"stakers": [[alice.stash.to_ss58check(), alice.stash.to_ss58check(), 100, "Validator"]],
					"invulnerables": [],
				},
			}}}
		})
	}

	#[test]
	fn beefy_key_is_paired_177_bytes() {
		let k = authority_keys("Alice");
		let b: &[u8] = k.beefy.as_ref();
		assert_eq!(b.len(), BEEFY_ECDSA_LEN + BEEFY_BLS_G1_LEN + BEEFY_BLS_G2_LEN);
		// The ecdsa half is Alice's well-known compressed BEEFY ecdsa key.
		let ecdsa = public::<sp_core::ecdsa::Pair>("//Alice");
		assert_eq!(&b[..BEEFY_ECDSA_LEN], ecdsa.as_ref() as &[u8]);
	}

	#[test]
	fn validators_bounds() {
		assert!(validators(0).is_err());
		assert!(validators(7).is_err());
		assert_eq!(validators(5).unwrap().iter().map(|k| k.seed).collect::<Vec<_>>(), SEEDS[..5]);
	}

	#[test]
	fn patches_five_validators() {
		let mut spec = base_spec();
		assert_eq!(check_existing_keys(&mut spec).unwrap(), 2);
		patch_spec(&mut spec, &validators(5).unwrap()).unwrap();
		let p = &spec["genesis"]["runtimeGenesis"]["patch"];
		assert_eq!(p["session"]["keys"].as_array().unwrap().len(), 5);
		assert_eq!(p["staking"]["validatorCount"], 5);
		assert_eq!(p["staking"]["stakers"].as_array().unwrap().len(), 5);
		assert_eq!(p["staking"]["stakers"][4][2], 100);
		assert_eq!(p["staking"]["invulnerables"][4], authority_keys("Eve").stash.to_ss58check());
		// Idempotent w.r.t. the check: the patched spec now matches Alice..Eve.
		assert_eq!(check_existing_keys(&mut spec).unwrap(), 5);
	}

	#[test]
	fn rejects_unendowed_stash() {
		let mut spec = base_spec();
		spec["genesis"]["runtimeGenesis"]["patch"]["balances"]["balances"] = json!([]);
		assert!(patch_spec(&mut spec, &validators(2).unwrap()).is_err());
	}

	#[test]
	fn rejects_raw_spec() {
		let mut raw = json!({ "genesis": { "raw": { "top": {} } } });
		assert!(patch_spec(&mut raw, &validators(1).unwrap()).is_err());
	}
}
