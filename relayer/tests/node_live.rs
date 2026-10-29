// SPDX-License-Identifier: Apache-2.0

//! Live checks of `node` (and `bls` on its output) against the local network:
//!
//! ```bash
//! network/start-network.sh --full-node
//! cargo test --test node_live -- --ignored --test-threads=1
//! network/stop-network.sh
//! ```
//!
//! `NODE_URL` overrides the node (default: the archive full node, `ws://127.0.0.1:9949`).
//! `node_restart_*` stops that node for a minute and starts it again (`network/node-ctl.sh`).

use std::time::Duration;

use apk_relayer::{
	bls::{self, Key},
	node::{self, Backoff, Justification, NodeClient, Origin},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn url() -> String {
	std::env::var("NODE_URL").unwrap_or_else(|_| "ws://127.0.0.1:9949".into())
}

async fn client() -> NodeClient {
	NodeClient::connect(&url()).await.expect("connect (is network/start-network.sh running?)")
}

/// Decodes a justification, looks up its validator set at its block, and aggregates and checks the
/// signatures with `bls`, and checks that at least BEEFY's threshold signed. Returns the signer
/// count.
async fn check(client: &NodeClient, j: &Justification) -> usize {
	let d = node::decode_justification(&j.proof).expect("decodes");
	assert_eq!(d.block, j.block);
	let set = client.validator_set(j.hash, d.set_id).await.expect("validator set");
	d.check_against(&set).expect("set matches");
	let keys: Vec<Key> = set.validators.iter().map(|k| Key::from_paired(k).expect("key")).collect();
	let agg =
		bls::aggregate(&keys, &d.signatures, &d.signed_commitment).expect("aggregate verifies");
	assert_eq!(
		bls::verify_aggregate(&d.signed_commitment, &agg.asig_g1, &agg.apk_g1, &agg.apk_g2),
		Ok(true)
	);
	let signed = agg.bitmask.iter().filter(|b| **b).count();
	let n = set.validators.len();
	assert!(signed >= bls::threshold(n), "#{}: {signed}/{n} signers", j.block);
	signed
}

/// About a minute of the source loop from a recent point: blocks strictly increasing, and every
/// item decodes, has its validator set, and its signatures aggregate and verify.
#[tokio::test]
#[ignore = "needs the local network"]
async fn source_streams_verifiable_justifications() {
	let c = client().await;
	let (head, _) = c.beefy_finalized_head().await.unwrap();
	let (tx, mut rx) = mpsc::channel(64);
	let cancel = CancellationToken::new();
	let task = tokio::spawn(node::run_source(
		c.clone(),
		head.saturating_sub(40),
		1000,
		tx,
		cancel.clone(),
		Backoff::default(),
	));

	let (mut last, mut backfilled, mut live) = (0, 0, 0);
	let deadline = tokio::time::Instant::now() + Duration::from_secs(70);
	while live == 0 || tokio::time::Instant::now() < deadline {
		let j = tokio::time::timeout(Duration::from_secs(120), rx.recv())
			.await
			.expect("a justification within 2 min")
			.expect("source running");
		assert!(j.block > last, "{} after {last}", j.block);
		last = j.block;
		check(&c, &j).await;
		match j.origin {
			Origin::Backfill => backfilled += 1,
			Origin::Live => live += 1,
		}
	}
	println!("backfilled {backfilled}, live {live}, last #{last}");
	assert!(backfilled > 0 && live > 0);
	cancel.cancel();
	task.await.unwrap();
}

/// The node the client is connected to is restarted: the source reconnects, backfills what it
/// missed (at least one item comes from the backfill) and carries on, with no duplicates and in
/// increasing order.
#[tokio::test]
#[ignore = "needs the local network; restarts its full node"]
async fn node_restart_reconnects_and_backfills() {
	let c = client().await;
	let (head, _) = c.beefy_finalized_head().await.unwrap();
	let (tx, mut rx) = mpsc::channel(64);
	let cancel = CancellationToken::new();
	let fast =
		Backoff::new(Duration::from_millis(500), Duration::from_secs(5), Duration::from_secs(60));
	let task = tokio::spawn(node::run_source(c.clone(), head, 1000, tx, cancel.clone(), fast));

	// One live item first, then stop the node for a minute (several justifications are finalized
	// meanwhile) and start it again.
	let first = tokio::time::timeout(Duration::from_secs(120), rx.recv()).await.unwrap().unwrap();
	let ctl = concat!(env!("CARGO_MANIFEST_DIR"), "/../network/node-ctl.sh");
	let run = |cmd: &str| {
		let ok = std::process::Command::new(ctl).args([cmd, "full"]).status().unwrap().success();
		assert!(ok, "node-ctl.sh {cmd} full");
	};
	run("stop");
	tokio::time::sleep(Duration::from_secs(60)).await;
	run("start");

	let mut blocks = vec![first.block];
	let mut backfilled_after_restart = 0;
	while backfilled_after_restart == 0 || blocks.len() < 4 {
		let j = tokio::time::timeout(Duration::from_secs(180), rx.recv())
			.await
			.expect("items after the restart")
			.unwrap();
		assert!(j.block > *blocks.last().unwrap(), "duplicate or out of order: {}", j.block);
		if j.origin == Origin::Backfill {
			backfilled_after_restart += 1;
		}
		check(&c, &j).await;
		blocks.push(j.block);
	}
	println!("blocks {blocks:?}");
	cancel.cancel();
	task.await.unwrap();
}
