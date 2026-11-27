// SPDX-License-Identifier: Apache-2.0
//! NET-RENDEZVOUS item 2 (§3.8.4 item 6): `min-cli run --server --expect-id`
//! relies on [`resolve_via_path_request_with_retries`] — the same mechanism by which
//! `min send --to` without `--to-pub` already resolves the public key of the
//! recipient. This test checks the mechanism itself over real TCP, not only the fact that
//! `min-cli` calls it: the path through a single `TcpAnnounceClient`
//! (rather than a full `node_loop`) is not covered anywhere else in the test suite —
//! `path_request_answer_2node.rs` checks the same answering station, but the
//! resolver on the client side does not take part there.
//!
//! ## Scenario
//!
//! Bob is brought up with a full `node_loop` (the only way to answer a
//! PathRequest with Bob's own self-announce — this logic is inside node_loop, and
//! not in `TcpAnnounceClient`). The periodic self-announce is muted
//! (`self_interval_secs` = 1 hour), otherwise the test would turn green even without a
//! PathRequest answer — the same isolation as in `path_request_answer_2node.rs`.
//!
//! Alice is a bare `TcpAnnounceClient::connect`, exactly what `min-cli`
//! uses in `run_client`/`send`, and not `node_loop`.
//!
//! Two cases:
//! - `id` matches Bob's dest_hash → it resolves, and the returned
//!   `PublicIdentity` matches Bob's identity.
//! - `id` is a random hash that nobody holds → a timeout (fail-closed): exactly
//!   this is what `run_client` turns into a connection refusal with a visible error.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::pathfinder::{resolve_via_path_request_with_retries, PathfinderError};
use min_node::{node_loop, NodeContext};
use min_store::Store;
use min_transport::{serve, TcpAnnounceClient};
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Mute the periodic self-announce — see the header of the file and
/// `path_request_answer_2node.rs::no_periodic_announce_config`.
fn no_periodic_announce_config() -> Config {
    // TASK-626, class "permanent address": `--expect-id` resolves a server by its permanent
    // address.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 3600;
    c
}

/// `PrivateIdentity` is deliberately not `Clone` (SEC-4, zeroize) — outward we hand
/// only the bytes of the public key, and those are compared in the test.
async fn spawn_bob() -> (
    String,
    [u8; 64],
    [u8; min_identity::ADDRESS_LEN],
    CancellationToken,
) {
    let bob = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let (addr, pub_bytes, cancel) = spawn_node(bob, bob_lxmf.clone()).await;
    (addr, pub_bytes, bob_lxmf.hash, cancel)
}

/// Full `node_loop` answering under `lxmf` — which may name an address that
/// is not the hash of `me` (the TASK-207 impostor).
async fn spawn_node(
    me: PrivateIdentity,
    lxmf: Destination,
) -> (String, [u8; 64], CancellationToken) {
    let bob = me;
    let bob_pub_bytes = bob.public().to_bytes();
    let bob_lxmf = lxmf;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("rendezvous-bob"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: no_periodic_announce_config(),
        events_tx: None,
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    tokio::spawn(async move { node_loop(server, ctx_b).await });

    (bob_addr, bob_pub_bytes, cancel_b)
}

/// Success case: the `id` from the link matches whoever answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expect_id_matching_dest_resolves_and_verifies() {
    let (bob_addr, bob_pub_bytes, bob_dest_hash, cancel_b) = spawn_bob().await;

    let mut alice_client = TcpAnnounceClient::connect(&bob_addr, None)
        .await
        .expect("alice connect");

    let resolved = resolve_via_path_request_with_retries(
        &mut alice_client,
        bob_dest_hash,
        Duration::from_secs(3),
    )
    .await
    .expect("the id from the link must be confirmed by a path-response from Bob");

    // Execution evidence: the check is not by the fact of Ok(_), but by the concrete
    // content — the returned key must be EXACTLY Bob's key, not
    // just 'some verified announce'.
    assert_eq!(
        resolved.to_bytes(),
        bob_pub_bytes,
        "the resolved identity must match Bob's identity"
    );
    // TASK-207: the address is bound by part A, so the ML-DSA key is known.
    assert!(resolved.is_pq_bound(), "the resolved identity is PQ-bound");
    assert_eq!(
        Destination::single_input(&resolved, "lxmf", &["delivery"])
            .unwrap()
            .hash,
        bob_dest_hash,
        "the resolved keys hash to the address from the link"
    );

    cancel_b.cancel();
}

/// Fail-closed case: the `id` belongs to no one on the link → a timeout, not a
/// silent 'continue without checking'. This is exactly what `run_client` turns into
/// `anyhow::bail!` ('node not confirmed').
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expect_id_for_unrelated_dest_times_out() {
    let (bob_addr, _bob, _bob_dest_hash, cancel_b) = spawn_bob().await;

    let mut alice_client = TcpAnnounceClient::connect(&bob_addr, None)
        .await
        .expect("alice connect");

    // A hash that nobody on the line answers: not Bob's dest, and Bob does not
    // relay third parties' announces in this scenario (there are none).
    let unrelated_hash = [0x42u8; min_identity::ADDRESS_LEN];

    let result = resolve_via_path_request_with_retries(
        &mut alice_client,
        unrelated_hash,
        Duration::from_millis(500),
    )
    .await;

    assert!(
        result.is_err(),
        "an irrelevant id must fail to confirm, not pass silently"
    );

    cancel_b.cancel();
}

/// TASK-207: a node that is NOT the one the link names answers the
/// path-request with an announce that carries the named `dest_hash` under
/// its own key. The signature is valid (it signs its own claim), so the
/// resolver must still refuse: the address is not the hash of that key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expect_id_rejects_an_announce_with_the_named_dest_under_another_key() {
    use min_packet::announce::AnnouncePacket;
    use min_transport::{IncomingPacket, ServerEvent};

    // Bob exists only as the address in the link; he is not on the wire.
    let bob = PrivateIdentity::generate();
    let bob_dest_hash = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mallory = PrivateIdentity::generate();
    let mut claim = Destination::single_input(&mallory.public(), "lxmf", &["delivery"]).unwrap();
    claim.hash = bob_dest_hash;
    let forged = AnnouncePacket::build(&mallory, &claim, [7u8; 10], b"");

    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let sender = server.sender();
    // The task keeps the server alive until the test ends: dropping it right
    // after the send would close the connection before the frame leaves.
    let answered = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let answered_in = answered.clone();
    let mallory_task = tokio::spawn(async move {
        while let Some(ev) = server.events.recv().await {
            if let ServerEvent::Packet { from, packet } = ev {
                if matches!(*packet, IncomingPacket::PathRequest(_)) {
                    sender.send_to_peer(from, forged.to_bytes()).await.unwrap();
                    answered_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
    });

    let mut alice_client = TcpAnnounceClient::connect(&addr, None)
        .await
        .expect("alice connect");
    let result = resolve_via_path_request_with_retries(
        &mut alice_client,
        bob_dest_hash,
        Duration::from_millis(500),
    )
    .await;

    // Execution proof: the forged answer really went out.
    assert!(
        answered.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "mallory never saw the path-request"
    );
    let err = result
        .map(|id| id.hex_hash())
        .expect_err("an announce naming Bob's address under Mallory's key must not verify Bob");
    assert!(
        !matches!(err, PathfinderError::PathTimeout { .. }),
        "the path-request was answered, so the refusal comes from the bind: {err}"
    );
    mallory_task.abort();
}

/// TASK-207, the impostor as a full node: Mallory announces Bob's address
/// under her own key and serves a Link and part A under it. Everything she
/// signs is valid; only the address is not the hash of her keys, and that is
/// what the bind must catch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expect_id_rejects_a_node_serving_the_named_dest_under_another_key() {
    let bob = PrivateIdentity::generate();
    let bob_dest_hash = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let mallory = PrivateIdentity::generate();
    let mut claim = Destination::single_input(&mallory.public(), "lxmf", &["delivery"]).unwrap();
    claim.hash = bob_dest_hash;
    let (addr, _mallory_pub, cancel) = spawn_node(mallory, claim).await;

    let mut alice_client = TcpAnnounceClient::connect(&addr, None)
        .await
        .expect("alice connect");
    let err = resolve_via_path_request_with_retries(
        &mut alice_client,
        bob_dest_hash,
        Duration::from_secs(3),
    )
    .await
    .map(|id| id.hex_hash())
    .expect_err("Mallory's keys do not hash to Bob's address");

    // Execution proof: the Link came up and part A arrived; the refusal is
    // the address check, not a lost step before it.
    assert!(
        matches!(err, PathfinderError::AddressMismatch { .. }),
        "expected the address check to refuse, got: {err}"
    );
    cancel.cancel();
}
