// SPDX-License-Identifier: Apache-2.0
//! NET-RENDEZVOUS item 3: fail-closed `id` check of the node on the path that
//! Android actually uses (`NodeApi::start_combined`), not only on the
//! `min-cli` path (`crates/min-node/tests/rendezvous_id_verification.rs`).
//!
//! The same mechanism (`resolve_via_path_request_with_retries`), but here we
//! check that exactly `start_combined` calls it, and that fail-closed
//! literally means "node_loop is not running", not just an `Err` from the call.
//!
//! Bob is a real node via `NodeApi::start_listen` (the full `node_loop`,
//! the only way to answer a PathRequest with its own self-announce).
//! Alice is `NodeApi::start_combined` with `expect_id_hex`.
//!
//! Two cases:
//! - `id` matches Bob's dest_hash → `start_combined` resolves,
//!   Alice is really connected (execution proof: a repeated `start_*`
//!   fails with `AlreadyRunning`, it does not silently pass).
//! - `id` is a random hash that nobody occupies → `start_combined` returns
//!   `Err`, AND Alice is left with no half-started node_loop (execution
//!   proof: `stop()` afterwards returns `NotRunning`, not `Ok(())` for a
//!   live node — otherwise fail-closed would be a fiction, an error report
//!   over a really working unprotected connection).
//!
//! It runs as an ordinary `#[test]` (not `#[tokio::test]`) — `NodeApi::new`
//! creates its own Tokio runtime, and calling it from inside an existing runtime breaks
//! ("Cannot start a runtime from within a runtime"), see `ffi_lifecycle.rs`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use min_ffi::{FfiError, NodeApi, TcpPeer};

#[path = "../../min-transport/tests/support/port.rs"]
mod port;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-start-combined-id-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Silence Bob's periodic self-announce — otherwise the test would turn green even
/// without a PathRequest answer (the announce itself would reach Alice in the narrow window
/// of the test). The same isolation as in `rendezvous_id_verification.rs`.
fn write_slow_announce_config(dir: &std::path::Path) {
    std::fs::write(
        dir.join("config.toml"),
        "[announce]\nself_interval_secs = 3600\n",
    )
    .unwrap();
}

#[test]
fn start_combined_expect_id_matching_dest_connects() {
    let bob_dir = temp_dir("bob-match");
    write_slow_announce_config(&bob_dir);
    let bob = NodeApi::new(bob_dir.to_string_lossy().into_owned(), None).unwrap();
    // TASK-592: Bob is the listening node Alice verifies, a service: it
    // answers for its permanent address. A person's node does not.
    bob.set_personal_announce(true);
    bob.identity_create("bob".to_string(), false).unwrap();

    let alice_dir = temp_dir("alice-match");
    let alice = NodeApi::new(alice_dir.to_string_lossy().into_owned(), None).unwrap();
    alice.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    test_rt.block_on(async {
        let bob_addr = bob
            .start_listen(
                "bob".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("bob start_listen");
        let bob_dest_hash_hex = bob.saved_chat_hash("bob".to_string()).unwrap();

        let result = alice
            .start_combined(
                "alice".to_string(),
                vec![TcpPeer {
                    addr: bob_addr,
                    expect_id_hex: Some(bob_dest_hash_hex),
                    wrapper: None,
                    pin: None,
                    sni: None,
                    alternates: Vec::new(),
                    try_order: Vec::new(),
                }],
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await;
        assert!(
            result.is_ok(),
            "id from the link matching Bob's dest_hash must confirm: {result:?}"
        );

        // Execution proof: the node really runs (not just Ok(_)): a second
        // start must fail with AlreadyRunning, and must not silently pass.
        let err = alice
            .start_combined(
                "alice".to_string(),
                Vec::new(),
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::AlreadyRunning), "got {err:?}");

        alice.stop().await.expect("alice stop");
        bob.stop().await.expect("bob stop");
    });

    std::fs::remove_dir_all(&bob_dir).ok();
    std::fs::remove_dir_all(&alice_dir).ok();
}

#[test]
fn start_combined_expect_id_unrelated_dest_fails_closed_without_half_open_loop() {
    let bob_dir = temp_dir("bob-unrelated");
    write_slow_announce_config(&bob_dir);
    let bob = NodeApi::new(bob_dir.to_string_lossy().into_owned(), None).unwrap();
    bob.identity_create("bob".to_string(), false).unwrap();

    let alice_dir = temp_dir("alice-unrelated");
    let alice = NodeApi::new(alice_dir.to_string_lossy().into_owned(), None).unwrap();
    alice.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    test_rt.block_on(async {
        let bob_addr = bob
            .start_listen(
                "bob".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("bob start_listen");

        // A hash that nobody on the line answers: not Bob's dest, and Bob
        // does not relay third-party announces in this scenario (there are none).
        let unrelated_hash_hex = "42".repeat(min_identity::ADDRESS_LEN);

        let result = alice
            .start_combined(
                "alice".to_string(),
                vec![TcpPeer {
                    addr: bob_addr,
                    expect_id_hex: Some(unrelated_hash_hex),
                    wrapper: None,
                    pin: None,
                    sni: None,
                    alternates: Vec::new(),
                    try_order: Vec::new(),
                }],
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await;
        let err = result.expect_err("an irrelevant id must fail to confirm, not pass");
        assert!(matches!(err, FfiError::Transport(_)), "got {err:?}");

        // Counterfactual for fail-closed: NOT half-open. If connect_persistent
        // had still been called (or node_loop had started somehow before the check),
        // stop() here would return Ok(()) for a live node instead of NotRunning.
        let stop_err = alice.stop().await.unwrap_err();
        assert!(matches!(stop_err, FfiError::NotRunning), "got {stop_err:?}");

        bob.stop().await.expect("bob stop");
    });

    std::fs::remove_dir_all(&bob_dir).ok();
    std::fs::remove_dir_all(&alice_dir).ok();
}

/// A server that is down does not stop the
/// others. Alice lists two dead servers (one plain, one from a link with an
/// `id`) next to Bob's live one; she starts and is running.
#[test]
fn start_combined_starts_on_the_live_server_when_others_are_down() {
    let bob_dir = temp_dir("bob-partial");
    write_slow_announce_config(&bob_dir);
    let bob = NodeApi::new(bob_dir.to_string_lossy().into_owned(), None).unwrap();
    bob.identity_create("bob".to_string(), false).unwrap();

    let alice_dir = temp_dir("alice-partial");
    let alice = NodeApi::new(alice_dir.to_string_lossy().into_owned(), None).unwrap();
    alice.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    test_rt.block_on(async {
        let bob_addr = bob
            .start_listen(
                "bob".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("bob start_listen");
        let bob_dest_hash_hex = bob.saved_chat_hash("bob".to_string()).unwrap();
        // Below the ephemeral range: a foreign `bind(0)` cannot bring it to
        // life and change the scene (TASK-725).
        let dead = port::free_addr;

        let result = alice
            .start_combined(
                "alice".to_string(),
                vec![
                    TcpPeer {
                        addr: dead(),
                        expect_id_hex: None,
                        wrapper: None,
                        pin: None,
                        sni: None,
                        alternates: Vec::new(),
                        try_order: Vec::new(),
                    },
                    TcpPeer {
                        addr: dead(),
                        expect_id_hex: Some("42".repeat(min_identity::ADDRESS_LEN)),
                        wrapper: None,
                        pin: None,
                        sni: None,
                        alternates: Vec::new(),
                        try_order: Vec::new(),
                    },
                    TcpPeer {
                        addr: bob_addr,
                        expect_id_hex: Some(bob_dest_hash_hex),
                        wrapper: None,
                        pin: None,
                        sni: None,
                        alternates: Vec::new(),
                        try_order: Vec::new(),
                    },
                ],
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await;
        assert!(
            result.is_ok(),
            "dead servers must not stop the start: {result:?}"
        );

        // Proof of execution: the node runs, so a second start is refused.
        let err = alice
            .start_combined(
                "alice".to_string(),
                Vec::new(),
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::AlreadyRunning), "got {err:?}");

        alice.stop().await.expect("alice stop");
        bob.stop().await.expect("bob stop");
    });

    std::fs::remove_dir_all(&bob_dir).ok();
    std::fs::remove_dir_all(&alice_dir).ok();
}

/// TASK-517 (decision 2026-11-01, "refuse only that node"): a node
/// that answers but does not confirm the `id=` of its link refuses only
/// itself. BLE still starts, and the refused node is named, so the person
/// learns why it is not connected. Its link is never opened: the probe is
/// the only connection it got (NET-RENDEZVOUS fail-closed for that node).
#[test]
fn unconfirmed_tcp_node_still_starts_ble() {
    let bob_dir = temp_dir("bob-ble");
    write_slow_announce_config(&bob_dir);
    let bob = NodeApi::new(bob_dir.to_string_lossy().into_owned(), None).unwrap();
    bob.identity_create("bob".to_string(), false).unwrap();

    let alice_dir = temp_dir("alice-ble");
    let alice = NodeApi::new(alice_dir.to_string_lossy().into_owned(), None).unwrap();
    alice.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    test_rt.block_on(async {
        let bob_addr = bob
            .start_listen(
                "bob".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("bob start_listen");
        let impostor = TcpPeer {
            addr: bob_addr,
            expect_id_hex: Some("42".repeat(min_identity::ADDRESS_LEN)),
            wrapper: None,
            pin: None,
            sni: None,
            alternates: Vec::new(),
            try_order: Vec::new(),
        };

        let result = alice
            .start_combined(
                "alice".to_string(),
                vec![impostor.clone()],
                false,
                true,
                None,
                "delivery".to_string(),
            )
            .await;
        let url = result.expect("an unconfirmed node must not stop BLE");
        assert!(url.starts_with("ble://"), "got {url}");
        assert_eq!(
            alice.refused_tcp_peers(),
            vec![impostor],
            "the refused node is named for the person"
        );

        // Proof of execution: the node runs, so a second start is refused.
        let err = alice
            .start_combined(
                "alice".to_string(),
                Vec::new(),
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::AlreadyRunning), "got {err:?}");

        alice.stop().await.expect("alice stop");
        bob.stop().await.expect("bob stop");
    });

    std::fs::remove_dir_all(&bob_dir).ok();
    std::fs::remove_dir_all(&alice_dir).ok();
}

/// A TCP relay in front of `target`; returns its address and the count of
/// connections it took — the instrument "connections to the node".
async fn counting_relay(target: String) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let taken = Arc::new(AtomicUsize::new(0));
    let counter = taken.clone();
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            let target = target.clone();
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::TcpStream::connect(&target).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    (addr, taken)
}

/// TASK-778 AC#3: a node from a link with `id=` gets one long connection.
/// The check used to run on a probe that was closed before the real
/// connection opened: two TLS handshakes to the node on every start.
#[test]
fn a_verified_node_gets_one_connection() {
    let bob_dir = temp_dir("bob-one-conn");
    write_slow_announce_config(&bob_dir);
    let bob = NodeApi::new(bob_dir.to_string_lossy().into_owned(), None).unwrap();
    bob.set_personal_announce(true);
    bob.identity_create("bob".to_string(), false).unwrap();
    let alice_dir = temp_dir("alice-one-conn");
    let alice = NodeApi::new(alice_dir.to_string_lossy().into_owned(), None).unwrap();
    alice.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();
    test_rt.block_on(async {
        let bob_addr = bob
            .start_listen(
                "bob".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("bob start_listen");
        let (relay, taken) = counting_relay(bob_addr).await;
        alice
            .start_combined(
                "alice".to_string(),
                vec![TcpPeer {
                    addr: relay,
                    expect_id_hex: Some(bob.saved_chat_hash("bob".to_string()).unwrap()),
                    wrapper: None,
                    pin: None,
                    sni: None,
                    alternates: Vec::new(),
                    try_order: Vec::new(),
                }],
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await
            .expect("the node confirms its id");
        // Past the reconnect pause a closed probe would be followed by.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(
            taken.load(Ordering::Relaxed),
            1,
            "connections to the node on one start"
        );
        alice.stop().await.expect("alice stop");
        bob.stop().await.expect("bob stop");
    });
    std::fs::remove_dir_all(&bob_dir).ok();
    std::fs::remove_dir_all(&alice_dir).ok();
}
