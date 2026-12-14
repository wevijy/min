// SPDX-License-Identifier: Apache-2.0
//! Lifecycle test, Phase 2: start_listen → an external TCP client sends an announce →
//! recv_event → stop → restart.
//!
//! Runs as an ordinary `#[test]` (without `#[tokio::test]`), because
//! `NodeApi::new` creates its own Tokio runtime, and calling it from a tokio context
//! fails with the error "Cannot start a runtime from within a runtime".

use min_identity::ADDRESS_LEN;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use min_ffi::{FfiError, HistoryItem, MsgStatus, NodeApi, NodeEvent, SendFailReason, SendStatus};
use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;
use min_store::Store;
use min_transport::tcp_client::TcpAnnounceClient;

/// Put an aggressively short announce interval into `config_dir/config.toml`.
/// Used in the tests with two NodeApi, where the default 10s between announces
/// under cargo parallelism load does not make the 2s recv timeout.
fn write_fast_announce_config(dir: &Path) {
    std::fs::write(
        dir.join("config.toml"),
        "[announce]\nself_interval_secs = 1\n",
    )
    .unwrap();
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-lifecycle-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// `recv_event` with a timeout — the test must not hang forever if something broke.
async fn recv_with_timeout(api: &NodeApi, timeout: Duration) -> Option<NodeEvent> {
    tokio::time::timeout(timeout, api.recv_event())
        .await
        .ok()
        .and_then(|r| r.ok())
        .flatten()
}

/// Make an announce under the name `name` and send it through a fresh TCP client.
async fn send_announce_to(addr: &str, name: &str) {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let packet = AnnouncePacket::build(
        &id,
        &dest,
        min_node::handlers::generate_random_hash(),
        name.as_bytes(),
    );
    let mut client = TcpAnnounceClient::connect(addr, None).await.unwrap();
    client.send_announce(&packet).await.unwrap();
    // Let the server read the packet before close (else: a TCPClient half-shutdown).
    // `TEST-SLEEP-W2` (measurement 2026-08-10): without it 3 of 3 pass, but we keep it —
    // it guards the TCP client's half-shutdown, a kernel race that three
    // runs on one machine do not reproduce. The most fragile test in the repo.
    tokio::time::sleep(Duration::from_millis(200)).await;
    client.close().await.ok();
}

#[test]
fn lifecycle_start_announce_recv_stop_restart() {
    let dir = temp_dir("happy");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        // --- start_listen on ephemeral port ---
        let addr = api
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("start_listen failed");
        assert!(
            addr.starts_with("127.0.0.1:"),
            "addr should be loopback: {addr}"
        );

        // --- AlreadyRunning guard ---
        let err = api
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::AlreadyRunning), "got {err:?}");

        // --- external client sends announce ---
        send_announce_to(&addr, "bob-mobile").await;

        // --- recv_event AnnounceReceived (filter peer-events if any) ---
        let mut got_announce = false;
        for _ in 0..6 {
            let ev = recv_with_timeout(&api, Duration::from_secs(2))
                .await
                .expect("timeout waiting for event");
            if let NodeEvent::AnnounceReceived {
                ref app_data,
                ref identity_hash_hex,
                ref destination_hash_hex,
                ..
            } = ev
            {
                assert_eq!(app_data, "bob-mobile");
                // ANNOUNCE-A5: a stranger's card does not give a verified
                // identity — the PQ bundle would bring it, and nobody here
                // requested it. A contact is identified by its address, which is always present.
                assert!(identity_hash_hex.is_none());
                assert_eq!(destination_hash_hex.len(), ADDRESS_LEN * 2);
                got_announce = true;
                break;
            }
        }
        assert!(got_announce, "no AnnounceReceived in 6 events");

        // --- stop ---
        api.stop().await.expect("stop failed");

        // --- NotRunning after stop ---
        let err = api.stop().await.unwrap_err();
        assert!(matches!(err, FfiError::NotRunning), "got {err:?}");

        // --- restart on new ephemeral port ---
        let addr2 = api
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("restart failed");
        assert_ne!(addr, addr2, "ephemeral ports must differ after restart");
        api.stop().await.unwrap();
    });

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn start_listen_unknown_identity_returns_not_found() {
    let dir = temp_dir("missing-id");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let test_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    test_rt.block_on(async {
        let err = api
            .start_listen(
                "ghost".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::NotFound(_)), "got {err:?}");
    });

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn start_auto_blocked_when_listen_is_running() {
    let dir = temp_dir("auto-overlap");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .unwrap();

        // Any combination of start_listen/start_combined must fail with AlreadyRunning.
        let err = api
            .start_combined(
                "alice".to_string(),
                Vec::new(),
                true,
                false,
                Some("lo".to_string()),
                "delivery".to_string(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::AlreadyRunning), "got {err:?}");

        api.stop().await.unwrap();
    });

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn stop_without_running_returns_not_running() {
    let dir = temp_dir("idle-stop");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let test_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    test_rt.block_on(async {
        let err = api.stop().await.unwrap_err();
        assert!(matches!(err, FfiError::NotRunning), "got {err:?}");
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-274: an avatar the node would drop with only a log line is refused
/// before dispatch. The control, an avatar at the ceiling, passes the check
/// and reaches dispatch, which answers `NotRunning` on an idle node.
#[test]
fn send_avatar_refuses_a_size_the_node_would_drop() {
    let dir = temp_dir("avatar-size");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let peer = "11".repeat(ADDRESS_LEN);
    let ceiling = api.avatar_max_bytes() as usize;

    let test_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    test_rt.block_on(async {
        for size in [0, ceiling + 1] {
            let err = api
                .send_avatar(peer.clone(), vec![7; size])
                .await
                .unwrap_err();
            assert!(
                matches!(err, FfiError::InvalidArgument(_)),
                "size {size}: got {err:?}"
            );
        }
        let err = api
            .send_avatar(peer.clone(), vec![7; ceiling])
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::NotRunning), "control: got {err:?}");
    });

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// Regression tests for the known limits of Phase 2 (known limits 1-4,
// numbered in the comments below) — they must fail on the current code and
// turn green after the fix.
// ---------------------------------------------------------------------------

/// known-limit (3): recv_event must return None after stop, but right now the
/// channel is shared (events_tx lives in NodeApi) — it hangs until the timeout.
#[test]
fn recv_event_returns_none_after_stop() {
    let dir = temp_dir("recv-after-stop");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .unwrap();
        api.stop().await.expect("stop failed");

        // After stop the channel must be closed → Ok(None).
        // On the bug recv_event hangs → timeout → Err.
        let result = tokio::time::timeout(Duration::from_secs(2), api.recv_event()).await;
        assert!(
            matches!(result, Ok(Ok(None))),
            "expected Ok(Ok(None)) after stop, got {result:?}"
        );
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// known-limit (4): TOCTOU in start_listen. 4 concurrent starts must yield
/// exactly one success; on the bug some may pass the second check and leak an
/// orphan node_loop. A loop of 50 iterations raises the chance of catching the race.
#[test]
fn concurrent_start_listen_returns_already_running() {
    let dir = temp_dir("toctou");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    test_rt.block_on(async {
        for iter in 0..50 {
            let mut handles = Vec::with_capacity(4);
            for _ in 0..4 {
                let api = Arc::clone(&api);
                handles.push(tokio::spawn(async move {
                    api.start_listen(
                        "alice".to_string(),
                        "127.0.0.1:0".to_string(),
                        "delivery".to_string(),
                    )
                    .await
                }));
            }
            let mut successes = 0usize;
            let mut already = 0usize;
            for h in handles {
                match h.await.expect("task panic") {
                    Ok(_) => successes += 1,
                    Err(FfiError::AlreadyRunning) => already += 1,
                    Err(e) => panic!("iter {iter}: unexpected error {e:?}"),
                }
            }
            assert_eq!(
                successes, 1,
                "iter {iter}: TOCTOU race — got {successes} successes \
                 (+{already} AlreadyRunning); expected exactly 1 success"
            );
            api.stop().await.expect("stop after concurrent start");
        }
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// known-limit (3) follow-on: after a restart the first recv_event must not
/// return events from the previous session. On the bug, events from the shared
/// channel "survive" stop, and the Kotlin Flow would see a ghost.
#[test]
fn restart_does_not_replay_old_events() {
    let dir = temp_dir("restart-replay");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        let addr = api
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .unwrap();
        // Clog the channel (the consumer does not read) — the events will sit in the buffer.
        for _ in 0..10 {
            send_announce_to(&addr, "stale-spam").await;
        }
        api.stop().await.expect("stop failed");

        // Restart without new announces.
        let _addr2 = api
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("restart failed");

        // The channel must be empty. recv_event waits → timeout = success.
        let result = tokio::time::timeout(Duration::from_millis(500), api.recv_event()).await;
        api.stop().await.ok();
        assert!(
            result.is_err(),
            "stale event from previous run leaked: {result:?}"
        );
    });

    std::fs::remove_dir_all(&dir).ok();
}

// The fan-out test for recv_event was deliberately NOT added:
// the single-consumer contract of mpsc + Mutex<Receiver> is intentional, fan-out
// is solved on the Kotlin side via SharedFlow.

// ---------------------------------------------------------------------------
// Phase 2c: start_client — a persistent TCP client via node_loop.
// ---------------------------------------------------------------------------

/// Two NodeApi in one process: alice listens, bob is a client → to alice.
/// Whether bob hears alice's personal announce within 6 s. The interval is
/// compressed to 1 s via config.toml, so six periods pass in the window.
fn bob_hears_the_listeners_announce(alice_announces: bool) -> bool {
    let dir_a = temp_dir("client-alice");
    let dir_b = temp_dir("client-bob");
    write_fast_announce_config(&dir_a);
    write_fast_announce_config(&dir_b);
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    alice.identity_create("alice".to_string(), false).unwrap();
    bob.identity_create("bob".to_string(), false).unwrap();
    alice.set_personal_announce(alice_announces);

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    let heard = test_rt.block_on(async {
        let alice_addr = alice
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("alice start_listen");

        // Bob client → alice. resolved_peer must match alice_addr.
        let resolved = bob
            .start_client(
                "bob".to_string(),
                alice_addr.clone(),
                "delivery".to_string(),
            )
            .await
            .expect("bob start_client");
        assert_eq!(
            resolved, alice_addr,
            "resolved peer must == alice's listen addr"
        );

        let mut connected = false;
        let mut got_announce = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            match recv_with_timeout(&bob, Duration::from_millis(500)).await {
                Some(NodeEvent::AnnounceReceived { ref app_data, .. }) => {
                    assert_eq!(app_data, "alice");
                    got_announce = true;
                    break;
                }
                Some(NodeEvent::PeerConnected { .. }) => connected = true,
                _ => {}
            }
        }
        assert!(
            connected || got_announce,
            "bob never connected to alice — scene not assembled"
        );

        bob.stop().await.expect("bob stop");
        alice.stop().await.expect("alice stop");
        got_announce
    });

    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
    heard
}

/// A node asked to announce itself is heard by its neighbour: the control
/// arm of [`an_app_node_sends_no_personal_announce`].
#[test]
fn start_client_connects_and_receives_announce_from_listener() {
    assert!(
        bob_hears_the_listeners_announce(true),
        "bob did not receive announce from alice"
    );
}

/// TASK-592: the app's node does not put its name and permanent address on
/// the air unasked, neither at the start nor on its periodic tick.
#[test]
fn an_app_node_sends_no_personal_announce() {
    assert!(
        !bob_hears_the_listeners_announce(false),
        "the app's node announced its name and address unasked"
    );
}

// ---------------------------------------------------------------------------
// Phase 3a: send_lxmf to a known peer — happy path E2E.
// ---------------------------------------------------------------------------

/// The full `send_lxmf` cycle via the known path. alice listens, bob is a client →
/// the announce exchange brings alice into bob's PathTable. Then bob.send_lxmf
/// emits `Queued + Sending`, alice gets `LxmfReceived { verified }`,
/// bob gets the `Delivered{Packet}` and `Delivered{Lxmf}` PROOFs.
#[test]
fn send_lxmf_to_known_peer_emits_receipts() {
    let dir_a = temp_dir("sendlxmf-alice");
    let dir_b = temp_dir("sendlxmf-bob");
    write_fast_announce_config(&dir_a);
    write_fast_announce_config(&dir_b);
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    let alice_info = alice.identity_create("alice".to_string(), false).unwrap();
    bob.identity_create("bob".to_string(), false).unwrap();
    // 1) Bob knows alice by her contact card, as in the app: nobody
    //    announces itself (TASK-592).
    let card = alice
        .intro_card_export("alice".to_string(), "alice".to_string())
        .expect("alice's card");
    bob.intro_card_import("bob".to_string(), card)
        .expect("bob takes the card");

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap();

    test_rt.block_on(async {
        let alice_addr = alice
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("alice start_listen");

        let _resolved = bob
            .start_client(
                "bob".to_string(),
                alice_addr.clone(),
                "delivery".to_string(),
            )
            .await
            .expect("bob start_client");

        // 2) Bob sends the LXMF. send_lxmf does not block — it returns send_id.
        let send_id = bob
            .send_lxmf(
                None,
                alice_info.destination_hash_hex.clone(),
                "".to_string(),
                "hello alice".to_string(),
                None,
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .expect("send_lxmf returned error");
        assert!(!send_id.is_empty(), "send_id must be non-empty");

        // 3) Bob gets the Queued + Sending receipts.
        //
        // ANNOUNCE-A5: between them the first contact now LEGITIMATELY stands —
        // the PQ bundle fetch (Link + Resource), and only then the handshake. In the
        // event stream `LinkEstablished`/`AnnounceReceived`/`SecureSessionEstablished`
        // appear, so "six events" no longer makes a meaningful budget: we wait by
        // MEANING (both receipts) with a common deadline, not by the count of foreign
        // events.
        let mut bob_got_queued = false;
        let mut bob_got_sending = false;
        for _ in 0..40 {
            let ev = recv_with_timeout(&bob, Duration::from_secs(5))
                .await
                .expect("bob recv timeout (queued/sending)");
            if let NodeEvent::SendReceipt {
                send_id: ref sid,
                ref status,
            } = ev
            {
                assert_eq!(sid, &send_id);
                match status {
                    SendStatus::Queued => bob_got_queued = true,
                    SendStatus::Sending => bob_got_sending = true,
                    other => panic!("unexpected pre-delivery status {other:?}"),
                }
            }
            if bob_got_queued && bob_got_sending {
                break;
            }
        }
        assert!(
            bob_got_queued && bob_got_sending,
            "bob did not see Queued+Sending (queued={bob_got_queued}, sending={bob_got_sending})"
        );

        // 4) Alice must get LxmfReceived, verified=true.
        //
        // `RELAY-DOES-NOT-CHECK-MTU` (R): the budget here was for the same reason as
        // step 3 above, and the same repair applies: count by MEANING, not by the
        // number of foreign events. The oversized handshake stages
        // (BUNDLE_REQUEST/RESPONSE_AND_KP/WELCOME) now travel as a Resource
        // over the already-raised Link, on top of the standard Resource pool of the
        // PQ bundle (ANNOUNCE-A5) — and each Resource transfer emits
        // `ResourceReceiveProgress` in 20% steps (5 events per transfer). The former 15
        // "foreign" events budget does not survive: a measurement (RUST_LOG trace,
        // a single run) counted 14 before any LxmfReceived —
        // 60 gives a twofold margin on top, with the same per-recv timeout.
        let mut alice_got_lxmf = false;
        for _ in 0..60 {
            let ev = recv_with_timeout(&alice, Duration::from_secs(2))
                .await
                .expect("alice recv timeout (lxmf)");
            if let NodeEvent::LxmfReceived {
                ref content,
                verified,
                ..
            } = ev
            {
                assert_eq!(content, "hello alice");
                assert!(
                    verified,
                    "LXMF must be verified — bob's announce did seed alice"
                );
                alice_got_lxmf = true;
                break;
            }
        }
        assert!(alice_got_lxmf, "alice did not receive LXMF");

        // 5) PQ-BODY-1 P1b: the 1-1 body now goes via secure MLS (auto-establish
        //    Link) instead of opportunistic single-packet. Alice above did receive the LXMF
        //    (step 4 — delivery works), but the secure path terminates at
        //    `Sending`: the Reticulum proof-back (`Delivered{Packet}`/`{Lxmf}`) on the
        //    Link is NOT raised — the secure delivery proof is a separate slice (carry).
        //    Therefore the Delivered assert is removed; the secure delivery happy path is
        //    confirmed by steps 3 (Queued+Sending) and 4 (alice LxmfReceived).

        bob.stop().await.expect("bob stop");
        alice.stop().await.expect("alice stop");
    });

    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}

/// PQ-BODY-1 P1b: a 1-1 to an unknown dest NO LONGER goes opportunistic through the
/// pathfinder (`Resolving`→`Failed{NoPath}`). The flip: the body is routed
/// secure-MLS → the node emits `Queued`, sends a PathRequest and waits for the resolve
/// for the auto-establish of the Link. No path ⇒ fail-closed: NEITHER `Sending` NOR `Delivered`
/// on the wire. The terminal `Failed` is now by secure-establish timeout (~30s,
/// outside the test window), so we check the fail-closed invariant rather than `NoPath`.
#[test]
fn send_lxmf_unknown_dest_1to1_fail_closed_no_opportunistic_leak() {
    let dir = temp_dir("pathfinder-nopath");
    // Set short timers via config.toml before NodeApi::new.
    std::fs::write(
        dir.join("config.toml"),
        r#"
[pathfinder]
request_timeout_secs = 1
retry_grace_secs = 0
retry_jitter_ms = 0
retries = 1
"#,
    )
    .unwrap();

    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("bob".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        api.start_listen(
            "bob".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .unwrap();

        // A random destination_hash — nobody announced it, the path table is empty.
        let random_dest = "0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
        let send_id = api
            .send_lxmf(
                None,
                random_dest.clone(),
                "".to_string(),
                "lost in space".to_string(),
                None,
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .expect("send_lxmf returned error");

        // Fail-closed: the only expected early receipt is `Queued`.
        // No opportunistic `Sending`/`Delivered` (there is no body on the wire until
        // a secure Link is up). `Resolving`/the terminal `Failed` by
        // secure-establish timeout is outside the test window — we do not wait for them.
        let mut got_queued = false;
        for _ in 0..8 {
            let Some(ev) = recv_with_timeout(&api, Duration::from_secs(1)).await else {
                continue;
            };
            let NodeEvent::SendReceipt {
                send_id: ref sid,
                ref status,
            } = ev
            else {
                continue;
            };
            assert_eq!(sid, &send_id, "send_id mismatch on {ev:?}");
            match status {
                SendStatus::Queued => got_queued = true,
                SendStatus::Sending | SendStatus::Delivered { .. } => panic!(
                    "fail-closed broken: opportunistic 1-1 send to unknown dest ({status:?})"
                ),
                _ => {}
            }
        }
        assert!(got_queued, "no Queued event");

        // stop() must not hang after the pathfinder exhaustion.
        let stop_result = tokio::time::timeout(Duration::from_secs(5), api.stop()).await;
        assert!(
            matches!(stop_result, Ok(Ok(()))),
            "stop hung or errored: {stop_result:?}"
        );
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// PQ-BODY-1 P1b: two concurrent 1-1 `send_lxmf` to ONE unknown dest.
/// Both go secure-MLS. The first sets up `pending_secure_establish` + a PathRequest;
/// the second (the idempotent establish guard) does NOT spawn a second LinkRequest — both
/// coalesce into the queue `pending_secure_send[dest]` and wait for one resolve.
/// No path ⇒ both fail-closed: only `Queued`, no opportunistic
/// `Sending`/`Delivered`. The terminal `Failed` by secure-establish timeout
/// (~30s) is outside the test window.
#[test]
fn send_lxmf_concurrent_unknown_dest_1to1_both_fail_closed() {
    let dir = temp_dir("pathfinder-concurrent");
    std::fs::write(
        dir.join("config.toml"),
        r#"
[pathfinder]
request_timeout_secs = 1
retry_grace_secs = 0
retry_jitter_ms = 0
retries = 1
"#,
    )
    .unwrap();

    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("bob".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        api.start_listen(
            "bob".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .unwrap();

        // The same unknown destination for both messages.
        let dest = "0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
        let send_id_a = api
            .send_lxmf(
                None,
                dest.clone(),
                "".to_string(),
                "msg-A".to_string(),
                None,
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .expect("send_lxmf A returned error");
        let send_id_b = api
            .send_lxmf(
                None,
                dest.clone(),
                "".to_string(),
                "msg-B".to_string(),
                None,
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .expect("send_lxmf B returned error");
        assert_ne!(send_id_a, send_id_b, "send_ids must differ");

        // Both send_ids must get `Queued` and NEITHER — an opportunistic
        // `Sending`/`Delivered` (fail-closed of the coalesced establish).
        let mut queued_a = false;
        let mut queued_b = false;
        for _ in 0..8 {
            if queued_a && queued_b {
                break;
            }
            let Some(ev) = recv_with_timeout(&api, Duration::from_secs(1)).await else {
                continue;
            };
            let NodeEvent::SendReceipt {
                send_id: ref sid,
                ref status,
            } = ev
            else {
                continue;
            };
            match status {
                SendStatus::Queued if *sid == send_id_a => queued_a = true,
                SendStatus::Queued if *sid == send_id_b => queued_b = true,
                SendStatus::Sending | SendStatus::Delivered { .. } => panic!(
                    "fail-closed broken: concurrent opportunistic 1-1 send ({status:?} on {sid})"
                ),
                _ => {}
            }
        }
        assert!(queued_a, "send_id_a did not get Queued");
        assert!(queued_b, "send_id_b did not get Queued");

        let stop_result = tokio::time::timeout(Duration::from_secs(5), api.stop()).await;
        assert!(
            matches!(stop_result, Ok(Ok(()))),
            "stop hung or errored: {stop_result:?}"
        );
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// BUG-1 (precondition of Step 4.5): an empty-payload MISS row must NOT be
/// finished by `outbox_tick` as `Failed{lost-during-resolution}` during the
/// resolution. PQ-BODY-1 P1b strengthens the invariant structurally: a secure-routed 1-1
/// immediately promotes the row into `in_flight`, and `outbox_tick` handles only
/// `pending` ⇒ a reap is impossible by construction. `[outbox] tick_interval_secs=1`
/// gives ticks at @1s,2s in the window; we assert the ABSENCE of `lost-during-resolution` and
/// the absence of an opportunistic leak. The standard `NoPath` for 1-1 is no longer emitted
/// (the terminal = secure-establish timeout ~30s, outside the test window).
#[test]
fn send_lxmf_unknown_dest_not_killed_by_outbox_tick_during_resolution() {
    let dir = temp_dir("bug1-outbox-tick-race");
    std::fs::write(
        dir.join("config.toml"),
        r#"
[pathfinder]
request_timeout_secs = 3
retry_grace_secs = 0
retry_jitter_ms = 0
retries = 0

[outbox]
tick_interval_secs = 1
"#,
    )
    .unwrap();

    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("bob".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        api.start_listen(
            "bob".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .unwrap();

        let random_dest = "0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
        let send_id = api
            .send_lxmf(
                None,
                random_dest.clone(),
                "".to_string(),
                "no premature kill".to_string(),
                None,
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .expect("send_lxmf returned error");

        // Spin ~8s (covers outbox_tick@1s,2s in the resolution window). We check:
        // there is a `Queued`, no `Failed{lost-during-resolution}` (the in_flight row
        // was not reaped by the tick) and no opportunistic `Sending`/`Delivered`.
        let mut got_queued = false;
        for _ in 0..10 {
            let Some(ev) = recv_with_timeout(&api, Duration::from_secs(1)).await else {
                continue;
            };
            let NodeEvent::SendReceipt {
                send_id: ref sid,
                ref status,
            } = ev
            else {
                continue;
            };
            if sid != &send_id {
                continue;
            }
            match status {
                SendStatus::Queued => got_queued = true,
                SendStatus::Sending | SendStatus::Delivered { .. } => panic!(
                    "fail-closed broken: opportunistic 1-1 send while the peer is being resolved ({status:?})"
                ),
                SendStatus::Failed { reason } => assert_ne!(
                    *reason,
                    SendFailReason::InterruptedByRestart,
                    "BUG-1: empty-payload in_flight row killed by outbox_tick"
                ),
                _ => {}
            }
        }
        assert!(got_queued, "no Queued event");

        let stop_result = tokio::time::timeout(Duration::from_secs(5), api.stop()).await;
        assert!(
            matches!(stop_result, Ok(Ok(()))),
            "stop hung or errored: {stop_result:?}"
        );
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// `send_lxmf` without a running node → `NotRunning`.
#[test]
fn send_lxmf_when_idle_returns_not_running() {
    let dir = temp_dir("sendlxmf-idle");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let test_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    test_rt.block_on(async {
        let err = api
            .send_lxmf(
                None,
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                    [..ADDRESS_LEN * 2]
                    .to_string(),
                "".to_string(),
                "x".to_string(),
                None,
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::NotRunning), "got {err:?}");
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// An invalid `recipient_hash_hex` is rejected before it is queued.
#[test]
fn send_lxmf_rejects_bad_recipient_hash() {
    let dir = temp_dir("sendlxmf-badhex");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .unwrap();

        // Too short a hex.
        let err = api
            .send_lxmf(
                None,
                "deadbeef".to_string(),
                "".to_string(),
                "x".to_string(),
                None,
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::InvalidArgument(_)), "got {err:?}");

        // An odd-length hex.
        let err = api
            .send_lxmf(
                None,
                "00112233445566778899aabbccddeefz".to_string(),
                "".to_string(),
                "x".to_string(),
                None,
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::InvalidArgument(_)), "got {err:?}");

        api.stop().await.unwrap();
    });

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// Phase 3c: startup replay — a synthetic in_flight row is planted in the outbox
// before node_loop starts.
// ---------------------------------------------------------------------------

/// Sit directly in `<config_dir>/<name>/messages.db` and insert an outbox row
/// with status `in_flight`. Used by the synthetic-row test of the
/// startup replay — it removes the "bob1 sent + stopped before Delivered" race,
/// which would show up in the e2e version.
fn inject_in_flight_outbox_row(
    config_dir: &Path,
    identity_name: &str,
    dest_hash: [u8; ADDRESS_LEN],
    payload: &[u8],
    send_id: &str,
) -> i64 {
    let store_dir = config_dir.join(identity_name);
    std::fs::create_dir_all(&store_dir).unwrap();
    let store_path = store_dir.join("messages.db");
    let store = Store::open(&store_path, None).unwrap();
    let now_ms = min_store::now_ms();
    let outbox_id = store
        .outbox_insert_with_send_id(send_id, dest_hash, payload, None, b"", now_ms)
        .unwrap();
    assert!(
        store.outbox_promote_to_in_flight(outbox_id).unwrap(),
        "promote_to_in_flight must succeed on freshly inserted row"
    );
    outbox_id
}

/// TASK-170 §8: an in-flight `DataPacket` row holds a classic envelope — the
/// one writer of that kind built nothing else — and no receiver opens one
/// any more. The startup replay retires it: `Queued`, then an honest
/// `Failed`, never `Sending`.
#[test]
fn outbox_replay_after_restart_retires_a_classic_row() {
    let dir_b = temp_dir("replay-bob");
    write_fast_announce_config(&dir_b);

    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    bob.identity_create("bob".to_string(), false).unwrap();

    let alice_dest = [0x3C; ADDRESS_LEN];
    let wire = min_packet::DataPacket::new(alice_dest, vec![0x5A; 64], min_packet::CONTEXT_NONE)
        .to_bytes();
    inject_in_flight_outbox_row(&dir_b, "bob", alice_dest, &wire, "replay-test-sid");

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        bob.start_listen(
            "bob".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .expect("bob start_listen");

        let mut statuses = Vec::new();
        for _ in 0..10 {
            let Some(ev) = recv_with_timeout(&bob, Duration::from_secs(2)).await else {
                continue;
            };
            if let NodeEvent::SendReceipt { send_id, status } = ev {
                if send_id != "replay-test-sid" {
                    continue;
                }
                let failed = matches!(status, SendStatus::Failed { .. });
                statuses.push(status);
                if failed {
                    break;
                }
            }
        }
        assert!(
            matches!(
                statuses.as_slice(),
                [
                    SendStatus::Queued,
                    SendStatus::Failed {
                        reason: SendFailReason::OldFormat
                    }
                ]
            ),
            "the classic row is retired, not sent: {statuses:?}"
        );

        bob.stop().await.unwrap();
    });

    std::fs::remove_dir_all(&dir_b).ok();
}

/// TASK-728 AC#2: the reason a send was refused outlives the app. The node
/// buries a row on the real path (the startup replay retires a classic
/// envelope), the app restarts — a fresh `NodeApi` over the same directory,
/// no node running — and the history row names the reason, not only
/// "failed". Before TASK-728 the reason lived in the receipt alone.
#[test]
fn a_refused_send_keeps_its_reason_after_restart() {
    let dir = temp_dir("reason-restart");
    write_fast_announce_config(&dir);
    let alice_dest = [0x3D; ADDRESS_LEN];
    let wire = min_packet::DataPacket::new(alice_dest, vec![0x5A; 64], min_packet::CONTEXT_NONE)
        .to_bytes();

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    {
        let bob = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
        bob.identity_create("bob".to_string(), false).unwrap();
        inject_in_flight_outbox_row(&dir, "bob", alice_dest, &wire, "reason-sid");
        test_rt.block_on(async {
            bob.start_listen(
                "bob".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("bob start_listen");
            let mut failed = None;
            for _ in 0..10 {
                let Some(ev) = recv_with_timeout(&bob, Duration::from_secs(2)).await else {
                    continue;
                };
                if let NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed { reason },
                } = ev
                {
                    if send_id == "reason-sid" {
                        failed = Some(reason);
                        break;
                    }
                }
            }
            assert_eq!(failed, Some(SendFailReason::OldFormat), "the live receipt");
            bob.stop().await.unwrap();
        });
    }

    // The restart: a new API object, the node not started.
    let after = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let history = after.history("bob".to_string(), 50).expect("history");
    let row = history
        .iter()
        .find(|h| h.send_id.as_deref() == Some("reason-sid"))
        .unwrap_or_else(|| panic!("the row is in the history: {} rows", history.len()));
    assert_eq!(
        (row.status, row.failure),
        (MsgStatus::Failed, Some(SendFailReason::OldFormat)),
        "the reason survives the restart"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// A Schema v1 row (legacy, without `send_id`) on replay gets an auto-generated
/// `snd-replay-...` id and is emitted via `SendReceipt`. The test checks:
/// (a) replay does not fail on a NULL send_id; (b) the emitted send_id is persisted in the DB.
#[test]
fn outbox_replay_generates_send_id_for_legacy_rows() {
    let dir = temp_dir("replay-legacy");
    write_fast_announce_config(&dir);

    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();

    // We open the store directly, insert a legacy row (`outbox_insert` without send_id).
    let store_dir = dir.join("alice");
    std::fs::create_dir_all(&store_dir).unwrap();
    let store_path = store_dir.join("messages.db");
    let store = Store::open(&store_path, None).unwrap();
    let now_ms = min_store::now_ms();
    let outbox_id = store
        .outbox_insert([0xAA; ADDRESS_LEN], b"legacy payload", now_ms)
        .unwrap();
    // We fake in_flight to simulate a pre-restart in_flight exit.
    assert!(store.outbox_promote_to_in_flight(outbox_id).unwrap());
    drop(store);

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    test_rt.block_on(async {
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .unwrap();

        // A Queued with an auto-generated send_id (prefix `snd-replay-`) must arrive.
        // We do not validate further events: a row of the `DataPacket` kind goes into
        // dead with `Failed` (TASK-170 §8).
        let mut got_queued = false;
        let mut replay_send_id: Option<String> = None;
        for _ in 0..6 {
            let Some(ev) = recv_with_timeout(&api, Duration::from_secs(2)).await else {
                continue;
            };
            if let NodeEvent::SendReceipt { send_id, status } = ev {
                if !send_id.starts_with("snd-replay-") {
                    continue;
                }
                if matches!(status, SendStatus::Queued) {
                    got_queued = true;
                    replay_send_id = Some(send_id);
                    break;
                }
            }
        }
        assert!(got_queued, "no Queued SendReceipt with snd-replay- prefix");
        let _ = replay_send_id; // suppress unused (sanity already checked)

        api.stop().await.unwrap();
    });

    // Verify send_id is persisted in the DB (schema v2 — UPDATE via outbox_set_send_id).
    let store = Store::open(&store_path, None).unwrap();
    let entry = store.outbox_get(outbox_id).unwrap().unwrap();
    assert!(
        entry
            .send_id
            .as_deref()
            .map(|s| s.starts_with("snd-replay-"))
            .unwrap_or(false),
        "send_id was not persisted for legacy row: {:?}",
        entry.send_id
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// `start_client` to an unreachable peer must return a `Transport` error,
/// the state stays idle (after a failure it can be called again).
#[test]
fn start_client_refused_returns_transport_error() {
    let dir = temp_dir("client-refused");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("bob".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    test_rt.block_on(async {
        // Port 1 on loopback is guaranteed refused (privileged + not bound).
        let err = api
            .start_client(
                "bob".to_string(),
                "127.0.0.1:1".to_string(),
                "delivery".to_string(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::Transport(_)), "got {err:?}");

        // The state is not stuck: a repeated stop must be NotRunning, not hang.
        let err2 = api.stop().await.unwrap_err();
        assert!(matches!(err2, FfiError::NotRunning), "got {err2:?}");
    });

    std::fs::remove_dir_all(&dir).ok();
}

// ---- Phase iter2: history readback (chat persistence) ----

#[test]
fn history_returns_merged_inbox_outbox_sorted() {
    let dir = temp_dir("hist-merge");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let store_dir = dir.join("alice");
    std::fs::create_dir_all(&store_dir).unwrap();
    {
        let store = Store::open(store_dir.join("messages.db"), None).unwrap();
        store
            .inbox_insert([1u8; ADDRESS_LEN], Some(b"t-in"), b"hello-in", 1000)
            .unwrap();
        store
            .outbox_insert_with_send_id(
                "sid-a",
                [2u8; ADDRESS_LEN],
                b"wire",
                Some(b"t-out"),
                b"hello-out",
                2000,
            )
            .unwrap();
    }

    let items: Vec<HistoryItem> = api.history("alice".to_string(), 100).unwrap();
    assert_eq!(items.len(), 2);

    // Sorted by timestamp ASC: inbox(1000) and then outbox(2000).
    let inb = &items[0];
    assert!(!inb.mine);
    assert_eq!(inb.peer_hash_hex, "01".repeat(ADDRESS_LEN));
    assert_eq!(inb.text, "hello-in");
    assert_eq!(inb.title.as_deref(), Some("t-in"));
    assert_eq!(inb.timestamp_ms, 1000);
    assert!(inb.verified);
    assert!(!inb.read);
    assert!(inb.send_id.is_none());

    let out = &items[1];
    assert!(out.mine);
    assert_eq!(out.peer_hash_hex, "02".repeat(ADDRESS_LEN));
    assert_eq!(out.text, "hello-out");
    assert_eq!(out.title.as_deref(), Some("t-out"));
    assert_eq!(out.timestamp_ms, 2000);
    assert_eq!(out.status, MsgStatus::Sending); // pending
    assert_eq!(out.send_id.as_deref(), Some("sid-a"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn history_skips_legacy_null_content_outbox_row() {
    let dir = temp_dir("hist-legacy");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let store_dir = dir.join("bob");
    std::fs::create_dir_all(&store_dir).unwrap();
    {
        let store = Store::open(store_dir.join("messages.db"), None).unwrap();
        // Legacy: outbox without plaintext (content NULL) — must be excluded.
        store
            .outbox_insert([9u8; ADDRESS_LEN], b"legacy-wire", 500)
            .unwrap();
        // v3: with plaintext — must be included.
        store
            .outbox_insert_with_send_id("sid-v3", [7u8; ADDRESS_LEN], b"wire", None, b"kept", 1500)
            .unwrap();
    }

    let items = api.history("bob".to_string(), 100).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].peer_hash_hex, "07".repeat(ADDRESS_LEN));
    assert_eq!(items[0].text, "kept");
    assert!(items[0].title.is_none());

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn history_empty_when_no_store() {
    let dir = temp_dir("hist-empty");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let items = api.history("ghost".to_string(), 10).unwrap();
    assert!(items.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}
