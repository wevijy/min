//! Lifecycle тест Phase 2: start_listen → внешний TCP-client шлёт announce →
//! recv_event → stop → restart.
//!
//! Запускается как обычный `#[test]` (без `#[tokio::test]`), потому что
//! `NodeApi::new` создаёт свой Tokio runtime, и вызов из tokio-context
//! ломается ошибкой "Cannot start a runtime from within a runtime".

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use min_ffi::{FfiError, NodeApi, NodeEvent};
use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;
use min_transport::tcp_client::TcpAnnounceClient;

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

/// `recv_event` с таймаутом — тест не должен висеть навечно если что-то сломалось.
async fn recv_with_timeout(api: &NodeApi, timeout: Duration) -> Option<NodeEvent> {
    tokio::time::timeout(timeout, api.recv_event())
        .await
        .ok()
        .flatten()
}

/// Сделать announce под именем `name` и отправить через свежий TCP-клиент.
async fn send_announce_to(addr: &str, name: &str) {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let packet = AnnouncePacket::build(
        &id,
        &dest,
        min_node::handlers::generate_random_hash(),
        name.as_bytes(),
    );
    let mut client = TcpAnnounceClient::connect(addr).await.unwrap();
    client.send_announce(&packet).await.unwrap();
    // Дать серверу прочитать пакет перед close (TCPClient half-shutdown иначе).
    tokio::time::sleep(Duration::from_millis(200)).await;
    client.close().await.ok();
}

#[test]
fn lifecycle_start_announce_recv_stop_restart() {
    let dir = temp_dir("happy");
    let api = NodeApi::new(dir.to_string_lossy().into_owned());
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
        assert!(addr.starts_with("127.0.0.1:"), "addr should be loopback: {addr}");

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
            } = ev
            {
                assert_eq!(app_data, "bob-mobile");
                assert_eq!(identity_hash_hex.len(), 32);
                assert_eq!(destination_hash_hex.len(), 32);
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
    let api = NodeApi::new(dir.to_string_lossy().into_owned());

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
    let api = NodeApi::new(dir.to_string_lossy().into_owned());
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

        // Любая комбинация start_listen/start_auto должна валиться AlreadyRunning.
        let err = api
            .start_auto(
                "alice".to_string(),
                "lo".to_string(),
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
    let api = NodeApi::new(dir.to_string_lossy().into_owned());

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

// ---------------------------------------------------------------------------
// Regression-тесты для известных лимитов Phase 2 (CONTINUITY.md known
// limits 1-4) — должны падать на текущем коде, зеленеть после фикса.
// ---------------------------------------------------------------------------

/// known-limit (3): recv_event должен вернуть None после stop, но сейчас
/// канал общий (events_tx живёт в NodeApi) — повисает до таймаута.
#[test]
fn recv_event_returns_none_after_stop() {
    let dir = temp_dir("recv-after-stop");
    let api = NodeApi::new(dir.to_string_lossy().into_owned());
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

        // После stop канал должен быть закрыт → None.
        // На баге recv_event повиснет → timeout → Err.
        let result =
            tokio::time::timeout(Duration::from_secs(2), api.recv_event()).await;
        assert!(
            matches!(result, Ok(None)),
            "expected Ok(None) after stop, got {result:?}"
        );
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// known-limit (4): TOCTOU в start_listen. 4 concurrent старта должны дать
/// ровно один успех; на баге часть может пройти второй check и leak'нуть
/// orphan node_loop. Loop 50 итераций повышает шанс поймать гонку.
#[test]
fn concurrent_start_listen_returns_already_running() {
    let dir = temp_dir("toctou");
    let api = NodeApi::new(dir.to_string_lossy().into_owned());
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

/// known-limit (3) follow-on: после restart первый recv_event не должен
/// возвращать события от предыдущего сеанса. На баге события из общего
/// канала "переживают" stop, и Kotlin Flow увидит призрак.
#[test]
fn restart_does_not_replay_old_events() {
    let dir = temp_dir("restart-replay");
    let api = NodeApi::new(dir.to_string_lossy().into_owned());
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
        // Засоряем канал (consumer не читает) — события сядут в буфер.
        for _ in 0..10 {
            send_announce_to(&addr, "stale-spam").await;
        }
        api.stop().await.expect("stop failed");

        // Рестарт без новых announce'ов.
        let _addr2 = api
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("restart failed");

        // Канал должен быть пуст. recv_event ждёт → timeout = успех.
        let result =
            tokio::time::timeout(Duration::from_millis(500), api.recv_event()).await;
        api.stop().await.ok();
        assert!(
            result.is_err(),
            "stale event from previous run leaked: {result:?}"
        );
    });

    std::fs::remove_dir_all(&dir).ok();
}

// Тест fan-out для recv_event сознательно НЕ добавлен:
// single-consumer контракт mpsc + Mutex<Receiver> — намеренный, fan-out
// решается на Kotlin стороне через SharedFlow.

// ---------------------------------------------------------------------------
// Phase 2c: start_client — persistent TCP-клиент через node_loop.
// ---------------------------------------------------------------------------

/// Два NodeApi в одном процессе: alice listen, bob client → к alice.
/// Bob должен получить AnnounceReceived от alice (self-announce каждые 10s
/// или, в реальности, гораздо раньше — `start_listen` рассылает announce
/// сразу при подключении первого peer'а через первый tick).
#[test]
fn start_client_connects_and_receives_announce_from_listener() {
    let dir_a = temp_dir("client-alice");
    let dir_b = temp_dir("client-bob");
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned());
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned());
    alice.identity_create("alice".to_string(), false).unwrap();
    bob.identity_create("bob".to_string(), false).unwrap();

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

        // Bob client → alice. resolved_peer должен совпасть с alice_addr.
        let resolved = bob
            .start_client(
                "bob".to_string(),
                alice_addr.clone(),
                "delivery".to_string(),
            )
            .await
            .expect("bob start_client");
        assert_eq!(resolved, alice_addr, "resolved peer должен == alice's listen addr");

        // Bob должен получить (a) PeerConnected (мы только что подключились)
        // и (b) AnnounceReceived от alice (alice шлёт self-announce каждые
        // 10s по дефолту, но и первый tick через сразу). Дадим до 15s.
        let mut got_announce = false;
        for _ in 0..10 {
            let ev = recv_with_timeout(&bob, Duration::from_secs(2))
                .await
                .expect("bob recv_event timeout");
            if let NodeEvent::AnnounceReceived { ref app_data, .. } = ev {
                assert_eq!(app_data, "alice");
                got_announce = true;
                break;
            }
        }
        assert!(got_announce, "bob did not receive announce from alice");

        bob.stop().await.expect("bob stop");
        alice.stop().await.expect("alice stop");
    });

    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}

/// `start_client` на недоступный peer должен вернуть `Transport` ошибку,
/// state остаётся idle (после неудачи можно повторно вызвать).
#[test]
fn start_client_refused_returns_transport_error() {
    let dir = temp_dir("client-refused");
    let api = NodeApi::new(dir.to_string_lossy().into_owned());
    api.identity_create("bob".to_string(), false).unwrap();

    let test_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    test_rt.block_on(async {
        // Порт 1 на loopback гарантированно refused (privileged + не bound).
        let err = api
            .start_client(
                "bob".to_string(),
                "127.0.0.1:1".to_string(),
                "delivery".to_string(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::Transport(_)), "got {err:?}");

        // State не залип: повторный stop должен быть NotRunning, не висеть.
        let err2 = api.stop().await.unwrap_err();
        assert!(matches!(err2, FfiError::NotRunning), "got {err2:?}");
    });

    std::fs::remove_dir_all(&dir).ok();
}
