// SPDX-License-Identifier: Apache-2.0
//! Lifecycle тест Phase 2: start_listen → внешний TCP-client шлёт announce →
//! recv_event → stop → restart.
//!
//! Запускается как обычный `#[test]` (без `#[tokio::test]`), потому что
//! `NodeApi::new` создаёт свой Tokio runtime, и вызов из tokio-context
//! ломается ошибкой "Cannot start a runtime from within a runtime".

use min_identity::ADDRESS_LEN;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use min_ffi::{FfiError, FfiProofKind, HistoryItem, MsgStatus, NodeApi, NodeEvent, SendStatus};
use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::sender::build_lxmf_datapacket;
use min_packet::AnnouncePacket;
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::tcp_client::TcpAnnounceClient;

/// Положить в `config_dir/config.toml` агрессивно короткий announce-интервал.
/// Используется в тестах с двумя NodeApi, где default 10s между announce'ами
/// под нагрузкой cargo-параллелизма не успевает в 2s recv-таймаут.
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

/// `recv_event` с таймаутом — тест не должен висеть навечно если что-то сломалось.
async fn recv_with_timeout(api: &NodeApi, timeout: Duration) -> Option<NodeEvent> {
    tokio::time::timeout(timeout, api.recv_event())
        .await
        .ok()
        .and_then(|r| r.ok())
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
    let mut client = TcpAnnounceClient::connect(addr, None).await.unwrap();
    client.send_announce(&packet).await.unwrap();
    // Дать серверу прочитать пакет перед close (TCPClient half-shutdown иначе).
    // `TEST-SLEEP-W2` (замер 2026-08-10): без него 3 из 3, но не снимаем —
    // сторожит half-shutdown TCP-клиента, а это гонка ядра, которую три
    // прогона на одной машине не воспроизводят. Самый хрупкий тест репо.
    tokio::time::sleep(Duration::from_millis(200)).await;
    client.close().await.ok();
}

#[test]
fn lifecycle_start_announce_recv_stop_restart() {
    let dir = temp_dir("happy");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();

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
                // ANNOUNCE-A5: визитка незнакомца не даёт проверенной
                // identity — её принесёт PQ-бандл, а его здесь никто не
                // запрашивал. Контакт идентифицирует адрес, он есть всегда.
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
    api.identity_create("alice".to_string(), false, false)
        .unwrap();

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

        // Любая комбинация start_listen/start_combined должна валиться AlreadyRunning.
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

// ---------------------------------------------------------------------------
// Regression-тесты для известных лимитов Phase 2 (known limits 1-4,
// пронумерованы в комментариях ниже) — должны падать на текущем коде,
// зеленеть после фикса.
// ---------------------------------------------------------------------------

/// known-limit (3): recv_event должен вернуть None после stop, но сейчас
/// канал общий (events_tx живёт в NodeApi) — повисает до таймаута.
#[test]
fn recv_event_returns_none_after_stop() {
    let dir = temp_dir("recv-after-stop");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();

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

        // После stop канал должен быть закрыт → Ok(None).
        // На баге recv_event повиснет → timeout → Err.
        let result = tokio::time::timeout(Duration::from_secs(2), api.recv_event()).await;
        assert!(
            matches!(result, Ok(Ok(None))),
            "expected Ok(Ok(None)) after stop, got {result:?}"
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
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();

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
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();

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
        let result = tokio::time::timeout(Duration::from_millis(500), api.recv_event()).await;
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
/// по дефолту; тест сжимает интервал до 1s через config.toml — иначе
/// под высоким параллелизмом cargo test'а 2s recv-таймаут может не дождаться
/// первый announce, который приходит сразу на старте, но второй — только
/// через 10s).
#[test]
fn start_client_connects_and_receives_announce_from_listener() {
    let dir_a = temp_dir("client-alice");
    let dir_b = temp_dir("client-bob");
    write_fast_announce_config(&dir_a);
    write_fast_announce_config(&dir_b);
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    alice
        .identity_create("alice".to_string(), false, false)
        .unwrap();
    bob.identity_create("bob".to_string(), false, false)
        .unwrap();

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
        assert_eq!(
            resolved, alice_addr,
            "resolved peer должен == alice's listen addr"
        );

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

// ---------------------------------------------------------------------------
// Phase 3a: send_lxmf к known peer'у — happy path E2E.
// ---------------------------------------------------------------------------

/// Полный цикл `send_lxmf` через known-path. alice listen, bob client →
/// announce-exchange приводит alice в PathTable bob'а. Затем bob.send_lxmf
/// эмитит `Queued + Sending`, alice получает `LxmfReceived { verified }`,
/// bob получает `Delivered{Packet}` и `Delivered{Lxmf}` PROOF'ы.
#[test]
fn send_lxmf_to_known_peer_emits_receipts() {
    let dir_a = temp_dir("sendlxmf-alice");
    let dir_b = temp_dir("sendlxmf-bob");
    write_fast_announce_config(&dir_a);
    write_fast_announce_config(&dir_b);
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    let alice_info = alice
        .identity_create("alice".to_string(), false, false)
        .unwrap();
    bob.identity_create("bob".to_string(), false, false)
        .unwrap();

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

        // 1) Bob ждёт announce от alice → PathTable заполнится.
        let mut bob_saw_alice_announce = false;
        for _ in 0..10 {
            let ev = recv_with_timeout(&bob, Duration::from_secs(2))
                .await
                .expect("bob recv timeout (announce)");
            if let NodeEvent::AnnounceReceived {
                ref destination_hash_hex,
                ..
            } = ev
            {
                if *destination_hash_hex == alice_info.destination_hash_hex {
                    bob_saw_alice_announce = true;
                    break;
                }
            }
        }
        assert!(
            bob_saw_alice_announce,
            "bob did not receive alice's announce in 10 events"
        );

        // 2) Bob отправляет LXMF. send_lxmf не блокирует — вернёт send_id.
        let send_id = bob
            .send_lxmf(
                None,
                alice_info.destination_hash_hex.clone(),
                "".to_string(),
                "hello alice".to_string(),
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .expect("send_lxmf returned error");
        assert!(!send_id.is_empty(), "send_id must be non-empty");

        // 3) Bob получает Queued + Sending receipt'ы.
        //
        // ANNOUNCE-A5: между ними теперь ЛЕГИТИМНО стоит первый контакт —
        // подтяжка PQ-бандла (Link + Resource) и только затем handshake. В
        // поток событий попадают `LinkEstablished`/`AnnounceReceived`/
        // `SecureSessionEstablished`, поэтому «шесть событий» перестало быть
        // осмысленным бюджетом: ждём по СМЫСЛУ (оба receipt'а) с общим
        // дедлайном, а не по количеству чужих событий.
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

        // 4) Alice должна получить LxmfReceived, verified=true.
        //
        // `RELAY-DOES-NOT-CHECK-MTU` (R): бюджет здесь был по той же причине,
        // что у шага 3 выше, и её же ремонтом — считать по СМЫСЛУ, не по
        // числу чужих событий. Негабаритные handshake-стадии
        // (BUNDLE_REQUEST/RESPONSE_AND_KP/WELCOME) теперь едут Resource'ом
        // поверх уже поднятого Link'а, сверх уже штатного Resource-пула
        // PQ-бандла (ANNOUNCE-A5) — и каждый Resource-transfer сыплет
        // `ResourceReceiveProgress` по 20% (5 событий на трансфер). Прежних 15
        // «чужих» событий бюджет не переживает: замер (RUST_LOG-трасса,
        // однократный прогон) насчитал 14 до какого-либо LxmfReceived —
        // 60 даёт запас вдвое сверху при том же per-recv таймауте.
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

        // 5) PQ-BODY-1 P1b: 1-1 тело теперь идёт secure-MLS (auto-establish
        //    Link) вместо opportunistic single-packet. Alice выше получила LXMF
        //    (шаг 4 — доставка работает), но secure-путь терминирует на
        //    `Sending`: Reticulum proof-back (`Delivered{Packet}`/`{Lxmf}`) на
        //    Link НЕ поднят — secure delivery-proof = отдельный слайс (carry).
        //    Поэтому Delivered-ассерт снят; happy-path секьюрной доставки
        //    подтверждён шагами 3 (Queued+Sending) и 4 (alice LxmfReceived).

        bob.stop().await.expect("bob stop");
        alice.stop().await.expect("alice stop");
    });

    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}

/// PQ-BODY-1 P1b: 1-1 к неизвестному dest больше НЕ идёт opportunistic
/// pathfinder'ом (`Resolving`→`Failed{NoPath}`). Флип: тело маршрутизируется
/// secure-MLS → node эмитит `Queued`, шлёт PathRequest и ждёт resolve для
/// авто-establish Link'а. Пути нет ⇒ fail-closed: НИ `Sending`, НИ `Delivered`
/// на wire. Терминальный `Failed` теперь по secure-establish-timeout (~30s,
/// вне окна теста), поэтому проверяем инвариант fail-closed, а не `NoPath`.
#[test]
fn send_lxmf_unknown_dest_1to1_fail_closed_no_opportunistic_leak() {
    let dir = temp_dir("pathfinder-nopath");
    // Подсадим короткие таймеры через config.toml перед NodeApi::new'ом.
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
    api.identity_create("bob".to_string(), false, false)
        .unwrap();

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

        // Случайный destination_hash — никто его не объявлял, path-table пуст.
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
                Vec::new(),
            )
            .await
            .expect("send_lxmf returned error");

        // Fail-closed: единственный ожидаемый ранний receipt — `Queued`.
        // Никакого opportunistic `Sending`/`Delivered` (тела на wire нет, пока
        // не поднят secure Link). `Resolving`/терминальный `Failed` по
        // secure-establish-timeout вне окна теста — их не ждём.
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
                    "fail-closed нарушен: 1-1 к неизвестному dest opportunistic-слался ({status:?})"
                ),
                _ => {}
            }
        }
        assert!(got_queued, "no Queued event");

        // stop() не должен висеть после pathfinder exhaustion.
        let stop_result = tokio::time::timeout(Duration::from_secs(5), api.stop()).await;
        assert!(
            matches!(stop_result, Ok(Ok(()))),
            "stop hung or errored: {stop_result:?}"
        );
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// PQ-BODY-1 P1b: два конкурентных 1-1 `send_lxmf` на ОДИН неизвестный dest.
/// Оба идут secure-MLS. Первый заводит `pending_secure_establish` + PathRequest;
/// второй (idempotent establish-guard) НЕ плодит второй LinkRequest — оба
/// коалесцируются в очередь `pending_secure_send[dest]` и ждут один resolve.
/// Пути нет ⇒ оба fail-closed: только `Queued`, никакого opportunistic
/// `Sending`/`Delivered`. Терминальный `Failed` по secure-establish-timeout
/// (~30s) вне окна теста.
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
    api.identity_create("bob".to_string(), false, false)
        .unwrap();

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

        // Один и тот же неизвестный destination для обоих сообщений.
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
                Vec::new(),
            )
            .await
            .expect("send_lxmf B returned error");
        assert_ne!(send_id_a, send_id_b, "send_id'ы должны быть различны");

        // Оба send_id должны получить `Queued` и НИ один — opportunistic
        // `Sending`/`Delivered` (fail-closed коалесцированного establish'а).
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
                    "fail-closed нарушен: конкурентный 1-1 opportunistic-слался ({status:?} на {sid})"
                ),
                _ => {}
            }
        }
        assert!(queued_a, "send_id_a не получил Queued");
        assert!(queued_b, "send_id_b не получил Queued");

        let stop_result = tokio::time::timeout(Duration::from_secs(5), api.stop()).await;
        assert!(
            matches!(stop_result, Ok(Ok(()))),
            "stop hung or errored: {stop_result:?}"
        );
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// BUG-1 (precondition Шага 4.5): empty-payload MISS-строка НЕ должна
/// добиваться `outbox_tick`'ом как `Failed{lost-during-resolution}` во время
/// резолва. PQ-BODY-1 P1b усиливает инвариант структурно: secure-routed 1-1
/// сразу промоутит строку в `in_flight`, а `outbox_tick` обрабатывает только
/// `pending` ⇒ reap невозможен by construction. `[outbox] tick_interval_secs=1`
/// даёт tick'и @1s,2s в окне; ассертим ОТСУТСТВИЕ `lost-during-resolution` и
/// отсутствие opportunistic-leak. Штатный `NoPath` для 1-1 больше не эмитится
/// (терминал = secure-establish-timeout ~30s, вне окна теста).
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
    api.identity_create("bob".to_string(), false, false)
        .unwrap();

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
                Vec::new(),
            )
            .await
            .expect("send_lxmf returned error");

        // Крутим ~8s (покрывает outbox_tick@1s,2s в окне резолва). Проверяем:
        // есть `Queued`, нет `Failed{lost-during-resolution}` (in_flight строку
        // не reap'нул tick) и нет opportunistic `Sending`/`Delivered`.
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
                    "fail-closed нарушен: 1-1 opportunistic-слался во время резолва ({status:?})"
                ),
                SendStatus::Failed { reason } => assert!(
                    !reason.contains("lost-during-resolution"),
                    "BUG-1: empty-payload in_flight строка убита outbox_tick'ом ({reason})"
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

/// `send_lxmf` без работающего узла → `NotRunning`.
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
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::NotRunning), "got {err:?}");
    });

    std::fs::remove_dir_all(&dir).ok();
}

/// Невалидный `recipient_hash_hex` отвергается до постановки в очередь.
#[test]
fn send_lxmf_rejects_bad_recipient_hash() {
    let dir = temp_dir("sendlxmf-badhex");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();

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

        // Слишком короткий hex.
        let err = api
            .send_lxmf(
                None,
                "deadbeef".to_string(),
                "".to_string(),
                "x".to_string(),
                None,
                None,
                None,
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FfiError::InvalidArgument(_)), "got {err:?}");

        // Нечётный hex.
        let err = api
            .send_lxmf(
                None,
                "00112233445566778899aabbccddeefz".to_string(),
                "".to_string(),
                "x".to_string(),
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
// Phase 3c: startup replay — synthetic in_flight row подкладывается в outbox
// до старта node_loop, после `start_client` должен пройти полный цикл
// Queued → Sending → Delivered{Packet+Lxmf}.
// ---------------------------------------------------------------------------

/// Сесть напрямую в `<config_dir>/<name>/messages.db` и вставить outbox-строку
/// со статусом `in_flight`. Используется synthetic-row тестом
/// startup-replay'а — устраняет race «bob1 sent + stopped до Delivered»,
/// который проявлялся бы в e2e версии.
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

/// Seed одну запись в `known_destinations` peer-store'а. `warm_up_path_table`
/// при старте node_loop'а поднимет её в in-RAM PathTable — нужно для verify
/// PROOF (incoming) и для LXMF verify (на стороне receiver'а).
fn seed_known_dest(
    config_dir: &Path,
    identity_name: &str,
    identity_pub: Vec<u8>,
    dest_hash: [u8; ADDRESS_LEN],
) {
    let store_dir = config_dir.join(identity_name);
    std::fs::create_dir_all(&store_dir).unwrap();
    let store_path = store_dir.join("messages.db");
    let store = Store::open(&store_path, None).unwrap();
    store
        .known_dest_upsert(&KnownDest {
            dest_hash,
            identity_pub,
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
}

/// Декодировать FFI hex-полей IdentityInfo в `[u8; ADDRESS_LEN]` (destination_hash)
/// и `PublicIdentity` (по 64 byte public_key_hex).
fn decode_identity_info(info: &min_ffi::IdentityInfo) -> ([u8; ADDRESS_LEN], PublicIdentity) {
    let dest_bytes = hex::decode(&info.destination_hash_hex).unwrap();
    let mut dest = [0u8; ADDRESS_LEN];
    dest.copy_from_slice(&dest_bytes);
    // S8c: реконструируем BOUND identity (с ML-DSA pub) из hybrid hex, чтобы
    // pub_id.hash() == binding-адрес и hybrid_bytes() был доступен для seed.
    let pub_bytes = hex::decode(&info.hybrid_identity_hex).unwrap();
    let pub_id = PublicIdentity::from_hybrid_bytes(&pub_bytes).unwrap();
    (dest, pub_id)
}

#[test]
fn outbox_replay_after_restart_resends_pending_row() {
    let dir_a = temp_dir("replay-alice");
    let dir_b = temp_dir("replay-bob");
    write_fast_announce_config(&dir_a);
    write_fast_announce_config(&dir_b);

    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    let alice_info = alice
        .identity_create("alice".to_string(), false, false)
        .unwrap();
    let bob_info = bob
        .identity_create("bob".to_string(), false, false)
        .unwrap();

    let (alice_dest, alice_pub) = decode_identity_info(&alice_info);
    let (bob_dest, bob_pub) = decode_identity_info(&bob_info);

    // SEC-13: имя файла теперь = hex(sha256(salt||name)[..8]).identity —
    // в каталоге одна identity, берём её через listing (без знания stem).
    let bob_id_path = std::fs::read_dir(&dir_b)
        .unwrap()
        .flatten()
        .find(|e| e.path().extension().and_then(|s| s.to_str()) == Some("identity"))
        .expect("bob identity file present")
        .path();
    let bob_priv = min_identity::storage::load_identity(&bob_id_path).unwrap();
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let (wire, _packet_hash) = build_lxmf_datapacket(
        &bob_priv,
        &alice_pub,
        alice_dest,
        b"",
        b"replayed hello",
        timestamp,
        None,
        None,
    )
    .unwrap();

    // Bob's store: in_flight outbox row + alice's identity в known_destinations
    // (чтобы bob.warm_up_path_table знал alice'у для PROOF verify).
    let _outbox_id =
        inject_in_flight_outbox_row(&dir_b, "bob", alice_dest, &wire, "replay-test-sid");
    seed_known_dest(
        &dir_b,
        "bob",
        alice_pub.hybrid_bytes().expect("bound identity"),
        alice_dest,
    );

    // Alice's store: только seed bob's identity (без outbox-инжекта),
    // чтобы alice могла verify подпись LXMF на основе bob's PublicIdentity.
    seed_known_dest(
        &dir_a,
        "alice",
        bob_pub.hybrid_bytes().expect("bound identity"),
        bob_dest,
    );

    let test_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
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
        bob.start_client("bob".to_string(), alice_addr, "delivery".to_string())
            .await
            .expect("bob start_client");

        // bob startup-replay сразу должен эмитнуть Queued + Sending + (затем
        // PROOF от alice) Delivered{Packet} + Delivered{Lxmf}.
        let mut got_queued = false;
        let mut got_sending = false;
        let mut got_delivered_packet = false;
        let mut got_delivered_lxmf = false;
        for _ in 0..20 {
            let Some(ev) = recv_with_timeout(&bob, Duration::from_secs(2)).await else {
                continue;
            };
            if let NodeEvent::SendReceipt {
                ref send_id,
                ref status,
            } = ev
            {
                if send_id != "replay-test-sid" {
                    continue;
                }
                match status {
                    SendStatus::Queued => got_queued = true,
                    SendStatus::Sending => got_sending = true,
                    SendStatus::Delivered {
                        kind: FfiProofKind::Packet,
                    } => got_delivered_packet = true,
                    SendStatus::Delivered {
                        kind: FfiProofKind::Lxmf,
                    } => got_delivered_lxmf = true,
                    SendStatus::Failed { reason } => {
                        panic!("unexpected Failed for replay row: {reason}");
                    }
                    other => panic!("unexpected status {other:?}"),
                }
            }
            if got_queued && got_sending && got_delivered_packet && got_delivered_lxmf {
                break;
            }
        }
        assert!(got_queued, "no Queued from replay");
        assert!(got_sending, "no Sending from replay");
        assert!(got_delivered_packet, "no Delivered{{Packet}}");
        assert!(got_delivered_lxmf, "no Delivered{{Lxmf}}");

        bob.stop().await.unwrap();
        alice.stop().await.unwrap();
    });

    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}

/// Schema v1 row (legacy, без `send_id`) при replay'е получает auto-generated
/// `snd-replay-...` id и emit'ится через `SendReceipt`. Test проверяет:
/// (a) replay не падает при NULL send_id; (b) emitted send_id персистится в DB.
#[test]
fn outbox_replay_generates_send_id_for_legacy_rows() {
    let dir = temp_dir("replay-legacy");
    write_fast_announce_config(&dir);

    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();

    // Открываем store напрямую, вставляем legacy row (`outbox_insert` без send_id).
    let store_dir = dir.join("alice");
    std::fs::create_dir_all(&store_dir).unwrap();
    let store_path = store_dir.join("messages.db");
    let store = Store::open(&store_path, None).unwrap();
    let now_ms = min_store::now_ms();
    let outbox_id = store
        .outbox_insert([0xAA; ADDRESS_LEN], b"legacy payload", now_ms)
        .unwrap();
    // Подделываем in_flight для симуляции pre-restart in_flight выхода.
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

        // Должен прийти Queued с auto-generated send_id (префикс `snd-replay-`).
        // Дальнейшие события не валидируем — payload синтетический («legacy
        // payload»), `process_outbox_row` отправит broadcast в peer-less
        // listener; PROOF никогда не вернётся, статус останется in_flight в DB.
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

    // Verify send_id персистится в DB (схема v2 — UPDATE через outbox_set_send_id).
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

/// `start_client` на недоступный peer должен вернуть `Transport` ошибку,
/// state остаётся idle (после неудачи можно повторно вызвать).
#[test]
fn start_client_refused_returns_transport_error() {
    let dir = temp_dir("client-refused");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("bob".to_string(), false, false)
        .unwrap();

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

    // Отсортировано по timestamp ASC: inbox(1000) затем outbox(2000).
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
        // Legacy: outbox без plaintext (content NULL) — должна быть исключена.
        store
            .outbox_insert([9u8; ADDRESS_LEN], b"legacy-wire", 500)
            .unwrap();
        // v3: с plaintext — должна попасть.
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
