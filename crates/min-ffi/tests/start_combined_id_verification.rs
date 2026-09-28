// SPDX-License-Identifier: Apache-2.0
//! NET-RENDEZVOUS item 3: fail-closed `id`-проверка узла на пути, которым
//! реально пользуется Android (`NodeApi::start_combined`), а не только на
//! пути `min-cli` (`crates/min-node/tests/rendezvous_id_verification.rs`).
//!
//! Тот же механизм (`resolve_via_path_request_with_retries`), но здесь
//! проверяется, что его вызывает именно `start_combined`, и что fail-closed
//! означает буквально "node_loop не запущен" — а не только `Err` из вызова.
//!
//! Bob — реальный узел через `NodeApi::start_listen` (полный `node_loop`,
//! единственный способ ответить на PathRequest собственным self-announce'ом).
//! Alice — `NodeApi::start_combined` с `expect_id_hex`.
//!
//! Два случая:
//! - `id` совпадает с dest_hash Bob'а → `start_combined` резолвится,
//!   Alice реально подключена (справка об исполнении: повторный `start_*`
//!   валится `AlreadyRunning`, не тихо проходит).
//! - `id` — случайный, никем не занятый hash → `start_combined` возвращает
//!   `Err`, И у Alice не остаётся полузапущенного node_loop (справка об
//!   исполнении: `stop()` после этого возвращает `NotRunning`, а не `Ok(())`
//!   живого узла — иначе fail-closed был бы фикцией, отчёт об ошибке при
//!   реально работающем незащищённом соединении).
//!
//! Запускается как обычный `#[test]` (не `#[tokio::test]`) — `NodeApi::new`
//! заводит свой Tokio runtime, вызов изнутри уже существующего runtime ломает
//! ("Cannot start a runtime from within a runtime"), см. `ffi_lifecycle.rs`.

use std::path::PathBuf;

use min_ffi::{FfiError, NodeApi, TcpPeer};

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

/// Заглушить периодический self-announce Bob'а — иначе тест позеленел бы и
/// без PathRequest-ответа (announce сам долетел бы до Alice в узком окне
/// теста). Та же изоляция, что в `rendezvous_id_verification.rs`.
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
    bob.identity_create("bob".to_string(), false, false)
        .unwrap();

    let alice_dir = temp_dir("alice-match");
    let alice = NodeApi::new(alice_dir.to_string_lossy().into_owned(), None).unwrap();
    alice
        .identity_create("alice".to_string(), false, false)
        .unwrap();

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
                }],
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await;
        assert!(
            result.is_ok(),
            "id из ссылки, совпавший с dest_hash Bob'а, должен подтвердиться: {result:?}"
        );

        // Справка об исполнении: узел реально запущен (не только Ok(_)) —
        // второй старт обязан упасть AlreadyRunning, а не тихо пройти.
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
    bob.identity_create("bob".to_string(), false, false)
        .unwrap();

    let alice_dir = temp_dir("alice-unrelated");
    let alice = NodeApi::new(alice_dir.to_string_lossy().into_owned(), None).unwrap();
    alice
        .identity_create("alice".to_string(), false, false)
        .unwrap();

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

        // Hash, для которого никто на линии не отвечает: не dest Bob'а, и Bob
        // не relay'ит announce'ы третьих лиц в этом сценарии (их и нет).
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
                }],
                false,
                false,
                None,
                "delivery".to_string(),
            )
            .await;
        let err =
            result.expect_err("не относящийся к делу id обязан не подтвердиться, а не пройти");
        assert!(matches!(err, FfiError::Transport(_)), "got {err:?}");

        // Контрфакт fail-closed: НЕ half-open. Если бы connect_persistent
        // всё же был вызван (или node_loop как-то стартовал до проверки),
        // stop() здесь вернул бы Ok(()) живого узла вместо NotRunning.
        let stop_err = alice.stop().await.unwrap_err();
        assert!(matches!(stop_err, FfiError::NotRunning), "got {stop_err:?}");

        bob.stop().await.expect("bob stop");
    });

    std::fs::remove_dir_all(&bob_dir).ok();
    std::fs::remove_dir_all(&alice_dir).ok();
}

/// TASK-148, decision of 2026-09-23: a server that is down does not stop the
/// others. Alice lists two dead servers (one plain, one from a link with an
/// `id`) next to Bob's live one; she starts and is running.
#[test]
fn start_combined_starts_on_the_live_server_when_others_are_down() {
    let bob_dir = temp_dir("bob-partial");
    write_slow_announce_config(&bob_dir);
    let bob = NodeApi::new(bob_dir.to_string_lossy().into_owned(), None).unwrap();
    bob.identity_create("bob".to_string(), false, false)
        .unwrap();

    let alice_dir = temp_dir("alice-partial");
    let alice = NodeApi::new(alice_dir.to_string_lossy().into_owned(), None).unwrap();
    alice
        .identity_create("alice".to_string(), false, false)
        .unwrap();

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
        let dead = || {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().to_string()
        };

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
                    },
                    TcpPeer {
                        addr: dead(),
                        expect_id_hex: Some("42".repeat(min_identity::ADDRESS_LEN)),
                        wrapper: None,
                        pin: None,
                        sni: None,
                    },
                    TcpPeer {
                        addr: bob_addr,
                        expect_id_hex: Some(bob_dest_hash_hex),
                        wrapper: None,
                        pin: None,
                        sni: None,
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
