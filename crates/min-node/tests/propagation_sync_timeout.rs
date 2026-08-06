//! `PKT-F10d-G1-SYNC-NO-TIMEOUT`: нода приняла Link и **замолчала**.
//!
//! Слот незакрытого запроса (`SyncLinkState.awaiting`) снимался ровно двумя
//! способами: LINKCLOSE от ноды и разобранный ответ. Третьего исхода —
//! молчания — не существовало, и клиент оставался в незакрытом синке
//! навсегда: `PropagationSyncStatus::Failed` не эмитился ни разу, а UI
//! «забери мою почту» висел без исхода. Тот же класс уже был закрыт для фазы
//! LP (`pending_sync_links` истекает по `lp_wait`), но фаза REQUEST его
//! унаследовала.
//!
//! # Как сцена делает ноду молчаливой, ничего не подпиливая
//!
//! Клиент B настроен на **delivery**-адрес узла C, а не на его
//! propagation-адрес. Это не выдумка ради теста, а штатная ошибка
//! конфигурации (`propagation.node_dest_hex` вбивается hex'ом руками) —
//! и ровно тот путь, который в `node.rs` помечен «REQUEST на необслуживаемый
//! путь — drop»:
//!
//! - C принимает LR на свой delivery-адрес и честно отвечает LP
//!   (`handle_incoming_link_request` тегирует сессию `LinkTargetKind::Delivery`);
//! - B поднимает синк-Link, называется и шлёт `/get` — статус `Requested`;
//! - тройной гейт ноды не проходит по `is_prop_link`, и REQUEST **молча
//!   отбрасывается**. Ни ответа, ни LINKCLOSE, ни отказа.
//!
//! Никакого `enabled = false` в визитке C при этом нет: delivery-адрес
//! анонсится профилем (тег `0x01`/`0x02`), `pn_announce::decode` возвращает
//! `None`, и клиент честно идёт поднимать Link — то есть в ловушку он попадает
//! именно так, как попал бы в поле.
//!
//! До правки тест **виснет** на ожидании `Failed` и падает по таймауту.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::PropagationSyncStatus;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-g1-silent-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_node_ends_the_sync_with_failed_instead_of_hanging() {
    // --- node-C: обычный узел. Почту не обслуживает, но Link'и принимает. ---
    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_db = tmp_db("c");
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, _evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf.clone(),
        my_propagation_dest: None,
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- node-B: клиент, чей `node_dest_hex` указывает на delivery-адрес C. ---
    let bob = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let b_db = tmp_db("b");
    let mut b_config = Config::default();
    b_config.propagation.node_dest_hex = Some(hex::encode(c_lxmf.hash));

    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: b_config,
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx),
    };
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

    // Без визитки C синк честно ответил бы `NoNode` — это другой исход, и он
    // мимо проверяемого класса.
    let wait_c_announce = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_lxmf.hash => break,
                Some(_) => continue,
                None => panic!("B events закрыты до визитки C"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_c_announce)
        .await
        .expect("B услышал визитку C");

    cmd_tx
        .send(NodeCommand::SyncPropagation)
        .await
        .expect("команда синка ушла в node_loop");

    // Проверяем не только финал, но и что до него сцена прошла нужный путь:
    // Link ПОДНЯЛСЯ (`Requested`) — то есть молчит именно нода, а не канал.
    let mut saw_requested = false;
    let wait_outcome = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Requested,
                }) => saw_requested = true,
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Failed { reason },
                }) => break reason,
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::NoNode { reason },
                }) => panic!("синку некуда идти: {reason}"),
                Some(_) => continue,
                None => panic!("B events закрыты до исхода синка"),
            }
        }
    };
    let reason = tokio::time::timeout(Duration::from_secs(45), wait_outcome)
        .await
        .expect("молчание ноды кончилось honest Failed, а не бесконечным ожиданием");

    assert!(
        saw_requested,
        "сцена обязана пройти через `Requested`: иначе провалилась фаза LP, \
         а это уже закрытый класс, а не проверяемый"
    );
    assert!(
        reason.contains("не ответила на запрос"),
        "Failed должен назвать причину «нода не ответила на запрос», получено: {reason}"
    );

    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
}
