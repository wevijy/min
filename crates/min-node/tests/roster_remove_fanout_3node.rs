//! `ROSTER-REMOVE-NO-FANOUT` gate: исключение члена из roster'а должно
//! доезжать до **остальных** членов, а не только до исключённого.
//!
//! Посылка, подтверждённая по коду до правки: единственный продюсер
//! roster-remove-трафика — `NodeCommand::SendRosterRemove`, и он строил
//! РОВНО ОДИН пакет, адресованный исключённому. Приёмник
//! `apply_incoming_roster_remove` при этом имеет две ветки: self-ветку
//! (`RosterRemovedSelf`) и чужую (`roster_remove_member` +
//! `RosterMemberRemoved`). Вторая в продакшне была недостижима — пакет,
//! адресованный третьему члену, никто не порождал, — хотя путь протянут
//! до Kotlin-UI. Итог: у оставшихся членов исключённый висел в их копии
//! roster'а до полного re-share.
//!
//! Топология:
//!   Alice = TCP-server, owner roster'а, `transport.mode=On`
//!   Bob   = TCP-client → Alice, исключаемый
//!   Carol = TCP-client → Alice, **третий** член (ни owner, ни исключённый)
//!
//! Различитель fan-out'а — именно Carol: она ни owner, ни исключённая.
//!
//! Bob-ветка (`RosterRemovedSelf`) задумывалась как regression-guard, но на
//! `4cbed88` она **тоже падала** — и это второй, независимый дефект
//! (`ROSTER-REMOVE-A5-UNBOUND`). Замерено на этом же сценарии: у только что
//! заанонсившегося пира запись в `path_table` core-only, `is_pq_bound =
//! false`,
//! а старый сайт шифровал своим `identity_encrypt` в обход fail-closed
//! ANNOUNCE-A5. `min_crypto::encrypt` солит HKDF хешем core-ключей, а
//! получатель — своим настоящим, поэтому исключённому уезжал заведомо
//! неоткрываемый пакет и его UI не закрывал roster НИКОГДА. Обе нотификации
//! теперь идут через `send_opportunistic`, который такую отправку
//! придерживает и повторяет по `PqBundleBound`.
//!
//! Порядок операций зеркалит продакшн (`RosterViewScreen.kt`: сначала
//! локальный `rosterRemoveMember`, потом wire-сигнал) — поэтому в сторе
//! Alice на момент команды Bob'а уже нет, и fan-out идёт по остатку.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::roster::{RosterPolicy, RosterRole};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Фиксированный момент создания roster'а: `roster_id` контент-адресуем
/// (`derive_roster_id(owner_identity, created_at_ms)`), поэтому одинаковый
/// `created_at_ms` даёт всем трём узлам ОДИН и тот же `roster_id` без
/// передачи его по проводу.
const ROSTER_CREATED_AT_MS: i64 = 1_700_000_000_000;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-roster-remove-fanout-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

fn fast_announce(relay: bool) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    if relay {
        c.transport.mode = TransportMode::On;
    }
    c
}

/// `label` обязателен: у теста три ожидания с одинаковым таймаутом, и без
/// метки падение по discovery не отличить от падения по отсутствию fan-out'а
/// — то есть тест не был бы различителем.
async fn wait_for<F, T>(
    label: &str,
    rx: &mut mpsc::Receiver<NodeEvent>,
    timeout: Duration,
    mut pick: F,
) -> T
where
    F: FnMut(&NodeEvent) -> Option<T>,
{
    tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Some(ev) => {
                    if let Some(t) = pick(&ev) {
                        return t;
                    }
                }
                None => panic!("{label}: events channel closed"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label}: таймаут ожидания события"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn roster_remove_reaches_third_member() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_id = alice.public_hybrid_bytes();
    let bob_id = bob.public_hybrid_bytes();
    let carol_id = carol.public_hybrid_bytes();

    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let carol_lxmf = Destination::single_input(&carol.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;

    // --- roster на всех трёх узлах (до старта node_loop: стор уезжает
    //     внутрь NodeContext по значению) ---
    let db_a = tmp_db("a");
    let db_b = tmp_db("b");
    let db_c = tmp_db("c");

    let rid = {
        let s = Store::open(&db_a, None).unwrap();
        let rid = s
            .roster_create(
                &alice_id,
                "fanout",
                RosterPolicy::Group,
                ROSTER_CREATED_AT_MS,
            )
            .unwrap();
        s.roster_add_member(&rid, &bob_id, RosterRole::Member, ROSTER_CREATED_AT_MS)
            .unwrap();
        s.roster_add_member(&rid, &carol_id, RosterRole::Member, ROSTER_CREATED_AT_MS)
            .unwrap();
        // Продакшн-порядок: owner уже снял Bob'а локально, команда идёт
        // ПОСЛЕ этого. Значит fan-out обязан строиться по остатку списка.
        assert_eq!(
            s.roster_remove_member(&rid, &bob_id).unwrap(),
            1,
            "локальное снятие Bob'а у owner'а",
        );
        rid
    };
    for (db, own_id) in [(&db_b, &bob_id), (&db_c, &carol_id)] {
        let s = Store::open(db, None).unwrap();
        s.roster_join(
            rid,
            &alice_id,
            "fanout",
            RosterPolicy::Group,
            ROSTER_CREATED_AT_MS,
            ROSTER_CREATED_AT_MS,
        )
        .unwrap();
        s.roster_add_member(&rid, &bob_id, RosterRole::Member, ROSTER_CREATED_AT_MS)
            .unwrap();
        s.roster_add_member(&rid, &carol_id, RosterRole::Member, ROSTER_CREATED_AT_MS)
            .unwrap();
        // Sanity: у Bob'а и Carol в roster'е трое (alice+bob+carol).
        assert_eq!(s.roster_list_members(&rid).unwrap().len(), 3);
        let _ = own_id;
    }
    let rid_hex = hex::encode(rid);
    // На провод едет CORE 64B identity исключённого (`wire_member_identity_hex`).
    let bob_wire_hex = hex::encode(&bob_id[..64]);

    // --- узлы ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let alice_addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let cancel_c = CancellationToken::new();

    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_a, cmd_rx_a) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db_a, None).unwrap(),
        seconds: 0,
        config: fast_announce(true),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx_a),
    };
    let ta = MultiTransport::new(vec![Iface::Server(server)]);
    let ja = tokio::spawn(async move { node_loop(ta, ctx_a).await });

    let bob_client = connect_persistent(&alice_addr, None)
        .await
        .expect("bob connect");
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db_b, None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let tb = MultiTransport::new(vec![Iface::Client(bob_client)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    let carol_client = connect_persistent(&alice_addr, None)
        .await
        .expect("carol connect");
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "carol".to_string(),
        me: carol,
        my_lxmf_dest: carol_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db_c, None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let tc = MultiTransport::new(vec![Iface::Client(carol_client)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    // Discovery: Alice обязана знать path до Bob'а — иначе одиночная
    // нотификация исключённому не ушла бы и тест падал бы по ДРУГОЙ
    // причине (path-miss), а не по отсутствию fan-out'а.
    wait_for(
        "discovery: Alice видит announce Bob'а",
        &mut eva_rx,
        Duration::from_secs(60),
        |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } if *destination_hash == bob_dest => Some(()),
            _ => None,
        },
    )
    .await;

    cmd_tx_a
        .send(NodeCommand::SendRosterRemove {
            member_hash: bob_dest,
            roster_id_hex: rid_hex.clone(),
            member_identity_hex: bob_wire_hex.clone(),
        })
        .await
        .unwrap();

    // (1) РАЗЛИЧИТЕЛЬ: третий член узнаёт об исключении. На коде без
    //     fan-out'а сюда не приходит ничего и тест падает по таймауту.
    let carol_saw = wait_for(
        "fan-out: Carol видит RosterMemberRemoved",
        &mut evc_rx,
        Duration::from_secs(60),
        |ev| match ev {
            NodeEvent::RosterMemberRemoved {
                roster_id_hex,
                member_identity_hex,
            } => Some((roster_id_hex.clone(), member_identity_hex.clone())),
            _ => None,
        },
    )
    .await;
    assert_eq!(carol_saw.0, rid_hex, "roster_id доезжает до третьего члена");
    assert_eq!(
        carol_saw.1, bob_wire_hex,
        "третий член узнаёт ИМЕННО исключённого (core-64 identity)",
    );

    // (2) Regression-guard: исключённый по-прежнему получает свой сигнал.
    wait_for(
        "regression: Bob видит RosterRemovedSelf",
        &mut evb_rx,
        Duration::from_secs(60),
        |ev| match ev {
            NodeEvent::RosterRemovedSelf { roster_id_hex } if roster_id_hex == &rid_hex => Some(()),
            _ => None,
        },
    )
    .await;

    cancel_a.cancel();
    cancel_b.cancel();
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    // (3) Событие эмитится только после успешного `roster_remove_member`,
    //     но проверяем и сам стор: у Carol roster жив и Bob'а в нём нет.
    let s = Store::open(&db_c, None).unwrap();
    let members = s.roster_list_members(&rid).unwrap();
    assert!(
        s.roster_get(&rid).unwrap().is_some(),
        "у третьего члена roster остаётся живым (удалён член, не roster)",
    );
    assert_eq!(members.len(), 2, "alice(owner) + carol");
    assert!(
        members.iter().all(|m| m.member_identity != bob_id),
        "Bob снят из копии roster'а третьего члена",
    );
}
