// SPDX-License-Identifier: Apache-2.0
//! `PKT-F10d` **G1**: клиент забирает свою почту с propagation-ноды сам.
//!
//! До этой правки хранимое уезжало **только пушем**: нода ждала announce
//! получателя и сама инициировала к нему Link. Значит доставка требовала, чтобы
//! нода могла дотянуться до получателя **в обратную сторону**, — ровно того
//! совпадения, ради снятия которого нода и нужна. Получателю при этом было
//! нечем ни повторить попытку, ни спросить «есть ли для меня что-нибудь».
//!
//! # Контрфакт встроен в сцену, а не приписан к ней
//!
//! B **никогда не анонсится**: `announce.rate_cap_percent = 0` — потолок
//! bandwidth на announce'ы равен нулю, и `AnnounceRateLimiter::can_send`
//! отвергает каждый. Следствия:
//! - `path_table` ноды C про B пуст ⇒ ветка пуша (`deliver_propagation_queue`
//!   на `AnnounceReceived`) **не может исполниться в принципе**;
//! - значит всё, что доедет до B, доехало клиентским синком, и ничем иным.
//!
//! Проверяется это не только косвенно: тест утверждает, что C **ни разу** не
//! поднял Link как Initiator (единственный initiator-Link чистой ноды — это
//! пуш), и что B видел фазы синка (`Offered{available:2, wanted:2}`).
//!
//! Связку «адрес ↔ ключи» для авторизации C берёт из пред-засеянного
//! `known_dest` (визитка, услышанная когда-то раньше). Это честная цена
//! механизма: клиент, чьей визитки нода не слышала никогда, получит `NotFound`
//! и должен сначала анонсироваться.
//!
//! Топология — зеркало `pq_offline_delivery_open_e2e.rs`:
//!   node-C = propagation-нода (TCP-server), store пред-засеян ДВУМЯ ver=3
//!            конвертами для B и визиткой B; анонсится штатно (быстрый
//!            интервал);
//!   node-B = получатель (TCP-client), announce'ы выключены, `node_dest_hex` =
//!            propagation-адрес C; по команде `SyncPropagation` поднимает Link
//!            к C, называется, просит список и тела.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::{LinkRole, PropagationSyncStatus};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

/// `transient_id` живого ingest'а: первые 16 байт `SHA-256(конверт)`
/// (`propagation::ingest_propagation_envelope`). Синк адресует именно эту
/// ширину, поэтому пред-засев обязан её повторить, а не звать
/// `min_lxmf::transient_id` (32 байта, мёртвый батч-путь).
fn envelope_tid(envelope: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(envelope)[..16].to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_pulls_its_mail_from_the_node_without_ever_announcing() {
    let bob = PrivateIdentity::generate(); // B — получатель, молчит в эфир
    let alice = PrivateIdentity::generate(); // A — исходный отправитель
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();

    // ДВА конверта, а не один — и это не «для полноты». Синк отдаёт всё
    // запрошенное по ОДНОМУ Link'у, а `delete-on-proof` пуша сносил весь
    // Resource-контекст Link'а по первому же proof'у. С одним конвертом сцена
    // этого не показывает: сносить после единственной передачи нечего.
    let (_bob_dk, bob_mlkem_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let seal = |body: &[u8]| {
        min_ratchet::offline_envelope::seal_offline_envelope(
            &bob_dest,
            &bob.public().encryption_pub_bytes(),
            &bob_mlkem_ek,
            body,
        )
        .expect("seal ver=3 envelope")
    };
    let contents: Vec<Vec<u8>> = vec![
        b"pulled-from-the-node-first".to_vec(),
        b"pulled-from-the-node-second".to_vec(),
    ];
    let envelopes: Vec<Vec<u8>> = contents
        .iter()
        .enumerate()
        .map(|(i, c)| seal(&min_lxmf::build(&alice, bob_dest, 1_700.0 + i as f64, c)))
        .collect();

    // --- node-C: propagation-нода. Store: конверт для B + визитка B. ---
    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let c_db = tmp_db("c");
    {
        let s = Store::open(&c_db, None).unwrap();
        for (i, envelope) in envelopes.iter().enumerate() {
            assert!(s
                .propagation_store(
                    &envelope_tid(envelope),
                    &bob_dest,
                    envelope,
                    1000 + i as i64,
                    None
                )
                .unwrap());
        }
        // Связка «адрес B ↔ его ключи»: без неё нода не сможет проверить,
        // что за почтой пришёл владелец, и честно ответит NotFound.
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- node-B: получатель. Announce'ы выключены (контрфакт), нода настроена. ---
    let b_db = tmp_db("b");
    {
        let s = Store::open(&b_db, None).unwrap();
        // Личность A — иначе `min_lxmf::verify` не пройдёт и SEC-5 срежет тело.
        s.known_dest_upsert(&KnownDest {
            dest_hash: alice_lxmf.hash,
            identity_pub: alice.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    let mut b_config = Config::default();
    // Контрфакт: ноль байт бюджета на announce ⇒ B молчит в эфир, C про его
    // путь не узнаёт, пуш исполниться не может.
    b_config.announce.rate_cap_percent = 0.0;
    b_config.propagation.node_dest_hex = Some(hex::encode(c_prop.hash));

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

    // B должен сначала услышать визитку propagation-адреса C — иначе ему
    // некуда слать LinkRequest (и синк честно ответит NoNode).
    let wait_c_prop_announce = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_prop.hash => break,
                Some(_) => continue,
                None => panic!("B events закрыты до визитки C"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_c_prop_announce)
        .await
        .expect("B услышал propagation-визитку C");

    cmd_tx
        .send(NodeCommand::SyncPropagation)
        .await
        .expect("команда синка ушла в node_loop");

    // Ждём тело. По пути собираем фазы синка — они и показывают, что
    // отработал именно offer/want, а не что-то ещё.
    let mut offered: Option<(u32, u32)> = None;
    let mut received: Vec<Vec<u8>> = Vec::new();
    let wait_recv = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Offered { available, wanted },
                }) => offered = Some((available, wanted)),
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Failed { reason },
                }) => panic!("синк провалился: {reason}"),
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::NoNode { reason },
                }) => panic!("синку некуда идти: {reason}"),
                Some(NodeEvent::LxmfReceived {
                    content: got,
                    verified,
                    ..
                }) => {
                    assert!(verified, "подпись A проверена");
                    received.push(got);
                    if received.len() == contents.len() {
                        break;
                    }
                }
                Some(_) => continue,
                None => panic!("B events закрыты до LxmfReceived"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), wait_recv)
        .await
        .expect("B забрал ОБА конверта синком (G1)");

    received.sort();
    let mut expected = contents.clone();
    expected.sort();
    assert_eq!(received, expected, "оба тела A→B доехали байт-в-байт");
    assert_eq!(
        offered,
        Some((2, 2)),
        "нода предложила оба конверта и оба же отдала — фазы offer/want отработали"
    );

    // Settle-запас для proof→delete на C перед снятием.
    // `TEST-SLEEP-W2` (замер 2026-08-10): НЕ карго-культ. Без этого запаса
    // тест зелёный 2 из 3 — сторожит гонку proof→delete против ассерта
    // «очередь C пуста» ниже. Оставлен как есть; правильная замена — опрос
    // самого условия, а не запас, но это отдельная правка.
    // Settle-запас для proof→delete на C перед снятием.
    tokio::time::sleep(Duration::from_secs(2)).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // Контрфакт, проверенный по событиям C: единственный initiator-Link чистой
    // propagation-ноды — это пуш. Его не было.
    let mut c_initiator_links = 0usize;
    while let Ok(ev) = evc_rx.try_recv() {
        if let NodeEvent::LinkEstablished {
            role: LinkRole::Initiator,
            ..
        } = ev
        {
            c_initiator_links += 1;
        }
    }
    assert_eq!(
        c_initiator_links, 0,
        "нода не инициировала ни одного Link — значит почту забрал клиент, а не пуш"
    );

    // Delete-on-proof работает и на клиентском плече: конверт отдан по
    // Resource'у, proof получен, запись удалена.
    let store_c = Store::open(&c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest");
    assert!(
        q.is_empty(),
        "delete-on-proof на pull-плече: осталось {} записей",
        q.len()
    );

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
}

/// `PKT-F10d-G1-SYNC-CAP`: очередь ГЛУБЖЕ одного ответа забирается целиком за
/// один вызов синка.
///
/// # Что мерялось
///
/// Сцена — та же, что выше, но очередь на 18 конвертов при потолке ответа
/// `MAX_SYNC_IDS = 16`. До правки клиент получал ровно одно `Offered{16,16}`,
/// забирал 16 тел и снимал синк: остаток лежал на ноде до **следующего**
/// вызова `sync_propagation`, а узнать о нём было нечем — `available` считался
/// из уже обрезанного списка, поэтому «16 из 18» и «16 из 16» выглядели
/// одинаково. Теперь страниц две, и обе — точные числа: `(16,16)` и `(2,2)`.
///
/// # Контрфакт
///
/// Он в самих числах: сцена отличается от контрольной (тест выше, очередь на 2
/// конверта — одна неполная страница, продолжения нет) ровно глубиной очереди.
/// Если продолжение не работает, второе `Offered` не приходит вовсе и тест
/// висит на 16 телах из 18; если нода не сдвигает страницу (не исключает
/// летящее по Link'у), второе `Offered` приходит как `{16,0}` — те же 16 id, и
/// клиент честно завершает синк, не запросив ничего нового. Оба провала
/// различимы по значениям, а не по факту падения.
///
/// Пуш по-прежнему исполниться не может (B не анонсится, `rate_cap_percent=0`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queue_deeper_than_one_response_is_drained_by_a_single_sync() {
    /// Глубина очереди: полная страница `MAX_SYNC_IDS` + остаток. Остаток
    /// маленький намеренно — он проверяет ГРАНИЦУ страницы, а не пропускную
    /// способность Resource-плеча (её меряет `resource_e2e`).
    const QUEUE_DEPTH: usize = 18;
    /// Потолок одного ответа. Дублировать
    /// `min_node::propagation_sync::MAX_SYNC_IDS` числом нельзя — тест обязан
    /// падать, если потолок изменится, а не молча проверять «какие-то две
    /// страницы».
    const PAGE: u32 = min_node::propagation_sync::MAX_SYNC_IDS as u32;

    let drained = drain_seeded_queue(QUEUE_DEPTH, "deep").await;
    let offered = drained.offered;
    assert_eq!(
        offered,
        vec![
            (PAGE, PAGE),
            (QUEUE_DEPTH as u32 - PAGE, QUEUE_DEPTH as u32 - PAGE)
        ],
        "две страницы: полная (потолок ответа) и остаток — и ни одного лишнего раунда"
    );
}

/// `PROP-SYNC-PASS-CAP`: a queue deeper than one sync's round cap is drained
/// by the same single command — the cut sync continues on its own.
///
/// One sync takes at most `(1 + MAX_SYNC_ROUNDS) × MAX_SYNC_IDS` = 144
/// envelopes. The queue here is that plus 20.
///
/// Pre-registered outcomes:
/// - before the fix: 144 bodies, then nothing — the remainder waited for "the
///   next call" of `sync_propagation`, which no event makes (timeout here);
/// - after: all 164, the last one no sooner than
///   `SYNC_CONTINUE_AFTER_CAP` after the command, and the pages after the cap
///   ask for exactly the 20 left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queue_past_the_round_cap_is_drained_without_another_command() {
    use min_node::propagation_sync::{MAX_SYNC_IDS, MAX_SYNC_ROUNDS};
    use min_node::sync_debt::SYNC_CONTINUE_AFTER_CAP;

    const REMAINDER: usize = 20;
    let one_sync = MAX_SYNC_IDS * (1 + MAX_SYNC_ROUNDS as usize);
    let drained = drain_seeded_queue(one_sync + REMAINDER, "past-cap").await;

    let first_sync: Vec<(u32, u32)> = drained.offered[..1 + MAX_SYNC_ROUNDS as usize].to_vec();
    assert!(
        first_sync
            .iter()
            .all(|&page| page == (MAX_SYNC_IDS as u32, MAX_SYNC_IDS as u32)),
        "the first sync is the cap's worth of full pages: {:?}",
        drained.offered
    );
    let after_cap: u32 = drained.offered[1 + MAX_SYNC_ROUNDS as usize..]
        .iter()
        .map(|&(_, wanted)| wanted)
        .sum();
    assert_eq!(
        after_cap, REMAINDER as u32,
        "the continuation asks for exactly what was left: {:?}",
        drained.offered
    );
    assert!(
        drained.elapsed >= SYNC_CONTINUE_AFTER_CAP,
        "the continuation waits its pause: {:?}",
        drained.elapsed
    );
}

/// What a client got from one `SyncPropagation` against a seeded queue.
struct Drained {
    /// `Offered { available, wanted }` pages, in arrival order.
    offered: Vec<(u32, u32)>,
    /// From the sync command to the last body.
    elapsed: Duration,
}

/// The scene of the deep-queue tests: node C holds `queue_depth` ver=3
/// envelopes for B, B never announces (so nothing is pushed), and B is given
/// ONE `SyncPropagation`. Waits for every body and asserts they arrived
/// byte-exact, that C raised no Link of its own (the pull, not a push,
/// carried the mail).
async fn drain_seeded_queue(queue_depth: usize, tag: &str) -> Drained {
    let bob = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();

    let (_bob_dk, bob_mlkem_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let seal = |body: &[u8]| {
        min_ratchet::offline_envelope::seal_offline_envelope(
            &bob_dest,
            &bob.public().encryption_pub_bytes(),
            &bob_mlkem_ek,
            body,
        )
        .expect("seal ver=3 envelope")
    };
    let contents: Vec<Vec<u8>> = (0..queue_depth)
        .map(|i| format!("deep-queue-{i:03}").into_bytes())
        .collect();
    let envelopes: Vec<Vec<u8>> = contents
        .iter()
        .enumerate()
        .map(|(i, c)| seal(&min_lxmf::build(&alice, bob_dest, 1_700.0 + i as f64, c)))
        .collect();

    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let c_db = tmp_db(&format!("{tag}-c"));
    {
        let s = Store::open(&c_db, None).unwrap();
        for (i, envelope) in envelopes.iter().enumerate() {
            assert!(s
                .propagation_store(
                    &envelope_tid(envelope),
                    &bob_dest,
                    envelope,
                    1000 + i as i64,
                    None
                )
                .unwrap());
        }
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(1024);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    let b_db = tmp_db(&format!("{tag}-b"));
    {
        let s = Store::open(&b_db, None).unwrap();
        s.known_dest_upsert(&KnownDest {
            dest_hash: alice_lxmf.hash,
            identity_pub: alice.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    let mut b_config = Config::default();
    b_config.announce.rate_cap_percent = 0.0;
    b_config.propagation.node_dest_hex = Some(hex::encode(c_prop.hash));

    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(1024);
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

    let wait_c_prop_announce = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_prop.hash => break,
                Some(_) => continue,
                None => panic!("B events закрыты до визитки C"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_c_prop_announce)
        .await
        .expect("B услышал propagation-визитку C");

    // РОВНО ОДНА команда синка на всю очередь — в этом и вся правка.
    let started = tokio::time::Instant::now();
    cmd_tx
        .send(NodeCommand::SyncPropagation)
        .await
        .expect("команда синка ушла в node_loop");

    let mut offered: Vec<(u32, u32)> = Vec::new();
    let mut received: Vec<Vec<u8>> = Vec::new();
    let wait_recv = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Offered { available, wanted },
                }) => offered.push((available, wanted)),
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Failed { reason },
                }) => panic!("синк провалился: {reason}"),
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::NoNode { reason },
                }) => panic!("синку некуда идти: {reason}"),
                Some(NodeEvent::LxmfReceived {
                    content: got,
                    verified,
                    ..
                }) => {
                    assert!(verified, "подпись A проверена");
                    received.push(got);
                    if received.len() == queue_depth {
                        break;
                    }
                }
                Some(_) => continue,
                None => panic!("B events закрыты до последнего LxmfReceived"),
            }
        }
    };
    tokio::time::timeout(E2E_STAGE_TIMEOUT, wait_recv)
        .await
        .unwrap_or_else(|_| {
            panic!(
                "одной командой синка доехало {} из {queue_depth} (страницы: {offered:?})",
                received.len()
            )
        });

    let elapsed = started.elapsed();
    received.sort();
    let mut expected = contents.clone();
    expected.sort();
    assert_eq!(received, expected, "все тела доехали байт-в-байт");

    tokio::time::sleep(Duration::from_secs(2)).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    let mut c_initiator_links = 0usize;
    while let Ok(ev) = evc_rx.try_recv() {
        if let NodeEvent::LinkEstablished {
            role: LinkRole::Initiator,
            ..
        } = ev
        {
            c_initiator_links += 1;
        }
    }
    assert_eq!(
        c_initiator_links, 0,
        "нода не инициировала ни одного Link — почту забрал клиент, а не пуш"
    );

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
    Drained { offered, elapsed }
}
