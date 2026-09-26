// SPDX-License-Identifier: Apache-2.0
//! `ONBOARD-3`: вступивший по ссылке получает посты, отправленные ПОСЛЕ
//! вступления.
//!
//! Дефект, который замыкает эта сцена: `roster_accept` писал roster только в
//! базу вступившего, а фан-аут постов владелец строит по `roster_list_members`
//! СВОЕЙ базы (`build_roster_post_commands`, `crates/min-ffi/src/lib.rs`).
//! Вступивший по ссылке в этом списке не появлялся никогда ⇒ копия поста ему
//! не строилась вовсе. Различитель — именно пост ПОСЛЕ вступления, и это
//! замер, а не рассуждение: с выключенным применением join-request'а (этап 3)
//! та же сцена дала `fanned=0` и упала таймаутом ожидания поста на этапе 5
//! (60 с), а не на промежуточной проверке. С включённым — 0.57 с и зелено.
//!
//! Первая редакция сцены подставляла собой приёмный диспетчер
//! (`emit_lxmf_or_apply_receipt`, `node.rs`): его правила другая рука волны,
//! и этап 3 звал `apply_incoming_roster_join` напрямую. Ветка в диспетчере
//! заведена при приёмке, и теперь переход исполняется целиком: join-request
//! с БИТОЙ подписью и честный идут одним путём — `NodeCommand::SendRosterJoin`
//! у вступившего → провод → разбор, проверка, SEC-5 и диспетчер у владельца, —
//! а различают их только `roster_list_members` его базы и событие
//! `RosterMemberJoined`.
//! транспорт, адресация фан-аута и приём поста — исполняется по-настоящему.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::roster::{RosterPolicy, RosterRole};
use min_store::{roster_invite, Store};
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

/// `roster_id` контент-адресуем (`derive_roster_id(owner_identity,
/// created_at_ms)`), поэтому фиксированный момент создания даёт обоим узлам
/// один и тот же id без передачи его по проводу.
const ROSTER_CREATED_AT_MS: i64 = 1_700_000_000_000;
const ROSTER_NAME: &str = "открытый канал";
const POST_AFTER_JOIN: &[u8] = "пост после вступления".as_bytes();

/// Личности сцены — из фиксированных семян, а не `generate()`: приватный ключ
/// владельца нужен ДВАЖДЫ — узлу (уезжает по значению в `NodeContext`) и
/// проверке подписи в мосте этапа 3, где диспетчер передал бы своё `me`.
fn owner_identity() -> PrivateIdentity {
    PrivateIdentity::from_seeds([0xA1; 32], [0xA2; 32])
}
fn joiner_identity() -> PrivateIdentity {
    PrivateIdentity::from_seeds([0xB1; 32], [0xB2; 32])
}

fn fast_announce(relay: bool) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    if relay {
        c.transport.mode = TransportMode::On;
    }
    c
}

/// `label` обязателен: у сцены три ожидания с одним таймаутом, и без метки
/// падение по discovery не отличить от падения по отсутствию поста — то есть
/// рука не была бы различителем.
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
                    if let Some(v) = pick(&ev) {
                        return v;
                    }
                }
                None => panic!("[{label}] канал событий закрылся"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("[{label}] таймаут"))
}

/// Обычный DM от узла к узлу — забор порядка и справка об исполнении.
async fn send_dm(
    cmd_tx: &mpsc::Sender<NodeCommand>,
    send_id: &str,
    recipient_hash: [u8; min_identity::ADDRESS_LEN],
    content: &[u8],
) {
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: send_id.to_string(),
            recipient_hash,
            title: Vec::new(),
            content: content.to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn member_joined_by_invite_receives_a_post_sent_after_joining() {
    let alice = owner_identity();
    let bob = joiner_identity();
    let alice_id = alice.public_hybrid_bytes();
    let bob_id = bob.public_hybrid_bytes();

    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    let db_a = tmp_db("owner");
    let db_b = tmp_db("joiner");

    // --- сцена: у владельца roster, у вступившего — его копия (ровно то, что
    //     пишет `roster_accept`; join-request — вторая половина, ниже) ---
    let (rid, invite_sig) = {
        let s = Store::open(&db_a, None).unwrap();
        let rid = s
            .roster_create(
                &alice_id,
                ROSTER_NAME,
                RosterPolicy::Channel,
                ROSTER_CREATED_AT_MS,
            )
            .unwrap();
        let invite = roster_invite::sign_invite(
            &alice,
            ROSTER_NAME,
            RosterPolicy::Channel,
            ROSTER_CREATED_AT_MS,
        )
        .unwrap();
        let sig = roster_invite::parse_invite(&invite).unwrap().invite_sig;
        assert_eq!(
            s.roster_list_members(&rid).unwrap().len(),
            1,
            "до вступления в roster'е владельца один только он сам",
        );
        (rid, sig)
    };
    let rid_hex = hex::encode(rid);
    {
        let s = Store::open(&db_b, None).unwrap();
        s.roster_join(
            rid,
            &alice_id,
            ROSTER_NAME,
            RosterPolicy::Channel,
            ROSTER_CREATED_AT_MS,
            ROSTER_CREATED_AT_MS,
        )
        .unwrap();
    }

    // Контроль — подпись, битая в одном бите; всё остальное в запросе то же.
    let mut forged_sig = invite_sig;
    forged_sig[0] ^= 0x01;

    // --- узлы ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let alice_addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();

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
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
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
        commands: Some(cmd_rx_b),
    };
    let tb = MultiTransport::new(vec![Iface::Client(bob_client)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    // --- (1) discovery ---
    wait_for(
        "discovery: Алиса видит announce Боба",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } if *destination_hash == bob_dest => Some(()),
            _ => None,
        },
    )
    .await;

    // --- (2) справка об исполнении и предусловие этапа 3 разом: обычный DM
    //     Боба доезжает и ПРОВЕРЕН. `verified == true` требует полной
    //     identity Боба у Алисы (`handlers.rs`: `is_pq_bound`); без неё
    //     join-request придерживался бы до привязки (`needs_bundle`), и
    //     порядок этапов ниже перестал бы быть порядком.
    send_dm(&cmd_tx_b, "onboard3-ping", alice_dest, b"ping").await;
    wait_for(
        "справка: DM Боба доехал и проверен",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::LxmfReceived {
                source_hash,
                content,
                verified,
                ..
            } if *source_hash == bob_dest && content == b"ping" && *verified => Some(()),
            _ => None,
        },
    )
    .await;

    // --- (3) контроль ПЕРВЫМ и тем же путём, что честный запрос: узел Боба
    //     строит и шлёт join-request с битой подписью (`SendRosterJoin` →
    //     `build_roster_join` → `send_opportunistic`). Забор — второй DM по
    //     тому же соединению: он доезжает ПОСЛЕ подделки, значит подделка уже
    //     прошла диспетчер Алисы, и «один член» — ответ проверки подписи, а не
    //     «ещё не доехало».
    let owner_store = Store::open(&db_a, None).unwrap();
    cmd_tx_b
        .send(NodeCommand::SendRosterJoin {
            roster_id_hex: rid_hex.clone(),
            invite_sig: forged_sig.to_vec(),
        })
        .await
        .unwrap();
    send_dm(&cmd_tx_b, "onboard3-fence", alice_dest, b"fence").await;
    wait_for(
        "забор: DM после подделки доехал",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::LxmfReceived {
                source_hash,
                content,
                ..
            } if *source_hash == bob_dest && content == b"fence" => Some(()),
            _ => None,
        },
    )
    .await;
    assert_eq!(
        owner_store.roster_list_members(&rid).unwrap().len(),
        1,
        "битая подпись прошла диспетчер и не завела члена: в roster'е один владелец",
    );

    // Честный запрос — тот же путь; справка об исполнении — событие владельца.
    cmd_tx_b
        .send(NodeCommand::SendRosterJoin {
            roster_id_hex: rid_hex.clone(),
            invite_sig: invite_sig.to_vec(),
        })
        .await
        .unwrap();
    let joined_roster = wait_for(
        "владелец завёл вступившего и сообщил об этом",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::RosterMemberJoined {
                roster_id_hex,
                member_source_hash,
            } if *member_source_hash == bob_dest => Some(roster_id_hex.clone()),
            _ => None,
        },
    )
    .await;
    assert_eq!(
        joined_roster, rid_hex,
        "событие помечено тем самым roster'ом"
    );
    let members = owner_store.roster_list_members(&rid).unwrap();
    assert_eq!(members.len(), 2, "владелец + вступивший");
    assert!(
        members.iter().any(|m| m.member_identity == bob_id),
        "заведён именно Боб, полной hybrid-identity",
    );

    // --- (4) владелец постит. Список членов — из его же базы, как это делает
    //     `build_roster_post_commands`: копия строится каждому, кроме себя.
    let mut fanned = 0usize;
    for (idx, member) in members.iter().enumerate() {
        if member.member_identity == alice_id {
            continue;
        }
        assert_eq!(member.role, RosterRole::Member);
        let member_pub =
            min_identity::PublicIdentity::from_hybrid_bytes(&member.member_identity).unwrap();
        let dest = Destination::single_input(&member_pub, "lxmf", &["delivery"]).unwrap();
        cmd_tx_a
            .send(NodeCommand::SendLxmf {
                send_id: format!("onboard3-post-{idx}"),
                recipient_hash: dest.hash,
                title: Vec::new(),
                content: POST_AFTER_JOIN.to_vec(),
                ttl_secs: None,
                reply_quote: None,
                image: None,
                files: Vec::new(),
                channel_id_hex: Some(rid_hex.clone()),
                rel_from_hex: None,
            })
            .await
            .unwrap();
        fanned += 1;
    }
    assert_eq!(fanned, 1, "фан-аут построил ровно одну копию — вступившему");

    // --- (5) ТРЕБУЕМОЕ: вступивший по ссылке получает пост ---
    let got = wait_for(
        "пост после вступления доезжает вступившему",
        &mut evb_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::ChannelPostReceived {
                roster_id_hex,
                source_hash,
                content,
                ..
            } => Some((roster_id_hex.clone(), *source_hash, content.clone())),
            _ => None,
        },
    )
    .await;
    assert_eq!(got.0, rid_hex, "пост помечен тем самым roster'ом");
    assert_eq!(got.1, alice_dest, "автор поста — владелец канала");
    assert_eq!(got.2, POST_AFTER_JOIN, "доехало ровно отправленное");

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // --- (6) join-request не завёл у владельца пустую строку переписки.
    //     Счёт, а не «пусто»: DM этапа 2 обязан быть на месте, иначе ноль
    //     означал бы «ничего не доехало», а не «мета в inbox не попала».
    let inbox = owner_store.inbox_list(16).unwrap();
    assert_eq!(
        inbox.len(),
        2,
        "в inbox владельца ровно два DM: ни подделка, ни честный join-request туда не попали",
    );
    let mut contents: Vec<Vec<u8>> = inbox.iter().map(|m| m.content.clone()).collect();
    contents.sort();
    assert_eq!(contents, vec![b"fence".to_vec(), b"ping".to_vec()]);

    // Копия вступившего у него самого жива — вступление ничего у него не
    // ломает (мы правили только сторону владельца).
    let joiner_store = Store::open(&db_b, None).unwrap();
    assert!(joiner_store.roster_get(&rid).unwrap().is_some());
    assert_eq!(joiner_store.roster_posts_count(&rid).unwrap(), 1);
}
