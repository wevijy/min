#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `GROUP-WIRE-NO-SIZE-GATE`: групповой трафик **на реальной длине**.
//!
//! Все остальные групповые тесты шлют «hello mesh» — короткий текст, который
//! в бюджет одного пакета укладывается, поэтому размерный класс не
//! проверялся ни разу. Здесь длины взяты из замера, а не назначены:
//!
//! | что                       | размер                          |
//! |---------------------------|---------------------------------|
//! | app-msg wire              | `plaintext + ≈412` Б            |
//! | `ORIGINATOR_WIRE_MAX`     | 475 Б ⇒ потолок текста 63 Б     |
//! | Welcome (2 члена)         | 847 Б, +≈230 Б на члена         |
//! | Commit (2 члена)          | 743 Б, +≈85 Б на члена          |
//!
//! `GROUP-WIRE-SIZE-GATE-STALE-432`: шапка называла «wire 432 Б» для
//! «hello mesh» и противоречила собственной же строке `plaintext + 412`
//! (10 символов дают 422). Замер: **422**. Ни одно из чисел ничего не
//! проверяло — комментарий, замораживающий величину, и есть тот механизм,
//! которым жил `BLE-AUTH-HASH-PQ-MISMATCH`.
//!
//! Заодно выяснилось, что «+412» — приближение, а не тождество: outer-шифр
//! AES-CBC добивает до 16-байтового блока, поэтому накладные плавают внутри
//! блока. Поэтому пинится не разность, а два наблюдаемых факта —
//! [`short_group_text_is_422_bytes_on_the_wire`]: точный размер «hello mesh»
//! и **измеренный** потолок текста, влезающего в бюджет одного пакета.
//!
//! Два разных исхода, которые до правки выглядели одинаково («ушло»):
//!
//! 1. **За MTU-бюджетом.** ⚠️ Требование этой руки ПЕРЕВЕРНУТО
//!    `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` (2026-09-02). Раньше пакет
//!    уезжал целым и от нас требовался лишь **видимый warn**: наши транспорты
//!    переживают (TCP — HDLC-кадр любой длины, BLE — своя фрагментация), а
//!    терялось только на RNS-интерфейсе с жёстким MTU 500. Теперь такой пакет
//!    не уезжает целым вовсе — он **режется** на `min:group_meta_frag`, и
//!    требование стало другим: в эфире ни одного негабаритного кадра, warn
//!    `GROUP-WIRE-NO-SIZE-GATE` не звучит, а в логе стоит нарезка. Прежний
//!    warn остаётся на месте как страж пути, по которому нарезка НЕ пошла.
//! 2. **За cap'ом поля `min:mls_app_msg`.** `encode_payload` молча вырезает
//!    поле и отдаёт валидный пустой meta-LXMF; получатель его игнорирует, а
//!    отправитель до правки получал `Delivered`. Требование: **`Failed`**.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::group_session::GroupRegistry;
use min_node::roles::Role;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Общий буфер, куда пишет tracing-subscriber теста.
#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
    }
}

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogSink {
    type Writer = LogSink;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn fast_announce_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

/// Реальное длинное сообщение группы — один абзац, какой человек и пишет.
/// 300 байт ⇒ wire ≈ 712 Б при бюджете 475.
fn real_length_text() -> Vec<u8> {
    let s = "Ребята, встречаемся завтра в 19:00 у входа в парк со стороны \
             набережной. Возьмите фонари и пауэрбанки: связи там нет, будем \
             держаться на mesh. Если кто-то опаздывает, напишите в группу, \
             ждать будем не больше двадцати минут, потом идём к точке сбора."
        .as_bytes()
        .to_vec();
    assert!(
        s.len() > 250,
        "текст сцены должен быть реальной длины, а не «hello mesh»: {} Б",
        s.len()
    );
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_message_at_real_length_is_segmented_and_over_cap_fails() {
    let logs = LogSink::default();
    let _ = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: нарезка отчитывается
        // на `debug`, а положительный различитель шага 3 — именно она.
        // Отсутствие прежнего warn'а само по себе доказывало бы только то,
        // что ничего не отправлено.
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .try_init();

    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B (Bob) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: приглашение без пина стало
    // вопросом, и сцене нужен тот, кто на него отвечает.
    let mut evb_rx = common::events_answering_invites(evb_rx, cmd_tx_b.clone());
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx_b),
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // --- node-A (Alice) ---
    let client = connect_persistent(&addr, None)
        .await
        .expect("alice connect");
    let cancel_a = CancellationToken::new();
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: приглашение без пина стало
    // вопросом, и сцене нужен тот, кто на него отвечает.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx.clone());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. Взаимное обнаружение.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("alice events закрыты до bob-announce"),
            }
        }
    })
    .await
    .expect("alice → bob path");
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == alice_dest_hash => break,
                Some(_) => continue,
                None => panic!("bob events закрыты до alice-announce"),
            }
        }
    })
    .await
    .expect("bob узнаёт alice");

    // 2. Группа Alice + Bob.
    cmd_tx
        .send(NodeCommand::CreateGroup {
            name: "size gate".to_string(),
            initial_members: vec![bob_dest_hash],
        })
        .await
        .unwrap();
    let group_id = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("alice events закрыты до GroupCreated"),
            }
        }
    })
    .await
    .expect("alice GroupCreated");
    let bob_group_id = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("bob events закрыты до GroupCreated"),
            }
        }
    })
    .await
    .expect("bob GroupCreated");
    assert_eq!(group_id, bob_group_id, "byte-equal group_id");

    // 3. Сообщение реальной длины: доезжает (TCP переживает превышение)…
    let plaintext = real_length_text();
    cmd_tx
        .send(NodeCommand::SendGroupMessage {
            send_id: "size-1".to_string(),
            group_id: group_id.clone(),
            plaintext: plaintext.clone(),
        })
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::GroupMessageReceived { plaintext, .. }) => break plaintext,
                Some(_) => continue,
                None => panic!("bob events закрыты до GroupMessageReceived"),
            }
        }
    })
    .await
    .expect("bob GroupMessageReceived");
    assert_eq!(got, plaintext, "bob: byte-equal plaintext");

    // …и уезжает оно теперь НАРЕЗКОЙ, а не одним негабаритным кадром.
    //
    // Три показания читаются вместе, и ни одно не заменяет другие:
    // * байт-в-байт доставка выше — положительный контроль: путь исполнялся;
    // * строка нарезки — тот же путь исполнил ИМЕННО сегментацию;
    // * молчание `GROUP-WIRE-NO-SIZE-GATE` — целым пакет не ушёл.
    // Одно только молчание warn'а было бы верно и у неотправленного
    // сообщения, поэтому оно здесь третьим, а не единственным.
    let text = logs.text();
    assert!(
        text.contains("групповая мета нарезана"),
        "сообщение на {} Б обязано было уехать нарезкой; лог:\n{}",
        plaintext.len(),
        text
    );
    assert!(
        !text.contains("GROUP-WIRE-NO-SIZE-GATE"),
        "негабаритный opportunistic-пакет всё ещё уходит целым; лог:\n{}",
        text
    );
    assert!(
        !text.contains("нарезка НЕ СОБЕРЁТСЯ"),
        "часть фрагментов не ушла — сообщение доехало бы только случайно; лог:\n{}",
        text
    );

    // 4. Сообщение за cap'ом поля: честный Failed вместо Delivered.
    //    ct = plaintext + 146 Б ⇒ 70 000 гарантированно за MAX_GROUP_MSG_BYTES.
    let huge = vec![b'x'; 70_000];
    cmd_tx
        .send(NodeCommand::SendGroupMessage {
            send_id: "size-2".to_string(),
            group_id: group_id.clone(),
            plaintext: huge,
        })
        .await
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt { send_id, status }) if send_id == "size-2" => {
                    break status
                }
                Some(_) => continue,
                None => panic!("alice events закрыты до SendReceipt"),
            }
        }
    })
    .await
    .expect("alice SendReceipt size-2");
    match status {
        min_node::SendStatus::Failed { ref reason } => {
            assert!(
                reason.contains("too large"),
                "reason должен называть причину: {reason}"
            );
        }
        other => panic!(
            "сообщение за cap'ом min:mls_app_msg вырезается молча, \
             а отправитель получил {other:?} вместо Failed"
        ),
    }

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
}

/// `GROUP-WIRE-SIZE-GATE-STALE-432`: точный размер короткого группового
/// сообщения на проводе и измеренный потолок текста.
///
/// «Wire» здесь — ровно то, что меряет продакшн-гейт (`ensure_relayable` в
/// `send_opportunistic`): подписанный LXMF → `min_crypto::pair_envelope::seal` →
/// `DataPacket::to_bytes()`. Мерить LXMF-байты было бы другой величиной —
/// на 100 Б меньше, и сравнение с бюджетом стало бы ложно-успокаивающим.
#[test]
fn short_group_text_size_on_the_wire() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&alice, &[bob.public().hash()], &mut store, 1_000)
        .expect("create_group");
    let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    assert!(
        bob.public().is_pq_bound(),
        "сцена подразумевает адресуемого пира — иначе продакшн придержал бы отправку"
    );

    let wire_len = |text: &[u8], reg: &mut GroupRegistry| -> usize {
        let ct = reg
            .session_mut(&gid)
            .expect("сессия")
            .encrypt(&min_node::group_app::frame_live(1_700_000_000_000, text))
            .expect("encrypt");
        let signed = min_lxmf::build_mls_app_msg(&alice, dest.hash, 1_700_000_000.0, &gid, &ct);
        // TASK-170 §4: the v3 envelope under a pair is the carrier.
        let envelope = min_crypto::pair_envelope::seal(&bob.public(), &[0x5E; 32], &signed);
        min_packet::DataPacket::new(dest.hash, envelope, min_packet::CONTEXT_NONE)
            .to_bytes()
            .len()
    };

    assert_eq!(
        wire_len(b"hello mesh", &mut reg),
        439,
        "«hello mesh» на проводе — 439 Б: 422 Б до TASK-170, плюс 9 Б \
         заголовка живого сообщения (`GROUP_APP_VER` ‖ `msg_ts_ms`), плюс 8 Б \
         подсказки пары в конверте v3"
    );

    // Потолок ищем перебором, а не делением: outer-шифр добивает до
    // 16-байтового блока, поэтому «бюджет минус накладные» дало бы число,
    // которое не соответствует ни одной реальной длине.
    let budget = min_packet::mtu::ORIGINATOR_WIRE_MAX;
    let mut largest_fitting = 0usize;
    for n in 0..=200usize {
        if wire_len(&vec![b'x'; n], &mut reg) <= budget {
            largest_fitting = n;
        } else {
            break;
        }
    }
    assert_eq!(
        largest_fitting, 46,
        "потолок текста в одном пакете съехал (бюджет {budget} Б; 54 Б до \
         конверта v3, 63 Б до заголовка живого сообщения TASK-170)"
    );
}

/// Замер 6-членной группы (owner + 5). Прежняя прозаическая отметка здесь —
/// 1803 / 1143 Б (2026-08-06), до owner binding'а; теперь число пиннится, а
/// не пересказывается.
///
/// C2 (`GROUP-ROLE-CERTS-V2`) положил в GroupContext
/// `RequiredCapabilities` и пустой реестр, а в capabilities листа — третий
/// тип. Замер 2026-09-21: **1915 / 1155 Б**, ровно то, что таблица дизайна даёт
/// для v2 при n = 6 (1915 и 1155). Прирост против базы — +28 Б Welcome
/// (16 Б постоянно плюс 2 Б на лист) и +4 Б Commit; тот же прирост на n = 3
/// меряет пин `OWNER_BURST_WIRE_B` в `welcome_owner_binding.rs` (+26 Б на
/// проводе).
///
/// C4 убрал `0xFF4E` из capabilities листа. Замер 2026-09-25: **1903 / 1151
/// Б** — минус 2 Б на лист: 6 листов в Welcome, 2 в Commit.
///
/// openmls 0.9 no longer lists the X-Wing ciphersuite in a leaf's default
/// capabilities (it sits behind the draft PQ feature), 2 B per leaf again:
/// 1891 / 1147 B. Restoring the 0.8 list in `leaf_capabilities` brings back
/// 1903 / 1151.
const WELCOME_6_B: usize = 1891;
const COMMIT_6_B: usize = 1147;

/// Инструмент, а не проверка арифметики: пинит ЗАМЕРЕННЫЙ запас Welcome и
/// Commit до cap'ов поля. Пока запас есть, `GROUP-WIRE-NO-SIZE-GATE` для
/// meta-трафика — риск больших групп, а не сегодняшнего дня; когда рост
/// съест запас, тест упадёт здесь, а не молча в эфире.
#[test]
fn welcome_and_commit_headroom_is_measured() {
    let alice = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();

    let members: Vec<PrivateIdentity> = (0..5).map(|_| PrivateIdentity::generate()).collect();
    let gid = alice_reg
        .create_group(
            &alice,
            &[members[0].public().hash()],
            &mut alice_store,
            1_000,
        )
        .expect("create_group");

    let mut welcome_len = 0usize;
    let mut commit_len = 0usize;
    for (i, m) in members.iter().enumerate() {
        let src = m.public().hash();
        if i > 0 {
            alice_reg
                .register_pending_invite(&alice, &gid, src, 2_000)
                .expect("pending invite");
        }
        let mut reg = GroupRegistry::new();
        let mut store = min_store::Store::open_in_memory().unwrap();
        let kp = reg
            .handle_kp_request(m, alice.public().hash(), 1_000)
            .expect("kp_req");
        let out = alice_reg
            .handle_kp_response(src, &kp, &mut alice_store)
            .expect("kp_resp")
            .expect("Some");
        welcome_len = out.welcome_bytes.len();
        commit_len = out.commit_bytes.len();
        reg.handle_welcome(m, &out.welcome_bytes, None, &mut store)
            .expect("join");
    }

    // 6-членная группа (owner + 5).
    println!("6-member group: Welcome {welcome_len} B, Commit {commit_len} B");
    assert_eq!(
        (welcome_len, commit_len),
        (WELCOME_6_B, COMMIT_6_B),
        "the measured sizes moved off the pin"
    );
    assert!(
        (welcome_len as u64) < min_lxmf::MAX_WELCOME_BYTES,
        "Welcome 6-членной группы {welcome_len} Б достиг cap'а {} — поле начнёт \
         вырезаться молча",
        min_lxmf::MAX_WELCOME_BYTES
    );
    assert!(
        (commit_len as u64) < min_lxmf::MAX_COMMIT_BYTES,
        "Commit 6-членной группы {commit_len} Б достиг cap'а {}",
        min_lxmf::MAX_COMMIT_BYTES
    );
    // Оба уже за MTU-бюджетом одного пакета — вот почему нужен warn, а не
    // тишина: на RNS-интерфейсе с MTU 500 такая группа не соберётся.
    assert!(
        welcome_len > min_packet::mtu::ENCRYPTED_MDU,
        "Welcome {welcome_len} Б внезапно влез в ENCRYPTED_MDU {} — пересчитай \
         посылку задачи",
        min_packet::mtu::ENCRYPTED_MDU
    );
}

/// R6 (`GROUP-ROLE-CERTS-V2`): a role lives in the GroupContext
/// registry, so a full registry rides every registry commit and every
/// Welcome. Measured at the registry cap `MAX_ROLE_REGISTRY_ENTRIES` = 16
/// (two co-owners, fourteen admins) in a group of the root plus 17 members:
/// the largest registry commit the node builds, and the Welcome of the next
/// member against the same group with an empty registry.
///
/// Measured 2026-09-25: the full registry adds 1553 B to the Welcome
/// (6309 against 4756), the figure §7.2 derived for it on bare openmls.
/// openmls 0.9 dropped X-Wing from the default leaf capabilities, 2 B per
/// leaf: 3605 / 6271 / 4718, the registry still 1553 B of the Welcome.
/// Pinned, not bounded: a moved number is a changed registry encoding, and
/// what it costs is read here before the pin is bumped.
#[test]
fn a_full_role_registry_rides_under_the_single_packet_caps() {
    let full = registry_scene(16);
    let empty = registry_scene(0);
    println!(
        "k=16: largest registry commit {} B, next Welcome {} B; k=0: next Welcome {} B",
        full.largest_registry_commit, full.next_welcome, empty.next_welcome
    );
    assert_eq!(
        (
            full.largest_registry_commit,
            full.next_welcome,
            empty.next_welcome
        ),
        (3605, 6271, 4718),
        "the measured sizes moved off the pin"
    );
    assert!(
        (full.largest_registry_commit as u64) < min_lxmf::MAX_COMMIT_BYTES,
        "a full registry commit reached the single-packet cap {}",
        min_lxmf::MAX_COMMIT_BYTES
    );
    assert!(
        (full.next_welcome as u64) < min_lxmf::MAX_WELCOME_BYTES,
        "a Welcome carrying a full registry reached the single-packet cap {}",
        min_lxmf::MAX_WELCOME_BYTES
    );
}

struct RegistrySizes {
    largest_registry_commit: usize,
    next_welcome: usize,
}

/// The root adds 17 members, appoints `appointed` of them (the first two
/// co-owners, the rest admins), then adds one more member.
fn registry_scene(appointed: usize) -> RegistrySizes {
    let alice = PrivateIdentity::generate();
    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let members: Vec<PrivateIdentity> = (0..18).map(|_| PrivateIdentity::generate()).collect();
    let gid = reg
        .create_group(&alice, &[members[0].public().hash()], &mut store, 1_000)
        .expect("create_group");
    let add = |reg: &mut GroupRegistry, store: &mut min_store::Store, i: usize| {
        let dest = members[i].public().hash();
        if i > 0 {
            reg.register_pending_invite(&alice, &gid, dest, 2_000)
                .expect("pending invite");
        }
        let kp = GroupRegistry::new()
            .handle_kp_request(&members[i], alice.public().hash(), 1_000)
            .expect("kp_req");
        reg.handle_kp_response(dest, &kp, store)
            .expect("kp_resp")
            .expect("pending invite matched")
    };
    for i in 0..17 {
        add(&mut reg, &mut store, i);
    }
    let mut largest_registry_commit = 0;
    for (i, m) in members.iter().take(appointed).enumerate() {
        let role = if i < 2 { Role::Owner } else { Role::Admin };
        let out = reg
            .change_role(&gid, m.public().hash(), role, &mut store)
            .expect("the root may appoint")
            .expect("the role changed");
        largest_registry_commit = largest_registry_commit.max(out.commit_bytes.len());
    }
    let next_welcome = add(&mut reg, &mut store, 17).welcome_bytes.len();
    RegistrySizes {
        largest_registry_commit,
        next_welcome,
    }
}
