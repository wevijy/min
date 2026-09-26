// SPDX-License-Identifier: Apache-2.0
//! `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`, лечение: пост, сочинённый при
//! выключенных транспортах, переживает отказ и уезжает, когда сеть вернулась.
//!
//! Замер потери — соседний файл `offline_group_and_channel.rs`; он остаётся
//! зелёным: семантику `roster_post` и `send_group_message` мы не меняем, они
//! по-прежнему честно отказывают. Меняется то, что у вызывающего появляется
//! куда сложить написанное — `queue_roster_post_offline` /
//! `queue_group_message_offline`, store-direct, как `queue_lxmf_offline` у 1-1.
//!
//! **Дом ждущей строки — чат, а не `outbox`** (решение автора 2026-09-03):
//! `group_inbox` у MLS-группы, `roster_posts` у канала и roster-группы. У
//! группового поста нет одного адресата, а `outbox.dest_hash` объявлен
//! `NOT NULL` — пост полез бы в ленту 1-1 со случайным человеком.
//!
//! **Каждая рука доказывает, что дошла до отказа по СВОЕЙ ветке.** Веток три:
//! `send_group_message`, `roster_post` у владельца (fan-out по участникам) и
//! `roster_post` у участника (одна копия владельцу с `rel_from`). У владельца
//! пустого roster'а `roster_post` возвращает `Ok` ДО обращения к узлу, поэтому
//! рука, забывшая завести получателя, зеленела бы мимо механизма — состав
//! участников здесь пересчитан, а не подразумевается.

use min_ffi::{FfiError, FfiRosterPolicy, FfiRosterRole, NodeApi, NodeEvent};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-offline-grpq-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn api_with_identity(tag: &str, name: &str) -> (Arc<NodeApi>, PathBuf) {
    let dir = temp_dir(tag);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create(name.to_string(), false, false).unwrap();
    (api, dir)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Дождаться первой квитанции отправки и вернуть её `send_id`.
///
/// Справка об исполнении: квитанция приходит только на команду, реально
/// принятую `node_loop`. Её отсутствие означает, что дренаж до узла не дошёл,
/// и это ровно тот случай, который рука обязана отличить от «всё хорошо».
async fn first_send_receipt(api: &NodeApi, budget: usize) -> Option<(String, min_ffi::SendStatus)> {
    for _ in 0..budget {
        match tokio::time::timeout(Duration::from_secs(5), api.recv_event()).await {
            Ok(Ok(Some(NodeEvent::SendReceipt { send_id, status }))) => {
                return Some((send_id, status))
            }
            Ok(Ok(Some(_))) => continue,
            _ => return None,
        }
    }
    None
}

/// ВЕТКА 1 — `send_group_message` (MLS-группа).
///
/// Сцена в пользовательском порядке: сеть есть → группа создана → сеть
/// выключена → пользователь пишет. Отказ по своей ветке доказан вызовом
/// самого `send_group_message`: он обязан вернуть `NotRunning` до всякой
/// записи, и только после этого в дело вступает очередь.
#[test]
fn queued_mls_group_message_goes_out_when_the_transport_comes_back() {
    let (api, dir) = api_with_identity("mls", "alice");
    let test_rt = rt();
    test_rt.block_on(async {
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .expect("alice listen");
        api.create_group("своя группа".to_string(), Vec::new())
            .await
            .expect("create_group принимается запущенным узлом");

        // Счётчик рассмотренного: `group_id` берётся из события, а не
        // выдумывается. Без него рука мерила бы отказ на разборе hex'а.
        let mut group_id_hex = None;
        for _ in 0..40 {
            match tokio::time::timeout(Duration::from_secs(5), api.recv_event()).await {
                Ok(Ok(Some(NodeEvent::GroupCreated {
                    group_id_hex: ref id,
                    ..
                }))) => {
                    group_id_hex = Some(id.clone());
                    break;
                }
                Ok(Ok(Some(_))) => continue,
                _ => break,
            }
        }
        let group_id_hex =
            group_id_hex.expect("узел не сообщил о созданной группе — сцена не собралась");

        // Пользователь выключает транспорты.
        api.stop().await.expect("alice stop");
        let before = api
            .group_history("alice".to_string(), group_id_hex.clone(), 50)
            .expect("история группы читается")
            .len();

        // Справка об исполнении: дошли до отказа ПО СВОЕЙ ветке.
        let err = api
            .send_group_message(
                None,
                group_id_hex.clone(),
                "напишу в группу без сети".to_string(),
            )
            .await
            .expect_err("узел остановлен — отправка в группу обязана отказать");
        assert!(
            matches!(err, FfiError::NotRunning),
            "ожидали NotRunning (ветка send_group_message), получили {err:?}"
        );

        // Лечение: то же сообщение через очередь.
        let send_id = api
            .queue_group_message_offline(
                "alice".to_string(),
                None,
                group_id_hex.clone(),
                "напишу в группу без сети".to_string(),
            )
            .expect("очередь обязана принять сообщение при выключенных транспортах");
        assert!(!send_id.is_empty());

        let hist = api
            .group_history("alice".to_string(), group_id_hex.clone(), 50)
            .unwrap();
        assert_eq!(
            hist.len(),
            before + 1,
            "пузырь обязан стоять в истории СВОЕЙ группы — там, где его написали"
        );
        let queued = hist.last().unwrap();
        assert!(queued.mine, "ждать транспорта может только своё сообщение");
        assert_eq!(queued.text, "напишу в группу без сети");
        assert!(
            queued.pending,
            "строка обязана называть себя ждущей — иначе UI соврёт про доставку"
        );

        // Сеть возвращается — узел обязан разобрать очередь сам.
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .expect("alice listen again");

        // Справка об исполнении: квитанция пришла под ТЕМ ЖЕ `send_id` ⇒
        // дренаж забрал именно нашу строку и отдал её узлу.
        let (receipt_id, receipt_status) = first_send_receipt(&api, 40)
            .await
            .expect("узел не прислал квитанции — дренаж до него не дошёл");
        assert_eq!(
            receipt_id, send_id,
            "узел получил не наше отложенное сообщение группы"
        );
        // Различитель сцены: группа обязана пережить рестарт узла. Не переживи
        // она — узел отвергнет сообщение до записи в историю, и рука мерила бы
        // не дренаж, а потерю MLS-состояния.
        assert!(
            !matches!(
                receipt_status,
                min_ffi::SendStatus::Failed { ref reason } if reason.contains("unknown")
            ),
            "узел не узнал группу после рестарта: {receipt_status:?}"
        );
        // ЗАМЕР 2026-09-03: у «группы из одного» узел отвечает
        // `Failed { "no known members yet (pending invites)" }` и своей строки
        // истории НЕ пишет. Это и есть довод против удаления ждущей строки:
        // удалив её, мы потеряли бы сообщение целиком в том самом срезе, ради
        // которого строка бэклога заведена.
        assert!(
            matches!(
                receipt_status,
                min_ffi::SendStatus::Failed { ref reason } if reason.contains("no known members")
            ),
            "сцена «группа из одного» изменилась: {receipt_status:?} — перечитать, \
             пишет ли узел теперь свою строку истории"
        );

        api.stop().await.ok();
        let after = api
            .group_history("alice".to_string(), group_id_hex, 50)
            .expect("история группы читается после разбора");
        assert_eq!(
            after.len(),
            before + 1,
            "написанное на месте и не раздвоилось: пометку сняли, строку — нет"
        );
        let sent = after.last().unwrap();
        assert_eq!(sent.text, "напишу в группу без сети");
        assert!(
            !sent.pending,
            "очередь разобрана — пометка ожидания обязана исчезнуть"
        );
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// ВЕТКА 2 — `roster_post` у владельца канала (fan-out по участникам).
///
/// Ветка владельца доходит до узла только когда есть кому раздавать, поэтому
/// участник в roster'е заведён и пересчитан: без него `roster_post` вернул бы
/// `Ok` с пустым fan-out'ом, и рука зеленела бы мимо механизма.
#[test]
fn queued_channel_post_goes_out_when_the_transport_comes_back() {
    let (api, dir) = api_with_identity("channel", "alice");
    let bob_hybrid = api
        .identity_create("bob".to_string(), false, false)
        .unwrap()
        .hybrid_identity_hex;

    let created = api
        .roster_create(
            "alice".to_string(),
            "канал".to_string(),
            FfiRosterPolicy::Channel,
        )
        .expect("roster заводится store-direct, узел для этого не нужен");
    let rid = created.roster_id_hex.clone();
    api.roster_add_member(
        "alice".to_string(),
        rid.clone(),
        bob_hybrid,
        FfiRosterRole::Member,
    )
    .expect("участник добавляется store-direct");

    // Счётчик рассмотренного, и считается ровно та величина, по которой
    // ветвится код: `roster_create` заводит владельца членом, а fan-out его
    // отфильтровывает. Пустой остаток вернул бы `Ok` до обращения к узлу.
    let alice_hybrid = api
        .identity_load("alice".to_string())
        .unwrap()
        .hybrid_identity_hex;
    let recipients = api
        .roster_members("alice".to_string(), rid.clone())
        .unwrap()
        .into_iter()
        .filter(|m| m.member_identity_hex != alice_hybrid)
        .count();
    assert_eq!(
        recipients, 1,
        "в канале обязан быть получатель ≠ владелец — иначе ветка не дойдёт до узла"
    );

    let test_rt = rt();
    test_rt.block_on(async {
        // Справка об исполнении: дошли до отказа ПО СВОЕЙ ветке (владельца).
        let err = api
            .roster_post(
                "alice".to_string(),
                rid.clone(),
                "пост, написанный без сети".to_string(),
            )
            .await
            .expect_err("узел не запущен — fan-out обязан отказать");
        assert!(
            matches!(err, FfiError::NotRunning),
            "ожидали NotRunning (ветка владельца), получили {err:?}"
        );

        let marker = api
            .queue_roster_post_offline(
                "alice".to_string(),
                rid.clone(),
                "пост, написанный без сети".to_string(),
            )
            .expect("очередь обязана принять пост при выключенных транспортах");
        assert!(!marker.is_empty());

        let feed = api
            .roster_posts("alice".to_string(), rid.clone(), 50)
            .unwrap();
        assert_eq!(feed.len(), 1, "пузырь обязан стоять в ленте своего канала");
        assert_eq!(feed[0].content, "пост, написанный без сети");
        assert!(
            feed[0].pending,
            "пост ещё не разослан — и обязан это сказать"
        );
        assert_eq!(
            api.history("alice".to_string(), 50).unwrap().len(),
            0,
            "в очередь отправки пост пока не попадал — узла не было"
        );

        // Сеть возвращается.
        api.start_listen(
            "alice".to_string(),
            "127.0.0.1:0".to_string(),
            "delivery".to_string(),
        )
        .await
        .expect("alice listen");

        // Справка об исполнении: узел принял команду отправки — значит дренаж
        // построил fan-out по ЭТОЙ ветке и дошёл до узла.
        let (receipt, _) = first_send_receipt(&api, 40)
            .await
            .expect("узел не получил ни одной копии отложенного поста");
        api.stop().await.ok();

        let sent = api.history("alice".to_string(), 50).unwrap();
        assert_eq!(
            sent.len(),
            1,
            "ровно одна копия — по числу участников ≠ владелец"
        );
        assert_eq!(sent[0].text, "пост, написанный без сети");
        assert!(sent[0].mine);
        assert_eq!(
            sent[0].send_id.as_deref(),
            Some(receipt.as_str()),
            "строка отправки и квитанция обязаны быть про одну и ту же копию"
        );

        let feed = api.roster_posts("alice".to_string(), rid, 50).unwrap();
        assert_eq!(feed.len(), 1, "лента не раздвоилась");
        assert!(
            !feed[0].pending,
            "пост разослан — пометка ожидания обязана исчезнуть"
        );
    });
    std::fs::remove_dir_all(&dir).ok();
}

/// ВЕТКА 3 — `roster_post` у участника roster-группы (одна копия владельцу).
///
/// Ветка другая — не fan-out, а один LXMF владельцу с `rel_from`, — поэтому
/// мерится отдельно. Роль проверена до отправки: с `my_role == Owner` рука
/// ушла бы в ветку выше и мерила бы не то.
#[tokio::test(flavor = "multi_thread")]
async fn queued_group_member_post_goes_out_when_the_transport_comes_back() {
    let (owner, dir_o) = api_with_identity("grp-owner", "bob");
    let (member, dir_m) = api_with_identity("grp-member", "alice");

    let created = owner
        .roster_create(
            "bob".to_string(),
            "группа".to_string(),
            FfiRosterPolicy::Group,
        )
        .expect("owner заводит roster store-direct");
    let joined = member
        .roster_accept("alice".to_string(), created.invite_bytes)
        .await
        .expect("invite принимается store-direct");
    let rid = joined.roster_id_hex.clone();

    // Счётчик рассмотренного: ветка именно member-side.
    assert_eq!(
        joined.my_role,
        FfiRosterRole::Member,
        "рука обязана мерить ветку участника, а не владельца"
    );
    assert_eq!(joined.policy, FfiRosterPolicy::Group);

    {
        // Справка об исполнении: дошли до отказа ПО СВОЕЙ ветке (участника).
        let err = member
            .roster_post(
                "alice".to_string(),
                rid.clone(),
                "участник пишет в офлайне".to_string(),
            )
            .await
            .expect_err("узел не запущен — отправка владельцу обязана отказать");
        assert!(
            matches!(err, FfiError::NotRunning),
            "ожидали NotRunning (ветка участника), получили {err:?}"
        );

        let marker = member
            .queue_roster_post_offline(
                "alice".to_string(),
                rid.clone(),
                "участник пишет в офлайне".to_string(),
            )
            .expect("очередь обязана принять пост участника");
        assert!(!marker.is_empty());

        let feed = member
            .roster_posts("alice".to_string(), rid.clone(), 50)
            .unwrap();
        assert_eq!(feed.len(), 1, "своя копия поста стоит в ленте группы");
        assert_eq!(feed[0].content, "участник пишет в офлайне");
        assert!(feed[0].pending);

        member
            .start_listen(
                "alice".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("alice listen");

        let (receipt, _) = first_send_receipt(&member, 40)
            .await
            .expect("узел не получил отложенный пост участника");
        member.stop().await.ok();

        let sent = member.history("alice".to_string(), 50).unwrap();
        assert_eq!(sent.len(), 1, "ровно одна копия — она уходит владельцу");
        assert_eq!(sent[0].text, "участник пишет в офлайне");
        assert_eq!(sent[0].send_id.as_deref(), Some(receipt.as_str()));

        let feed = member.roster_posts("alice".to_string(), rid, 50).unwrap();
        assert_eq!(feed.len(), 1, "лента не раздвоилась");
        assert!(!feed[0].pending, "пост ушёл — пометка обязана исчезнуть");
    }
    std::fs::remove_dir_all(&dir_o).ok();
    std::fs::remove_dir_all(&dir_m).ok();
}

/// Гейт публикации в канал держится и в очереди: не-владелец, написавший в
/// канал при выключенном транспорте, получает отказ СРАЗУ, а не молчаливую
/// строку, которую узел отвергнет на старте.
#[tokio::test]
async fn queue_refuses_a_channel_post_from_a_non_owner() {
    let (owner, dir_o) = api_with_identity("gate-owner", "bob");
    let (member, dir_m) = api_with_identity("gate-member", "alice");
    let created = owner
        .roster_create(
            "bob".to_string(),
            "канал".to_string(),
            FfiRosterPolicy::Channel,
        )
        .unwrap();
    let joined = member
        .roster_accept("alice".to_string(), created.invite_bytes)
        .await
        .unwrap();
    assert_eq!(joined.my_role, FfiRosterRole::Member);
    assert_eq!(joined.policy, FfiRosterPolicy::Channel);

    let err = member
        .queue_roster_post_offline(
            "alice".to_string(),
            joined.roster_id_hex.clone(),
            "не мой канал".to_string(),
        )
        .expect_err("в канал постит только владелец");
    assert!(
        matches!(err, FfiError::InvalidArgument(_)),
        "ожидали InvalidArgument, получили {err:?}"
    );
    assert_eq!(
        member
            .roster_posts("alice".to_string(), joined.roster_id_hex, 50)
            .unwrap()
            .len(),
        0,
        "отвергнутый пост не должен оставлять строки"
    );
    std::fs::remove_dir_all(&dir_o).ok();
    std::fs::remove_dir_all(&dir_m).ok();
}

/// Wait on `api`'s event feed until `pick` returns `Some`, or give up.
///
/// The budget counts events, and every event gets its own timeout: a silent
/// feed ends the wait instead of hanging the test.
async fn wait_event<T>(
    api: &NodeApi,
    budget: usize,
    mut pick: impl FnMut(NodeEvent) -> Option<T>,
) -> Option<T> {
    for _ in 0..budget {
        match tokio::time::timeout(Duration::from_secs(5), api.recv_event()).await {
            Ok(Ok(Some(ev))) => {
                if let Some(found) = pick(ev) {
                    return Some(found);
                }
            }
            _ => return None,
        }
    }
    None
}

/// `GROUP-HISTORY-DOUBLE-ROW-ON-DRAINED-POST`: a group post written offline
/// must stay ONE history row after the startup drain, also in a group that
/// has an accepted member.
///
/// The "group of one" arm above cannot see a duplicate: there the node exits
/// with `no known members yet` before its own history write. This scene gets
/// past that exit on purpose — two nodes, the member has joined through the
/// Welcome, and the receipt of the drained message is checked not to be that
/// exit, so the arm measures the insert and not the early return.
///
/// Live control in the same group: an online post is exactly one row. Rows are
/// counted per message text, so the control and the drained post cannot mask
/// each other.
// The `SCENE` line carries the measured counts for `--nocapture` runs.
#[allow(clippy::print_stderr)]
#[test]
fn drained_group_post_with_an_accepted_member_is_one_history_row() {
    const ONLINE: &str = "online control post";
    const OFFLINE: &str = "written with the transport off";

    let dir_a = temp_dir("dup-alice");
    let dir_b = temp_dir("dup-bob");
    for d in [&dir_a, &dir_b] {
        std::fs::write(
            d.join("config.toml"),
            "[announce]\nself_interval_secs = 1\n",
        )
        .unwrap();
    }
    let alice = NodeApi::new(dir_a.to_string_lossy().into_owned(), None).unwrap();
    let bob = NodeApi::new(dir_b.to_string_lossy().into_owned(), None).unwrap();
    let alice_dest = alice
        .identity_create("alice".to_string(), false, false)
        .unwrap()
        .destination_hash_hex;
    let bob_dest = bob
        .identity_create("bob".to_string(), false, false)
        .unwrap()
        .destination_hash_hex;

    let rows_with = |text: &str, gid: &str| {
        alice
            .group_history("alice".to_string(), gid.to_string(), 500)
            .expect("group history is readable")
            .into_iter()
            .filter(|h| h.text == text)
            .collect::<Vec<_>>()
    };

    let test_rt = rt();
    test_rt.block_on(async {
        let addr = bob
            .start_listen(
                "bob".to_string(),
                "127.0.0.1:0".to_string(),
                "delivery".to_string(),
            )
            .await
            .expect("bob listen");
        alice
            .start_client("alice".to_string(), addr.clone(), "delivery".to_string())
            .await
            .expect("alice client");

        let heard_bob = wait_event(&alice, 60, |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash_hex,
                ..
            } if destination_hash_hex == bob_dest => Some(()),
            _ => None,
        })
        .await;
        assert!(heard_bob.is_some(), "alice never heard bob's announce");
        let heard_alice = wait_event(&bob, 60, |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash_hex,
                ..
            } if destination_hash_hex == alice_dest => Some(()),
            _ => None,
        })
        .await;
        assert!(heard_alice.is_some(), "bob never heard alice's announce");

        alice
            .create_group("duo".to_string(), vec![bob_dest.clone()])
            .await
            .expect("create_group accepted by a running node");
        let gid = wait_event(&alice, 200, |ev| match ev {
            NodeEvent::GroupCreated { group_id_hex, .. } => Some(group_id_hex),
            _ => None,
        })
        .await
        .expect("alice never reported the created group");
        // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Bob did not scan a QR, so
        // the Welcome reaches him as a question and he joins nothing until he
        // answers. The answer is the product path, the same call the UI makes.
        let asked_by = wait_event(&bob, 400, |ev| match ev {
            NodeEvent::GroupInviteOffered { sender_hex, .. } => Some(sender_hex),
            _ => None,
        })
        .await
        .expect("bob was never asked about the invitation");
        bob.answer_group_invite(asked_by, true)
            .await
            .expect("answering an invitation is accepted by a running node");
        // Proof the member is ACCEPTED, not merely invited: bob joins only by
        // processing the Welcome.
        let joined = wait_event(&bob, 400, |ev| match ev {
            NodeEvent::GroupCreated { group_id_hex, .. } if group_id_hex == gid => Some(()),
            _ => None,
        })
        .await;
        assert!(joined.is_some(), "bob never joined the group via Welcome");

        // Live control: an online post.
        let online_id = alice
            .send_group_message(None, gid.clone(), ONLINE.to_string())
            .await
            .expect("online group send accepted");
        let online_status = wait_event(&alice, 400, |ev| match ev {
            NodeEvent::SendReceipt { send_id, status } if send_id == online_id => Some(status),
            _ => None,
        })
        .await
        .expect("no receipt for the online control post");
        let bob_got_online = wait_event(&bob, 400, |ev| match ev {
            NodeEvent::GroupMessageReceived { plaintext, .. } if plaintext == ONLINE.as_bytes() => {
                Some(())
            }
            _ => None,
        })
        .await;
        assert!(
            bob_got_online.is_some(),
            "bob never decrypted the online post — the member is not in the group"
        );

        // The user turns every transport off and writes.
        alice.stop().await.expect("alice stop");
        let online_rows = rows_with(ONLINE, &gid).len();
        let queued_id = alice
            .queue_group_message_offline(
                "alice".to_string(),
                None,
                gid.clone(),
                OFFLINE.to_string(),
            )
            .expect("offline queue accepts the post");
        let queued_rows = rows_with(OFFLINE, &gid);

        // The transport comes back: the startup drain hands the post to the node.
        alice
            .start_client("alice".to_string(), addr.clone(), "delivery".to_string())
            .await
            .expect("alice client restart");
        // Proof of execution: a receipt under the QUEUED send_id exists only if
        // the drain built the command and `node_loop` handled it.
        let drained_status = wait_event(&alice, 400, |ev| match ev {
            NodeEvent::SendReceipt { send_id, status } if send_id == queued_id => Some(status),
            _ => None,
        })
        .await
        .expect("no receipt for the drained post — the drain never reached the node");
        alice.stop().await.ok();
        bob.stop().await.ok();

        let drained_rows = rows_with(OFFLINE, &gid);
        eprintln!(
            "SCENE online_status={online_status:?} online_rows={online_rows} \
             queued_rows={} queued_pending={} drained_status={drained_status:?} \
             drained_rows={} drained_pending={}",
            queued_rows.len(),
            queued_rows.iter().filter(|r| r.pending).count(),
            drained_rows.len(),
            drained_rows.iter().filter(|r| r.pending).count(),
        );

        assert_eq!(online_rows, 1, "live control: an online post is one row");
        assert_eq!(queued_rows.len(), 1, "the queued post is one row");
        assert!(
            queued_rows[0].pending,
            "the queued row names itself pending"
        );
        // Discriminator against the "group of one" scene: the drained message
        // must have got past the early exits, up to the node's history write.
        assert!(
            !matches!(
                drained_status,
                min_ffi::SendStatus::Failed { ref reason }
                    if reason.contains("no known members") || reason.contains("unknown")
            ),
            "the drained post hit an early exit, the scene measured nothing: \
             {drained_status:?}"
        );
        assert_eq!(
            drained_rows.len(),
            1,
            "the drained post must stay one history row, not the queued row plus the node's"
        );
        assert_eq!(
            drained_rows[0].ts_ms, queued_rows[0].ts_ms,
            "the surviving row is the one the user wrote, not a node-written copy"
        );
        assert!(
            !drained_rows[0].pending,
            "the drain is done — the pending marker must be gone"
        );
    });
    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}
