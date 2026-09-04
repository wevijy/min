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
