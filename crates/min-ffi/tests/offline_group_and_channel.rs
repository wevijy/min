// SPDX-License-Identifier: Apache-2.0
//! `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: пост в канал, в roster-группу
//! и в MLS-группу, сочинённый при выключенных транспортах.
//!
//! Сцена та же, что у закрытой `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`
//! (`tests/offline_queue.rs`): узла нет вовсе, командный путь отдаёт
//! `NotRunning` до любой записи в БД. Здесь замеряется, что теряется у трёх
//! оставшихся отправителей — `roster_post` (обе ветки) и `send_group_message`.
//!
//! Тесты остаются зелёными и после лечения: семантику этих трёх методов
//! менять не планируется — как и `send_lxmf`, они честно отказывают, когда
//! отправлять нечем. Меняется то, появится ли у вызывающего куда сложить
//! написанное.
//!
//! **Каждая рука доказывает, что дошла до отказа по своей ветке**, а не
//! свернула раньше: `roster_post` у владельца пустого roster'а возвращает
//! `Ok` с пустым fan-out'ом ДО обращения к узлу, и такая рука зеленела бы,
//! ничего не проверив.

use min_ffi::{FfiError, FfiRosterPolicy, FfiRosterRole, NodeApi, NodeEvent};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-offline-grp-{}-{}-{}",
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

/// ЗАМЕР: пост владельца канала при выключенных транспортах не оставляет
/// **ничего** — ни строки отправки, ни поста в ленте канала.
///
/// Ветка владельца доходит до узла только когда есть кому раздавать, поэтому
/// участник в roster'е заведён и пересчитан: без него `roster_post` вернул бы
/// `Ok` с пустым fan-out'ом, и рука зеленела бы мимо механизма.
#[test]
fn channel_post_without_a_running_node_is_lost() {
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

    let err = rt()
        .block_on(api.roster_post(
            "alice".to_string(),
            rid.clone(),
            "пост, написанный без сети".to_string(),
        ))
        .expect_err("узел не запущен — fan-out обязан отказать");
    assert!(
        matches!(err, FfiError::NotRunning),
        "ожидали NotRunning (ветка владельца), получили {err:?}"
    );

    assert_eq!(
        api.history("alice".to_string(), 50).unwrap().len(),
        0,
        "строк отправки нет — пост потерян"
    );
    assert_eq!(
        api.roster_posts("alice".to_string(), rid, 50)
            .unwrap()
            .len(),
        0,
        "в ленте канала поста тоже нет — терять его тише некуда"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// ЗАМЕР: пост участника (не владельца) в roster-группу теряется так же.
///
/// Ветка другая — один LXMF владельцу с `rel_from`, а не fan-out, — поэтому
/// мерится отдельно. Роль проверена до отправки: с `my_role == Owner` рука
/// ушла бы в ветку выше и мерила бы не то.
#[tokio::test]
async fn group_member_post_without_a_running_node_is_lost() {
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

    assert_eq!(
        member.history("alice".to_string(), 50).unwrap().len(),
        0,
        "строк отправки нет — пост участника потерян"
    );
    assert_eq!(
        member
            .roster_posts("alice".to_string(), rid, 50)
            .unwrap()
            .len(),
        0,
        "своей копии поста у участника тоже не остаётся"
    );
    std::fs::remove_dir_all(&dir_o).ok();
    std::fs::remove_dir_all(&dir_m).ok();
}

/// ЗАМЕР: сообщение в MLS-группу, написанное после выключения транспортов.
///
/// Группу нельзя ни создать, ни узнать её `group_id` при выключенном
/// транспорте — `create_group` тоже командный. Поэтому сцена собрана в
/// пользовательском порядке: сеть есть → группа создана → сеть выключена →
/// пользователь пишет. «Группа из одного» — ровно тот сценарий, которым
/// описан релизный срез v1.
#[test]
fn mls_group_message_after_transport_off_is_lost() {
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

        let before = api
            .group_history("alice".to_string(), group_id_hex.clone(), 50)
            .expect("история группы читается")
            .len();

        // Пользователь выключает транспорты: узел останавливается.
        api.stop().await.expect("alice stop");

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
            "ожидали NotRunning, получили {err:?}"
        );

        let after = api
            .group_history("alice".to_string(), group_id_hex, 50)
            .expect("история группы читается после отказа")
            .len();
        assert_eq!(
            after, before,
            "в истории группы не прибавилось ни строки — сообщение потеряно"
        );
        assert_eq!(
            api.history("alice".to_string(), 50).unwrap().len(),
            0,
            "и в очереди отправки его нет"
        );
    });
    std::fs::remove_dir_all(&dir).ok();
}
