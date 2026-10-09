// SPDX-License-Identifier: Apache-2.0
//! `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: a post to a channel, to a roster group
//! and to an MLS group, composed while the transports are off.
//!
//! The scene is the same as for the closed `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`
//! (`tests/offline_queue.rs`): there is no node at all, the command path returns
//! `NotRunning` before any write to the DB. Here we measure what is lost in the three
//! remaining senders — `roster_post` (both branches) and `send_group_message`.
//!
//! The tests stay green after the fix too: the semantics of these three methods
//! are not planned to change — like `send_lxmf`, they honestly refuse when there is
//! nothing to send with. What changes is whether the caller gets somewhere to put
//! what was written.
//!
//! **Each arm proves it reached the refusal on its own branch**, rather than
//! returning earlier: `roster_post` for an owner of an empty roster returns
//! `Ok` with an empty fan-out BEFORE contacting the node, and such an arm would turn green
//! without checking anything.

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

/// MEASUREMENT: a channel owner's post, with the transports off, leaves
/// **nothing** behind — neither a send row nor a post in the channel feed.
///
/// The owner's branch reaches the node only when there is someone to fan out to, so a
/// participant is added to the roster and counted: without them `roster_post` would return
/// `Ok` with an empty fan-out, and the arm would turn green without touching the mechanism.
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
            FfiRosterPolicy::Group,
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

    // Counter of what was examined, counting exactly the quantity the code
    // branches on: `roster_create` makes the owner a member, and the fan-out
    // filters them out. An empty remainder would return `Ok` before the node is contacted.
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

/// MEASUREMENT: a participant's (not the owner's) post to a roster group is lost the same way.
///
/// The branch is different — one LXMF to the owner with `rel_from`, not a fan-out — so it
/// is measured separately. The role is checked before sending: with `my_role == Owner` the arm
/// would go into the branch above and would measure the wrong thing.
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

    // Counter of what was examined: the branch is specifically the member side.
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

/// MEASUREMENT: a message to an MLS group, written after the transports were turned off.
///
/// The group cannot be created, nor its `group_id` learned, with the transport off —
/// `create_group` is also a command. Therefore the scene is assembled in the
/// user's order: network present → group created → network off →
/// the user writes. A "group of one" is exactly the scenario that
/// the v1 release slice describes.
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

        // Counter of what was examined: `group_id` is taken from the event, not
        // invented. Without it the arm would measure a refusal in parsing the hex.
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

        // The user turns the transports off: the node stops.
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
