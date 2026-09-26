// SPDX-License-Identifier: Apache-2.0
//! ROSTER R-S3 — FFI surface integration: create / accept / list / members /
//! delete на нативном таргете (Kotlin-сторона = отдельная фаза).

use min_ffi::{FfiError, FfiRosterPolicy, FfiRosterRole, NodeApi};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-roster-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn create_channel_returns_invite_blob_owner_role() {
    let dir = temp_dir("create");
    let dek = vec![0x42u8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();

    let created = api
        .roster_create(
            "alice".into(),
            "общий-канал".into(),
            FfiRosterPolicy::Channel,
        )
        .unwrap();
    assert_eq!(created.roster_id_hex.len(), 32, "16-байт id ⇒ 32 hex");
    assert!(
        created.invite_bytes.starts_with(b"MRI1"),
        "invite-blob должен начинаться с магии MRI1"
    );

    let list = api.roster_list("alice".into()).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].roster_id_hex, created.roster_id_hex);
    assert_eq!(list[0].name, "общий-канал");
    assert_eq!(list[0].policy, FfiRosterPolicy::Channel);
    assert_eq!(list[0].my_role, FfiRosterRole::Owner);

    // Owner = первый member.
    let members = api
        .roster_members("alice".into(), created.roster_id_hex.clone())
        .unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].role, FfiRosterRole::Owner);
    assert_eq!(members[0].member_identity_hex, list[0].owner_identity_hex);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn accept_invite_cross_identity_makes_subscriber_member_role() {
    let dir = temp_dir("accept");
    let dek = vec![0x55u8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    // Создаём две identity: alice (owner-канала) и bob (подписчик).
    api.identity_create("alice".into(), false, false).unwrap();
    api.identity_create("bob".into(), false, false).unwrap();

    let created = api
        .roster_create("alice".into(), "news".into(), FfiRosterPolicy::Channel)
        .unwrap();

    // Bob принимает invite — у него roster появляется с my_role=Member.
    let info = api
        .roster_accept("bob".into(), created.invite_bytes.clone())
        .await
        .unwrap();
    assert_eq!(info.roster_id_hex, created.roster_id_hex);
    assert_eq!(info.my_role, FfiRosterRole::Member);
    assert_eq!(info.name, "news");

    // У alice по-прежнему owner.
    let alist = api.roster_list("alice".into()).unwrap();
    assert_eq!(alist[0].my_role, FfiRosterRole::Owner);

    // У bob — только что accepted.
    let blist = api.roster_list("bob".into()).unwrap();
    assert_eq!(blist.len(), 1);
    assert_eq!(blist[0].roster_id_hex, created.roster_id_hex);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn accept_tampered_invite_rejected() {
    let dir = temp_dir("tamper");
    let dek = vec![0x66u8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();
    api.identity_create("bob".into(), false, false).unwrap();

    let created = api
        .roster_create("alice".into(), "test".into(), FfiRosterPolicy::Group)
        .unwrap();
    let mut tampered = created.invite_bytes.clone();
    // Флипаем байт в name-области (после header 79B).
    tampered[80] ^= 0x01;
    let err = api.roster_accept("bob".into(), tampered).await.unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)), "got {err:?}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn add_remove_member_by_hex_idempotent() {
    let dir = temp_dir("member");
    let dek = vec![0x77u8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    api.identity_create("owner".into(), false, false).unwrap();
    api.identity_create("subscriber".into(), false, false)
        .unwrap();

    let created = api
        .roster_create("owner".into(), "ch".into(), FfiRosterPolicy::Channel)
        .unwrap();
    let sub = api.identity_load("subscriber".into()).unwrap();

    // Изначально 1 member (owner).
    assert_eq!(
        api.roster_members("owner".into(), created.roster_id_hex.clone())
            .unwrap()
            .len(),
        1
    );

    api.roster_add_member(
        "owner".into(),
        created.roster_id_hex.clone(),
        sub.hybrid_identity_hex.clone(),
        FfiRosterRole::Member,
    )
    .unwrap();
    api.roster_add_member(
        "owner".into(),
        created.roster_id_hex.clone(),
        sub.hybrid_identity_hex.clone(),
        FfiRosterRole::Member,
    )
    .unwrap(); // idempotent

    let after_add = api
        .roster_members("owner".into(), created.roster_id_hex.clone())
        .unwrap();
    assert_eq!(after_add.len(), 2);

    api.roster_remove_member(
        "owner".into(),
        created.roster_id_hex.clone(),
        sub.hybrid_identity_hex,
    )
    .unwrap();
    let after_remove = api
        .roster_members("owner".into(), created.roster_id_hex.clone())
        .unwrap();
    assert_eq!(after_remove.len(), 1);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn share_by_owner_succeeds_and_by_member_fails() {
    let dir = temp_dir("share");
    let dek = vec![0x88u8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();
    api.identity_create("bob".into(), false, false).unwrap();

    let created = api
        .roster_create("alice".into(), "club".into(), FfiRosterPolicy::Group)
        .unwrap();
    // Bob accept'нул — это уже member-копия (тот же roster_id).
    api.roster_accept("bob".into(), created.invite_bytes.clone())
        .await
        .unwrap();

    // Alice (owner) делает свежий invite.
    let fresh = api
        .roster_share("alice".into(), created.roster_id_hex.clone())
        .unwrap();
    assert!(fresh.starts_with(b"MRI1"));
    // Original и fresh могут совпадать (детерминированы по owner+created_at+name),
    // НО важна только успешность операции.

    // Bob (member) пытается выпустить invite — отказ (не owner).
    let err = api
        .roster_share("bob".into(), created.roster_id_hex.clone())
        .unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)), "got {err:?}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn delete_cascades_members() {
    let dir = temp_dir("delete");
    let dek = vec![0x99u8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();
    api.identity_create("bob".into(), false, false).unwrap();

    let created = api
        .roster_create("alice".into(), "x".into(), FfiRosterPolicy::Channel)
        .unwrap();
    let bob = api.identity_load("bob".into()).unwrap();
    api.roster_add_member(
        "alice".into(),
        created.roster_id_hex.clone(),
        bob.hybrid_identity_hex,
        FfiRosterRole::Member,
    )
    .unwrap();
    assert_eq!(
        api.roster_members("alice".into(), created.roster_id_hex.clone())
            .unwrap()
            .len(),
        2
    );

    api.roster_delete("alice".into(), created.roster_id_hex.clone())
        .unwrap();
    assert!(api.roster_list("alice".into()).unwrap().is_empty());
    // members тоже снесены (FK CASCADE).
    assert!(api
        .roster_members("alice".into(), created.roster_id_hex)
        .unwrap()
        .is_empty());

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn post_by_non_owner_rejected_before_state_lock() {
    // Permission-gate (Rust-side) фикс'ит C-S1 owner-only: даже без
    // running node вызов от member'а валится на InvalidArgument
    // (НЕ NotRunning) — гейт раньше state.lock().
    let dir = temp_dir("post-perm");
    let dek = vec![0xCCu8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();
    api.identity_create("bob".into(), false, false).unwrap();

    let created = api
        .roster_create("alice".into(), "ch".into(), FfiRosterPolicy::Channel)
        .unwrap();
    // Bob accept'нул → my_role=Member.
    api.roster_accept("bob".into(), created.invite_bytes.clone())
        .await
        .unwrap();

    let err = api
        .roster_post("bob".into(), created.roster_id_hex.clone(), "msg".into())
        .await
        .unwrap_err();
    assert!(
        matches!(err, FfiError::InvalidArgument(_)),
        "member-как-poster ⇒ InvalidArgument, got {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn post_on_unknown_roster_returns_not_found() {
    let dir = temp_dir("post-404");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0xDDu8; 32])).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();
    let err = api
        .roster_post("alice".into(), "00".repeat(16), "x".into())
        .await
        .unwrap_err();
    assert!(matches!(err, FfiError::NotFound(_)), "got {err:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn post_by_owner_with_no_members_returns_empty_send_ids() {
    // Channel без подписчиков: fan-out пуст; даже без running-node это
    // НЕ доходит до state.lock (loop по members сразу пуст ⇒ Ok(vec![])).
    let dir = temp_dir("post-empty");
    let dek = vec![0xEEu8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();
    let created = api
        .roster_create("alice".into(), "solo".into(), FfiRosterPolicy::Channel)
        .unwrap();
    // Никого не добавляли → только owner в members. fan-out исключает owner.
    let outcome = api
        .roster_post(
            "alice".into(),
            created.roster_id_hex.clone(),
            "into-void".into(),
        )
        .await
        .unwrap();
    assert!(
        outcome.send_ids.is_empty() && outcome.skipped_members.is_empty(),
        "fan-out с 0 member ≠ owner ⇒ пусто"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn post_by_owner_with_members_but_node_off_returns_not_running() {
    // Permission gate пройден (owner), members есть, но node не запущен
    // ⇒ try_send падает Closed → mapped в NotRunning. Доказывает что мы
    // ДОШЛИ до wire-fan-out (не отрезаны permission-гейтом).
    let dir = temp_dir("post-notrun");
    let dek = vec![0xFFu8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();
    api.identity_create("bob".into(), false, false).unwrap();

    let created = api
        .roster_create("alice".into(), "x".into(), FfiRosterPolicy::Channel)
        .unwrap();
    let bob = api.identity_load("bob".into()).unwrap();
    api.roster_add_member(
        "alice".into(),
        created.roster_id_hex.clone(),
        bob.hybrid_identity_hex,
        FfiRosterRole::Member,
    )
    .unwrap();

    let err = api
        .roster_post("alice".into(), created.roster_id_hex, "msg".into())
        .await
        .unwrap_err();
    assert!(matches!(err, FfiError::NotRunning), "got {err:?}");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn bad_roster_id_hex_returns_invalid_argument() {
    let dir = temp_dir("badhex");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0xAA; 32])).unwrap();
    api.identity_create("a".into(), false, false).unwrap();

    let err = api
        .roster_members("a".into(), "not-hex!".into())
        .unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)));

    let err2 = api.roster_delete("a".into(), "ab".into()).unwrap_err();
    assert!(matches!(err2, FfiError::InvalidArgument(_)));

    std::fs::remove_dir_all(&dir).ok();
}
