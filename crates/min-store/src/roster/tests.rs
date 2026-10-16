// SPDX-License-Identifier: Apache-2.0
use super::*;

fn dek() -> [u8; 32] {
    [0x66; 32]
}
/// Identity stub: 64B core (X25519 || Ed25519). The store is length-agnostic
/// ⇒ 64B stubs are enough (the node layer stores 2016B hybrid). Vec for S8c.
fn ident(b: u8) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[..32].fill(b);
    out[32..].fill(b ^ 0xFF);
    out
}

#[test]
fn create_and_get_owned_channel_roundtrips() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x11);
    let id = s
        .roster_create(&owner, "тест-канал", RosterPolicy::Group, 1_000)
        .unwrap();
    let got = s.roster_get(&id).unwrap().unwrap();
    assert_eq!(got.roster_id, id);
    assert_eq!(got.owner_identity, owner);
    assert_eq!(got.name, "тест-канал");
    assert_eq!(got.policy, RosterPolicy::Group);
    assert_eq!(got.my_role, RosterRole::Owner);
    assert_eq!(got.created_at_ms, 1_000);
    // The owner is added as a member automatically.
    let members = s.roster_list_members(&id).unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].member_identity, owner);
    assert_eq!(members[0].role, RosterRole::Owner);
}

#[test]
fn block_author_idempotent_query_and_unblock() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x11);
    let rid = s
        .roster_create(&owner, "ch", RosterPolicy::Group, 1_000)
        .unwrap();
    let author_ed = [0xABu8; 32]; // 32B Ed25519 verifying key (canonical rel_from)

    assert!(!s.roster_is_blocked(&rid, &author_ed).unwrap());
    s.roster_block_author(&rid, &author_ed, 5_000).unwrap();
    assert!(s.roster_is_blocked(&rid, &author_ed).unwrap());

    // idempotent: a repeated block does not duplicate the row.
    s.roster_block_author(&rid, &author_ed, 6_000).unwrap();
    let list = s.roster_blocked_list(&rid).unwrap();
    assert_eq!(list.len(), 1, "repeated block idempotent");
    assert_eq!(list[0], author_ed.to_vec());

    // unblock returns the number of removed rows; a repeat gives 0.
    assert_eq!(s.roster_unblock_author(&rid, &author_ed).unwrap(), 1);
    assert!(!s.roster_is_blocked(&rid, &author_ed).unwrap());
    assert!(s.roster_blocked_list(&rid).unwrap().is_empty());
    assert_eq!(s.roster_unblock_author(&rid, &author_ed).unwrap(), 0);
}

#[test]
fn block_list_cascades_on_roster_delete() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x44);
    let rid = s
        .roster_create(&owner, "ch", RosterPolicy::Group, 1)
        .unwrap();
    s.roster_block_author(&rid, &[0x01u8; 32], 2).unwrap();
    s.roster_delete(&rid).unwrap();
    // FK CASCADE removed the block list together with the roster.
    assert!(s.roster_blocked_list(&rid).unwrap().is_empty());
}

#[test]
fn derive_roster_id_is_content_addressed_and_collision_resistant() {
    let owner = ident(0x22);
    let id1 = derive_roster_id(&owner, 12345);
    let id2 = derive_roster_id(&owner, 12345);
    assert_eq!(id1, id2, "same owner+moment → same id");
    let id3 = derive_roster_id(&owner, 12346);
    assert_ne!(id1, id3, "different moment → different id");
    let id4 = derive_roster_id(&ident(0x23), 12345);
    assert_ne!(id1, id4, "different owner → different id");
}

#[test]
fn join_inserts_with_member_role_and_owner_in_members() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x33);
    let rid = derive_roster_id(&owner, 500);
    s.roster_join(rid, &owner, "joined-grp", RosterPolicy::Group, 500, 2_000)
        .unwrap();
    let got = s.roster_get(&rid).unwrap().unwrap();
    assert_eq!(got.my_role, RosterRole::Member);
    assert_eq!(got.policy, RosterPolicy::Group);
    assert_eq!(got.created_at_ms, 500);
    assert_eq!(got.joined_at_ms, 2_000);
    let members = s.roster_list_members(&rid).unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].role, RosterRole::Owner);
}

#[test]
fn list_orders_by_joined_desc() {
    let s = Store::open_in_memory().unwrap();
    s.roster_create(&ident(1), "first", RosterPolicy::Group, 100)
        .unwrap();
    s.roster_create(&ident(2), "second", RosterPolicy::Group, 200)
        .unwrap();
    s.roster_create(&ident(3), "third", RosterPolicy::Group, 300)
        .unwrap();
    let list = s.roster_list().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].name, "third");
    assert_eq!(list[1].name, "second");
    assert_eq!(list[2].name, "first");
}

#[test]
fn add_member_idempotent_and_removable() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x55);
    let rid = s
        .roster_create(&owner, "g", RosterPolicy::Group, 10)
        .unwrap();
    let m1 = ident(0xAA);
    s.roster_add_member(&rid, &m1, RosterRole::Member, 20)
        .unwrap();
    s.roster_add_member(&rid, &m1, RosterRole::Admin, 30)
        .unwrap(); // OR IGNORE
    let members = s.roster_list_members(&rid).unwrap();
    assert_eq!(members.len(), 2, "owner + m1, duplicate ignored");
    assert!(members.iter().any(|m| m.member_identity == owner));
    assert_eq!(
        members
            .iter()
            .find(|m| m.member_identity == m1)
            .unwrap()
            .role,
        RosterRole::Member,
        "the first insert recorded role; OR IGNORE does NOT update"
    );
    // Remove → 1 deleted; a repeat → 0.
    assert_eq!(s.roster_remove_member(&rid, &m1).unwrap(), 1);
    assert_eq!(s.roster_remove_member(&rid, &m1).unwrap(), 0);
    let after = s.roster_list_members(&rid).unwrap();
    assert_eq!(after.len(), 1);
}

#[test]
fn delete_roster_cascades_to_members() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x66);
    let rid = s
        .roster_create(&owner, "g", RosterPolicy::Group, 10)
        .unwrap();
    s.roster_add_member(&rid, &ident(0xAB), RosterRole::Member, 20)
        .unwrap();
    s.roster_add_member(&rid, &ident(0xAC), RosterRole::Member, 30)
        .unwrap();
    assert_eq!(s.roster_list_members(&rid).unwrap().len(), 3);
    assert_eq!(s.roster_delete(&rid).unwrap(), 1);
    assert!(s.roster_get(&rid).unwrap().is_none());
    assert_eq!(
        s.roster_list_members(&rid).unwrap().len(),
        0,
        "FK CASCADE removed members"
    );
}

#[test]
fn name_is_sealed_under_dek_when_present() {
    // With DEK → ciphertext on disk; without DEK → plaintext (legacy).
    let path = std::env::temp_dir().join(format!(
        "min-store-roster-seal-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    let s = Store::open(&path, Some(dek())).unwrap();
    s.roster_create(&ident(0x77), "секрет", RosterPolicy::Group, 1)
        .unwrap();
    let raw: Vec<u8> = s
        .conn
        .query_row("SELECT name FROM rosters LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_ne!(
        raw,
        b"\xd1\x81\xd0\xb5\xd0\xba\xd1\x80\xd0\xb5\xd1\x82".to_vec()
    );
    assert!(min_crypto::at_rest::is_sealed(&raw), "must be sealed");
    // Reading via the API decrypts.
    let got = s.roster_list().unwrap();
    assert_eq!(got[0].name, "секрет");
    drop(s);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn locked_store_refuses_create_and_list() {
    let path = std::env::temp_dir().join(format!(
        "min-store-roster-lock-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut s = Store::open(&path, Some(dek())).unwrap();
    s.roster_create(&ident(1), "ok", RosterPolicy::Group, 1)
        .unwrap();
    s.lock();
    let e = s
        .roster_create(&ident(2), "ng", RosterPolicy::Group, 2)
        .unwrap_err();
    assert!(matches!(e, StoreError::Locked));
    let e2 = s.roster_list().unwrap_err();
    assert!(matches!(e2, StoreError::Locked));
    drop(s);
    let _ = std::fs::remove_file(&path);
}

/// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: the waiting post is visible in the feed of
/// its OWN roster at once and marked as waiting; ordinary posts are not.
#[test]
fn pending_post_shows_up_in_its_own_feed_and_only_pending_is_listed() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x21);
    let r1 = s
        .roster_create(&owner, "ch1", RosterPolicy::Group, 1)
        .unwrap();
    let r2 = s
        .roster_create(&owner, "gr2", RosterPolicy::Group, 2)
        .unwrap();
    let me = [0x31u8; ADDRESS_LEN];
    // An ordinary (received) post must not get into the waiting query — otherwise
    // the drain would send out someone else's.
    s.roster_post_insert(
        &r1,
        &[0x32u8; ADDRESS_LEN],
        &[],
        "чужой".as_bytes(),
        10.0,
        100,
    )
    .unwrap();
    s.roster_post_insert_pending(&r1, &me, "мой ждёт".as_bytes(), 20.0, 200, "pid-1")
        .unwrap();
    s.roster_post_insert_pending(&r2, &me, "и тут ждёт".as_bytes(), 30.0, 300, "pid-2")
        .unwrap();

    let feed = s.roster_posts_list(&r1, 50).unwrap();
    assert_eq!(
        feed.len(),
        2,
        "the waiting post stands in the feed next to the ordinary one"
    );
    assert_eq!(
        feed[0].pending_send_id, None,
        "a foreign post is not waiting"
    );
    assert_eq!(feed[1].content, "мой ждёт".as_bytes());
    assert_eq!(feed[1].pending_send_id.as_deref(), Some("pid-1"));

    let pending = s.roster_posts_list_pending(50).unwrap();
    assert_eq!(pending.len(), 2, "exactly two waiting out of three posts");
    assert_eq!(
        pending[0].roster_id, r1,
        "roster of the waiting post not lost"
    );
    assert_eq!(pending[1].roster_id, r2);
    assert_eq!(pending[1].content, "и тут ждёт".as_bytes());
}

/// Clearing the mark does NOT delete the row: the node does not write its own copy of
/// the roster post, so deleting would erase the only instance of what was written.
#[test]
fn clearing_pending_keeps_the_post_in_the_feed() {
    let s = Store::open_in_memory().unwrap();
    let rid = s
        .roster_create(&ident(0x22), "ch", RosterPolicy::Group, 1)
        .unwrap();
    s.roster_post_insert_pending(
        &rid,
        &[0x33u8; ADDRESS_LEN],
        "ушёл".as_bytes(),
        40.0,
        400,
        "pid-x",
    )
    .unwrap();
    assert!(s.roster_post_clear_pending("pid-x").unwrap());
    assert!(
        !s.roster_post_clear_pending("pid-x").unwrap(),
        "repeated clearing — no-op"
    );
    assert!(s.roster_posts_list_pending(50).unwrap().is_empty());
    let feed = s.roster_posts_list(&rid, 50).unwrap();
    assert_eq!(
        feed.len(),
        1,
        "the row remained — it is the bubble in the feed"
    );
    assert_eq!(feed[0].content, "ушёл".as_bytes());
    assert_eq!(feed[0].pending_send_id, None);
}

// ROSTER R-S4: channel-post persistence.

#[test]
fn roster_post_insert_and_list_roundtrips_in_order() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x44);
    let rid = s
        .roster_create(&owner, "ch", RosterPolicy::Group, 1)
        .unwrap();
    let src = [0x55u8; ADDRESS_LEN];
    let id1 = s
        .roster_post_insert(&rid, &src, &[], b"first", 100.0, 1000)
        .unwrap();
    let id2 = s
        .roster_post_insert(&rid, &src, &[], b"second", 200.0, 2000)
        .unwrap();
    assert!(id1 > 0 && id2 > id1, "incremental ids");
    let posts = s.roster_posts_list(&rid, 50).unwrap();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0].content, b"first", "ASC by wire-ts (oldest-first)");
    assert_eq!(posts[1].content, b"second");
}

#[test]
fn roster_post_dedup_via_unique_constraint() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x55);
    let rid = s
        .roster_create(&owner, "g", RosterPolicy::Group, 1)
        .unwrap();
    let src = [0x66u8; ADDRESS_LEN];
    let id1 = s
        .roster_post_insert(&rid, &src, &[], b"x", 50.0, 100)
        .unwrap();
    assert!(id1 > 0);
    // The same (roster, source, lxmf_ts) — fan-out over two paths ⇒
    // INSERT OR IGNORE silently no-op (id=0).
    let id2 = s
        .roster_post_insert(&rid, &src, &[], b"x", 50.0, 200)
        .unwrap();
    assert_eq!(id2, 0, "dedup worked");
    assert_eq!(s.roster_posts_count(&rid).unwrap(), 1);
}

#[test]
fn roster_posts_limit_keeps_latest() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x66);
    let rid = s
        .roster_create(&owner, "g", RosterPolicy::Group, 1)
        .unwrap();
    for i in 1..=5 {
        s.roster_post_insert(
            &rid,
            &[i as u8; ADDRESS_LEN],
            &[],
            format!("p{i}").as_bytes(),
            i as f64,
            i as i64 * 100,
        )
        .unwrap();
    }
    let posts = s.roster_posts_list(&rid, 3).unwrap();
    assert_eq!(posts.len(), 3, "limit=3 gives the 3 freshest");
    // ASC order after reverse: [p3, p4, p5].
    assert_eq!(posts[0].content, b"p3");
    assert_eq!(posts[2].content, b"p5");
}

#[test]
fn roster_delete_cascades_posts() {
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x77);
    let rid = s
        .roster_create(&owner, "g", RosterPolicy::Group, 1)
        .unwrap();
    s.roster_post_insert(&rid, &[1u8; ADDRESS_LEN], &[], b"x", 1.0, 1)
        .unwrap();
    s.roster_post_insert(&rid, &[2u8; ADDRESS_LEN], &[], b"y", 2.0, 2)
        .unwrap();
    s.roster_delete(&rid).unwrap();
    assert_eq!(
        s.roster_posts_count(&rid).unwrap(),
        0,
        "FK CASCADE removed posts"
    );
}

#[test]
fn roster_post_content_sealed_under_dek() {
    let path = std::env::temp_dir().join(format!(
        "min-store-rp-seal-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    let s = Store::open(&path, Some(dek())).unwrap();
    let owner = ident(0x88);
    let rid = s
        .roster_create(&owner, "c", RosterPolicy::Group, 1)
        .unwrap();
    s.roster_post_insert(&rid, &[1u8; ADDRESS_LEN], &[], "секрет".as_bytes(), 1.0, 1)
        .unwrap();
    let raw: Vec<u8> = s
        .conn
        .query_row("SELECT content FROM roster_posts LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert!(min_crypto::at_rest::is_sealed(&raw), "must be sealed");
    let plain = s.roster_posts_list(&rid, 10).unwrap();
    assert_eq!(plain[0].content, "секрет".as_bytes());
    drop(s);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn policy_and_role_check_constraints_reject_garbage() {
    // CHECK = second-line defence (Rust enum ⇒ valid). A direct write of "garbage"
    // must fail at the SQL level.
    let s = Store::open_in_memory().unwrap();
    let owner = ident(0x88);
    let rid = derive_roster_id(&owner, 1);
    let err = s.conn.execute(
        "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, 'wat', 'owner', 1, 1)",
        params![&rid[..], &owner[..], b"x".as_ref()],
    );
    assert!(err.is_err(), "policy='wat' must fail CHECK");
    let err2 = s.conn.execute(
        "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, 'channel', 'god', 1, 1)",
        params![&rid[..], &owner[..], b"x".as_ref()],
    );
    assert!(err2.is_err(), "my_role='god' must fail CHECK");
}

/// TASK-383: a second relay of one post carries the author's stamp and is the
/// same row; two authors who stamp one millisecond are two rows.
#[test]
fn the_relayed_author_is_part_of_the_dedup_key() {
    let s = Store::open_in_memory().unwrap();
    let rid = s
        .roster_create(&ident(0x91), "ch", RosterPolicy::Group, 1)
        .unwrap();
    let owner_src = [0x92u8; ADDRESS_LEN];
    let (first, second) = ([0xA1u8; 32], [0xA2u8; 32]);
    assert!(
        s.roster_post_insert(&rid, &owner_src, &first, b"a", 5.0, 10)
            .unwrap()
            > 0
    );
    assert_eq!(
        s.roster_post_insert(&rid, &owner_src, &first, b"a", 5.0, 20)
            .unwrap(),
        0,
        "a second relay of one post is the row already there"
    );
    assert!(
        s.roster_post_insert(&rid, &owner_src, &second, b"b", 5.0, 30)
            .unwrap()
            > 0,
        "another author with the same stamp is another post"
    );
    let posts = s.roster_posts_list(&rid, 10).unwrap();
    let authors: Vec<_> = posts.iter().map(|p| p.rel_from.clone()).collect();
    assert_eq!(
        authors,
        vec![first.to_vec(), second.to_vec()],
        "history names the author"
    );
}

/// TASK-383: the history is read in the order posts arrived. A relayed post
/// carries its author's clock: one stamped earlier but received later comes
/// last, as it did in the live feed.
#[test]
fn history_is_in_arrival_order_not_stamp_order() {
    let s = Store::open_in_memory().unwrap();
    let rid = s
        .roster_create(&ident(0x93), "ch", RosterPolicy::Group, 1)
        .unwrap();
    let src = [0x94u8; ADDRESS_LEN];
    s.roster_post_insert(
        &rid,
        &src,
        &[0xB1; 32],
        b"stamped later, came first",
        200.0,
        1_000,
    )
    .unwrap();
    s.roster_post_insert(
        &rid,
        &src,
        &[0xB2; 32],
        b"stamped earlier, came last",
        100.0,
        2_000,
    )
    .unwrap();
    let feed: Vec<_> = s
        .roster_posts_list(&rid, 10)
        .unwrap()
        .into_iter()
        .map(|p| p.content)
        .collect();
    assert_eq!(
        feed,
        vec![
            b"stamped later, came first".to_vec(),
            b"stamped earlier, came last".to_vec()
        ]
    );
}

/// TASK-383: migration 0055 on a database at schema 54. The rows move with
/// their place in the history, a copy of a moved post is still refused, and
/// the new key is a real index.
#[test]
fn migration_0055_keeps_the_posts_and_their_dedup() {
    let path = std::env::temp_dir().join(format!(
        "min-store-rp0055-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    let rid = [0x95u8; 16];
    let src = [0x96u8; ADDRESS_LEN];
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 54) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                [version],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
             created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, 'group', 'member', 1, 1)",
            params![&rid[..], &ident(0x97)[..], b"ch".as_ref()],
        )
        .unwrap();
        for (content, ts, at) in [(b"old first", 10.0, 100i64), (b"old other", 20.0, 200)] {
            conn.execute(
                "INSERT INTO roster_posts \
                 (roster_id, source_hash, content, lxmf_timestamp_f64, received_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![&rid[..], &src[..], content.as_ref(), ts, at],
            )
            .unwrap();
        }
    }

    let s = Store::open(&path, None).unwrap();
    assert_eq!(s.roster_posts_count(&rid).unwrap(), 2, "every row moved");
    s.roster_post_insert(&rid, &src, &[], b"new", 30.0, 300)
        .unwrap();
    let feed: Vec<_> = s
        .roster_posts_list(&rid, 10)
        .unwrap()
        .into_iter()
        .map(|p| (p.content, p.rel_from))
        .collect();
    assert_eq!(
        feed,
        vec![
            (b"old first".to_vec(), Vec::new()),
            (b"old other".to_vec(), Vec::new()),
            (b"new".to_vec(), Vec::new()),
        ],
        "the old rows keep their place, with no author named"
    );
    assert_eq!(
        s.roster_post_insert(&rid, &src, &[], b"old first", 10.0, 400)
            .unwrap(),
        0,
        "a copy of a moved post is refused"
    );
    let unique_columns: Vec<Vec<String>> = {
        let mut list = s.conn.prepare("PRAGMA index_list(roster_posts)").unwrap();
        let names: Vec<(String, bool)> = list
            .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, bool>(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        names
            .into_iter()
            .filter(|(_, unique)| *unique)
            .map(|(name, _)| {
                let mut info = s
                    .conn
                    .prepare(&format!("PRAGMA index_info({name})"))
                    .unwrap();
                info.query_map([], |r| r.get::<_, String>(2))
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap()
            })
            .collect()
    };
    assert_eq!(
        unique_columns,
        vec![vec![
            "roster_id".to_string(),
            "source_hash".to_string(),
            "lxmf_timestamp_f64".to_string(),
            "rel_from".to_string(),
        ]],
        "the one unique index is the new key"
    );
    drop(s);
    let _ = std::fs::remove_file(&path);
}
