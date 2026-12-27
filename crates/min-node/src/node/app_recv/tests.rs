// SPDX-License-Identifier: Apache-2.0
use super::*;

const MSG_TS: f64 = 1_800_000_000.0;
const ROW_TS_MS: i64 = 1_800_000_000_000;

/// The reaction `emoji` of `author` to the message stamped `MSG_TS`, sent
/// at `stamp` and taken as the receive path takes it.
fn reaction(author: &PrivateIdentity, stamp: f64, emoji: &str) -> crate::events::LxmfOutcome {
    let wire = min_lxmf::build_reaction(author, [0x09; ADDRESS_LEN], stamp, MSG_TS, emoji);
    let parsed = min_lxmf::parse(&wire).expect("parse reaction");
    crate::events::LxmfOutcome::from_parsed(parsed, true)
}

fn delivery_hash(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// The message reacted to, on the side `mine` names.
fn target_row(store: &min_store::Store, peer: [u8; ADDRESS_LEN], mine: bool) {
    if mine {
        store
            .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id: "ours",
                dest_hash: peer,
                payload: b"wire",
                payload_kind: min_store::outbox::PayloadKind::SignedLxmf,
                title: None,
                content: b"ours",
                now_ms: ROW_TS_MS,
                expires_at_ms: None,
                reply_quote: None,
                reply_to: None,
                lxmf_timestamp_f64: Some(MSG_TS),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                file_id: None,
                voice: false,
            })
            .unwrap();
    } else {
        store
            .inbox_insert_full(min_store::inbox::InboxInsertFull {
                from_hash: peer,
                title: None,
                content: b"theirs",
                received_at_ms: ROW_TS_MS,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(MSG_TS),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                msg_hash: None,
                file_id: None,
                voice: false,
                attachments_dropped: 0,
            })
            .unwrap()
            .expect("inserted");
    }
}

fn theirs_reaction(store: &min_store::Store, mine: bool) -> Option<String> {
    if mine {
        store.outbox_list(10).unwrap()[0]
            .reaction_theirs_emoji
            .clone()
    } else {
        store.inbox_list(10).unwrap()[0]
            .reaction_theirs_emoji
            .clone()
    }
}

/// TASK-508 (3): the pair channel and the storage node bring a peer's
/// reactions in any order, so the later one by its own stamp wins, not the
/// later to arrive: a removal sent after the reaction stays a removal when
/// it comes first, and a reaction sent after a removal stays when the
/// removal comes late. A late, older one tells the UI nothing either: the
/// UI shows what the event says until the history reloads.
#[tokio::test(start_paused = true)]
async fn a_late_reaction_does_not_override_a_newer_one() {
    let me = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let peer = delivery_hash(&alice);
    let mut checked = 0;
    for mine in [true, false] {
        // (sent first, sent second) by stamp; delivered second-then-first.
        for (first, second, truth) in [("👍", "", None), ("", "❤", Some("❤"))] {
            let store = min_store::Store::open_in_memory().unwrap();
            target_row(&store, peer, mine);
            let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
            let sink = Some(EventSink::test(tx));
            let deliver = |stamp: f64, emoji: &str| {
                emit_lxmf_or_apply_receipt(
                    Clock::virtual_paused(2_000_000_000_000),
                    &sink,
                    &store,
                    &me,
                    reaction(&alice, stamp, emoji),
                );
            };
            deliver(MSG_TS + 20.0, second);
            deliver(MSG_TS + 10.0, first);

            let told: Vec<String> = std::iter::from_fn(|| rx.try_recv().ok())
                .filter_map(|ev| match ev {
                    NodeEvent::ReactionApplied { emoji, count, .. } if count > 0 => Some(emoji),
                    _ => None,
                })
                .collect();
            let case = format!("mine={mine} first={first:?} second={second:?}");
            assert_eq!(
                theirs_reaction(&store, mine).as_deref(),
                truth,
                "{case}: the stored reaction"
            );
            assert_eq!(
                told,
                vec![second.to_string()],
                "{case}: what the UI was told"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 4, "execution proof: every case ran");
}

/// TASK-532: the reliable lane is unbounded, so the number of events in it
/// must not be one a foreign node chooses. A reaction naming a stamp no
/// message of the chat carries changes no row, and the UI's own lookup
/// finds nothing for it either: it tells the UI nothing. The live control
/// is the same reaction once the message exists.
#[tokio::test(start_paused = true)]
async fn a_reaction_to_an_unknown_message_emits_nothing() {
    let me = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let peer = delivery_hash(&alice);
    let mut told_by_case = Vec::new();
    for target_exists in [false, true] {
        let store = min_store::Store::open_in_memory().unwrap();
        if target_exists {
            target_row(&store, peer, true);
        }
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let sink = Some(EventSink::test(tx));
        emit_lxmf_or_apply_receipt(
            Clock::virtual_paused(2_000_000_000_000),
            &sink,
            &store,
            &me,
            reaction(&alice, MSG_TS + 10.0, "👍"),
        );
        let told = std::iter::from_fn(|| rx.try_recv().ok())
            .filter(|ev| matches!(ev, NodeEvent::ReactionApplied { .. }))
            .count();
        told_by_case.push((target_exists, told));
    }
    assert_eq!(
        told_by_case,
        vec![(false, 0), (true, 1)],
        "(target exists, ReactionApplied events): an unknown target tells \
         nothing, a known one tells once"
    );
}

/// What the receive path tells the UI for one LXMF meta message.
fn told_for(
    store: &min_store::Store,
    me: &PrivateIdentity,
    lxmf: crate::events::LxmfOutcome,
) -> Vec<NodeEvent> {
    let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
    let sink = Some(EventSink::test(tx));
    emit_lxmf_or_apply_receipt(
        Clock::virtual_paused(2_000_000_000_000),
        &sink,
        store,
        me,
        lxmf,
    );
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

/// TASK-541: the read receipt of `author` with the cursor `read_to`, as the
/// receive path takes it.
fn read_receipt(author: &PrivateIdentity, read_to: f64) -> crate::events::LxmfOutcome {
    let wire = min_lxmf::build_read_receipt(author, [0x09; ADDRESS_LEN], MSG_TS + 30.0, read_to);
    let parsed = min_lxmf::parse(&wire).expect("parse read receipt");
    crate::events::LxmfOutcome::from_parsed(parsed, true)
}

/// TASK-541: the reliable lane is unbounded, so the number of events in it
/// must not be one a foreign node chooses (TASK-532). A read receipt that
/// marks no row — none of ours is under its cursor, or all are read
/// already — changes nothing the UI shows, and the UI drops a 0 anyway:
/// it tells the UI nothing. The live control is the first receipt over our
/// message, which marks it and is told once.
#[tokio::test(start_paused = true)]
async fn a_read_receipt_for_nothing_emits_nothing() {
    let me = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let peer = delivery_hash(&alice);
    let counts = |told: Vec<NodeEvent>| -> Vec<u64> {
        told.into_iter()
            .filter_map(|ev| match ev {
                NodeEvent::ReadReceiptApplied { count, .. } => Some(count),
                _ => None,
            })
            .collect()
    };
    let store = min_store::Store::open_in_memory().unwrap();
    let no_target = counts(told_for(&store, &me, read_receipt(&alice, MSG_TS)));
    target_row(&store, peer, true);
    let first = counts(told_for(&store, &me, read_receipt(&alice, MSG_TS)));
    let again = counts(told_for(&store, &me, read_receipt(&alice, MSG_TS)));
    assert_eq!(
        (no_target, first, again),
        (vec![], vec![1], vec![]),
        "(no message under the cursor, the first receipt, the same receipt \
         again): only the receipt that marks a row is told"
    );
}

/// TASK-541: an incoming edit that changes no row tells the UI nothing.
/// Its 0 meant one of three things (`Store::inbox_set_edit`): the message
/// is here and the edit is older than the one applied, or the message is
/// deleted, or it is not here yet and the edit is held for it — and a held
/// edit is announced with its message (`applied_edit_event`, count 1;
/// `an_edit_before_its_message_shows_when_it_comes`). None needs the 0 now,
/// and the UI drops it. The live control is the newer edit, told once.
#[tokio::test(start_paused = true)]
async fn an_edit_that_changes_nothing_emits_nothing() {
    let me = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let peer = delivery_hash(&alice);
    let edit = |stamp: f64, text: &str| {
        let wire = min_lxmf::build_edit_message(&alice, [0x09; ADDRESS_LEN], stamp, MSG_TS, text);
        let parsed = min_lxmf::parse(&wire).expect("parse edit");
        crate::events::LxmfOutcome::from_parsed(parsed, true)
    };
    let counts = |told: Vec<NodeEvent>| -> Vec<u64> {
        told.into_iter()
            .filter_map(|ev| match ev {
                NodeEvent::EditApplied { count, .. } => Some(count),
                _ => None,
            })
            .collect()
    };
    let held_store = min_store::Store::open_in_memory().unwrap();
    let held = counts(told_for(&held_store, &me, edit(MSG_TS + 10.0, "held")));
    let store = min_store::Store::open_in_memory().unwrap();
    target_row(&store, peer, false);
    let newer = counts(told_for(&store, &me, edit(MSG_TS + 10.0, "newer")));
    let older = counts(told_for(&store, &me, edit(MSG_TS + 5.0, "older")));
    assert_eq!(
        (held, newer, older),
        (vec![], vec![1], vec![]),
        "(an edit held for its message, a newer edit, an older one after \
         it): only the edit that changes the row is told"
    );
}

/// TASK-551: the voice note of ours to `peer` that a "heard" receipt names.
fn voice_row(store: &min_store::Store, peer: [u8; ADDRESS_LEN]) {
    store
        .outbox_insert_full(min_store::outbox::OutboxInsertFull {
            send_id: "voice",
            dest_hash: peer,
            payload: b"wire",
            payload_kind: min_store::outbox::PayloadKind::SignedLxmf,
            title: None,
            content: b"",
            now_ms: ROW_TS_MS,
            expires_at_ms: None,
            reply_quote: None,
            reply_to: None,
            lxmf_timestamp_f64: Some(MSG_TS),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: None,
            voice: true,
        })
        .unwrap();
}

/// TASK-551, the rest of TASK-541: the reliable lane is unbounded, so a
/// foreign node must not choose how many events go into it. A "heard"
/// receipt that marks no voice note and a delete request for a message that
/// is not here change nothing the UI shows: neither is told. The live
/// controls are the first receipt over our voice note and the delete of a
/// message that is here, told once each, and the delete under a locked
/// store: its row waits for the unlock (`Erasure::pending`), yet the UI
/// still drops the bubble and the notification its text (TASK-505), so it
/// is told with 0 — but only when there is a row waiting: a locked store
/// must not let a foreign node choose the count either.
#[tokio::test(start_paused = true)]
async fn a_heard_receipt_or_delete_for_nothing_emits_nothing() {
    let me = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let peer = delivery_hash(&alice);
    let heard = || {
        let wire =
            min_lxmf::build_heard_receipt(&alice, [0x09; ADDRESS_LEN], MSG_TS + 30.0, &[MSG_TS]);
        let parsed = min_lxmf::parse(&wire).expect("parse heard receipt");
        crate::events::LxmfOutcome::from_parsed(parsed, true)
    };
    let delete = || {
        let wire =
            min_lxmf::build_delete_message(&alice, [0x09; ADDRESS_LEN], MSG_TS + 40.0, MSG_TS);
        let parsed = min_lxmf::parse(&wire).expect("parse delete");
        crate::events::LxmfOutcome::from_parsed(parsed, true)
    };
    let counts = |told: Vec<NodeEvent>| -> Vec<u64> {
        told.into_iter()
            .filter_map(|ev| match ev {
                NodeEvent::HeardReceiptApplied { count, .. }
                | NodeEvent::DeleteApplied { count, .. } => Some(count),
                _ => None,
            })
            .collect()
    };

    let store = min_store::Store::open_in_memory().unwrap();
    let heard_no_voice = counts(told_for(&store, &me, heard()));
    voice_row(&store, peer);
    let heard_first = counts(told_for(&store, &me, heard()));
    let heard_again = counts(told_for(&store, &me, heard()));
    assert_eq!(
        (heard_no_voice, heard_first, heard_again),
        (vec![], vec![1], vec![]),
        "(no voice of ours under the stamp, the first receipt, the same \
         receipt again): only the receipt that marks a row is told"
    );

    let empty = min_store::Store::open_in_memory().unwrap();
    let delete_absent = counts(told_for(&empty, &me, delete()));
    let here = min_store::Store::open_in_memory().unwrap();
    target_row(&here, peer, false);
    let delete_here = counts(told_for(&here, &me, delete()));
    let mut locked = min_store::Store::open_in_memory().unwrap();
    target_row(&locked, peer, false);
    locked.lock();
    let delete_locked = counts(told_for(&locked, &me, delete()));
    let mut locked_empty = min_store::Store::open_in_memory().unwrap();
    locked_empty.lock();
    let delete_locked_absent = counts(told_for(&locked_empty, &me, delete()));
    assert_eq!(
        (
            delete_absent,
            delete_here,
            delete_locked,
            delete_locked_absent
        ),
        (vec![], vec![1], vec![0], vec![]),
        "(a delete of a message not here, of one here, of one here under a \
         locked store, of one not here under a locked store): the absent \
         ones are not told"
    );
}

/// TASK-686 AC#2: the peer's edit of its message that needs a feature this
/// build does not know is not applied — the text stays, no `EditApplied` is
/// told. Nothing else goes up either: TASK-686 told a message with nothing
/// to show (drawn as "needs a newer version of Min" in the chat with the
/// sender), and TASK-700 (3) takes a marked message with no body for meta,
/// which has no place for the stub. Measured before the
/// change, on the same scene: the edit applied (`edit_content = "new"`,
/// `EditApplied { count: 1 }`). The control is the same edit without the
/// mark, applied.
#[tokio::test(start_paused = true)]
async fn an_edit_needing_an_unknown_feature_is_not_applied() {
    let me = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let peer = delivery_hash(&alice);
    let mut probed = 0;
    for (need, shown, edits_told, empty_told) in [
        (&["x"][..], "theirs", 0usize, 0usize),
        (&[][..], "new", 1, 0),
    ] {
        let store = min_store::Store::open_in_memory().unwrap();
        target_row(&store, peer, false);
        let wire = min_lxmf::build_edit_message_needing(
            &alice,
            [0x09; ADDRESS_LEN],
            MSG_TS + 10.0,
            MSG_TS,
            "new",
            need,
        );
        let parsed = min_lxmf::parse(&wire).expect("parse edit");
        let told = told_for(
            &store,
            &me,
            crate::events::LxmfOutcome::from_parsed(parsed, true),
        );
        let row = &store.inbox_list(10).unwrap()[0];
        let text = row.edit_content.clone().unwrap_or(row.content.clone());
        let edits = told
            .iter()
            .filter(|ev| matches!(ev, NodeEvent::EditApplied { count, .. } if *count > 0))
            .count();
        let empty = told
            .iter()
            .filter(
                |ev| matches!(ev, NodeEvent::LxmfReceived { content, .. } if content.is_empty()),
            )
            .count();
        assert_eq!(
            (String::from_utf8(text).unwrap().as_str(), edits, empty),
            (shown, edits_told, empty_told),
            "need={need:?}: (text shown, edits told, empty messages told)"
        );
        probed += 1;
    }
    assert_eq!(probed, 2, "execution note: both arms ran");
}

/// TASK-700 (4): a message whose attachment the parse dropped (one byte
/// past the receive cap) tells how many with the message, so the bubble
/// with no text says the attachment did not come instead of "needs a newer
/// version of Min". The control is the same attachment at the cap: kept,
/// nothing dropped.
#[tokio::test(start_paused = true)]
async fn a_dropped_attachment_is_told_with_the_message() {
    let me = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let cap = min_lxmf::MAX_INLINE_ATTACHMENT_BYTES;
    let mut told = Vec::new();
    for size in [cap, cap + 1] {
        let store = min_store::Store::open_in_memory().unwrap();
        let file = ("a.bin".to_string(), vec![0u8; size]);
        let wire = min_lxmf::build_with_attach(
            &alice,
            [0x09; ADDRESS_LEN],
            MSG_TS,
            b"",
            None,
            None,
            None,
            min_lxmf::Attach::Inline {
                image: None,
                files: std::slice::from_ref(&file),
            },
        );
        let parsed = min_lxmf::parse(&wire).expect("parse");
        let events = told_for(
            &store,
            &me,
            crate::events::LxmfOutcome::from_parsed(parsed, true),
        );
        told.extend(events.iter().filter_map(|ev| match ev {
            NodeEvent::LxmfReceived {
                files,
                attachments_dropped,
                ..
            } => Some((files.len(), *attachments_dropped)),
            _ => None,
        }));
    }
    assert_eq!(
        told,
        [(1, 0), (0, 1)],
        "(files, attachments dropped) told: at the cap, one byte past it"
    );
}

/// TASK-751: both receive paths write how many attachments the parse
/// dropped into the inbox row, so a reread history tells the attachment did
/// not come as the live bubble did. The control is the same attachment at
/// the cap: kept, nothing dropped. Each arm on a fresh store.
#[tokio::test(start_paused = true)]
async fn both_receive_paths_keep_the_dropped_attachment_count_in_the_row() {
    use crate::handlers::must_understand_tests::{Scene, MSG_TS};
    type Take = fn(&mut Scene, &[u8]) -> crate::events::LxmfOutcome;
    let paths: [(&str, Take); 2] = [
        ("single packet", Scene::take_single),
        ("over a Link", Scene::take_carried),
    ];
    let cap = min_lxmf::MAX_INLINE_ATTACHMENT_BYTES;
    let mut kept = Vec::new();
    for (path, take) in paths {
        for size in [cap, cap + 1] {
            let mut scene = Scene::new();
            let file = ("a.bin".to_string(), vec![0u8; size]);
            let wire = min_lxmf::build_with_attach(
                &scene.alice,
                scene.bob_lxmf.hash,
                MSG_TS,
                b"",
                None,
                None,
                None,
                min_lxmf::Attach::Inline {
                    image: None,
                    files: std::slice::from_ref(&file),
                },
            );
            take(&mut scene, &wire);
            let rows = scene.store.inbox_list(10).unwrap();
            assert_eq!(rows.len(), 1, "{path}, {size} bytes: the row is written");
            kept.push((
                path,
                rows[0].file_bytes.is_some(),
                rows[0].attachments_dropped,
            ));
        }
    }
    assert_eq!(
        kept,
        [
            ("single packet", true, 0),
            ("single packet", false, 1),
            ("over a Link", true, 0),
            ("over a Link", false, 1),
        ],
        "(path, file kept, attachments dropped) in the row: at the cap, one byte past it"
    );
}

/// TASK-751 AC3: a message with a dropped attachment that arrives while
/// the store is locked goes to the spool with its count, and the drain
/// after the unlock writes the count into the row and tells it in the
/// event. The control is a message with nothing dropped through the same
/// spool.
#[tokio::test(start_paused = true)]
async fn a_message_drained_from_the_spool_keeps_its_dropped_attachment_count() {
    use crate::handlers::must_understand_tests::{Scene, MSG_TS};
    let cap = min_lxmf::MAX_INLINE_ATTACHMENT_BYTES;
    let mut drained = Vec::new();
    for size in [cap, cap + 1] {
        let mut scene = Scene::new();
        let file = ("a.bin".to_string(), vec![0u8; size]);
        let wire = min_lxmf::build_with_attach(
            &scene.alice,
            scene.bob_lxmf.hash,
            MSG_TS,
            b"",
            None,
            None,
            None,
            min_lxmf::Attach::Inline {
                image: None,
                files: std::slice::from_ref(&file),
            },
        );
        scene.store.lock();
        let out = scene.offer_single(&wire);
        assert!(
            out.lxmf.is_none(),
            "{size} bytes: spooled, nothing told now"
        );
        assert_eq!(
            scene.store.spool_count().unwrap(),
            1,
            "{size} bytes: spooled"
        );
        scene.store.unlock([0x51; 32]);
        let events = drain_inbound_spool_sync(&scene.store, &scene.bob);
        let told: Vec<u32> = events
            .iter()
            .filter_map(|ev| match ev {
                NodeEvent::LxmfReceived {
                    attachments_dropped,
                    ..
                } => Some(*attachments_dropped),
                _ => None,
            })
            .collect();
        let rows: Vec<u32> = scene
            .store
            .inbox_list(10)
            .unwrap()
            .iter()
            .map(|r| r.attachments_dropped)
            .collect();
        drained.push((told, rows));
    }
    assert_eq!(
        drained,
        [(vec![0], vec![0]), (vec![1], vec![1])],
        "(told, in the row) after the drain: at the cap, one byte past it"
    );
}

/// TASK-700 (3), the dispatcher's half: a marked message emptied to meta
/// (a group message, an edit) tells the UI no `LxmfReceived`, so no stub
/// shows live in the 1-1 chat although no row was written. Without the
/// `not_understood_meta` guard both fall through every meta branch to the
/// `LxmfReceived` at the end of `emit_lxmf_or_apply_receipt`. The live
/// control is a marked message with text: its row is the stub's place, and
/// it is told once. Both receive paths, each arm on a fresh store after one
/// message from Alice.
#[tokio::test(start_paused = true)]
async fn a_not_understood_meta_message_tells_no_lxmf_received() {
    use crate::handlers::must_understand_tests::{Scene, MSG_TS};
    type Take = fn(&mut Scene, &[u8]) -> crate::events::LxmfOutcome;
    let paths: [(&str, Take); 2] = [
        ("single packet", Scene::take_single),
        ("over a Link", Scene::take_carried),
    ];
    let mut told_by_arm = Vec::new();
    for (path, take) in paths {
        for arm in ["group message", "edit", "text"] {
            let mut scene = Scene::new();
            let message = min_lxmf::build(&scene.alice, scene.bob_lxmf.hash, MSG_TS, b"original");
            take(&mut scene, &message);
            let marked = match arm {
                "group message" => min_lxmf::build_mls_app_msg_needing(
                    &scene.alice,
                    scene.bob_lxmf.hash,
                    MSG_TS + 10.0,
                    &[0x47; 16],
                    b"ciphertext",
                    &["x"],
                ),
                "edit" => scene.edit(&["x"]),
                _ => min_lxmf::build_message_needing(
                    &scene.alice,
                    scene.bob_lxmf.hash,
                    MSG_TS + 10.0,
                    "text",
                    &["x"],
                ),
            };
            let outcome = take(&mut scene, &marked);
            let told = told_for(&scene.store, &scene.bob, outcome)
                .iter()
                .filter(|ev| matches!(ev, NodeEvent::LxmfReceived { .. }))
                .count();
            told_by_arm.push((path, arm, told));
        }
    }
    assert_eq!(
        told_by_arm,
        vec![
            ("single packet", "group message", 0),
            ("single packet", "edit", 0),
            ("single packet", "text", 1),
            ("over a Link", "group message", 0),
            ("over a Link", "edit", 0),
            ("over a Link", "text", 1),
        ],
        "(path, arm, LxmfReceived events): a marked meta message tells nothing"
    );
}

/// TASK-771: the receiver acknowledges every message the sender's queue
/// waits for, a file or a picture with no caption too, and each copy of it,
/// on an open store and on a locked one (the sealed spool, TASK-756's copy
/// of a spooled message); a read receipt waits for nothing. Over a Link: the
/// tail that queues the ACK (`ingest_secure_app_body`) takes this outcome.
#[tokio::test(start_paused = true)]
async fn a_kept_message_and_its_copy_await_an_ack_meta_does_not() {
    use crate::handlers::must_understand_tests::{Scene, MSG_TS};
    const DEK: [u8; 32] = [0x71; 32];
    let file =
        min_lxmf::FileRef::new([1; 32], [2; 32], [3; 32], 40_960, "clip.mp4", "video/mp4").unwrap();
    let picture = [0x5A; 64];
    let mut seen = Vec::new();
    for locked in [false, true] {
        for arm in ["file", "picture", "text", "read receipt"] {
            let mut scene = Scene::new();
            scene.store.unlock(DEK);
            if locked {
                scene.store.lock();
            }
            let (alice, bob) = (&scene.alice, scene.bob_lxmf.hash);
            let attach = |attach| {
                min_lxmf::build_with_attach(alice, bob, MSG_TS, b"", None, None, None, attach)
            };
            let wire = match arm {
                "file" => attach(min_lxmf::Attach::Reference(&file)),
                "picture" => attach(min_lxmf::Attach::Inline {
                    image: Some(("webp", &picture)),
                    files: &[],
                }),
                "text" => min_lxmf::build(alice, bob, MSG_TS, b"text"),
                _ => min_lxmf::build_read_receipt(alice, bob, MSG_TS, MSG_TS - 1.0),
            };
            let first = awaits_delivery_ack(&scene.take_carried(&wire));
            let copy = awaits_delivery_ack(&scene.take_carried(&wire));
            seen.push((locked, arm, first, copy));
        }
    }
    assert_eq!(
        seen,
        vec![
            (false, "file", true, true),
            (false, "picture", true, true),
            (false, "text", true, true),
            (false, "read receipt", false, false),
            (true, "file", true, true),
            (true, "picture", true, true),
            (true, "text", true, true),
            (true, "read receipt", false, false),
        ],
        "(locked, message, first copy awaits an ACK, second copy does)"
    );
}

/// TASK-880: the "via a relay" mark says how the message came, not how far
/// the path table puts its sender. On two phones side by side a message
/// handed over straight by Wi-Fi was marked as relayed, by the table's
/// estimate. Without a recorded arrival the estimate still stands.
#[tokio::test(start_paused = true)]
async fn the_relay_mark_follows_the_arrival_not_the_path_table() {
    let me = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let arrived = |hops| {
        Some(min_store::inbox::Arrival {
            link: min_store::inbox::ArrivalLink::Wifi,
            hops,
            mail_node: false,
        })
    };
    for (arrival, estimate, expected) in [
        (arrived(0), true, false),
        (arrived(2), false, true),
        (None, true, true),
        (None, false, false),
    ] {
        let store = min_store::Store::open_in_memory().unwrap();
        let wire = min_lxmf::build(&alice, delivery_hash(&me), MSG_TS, b"hi");
        let parsed = min_lxmf::parse(&wire).expect("parse message");
        let mut lxmf = crate::events::LxmfOutcome::from_parsed(parsed, true);
        lxmf.via_relay = estimate;
        lxmf.arrival = arrival;
        let marks: Vec<bool> = told_for(&store, &me, lxmf)
            .into_iter()
            .filter_map(|ev| match ev {
                NodeEvent::LxmfReceived { via_relay, .. } => Some(via_relay),
                _ => None,
            })
            .collect();
        assert_eq!(
            marks,
            [expected],
            "arrival {arrival:?}, estimate {estimate}"
        );
    }
}

/// TASK-892: the live event tells that this very message has a time to live,
/// as its history row does; the control was sent without one.
#[tokio::test(start_paused = true)]
async fn a_received_message_tells_that_it_disappears() {
    let me = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let mut told = Vec::new();
    for ttl_secs in [Some(3_600), None] {
        let store = min_store::Store::open_in_memory().unwrap();
        let wire = min_lxmf::build_with_attach(
            &alice,
            [0x09; ADDRESS_LEN],
            MSG_TS,
            b"hello",
            ttl_secs,
            None,
            None,
            min_lxmf::Attach::Inline {
                image: None,
                files: &[],
            },
        );
        let parsed = min_lxmf::parse(&wire).expect("parse");
        assert_eq!(parsed.ttl_secs, ttl_secs, "scene");
        let events = told_for(
            &store,
            &me,
            crate::events::LxmfOutcome::from_parsed(parsed, true),
        );
        told.extend(events.iter().filter_map(|ev| match ev {
            NodeEvent::LxmfReceived { disappears, .. } => Some(*disappears),
            _ => None,
        }));
    }
    assert_eq!(told, [true, false]);
}
