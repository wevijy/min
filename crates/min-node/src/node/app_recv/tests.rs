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
#[test]
fn a_late_reaction_does_not_override_a_newer_one() {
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
#[test]
fn a_reaction_to_an_unknown_message_emits_nothing() {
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
