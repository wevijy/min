// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::inbox::{InboxInsertFull, TheirReaction};

const NOW: i64 = 1_800_000_000_000;

fn peer(n: u16) -> [u8; ADDRESS_LEN] {
    let mut p = [0xB0u8; ADDRESS_LEN];
    p[..2].copy_from_slice(&n.to_be_bytes());
    p
}

/// A stamp `ago_ms` before [`NOW`], in LXMF seconds.
fn stamp(ago_ms: i64) -> f64 {
    (NOW - ago_ms) as f64 / 1000.0
}

/// The peer's reaction `emoji` to its message `ts`, stamped `stamp_ms`, by
/// the receive path's setter.
fn react(s: &Store, p: [u8; ADDRESS_LEN], ts: f64, emoji: &str, stamp_ms: i64) -> TheirReaction {
    s.apply_their_reaction(p, ts, emoji, stamp_ms, NOW).unwrap()
}

/// The peer's message stamped `ts` comes.
fn arrives(s: &Store, p: [u8; ADDRESS_LEN], ts: f64) {
    s.inbox_insert_full(InboxInsertFull {
        from_hash: p,
        title: None,
        content: b"original",
        received_at_ms: NOW,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp_f64: Some(ts),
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
    .expect("stored");
}

/// TASK-836: reactions that came before their message, out of order, are
/// held as the latest by stamp and stored with the message; an older one
/// arriving after it changes nothing.
#[test]
fn a_reaction_before_its_message_is_held_and_stored_with_it() {
    let s = Store::open_in_memory().unwrap();
    let p = peer(1);
    let ts = stamp(10_000);
    assert_eq!(react(&s, p, ts, "+1", NOW - 100), TheirReaction::Held);
    assert_eq!(react(&s, p, ts, "-1", NOW - 200), TheirReaction::Held);
    assert_eq!(s.held_reactions_count().unwrap(), 1, "one per message");
    assert_eq!(s.inbox_their_reaction_of(p, ts).unwrap(), None);

    arrives(&s, p, ts);
    assert_eq!(
        s.inbox_their_reaction_of(p, ts).unwrap().as_deref(),
        Some("+1"),
        "the later by its stamp"
    );
    assert_eq!(s.held_reactions_count().unwrap(), 0, "used up");
    assert_eq!(
        react(&s, p, ts, "-1", NOW - 150),
        TheirReaction::Stale,
        "the held reaction's stamp keeps its order"
    );
}

/// A held removal keeps its stamp's order too: the message comes with no
/// reaction.
#[test]
fn a_held_removal_wins_by_its_stamp() {
    let s = Store::open_in_memory().unwrap();
    let p = peer(2);
    let ts = stamp(10_000);
    react(&s, p, ts, "+1", NOW - 200);
    react(&s, p, ts, "", NOW - 100);
    arrives(&s, p, ts);
    assert_eq!(s.inbox_their_reaction_of(p, ts).unwrap(), None);
    assert_eq!(react(&s, p, ts, "+1", NOW - 150), TheirReaction::Stale);
}

/// A reaction to an erased message is not held; erasing a message, or
/// forgetting its peer, erases its held reaction.
#[test]
fn a_held_reaction_goes_with_its_message() {
    use crate::erase::ChatMessage;
    let mut s = Store::open_in_memory().unwrap();
    let p = peer(3);
    s.erase_direct(p, &ChatMessage::ReceivedAt(5.0), false, NOW)
        .unwrap();
    assert_eq!(react(&s, p, 5.0, "+1", NOW), TheirReaction::NotFound);
    assert_eq!(s.held_reactions_count().unwrap(), 0);

    let ts = stamp(1_000);
    react(&s, p, ts, "+1", NOW);
    assert_eq!(s.held_reactions_count().unwrap(), 1);
    s.erase_direct(p, &ChatMessage::ReceivedAt(ts), false, NOW)
        .unwrap();
    assert_eq!(s.held_reactions_count().unwrap(), 0, "erased with it");

    react(&s, p, ts + 1.0, "+1", NOW);
    s.forget_contact(&p).unwrap();
    assert_eq!(s.held_reactions_count().unwrap(), 0, "forgotten with it");
}

/// The bounds are the held edits': per peer, in all, and in time.
#[test]
fn held_reactions_are_bounded() {
    let s = Store::open_in_memory().unwrap();
    let p = peer(4);
    let first = stamp(1_000);
    for i in 0..=HELD_EDITS_PER_PEER as i64 {
        react(&s, p, first + i as f64, "+1", NOW);
    }
    assert_eq!(s.held_reactions_count().unwrap(), HELD_EDITS_PER_PEER);

    for n in 0..(HELD_EDITS_TOTAL / HELD_EDITS_PER_PEER) as u16 + 1 {
        for i in 0..HELD_EDITS_PER_PEER as i64 {
            react(&s, peer(100 + n), first + i as f64, "+1", NOW);
        }
    }
    assert_eq!(s.held_reactions_count().unwrap(), HELD_EDITS_TOTAL);

    let ttl = crate::held_edits::HELD_EDIT_TTL_MS;
    assert_eq!(
        react(&s, peer(5), stamp(ttl + 1), "+1", NOW),
        TheirReaction::NotFound,
        "a stamp past the window is not held"
    );
    assert_eq!(s.held_reactions_count().unwrap(), HELD_EDITS_TOTAL);
    assert!(
        s.held_reactions_gc(NOW + 2 * ttl).unwrap() > 0,
        "all expire"
    );
    assert_eq!(s.held_reactions_count().unwrap(), 0);
}
