// SPDX-License-Identifier: Apache-2.0
use super::*;

const NOW: i64 = 1_800_000_000_000;

fn peer(n: u16) -> [u8; ADDRESS_LEN] {
    let mut p = [0xA0u8; ADDRESS_LEN];
    p[..2].copy_from_slice(&n.to_be_bytes());
    p
}

/// A stamp `ago_ms` before [`NOW`], in LXMF seconds.
fn stamp(ago_ms: i64) -> f64 {
    (NOW - ago_ms) as f64 / 1000.0
}

/// The edit of the peer's message `ts`, received at `at_ms`, by the receive
/// path's setter.
fn edit(s: &Store, p: [u8; ADDRESS_LEN], ts: f64, at_ms: i64) {
    s.inbox_set_edit(p, ts, b"edited", ts + 1.0, at_ms).unwrap();
}

fn holds(s: &Store, p: [u8; ADDRESS_LEN], ts: f64) -> bool {
    s.held_edit_for_inbox(p, ts).unwrap().is_some()
}

/// One peer's edits of messages that never came stop at the per-peer cap;
/// the one held longest ago goes.
#[test]
fn the_per_peer_cap_drops_the_edit_held_longest_ago() {
    let s = Store::open_in_memory().unwrap();
    let p = peer(1);
    let first = stamp(1_000);
    edit(&s, p, first, NOW);
    for i in 1..HELD_EDITS_PER_PEER as i64 {
        edit(&s, p, first + i as f64, NOW + i);
    }
    assert_eq!(s.held_edits_count().unwrap(), HELD_EDITS_PER_PEER);
    assert!(holds(&s, p, first), "at the cap nothing goes");

    let last = first + HELD_EDITS_PER_PEER as f64;
    edit(&s, p, last, NOW + HELD_EDITS_PER_PEER as i64);
    assert_eq!(s.held_edits_count().unwrap(), HELD_EDITS_PER_PEER);
    assert!(!holds(&s, p, first), "the oldest went");
    assert!(holds(&s, p, last), "the newest stays");
    assert!(holds(&s, p, first + 1.0));
}

fn held_by(s: &Store, p: [u8; ADDRESS_LEN]) -> i64 {
    s.conn
        .query_row(
            "SELECT COUNT(*) FROM direct_held_edits WHERE peer = ?1",
            params![&p[..]],
            |r| r.get(0),
        )
        .unwrap()
}

/// Over the total cap, a row goes from the peer holding the most, its
/// oldest first: many identities of one row each do not push out a
/// contact's one row. Once all hold one, who began holding last loses.
#[test]
fn many_identities_of_one_row_push_out_the_fattest_not_a_contact() {
    let s = Store::open_in_memory().unwrap();
    let ts = stamp(1_000);
    let contact = peer(0);
    let fat = peer(1);
    let fat_rows = 10;
    edit(&s, contact, ts, NOW);
    for i in 0..fat_rows {
        edit(&s, fat, ts + i as f64, NOW + 1 + i);
    }
    let sybil = |i: usize| peer(2 + i as u16);
    let room = HELD_EDITS_TOTAL - 1 - fat_rows as usize;
    for i in 0..room {
        edit(&s, sybil(i), ts, NOW + 100 + i as i64);
    }
    assert_eq!(s.held_edits_count().unwrap(), HELD_EDITS_TOTAL);

    let over = 4;
    for i in room..room + over {
        edit(&s, sybil(i), ts, NOW + 100 + i as i64);
    }
    assert_eq!(s.held_edits_count().unwrap(), HELD_EDITS_TOTAL);
    assert!(holds(&s, contact, ts), "the contact keeps its row");
    assert_eq!(held_by(&s, fat), fat_rows - over as i64, "the fattest paid");
    assert!(!holds(&s, fat, ts), "its oldest went first");
    assert!(holds(&s, fat, ts + over as f64));
    assert!(holds(&s, sybil(room + over - 1), ts));

    // Drain the fat peer down to one row; from then on all hold one, and
    // the newest identity is the one that loses.
    let more = fat_rows as usize - over - 1;
    for i in room + over..room + over + more {
        edit(&s, sybil(i), ts, NOW + 100 + i as i64);
    }
    assert_eq!(held_by(&s, fat), 1);
    let last = room + over + more;
    edit(&s, sybil(last), ts, NOW + 100 + last as i64);
    assert_eq!(s.held_edits_count().unwrap(), HELD_EDITS_TOTAL);
    assert!(holds(&s, contact, ts), "who held first keeps");
    assert_eq!(held_by(&s, fat), 1);
    assert!(!holds(&s, sybil(last), ts), "the newest identity lost");
}

/// A later edit of a held message replaces its text but not the time it
/// was first held, so resending cannot move a row away from eviction.
#[test]
fn a_repeated_edit_does_not_move_held_at_ms() {
    let s = Store::open_in_memory().unwrap();
    let p = peer(4);
    let ts = stamp(1_000);
    s.inbox_set_edit(p, ts, b"first", ts + 1.0, NOW).unwrap();
    s.inbox_set_edit(p, ts, b"second", ts + 2.0, NOW + 500)
        .unwrap();
    let (held_at, content): (i64, Vec<u8>) = s
        .conn
        .query_row(
            "SELECT held_at_ms, edit_content FROM direct_held_edits WHERE peer = ?1",
            params![&p[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(held_at, NOW, "the first hold's time stays");
    assert_eq!(content, b"second", "the later edit by stamp is the text");
}

/// A held edit goes when its time, counted from the message's stamp, runs
/// out; not before.
#[test]
fn the_gc_drops_a_held_edit_past_its_time() {
    let s = Store::open_in_memory().unwrap();
    let p = peer(2);
    let ts = stamp(0);
    edit(&s, p, ts, NOW);
    assert_eq!(s.held_edits_gc(NOW + HELD_EDIT_TTL_MS - 1).unwrap(), 0);
    assert!(holds(&s, p, ts));
    assert_eq!(s.held_edits_gc(NOW + HELD_EDIT_TTL_MS).unwrap(), 1);
    assert!(!holds(&s, p, ts));
}

/// The time counts from the message's stamp: an edit of an old message
/// waits only for what is left of the window, and one outside it is not
/// held. A stamp ahead of this device counts from now.
#[test]
fn an_edit_of_a_stamp_outside_the_window_is_not_held() {
    let s = Store::open_in_memory().unwrap();
    let p = peer(3);
    let outside = stamp(HELD_EDIT_TTL_MS);
    let inside = stamp(HELD_EDIT_TTL_MS - 60_000);
    let ahead = stamp(-3_600_000);
    edit(&s, p, outside, NOW);
    edit(&s, p, inside, NOW);
    edit(&s, p, ahead, NOW);
    assert!(!holds(&s, p, outside), "outside the window");
    assert!(holds(&s, p, inside), "control: inside the window");
    assert!(holds(&s, p, ahead));

    assert_eq!(s.held_edits_gc(NOW + 60_000).unwrap(), 1);
    assert!(!holds(&s, p, inside), "the rest of its window ran out");
    assert!(holds(&s, p, ahead), "an ahead stamp counts from now");
}
