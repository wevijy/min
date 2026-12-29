// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::sync::Arc;

const PEER: Address = [0xB0; ADDRESS_LEN];
const OTHER: Address = [0xC0; ADDRESS_LEN];

fn key(n: u8) -> [u8; 32] {
    [n; 32]
}

fn packet(n: u8) -> PacketHash {
    [n; 16]
}

fn body(len: usize) -> WaitPayload {
    WaitPayload::Wire(Arc::from(vec![0x5A; len]))
}

#[test]
fn a_message_is_proved_by_its_proof() {
    let mut proofs = ProofWait::default();
    let now = Instant::now();
    assert_eq!(
        proofs.record(PEER, key(1), vec![packet(1)], 1, now),
        Recorded::default()
    );
    assert_eq!(proofs.peer_of(&packet(1)), Some(PEER));
    assert_eq!(proofs.peer_of(&packet(2)), None);
    assert!(!proofs.on_proof(&packet(2)), "not ours");
    assert!(proofs.on_proof(&packet(1)));
    assert!(proofs.is_empty());
    assert!(!proofs.on_proof(&packet(1)), "once");
}

#[test]
fn the_packets_of_a_message_are_known_until_it_is_proved() {
    let mut proofs = ProofWait::default();
    proofs.record(PEER, key(1), vec![packet(1), packet(2)], 1, Instant::now());
    assert_eq!(
        proofs.packets_of(&PEER, &key(1)),
        vec![packet(1), packet(2)]
    );
    assert!(
        proofs.packets_of(&OTHER, &key(1)).is_empty(),
        "another peer"
    );
    assert!(
        proofs.packets_of(&PEER, &key(2)).is_empty(),
        "another message"
    );
    assert!(proofs.on_proof(&packet(2)));
    assert!(proofs.packets_of(&PEER, &key(1)).is_empty(), "proved");
}

/// A cut with parity is proved by `n_data` of its parts: a part the
/// receiver rebuilt from parity sends no proof.
#[test]
fn a_cut_is_proved_by_need_of_its_parts() {
    let mut proofs = ProofWait::default();
    let parts = vec![packet(1), packet(2), packet(3)];
    proofs.record(PEER, key(1), parts, 2, Instant::now());
    assert!(!proofs.on_proof(&packet(3)));
    assert_eq!(proofs.unproven(&PEER), 1);
    assert!(proofs.on_proof(&packet(1)));
    assert!(proofs.is_empty());
    assert_eq!(proofs.peer_of(&packet(2)), None, "the rest forgotten");
}

#[test]
fn a_peer_holds_its_newest_up_to_the_cap() {
    let mut proofs = ProofWait::default();
    let now = Instant::now();
    for n in 0..PAIR_UNPROVEN_PER_PEER as u8 {
        proofs.record(PEER, key(n), vec![packet(n)], 1, now);
    }
    let out = proofs.record(PEER, key(0xFF), vec![packet(0xFF)], 1, now);
    assert_eq!(out.evicted, 1);
    assert_eq!(proofs.unproven(&PEER), PAIR_UNPROVEN_PER_PEER);
    assert_eq!(proofs.peer_of(&packet(0)), None, "the oldest went");
    assert_eq!(proofs.peer_of(&packet(1)), Some(PEER));
}

#[test]
fn a_new_peer_past_the_cap_is_refused() {
    let mut proofs = ProofWait::default();
    let now = Instant::now();
    for n in 0..PAIR_UNPROVEN_PEERS_MAX {
        let mut peer = [0; ADDRESS_LEN];
        peer[..8].copy_from_slice(&(n as u64).to_be_bytes());
        proofs.record(peer, key(1), vec![], 1, now);
    }
    assert!(proofs.record(PEER, key(1), vec![], 1, now).overflow);
    assert_eq!(proofs.unproven(&PEER), 0);
}

/// TASK-170 (e′): a group message to 1100 members waits for 1100
/// proofs, and its plaintext is one payload shared by all: neither cap
/// is touched, and the byte ceiling counts the plaintext once.
#[test]
fn a_message_to_1100_members_holds_its_plaintext_once() {
    let mut proofs = ProofWait::default();
    let now = Instant::now();
    let plaintext = WaitPayload::Wire(Arc::from(vec![
        0x5A;
        min_lxmf::MAX_GROUP_MSG_BYTES as usize
    ]));
    for n in 0..1100u64 {
        let mut peer = [0; ADDRESS_LEN];
        peer[..8].copy_from_slice(&n.to_be_bytes());
        let recorded = proofs.record(peer, key(1), vec![], 1, now);
        assert_eq!(
            recorded,
            Recorded::default(),
            "peer {n}: no overflow, no eviction"
        );
        let attached = proofs.attach_resend(&peer, &key(1), plaintext.clone());
        assert_eq!(attached, Recorded::default(), "peer {n}: nothing gave way");
    }
    assert_eq!(proofs.bytes(), min_lxmf::MAX_GROUP_MSG_BYTES as usize);
}

#[test]
fn the_oldest_payload_gives_way_to_the_byte_ceiling() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    let big = body(PAIR_UNPROVEN_BYTES_MAX / 2 + 1);
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.record(OTHER, key(1), vec![packet(2)], 1, start);
    assert_eq!(
        proofs.attach_resend(&PEER, &key(1), big.clone()),
        Recorded::default()
    );
    assert_eq!(
        proofs.attach_resend(&OTHER, &key(1), big.clone()),
        Recorded::default(),
        "shared, counted once"
    );
    proofs.record(
        PEER,
        key(2),
        vec![packet(3)],
        1,
        start + Duration::from_secs(1),
    );
    let out = proofs.attach_resend(&PEER, &key(2), body(PAIR_UNPROVEN_BYTES_MAX / 2));
    assert_eq!(out.evicted_bytes, 2, "both holders of the big one");
    assert_eq!(proofs.bytes(), PAIR_UNPROVEN_BYTES_MAX / 2);
    assert_eq!(proofs.peer_of(&packet(1)), None);
    assert_eq!(proofs.peer_of(&packet(3)), Some(PEER));
}

#[test]
fn a_proof_frees_its_payload() {
    let mut proofs = ProofWait::default();
    proofs.record(PEER, key(1), vec![packet(1)], 1, Instant::now());
    proofs.attach_resend(&PEER, &key(1), body(10));
    assert_eq!(proofs.bytes(), 10);
    assert!(proofs.on_proof(&packet(1)));
    assert_eq!(proofs.bytes(), 0);
}

#[test]
fn an_entry_goes_at_the_horizon_from_its_first_send() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.record(
        PEER,
        key(2),
        vec![packet(2)],
        1,
        start + PAIR_RESEND_HORIZON / 2,
    );
    proofs.attach_resend(&PEER, &key(1), body(10));
    assert_eq!(proofs.expire(start + PAIR_RESEND_HORIZON / 2), 0);
    assert_eq!(proofs.expire(start + PAIR_RESEND_HORIZON), 1);
    assert_eq!((proofs.unproven(&PEER), proofs.bytes()), (1, 0));
    assert_eq!(proofs.peer_of(&packet(1)), None);
}

/// A pair whose message went unproven: a dead verdict needs both the
/// wait and a sign of life. Silence alone is an offline peer.
#[test]
fn silence_is_no_verdict_and_life_is() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    let past_wait = start + PAIR_PROOF_WAIT;
    assert!(
        proofs.verdict(past_wait, far).is_empty(),
        "suspect, not dead"
    );
    let life = start + Duration::from_secs(1);
    proofs.note_life(&PEER, life);
    assert!(
        proofs.verdict(past_wait, far).is_empty(),
        "inside the wait from the life"
    );
    let dead = proofs.verdict(life + PAIR_PROOF_WAIT, far);
    assert_eq!(dead.len(), 1);
    assert_eq!((dead[0].peer, dead[0].lost), (PEER, 1));
    assert_eq!(proofs.unproven(&PEER), 0);
    assert_eq!(proofs.peer_of(&packet(1)), None);
}

#[test]
fn life_before_the_send_does_not_count() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.note_life(&PEER, start);
    proofs.record(
        PEER,
        key(1),
        vec![packet(1)],
        1,
        start + Duration::from_secs(1),
    );
    proofs.note_life(&PEER, start);
    assert!(proofs.verdict(start + PAIR_PROOF_WAIT * 2, far).is_empty());
}

/// A proof of a later send is a sign of life for the earlier one.
#[test]
fn a_later_proof_is_life_for_the_earlier() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.record(
        PEER,
        key(2),
        vec![packet(2)],
        1,
        start + Duration::from_secs(1),
    );
    assert!(proofs.on_proof(&packet(2)));
    let dead = proofs.verdict(start + Duration::from_secs(1) + PAIR_PROOF_WAIT, far);
    assert_eq!(dead.len(), 1, "the earlier one is lost");
}

/// An announce counts only with a stamp newer than any seen before the
/// send; a replay or a cached one carries a stamp already seen.
#[test]
fn an_announce_counts_past_the_stamps_seen_before() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    let past_wait = start + PAIR_PROOF_WAIT;
    proofs.note_announce(&PEER, Some(100), Some(100), start);
    assert!(proofs.verdict(past_wait, far).is_empty(), "seen before");
    proofs.note_announce(&PEER, Some(100), Some(100), start);
    assert!(proofs.verdict(past_wait, far).is_empty(), "pinned at 100");
    proofs.note_announce(&PEER, Some(100), Some(101), start);
    assert_eq!(proofs.verdict(past_wait, far).len(), 1);
}

/// B's clock may trail A's: a stamp in A's past still counts when it is
/// newer than B's earlier ones.
#[test]
fn a_stamp_is_compared_with_b_stamps_not_a_clock() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.note_announce(&PEER, Some(5), Some(6), start);
    assert_eq!(proofs.verdict(start + PAIR_PROOF_WAIT, far).len(), 1);
}

/// A peer back from a long absence gets the whole wait from its first
/// sign of life: a message sent while it was away is not found dead the
/// moment it returns, before the copy the storage node held for it is
/// proved. A later sign of life does not push the wait on.
#[test]
fn the_wait_runs_from_the_first_sign_of_life() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.record(OTHER, key(2), vec![packet(2)], 1, start);
    let back = start + PAIR_PROOF_WAIT * 7;
    proofs.note_life(&PEER, back);
    proofs.note_announce(&OTHER, Some(5), Some(6), back);
    assert!(proofs.verdict(back, far).is_empty(), "just back");
    proofs.note_life(&PEER, back + Duration::from_secs(10));
    let inside = back + PAIR_PROOF_WAIT - Duration::from_secs(1);
    assert!(
        proofs.verdict(inside, far).is_empty(),
        "inside the wait from the return"
    );
    assert_eq!(proofs.verdict(back + PAIR_PROOF_WAIT, far).len(), 2);
}

/// The same wait holds a dead-SPK suspicion: transfers sent while B was
/// away are not unacked the moment it returns.
#[test]
fn a_returning_peer_gets_the_wait_before_its_spk_is_stale() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record_transfer(PEER, key(1), SPK, start);
    proofs.record_transfer(PEER, key(2), SPK, start);
    let back = start + PAIR_PROOF_WAIT * 7;
    proofs.note_life(&PEER, back);
    assert!(proofs.stale_spks(back).is_empty(), "just back");
    assert_eq!(proofs.stale_spks(back + PAIR_PROOF_WAIT).len(), 1);
}

/// The dead pair hands back its payloads and frees their bytes.
#[test]
fn a_dead_pair_hands_back_its_payloads() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.record(PEER, key(2), vec![packet(2)], 1, start);
    proofs.attach_resend(&PEER, &key(2), body(10));
    proofs.record(OTHER, key(3), vec![packet(3)], 1, start);
    proofs.note_life(&PEER, start);
    let dead = proofs.verdict(start + PAIR_PROOF_WAIT, far);
    assert_eq!(dead.len(), 1, "OTHER showed no life");
    assert_eq!((dead[0].resend.len(), dead[0].lost), (1, 1));
    assert_eq!(proofs.bytes(), 0);
    assert_eq!(proofs.unproven(&OTHER), 1);
}

/// Resends to one peer back off from the wait to the hour; an ack
/// starts over.
#[test]
fn resends_back_off_and_an_ack_starts_over() {
    let mut proofs = ProofWait::default();
    let t0 = Instant::now();
    // A message to PEER sent at `at` with life, judged at `judged`.
    let die = |proofs: &mut ProofWait, at: Instant, judged: Instant| {
        proofs.record(PEER, key(1), vec![packet(1)], 1, at);
        proofs.note_life(&PEER, at);
        proofs.verdict(judged, far).len()
    };
    assert_eq!(die(&mut proofs, t0, t0 + PAIR_PROOF_WAIT), 1);
    let until = t0 + PAIR_PROOF_WAIT * 2;
    assert_eq!(
        die(&mut proofs, t0, until - Duration::from_secs(1)),
        0,
        "inside the first step, past the wait"
    );
    assert_eq!(proofs.verdict(until, far).len(), 1, "the step passed");
    let mut until = until;
    let mut steps = Vec::new();
    for _ in 0..10 {
        let step = proofs.backoff[&PEER].step;
        steps.push(step);
        until += step;
        assert_eq!(die(&mut proofs, until - PAIR_PROOF_WAIT, until), 1);
    }
    assert_eq!(steps[0], PAIR_PROOF_WAIT * 2, "doubles");
    assert_eq!(*steps.last().unwrap(), PAIR_RESEND_BACKOFF_MAX, "capped");
    proofs.note_ack(&PEER);
    assert!(!proofs.backoff.contains_key(&PEER));
}

#[test]
fn a_quiet_backoff_is_forgotten() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.note_life(&PEER, start);
    assert_eq!(proofs.verdict(start + PAIR_PROOF_WAIT, far).len(), 1);
    assert!(!proofs.is_empty(), "the backoff is held");
    proofs.expire(start + PAIR_PROOF_WAIT * 2 + PAIR_RESEND_HORIZON);
    assert!(proofs.is_empty());
}

const SPK: [u8; 32] = [0x51; 32];
const NEW_SPK: [u8; 32] = [0x52; 32];

/// Two transfers to PEER on `spk` at `at`, B alive right after.
fn two_transfers(proofs: &mut ProofWait, spk: [u8; 32], at: Instant) {
    proofs.record_transfer(PEER, key(1), spk, at);
    proofs.record_transfer(PEER, key(2), spk, at);
    proofs.note_life(&PEER, at);
}

/// §7.3 dead SPK: two transfers on one SPK unacked past the wait while
/// B shows life make the SPK stale; their payloads go back to wait.
#[test]
fn two_unacked_transfers_with_life_make_the_spk_stale() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record_transfer(PEER, key(1), SPK, start);
    proofs.attach_resend(&PEER, &key(1), body(10));
    proofs.note_life(&PEER, start);
    assert!(
        proofs.stale_spks(start + PAIR_PROOF_WAIT).is_empty(),
        "one is not enough"
    );
    proofs.record_transfer(PEER, key(2), SPK, start);
    proofs.note_life(&PEER, start);
    assert!(
        proofs
            .stale_spks(start + PAIR_PROOF_WAIT - Duration::from_secs(1))
            .is_empty(),
        "inside the wait"
    );
    let stale = proofs.stale_spks(start + PAIR_PROOF_WAIT);
    assert_eq!(stale.len(), 1);
    assert_eq!((stale[0].peer, stale[0].resend.len()), (PEER, 1));
    assert!(proofs.spk_stale(&PEER, &SPK));
    assert!(!proofs.spk_stale(&PEER, &NEW_SPK), "only that SPK");
    assert_eq!((proofs.transfers(&PEER), proofs.bytes()), (0, 0));
}

/// Silence is an offline peer, not a dead SPK.
#[test]
fn transfers_without_life_leave_the_spk() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record_transfer(PEER, key(1), SPK, start);
    proofs.record_transfer(PEER, key(2), SPK, start);
    assert!(proofs.stale_spks(start + PAIR_PROOF_WAIT * 4).is_empty());
    assert!(!proofs.spk_stale(&PEER, &SPK));
}

/// Transfers on two SPKs are not two on one.
#[test]
fn transfers_count_by_spk() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record_transfer(PEER, key(1), SPK, start);
    proofs.record_transfer(PEER, key(2), NEW_SPK, start);
    proofs.note_life(&PEER, start);
    assert!(proofs.stale_spks(start + PAIR_PROOF_WAIT).is_empty());
}

#[test]
fn an_ack_clears_the_transfers() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    two_transfers(&mut proofs, SPK, start);
    proofs.attach_resend(&PEER, &key(1), body(10));
    proofs.note_ack(&PEER);
    assert_eq!((proofs.transfers(&PEER), proofs.bytes()), (0, 0));
    assert!(proofs.stale_spks(start + PAIR_PROOF_WAIT).is_empty());
}

/// TASK-231: a transfer unacked past the wait while B lives goes dead
/// like a message — with its payload — and stays as a miss on its SPK.
/// The miss is not judged again; the next miss there makes the SPK
/// stale. A transfer inside the wait stays as it is.
#[test]
fn a_lone_transfer_goes_dead_and_stays_as_a_miss() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record_transfer(PEER, key(1), SPK, start);
    proofs.attach_resend(&PEER, &key(1), body(10));
    proofs.note_life(&PEER, start);
    let late = start + Duration::from_secs(10);
    proofs.record_transfer(PEER, key(2), SPK, late);
    let dead = proofs.verdict(start + PAIR_PROOF_WAIT, far);
    assert_eq!(dead.len(), 1);
    assert_eq!((dead[0].resend.len(), dead[0].lost), (1, 0));
    assert_eq!(proofs.transfers(&PEER), 2, "the miss and the late one");
    assert_eq!(proofs.bytes(), 0, "the payload went with the verdict");
    assert!(
        proofs.verdict(start + PAIR_PROOF_WAIT * 10, far).is_empty(),
        "a miss is not judged again, nor the late one without life"
    );

    let resent = start + PAIR_PROOF_WAIT * 10;
    proofs.record_transfer(PEER, key(1), SPK, resent);
    assert_eq!(
        proofs.attach_resend(&PEER, &key(1), body(10)),
        Recorded::default()
    );
    assert_eq!(proofs.bytes(), 10, "the resend holds the payload");
    proofs.note_life(&PEER, resent);
    let stale = proofs.stale_spks(resent + PAIR_PROOF_WAIT);
    assert_eq!(stale.len(), 1, "the miss and the resend: two on one SPK");
    assert_eq!(stale[0].resend.len(), 1);
}

/// The same part B from B itself makes the SPK fit again and doubles
/// the peer's threshold, up to the cap; lost acks then do not pull part
/// B in a loop.
#[test]
fn the_same_part_b_from_b_doubles_the_threshold() {
    let mut proofs = ProofWait::default();
    let mut at = Instant::now();
    let mut thresholds = Vec::new();
    for _ in 0..4 {
        let mut sent = 0u8;
        loop {
            proofs.record_transfer(PEER, key(sent), SPK, at);
            proofs.note_life(&PEER, at);
            sent += 1;
            at += PAIR_PROOF_WAIT;
            if !proofs.stale_spks(at).is_empty() {
                break;
            }
        }
        thresholds.push(sent);
        proofs.note_part_b(&PEER, &SPK);
        assert!(!proofs.spk_stale(&PEER, &SPK), "fit again");
        assert_eq!(proofs.transfers(&PEER), 0, "the count starts over");
    }
    assert_eq!(
        thresholds,
        [
            PAIR_SPK_SUSPECT_AFTER as u8,
            PAIR_SPK_SUSPECT_AFTER as u8 * 2,
            PAIR_SPK_SUSPECT_MAX as u8,
            PAIR_SPK_SUSPECT_MAX as u8,
        ]
    );
}

/// TASK-236: B opened a transfer on SPK but could not check A, so it
/// sent a receipt that the SPK lives instead of an ack. The transfers
/// on that SPK are no misses of it; they still go dead and resend.
#[test]
fn transfers_b_said_it_opened_do_not_make_their_spk_stale() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    two_transfers(&mut proofs, SPK, start);
    proofs.record_transfer(PEER, key(3), NEW_SPK, start);
    proofs.attach_resend(&PEER, &key(1), body(10));
    assert_eq!(proofs.transfer_spks(&PEER), vec![SPK, NEW_SPK]);
    proofs.note_alive(&PEER, &SPK);
    assert!(proofs.stale_spks(start + PAIR_PROOF_WAIT).is_empty());
    assert!(!proofs.spk_stale(&PEER, &SPK));
    let dead = proofs.verdict(start + PAIR_PROOF_WAIT, far);
    assert_eq!(dead.len(), 1, "an opened transfer is still unproven");
    assert_eq!((dead[0].resend.len(), dead[0].lost), (1, 1));

    // Misses after the receipt count again: B may lose the slot later.
    let later = start + PAIR_PROOF_WAIT * 2;
    two_transfers(&mut proofs, SPK, later);
    assert_eq!(proofs.stale_spks(later + PAIR_PROOF_WAIT).len(), 1);
}

/// TASK-236: a receipt for the SPK found stale ends the suspicion; it
/// does not double the threshold, which guards against lost acks.
#[test]
fn a_receipt_ends_the_suspicion_of_its_spk_only() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    two_transfers(&mut proofs, SPK, start);
    assert_eq!(proofs.stale_spks(start + PAIR_PROOF_WAIT).len(), 1);
    proofs.note_alive(&PEER, &NEW_SPK);
    assert!(proofs.spk_stale(&PEER, &SPK), "another SPK says nothing");
    proofs.note_alive(&PEER, &SPK);
    assert!(!proofs.spk_stale(&PEER, &SPK));
    assert!(proofs.is_empty(), "the threshold did not move");
}

/// A new SPK from B ends the suspicion without doubling it.
#[test]
fn a_new_part_b_from_b_does_not_double() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    two_transfers(&mut proofs, SPK, start);
    assert_eq!(proofs.stale_spks(start + PAIR_PROOF_WAIT).len(), 1);
    proofs.note_part_b(&PEER, &NEW_SPK);
    assert!(!proofs.spk_stale(&PEER, &SPK));
    let later = start + PAIR_PROOF_WAIT;
    two_transfers(&mut proofs, NEW_SPK, later);
    assert_eq!(
        proofs.stale_spks(later + PAIR_PROOF_WAIT).len(),
        1,
        "still two"
    );
    assert!(proofs.is_empty(), "a stale SPK needs no tick");
}

fn group_copy(ts: i64) -> WaitPayload {
    WaitPayload::GroupApp {
        group_id: Arc::from(vec![0x6A; 16]),
        msg_ts_ms: ts,
        body: Arc::from(vec![0x5A; 10]),
    }
}

/// TASK-245: a group copy B shows no life for goes to the storage node
/// once, and stays for the dead-pair resend if B comes back.
#[test]
fn a_silent_group_copy_is_parked_once() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.attach_resend(&PEER, &key(1), group_copy(7));
    assert!(
        proofs
            .park(start + PAIR_PROOF_WAIT - Duration::from_millis(1))
            .is_empty(),
        "inside the wait"
    );
    let parked = proofs.park(start + PAIR_PROOF_WAIT);
    assert_eq!(parked.len(), 1);
    assert_eq!(parked[0].peer, PEER);
    assert!(matches!(
        parked[0].resend.as_slice(),
        [WaitPayload::GroupApp { msg_ts_ms: 7, .. }]
    ));
    assert!(proofs.park(start + PAIR_PROOF_WAIT * 2).is_empty(), "once");
    assert_eq!(proofs.unproven(&PEER), 1, "the entry stays");
    let life = start + PAIR_PROOF_WAIT * 2;
    proofs.note_life(&PEER, life);
    let dead = proofs.verdict(life + PAIR_PROOF_WAIT, far);
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].resend.len(), 1, "B back gets the resend too");
}

/// TASK-245: only a group copy is parked, and only while B is silent.
#[test]
fn only_a_silent_group_copy_is_parked() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.attach_resend(&PEER, &key(1), body(10));
    proofs.record(PEER, key(2), vec![packet(2)], 1, start);
    proofs.record(OTHER, key(3), vec![packet(3)], 1, start);
    proofs.attach_resend(&OTHER, &key(3), group_copy(3));
    proofs.note_life(&OTHER, start + Duration::from_secs(1));
    assert!(
        proofs.park(start + PAIR_PROOF_WAIT).is_empty(),
        "a 1-1 copy, a bare entry, and a peer with life"
    );
}

/// TASK-245: a proved group copy is told once, with its peer.
#[test]
fn a_proved_group_copy_is_told_once() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.attach_resend(&PEER, &key(1), group_copy(9));
    proofs.record(PEER, key(2), vec![packet(2)], 1, start);
    proofs.attach_resend(&PEER, &key(2), body(10));
    assert!(proofs.on_proof(&packet(1)));
    assert!(proofs.on_proof(&packet(2)));
    let proved = proofs.take_proved();
    assert_eq!(proved.len(), 1, "the 1-1 copy is not told");
    assert_eq!(proved[0].0, PEER);
    assert!(matches!(
        proved[0].1,
        WaitPayload::GroupApp { msg_ts_ms: 9, .. }
    ));
    assert!(proofs.take_proved().is_empty());
}

/// TASK-653: the envelope of a transfer lost on its direct leg (no proof,
/// no storage node) is not with B. An ack of a later pair must not prove
/// it; once B shows life the verdict hands its payload back to be sent
/// again, and it is no miss of the SPK.
#[test]
fn a_group_copy_survives_a_failed_direct_leg() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record_transfer(PEER, key(1), SPK, start);
    proofs.attach_resend(&PEER, &key(1), body(10));
    proofs.note_leg_lost(&PEER);

    // B is back: it acks a later pair and shows life.
    let back = start + PAIR_PROOF_WAIT * 6;
    proofs.note_ack(&PEER);
    assert_eq!(
        proofs.transfers(&PEER),
        1,
        "an ack does not prove a lost envelope"
    );
    proofs.note_life(&PEER, back);
    assert!(
        proofs.stale_spks(back + PAIR_PROOF_WAIT).is_empty(),
        "a lost leg is no stale SPK"
    );

    let dead = proofs.verdict(back + PAIR_PROOF_WAIT, far);
    assert_eq!(dead.len(), 1, "the verdict takes the lost transfer");
    assert_eq!(dead[0].resend.len(), 1, "its payload goes again");
    assert_eq!(proofs.transfers(&PEER), 0, "and no miss stays behind");

    // The control: a transfer whose leg was not lost is proved by the ack.
    proofs.record_transfer(OTHER, key(2), SPK, start);
    proofs.attach_resend(&OTHER, &key(2), body(10));
    proofs.note_ack(&OTHER);
    assert_eq!(
        proofs.transfers(&OTHER),
        0,
        "an ack proves a transfer that reached B"
    );
}

/// TASK-866: owed service packets judge the pair by the oldest unproven one,
/// under the same rule as a message: life after it, then the wait.
#[test]
fn an_unproven_service_packet_ends_the_pair() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record_service(PEER, start);
    assert!(!proofs.is_empty());
    assert_eq!(proofs.unproven(&PEER), 0, "no entry of the cap is taken");
    assert!(
        proofs.verdict(start + PAIR_PROOF_WAIT * 3, far).is_empty(),
        "silence is no verdict"
    );
    let life = start + Duration::from_secs(5);
    proofs.note_life(&PEER, life);
    // The ladder sends again: the verdict is not put off.
    proofs.record_service(PEER, life + Duration::from_secs(20));
    assert!(proofs
        .verdict(life + PAIR_PROOF_WAIT - Duration::from_millis(1), far)
        .is_empty());
    let dead = proofs.verdict(life + PAIR_PROOF_WAIT, far);
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].peer, PEER);
    assert!(dead[0].service);
    assert_eq!((dead[0].resend.len(), dead[0].lost), (0, 0));

    // The backoff holds the next one, as it holds a message's.
    let again = life + PAIR_PROOF_WAIT;
    proofs.record_service(PEER, again);
    proofs.note_announce(&PEER, Some(5), Some(6), again);
    assert!(proofs.verdict(again + PAIR_PROOF_WAIT / 2, far).is_empty());
    assert_eq!(proofs.verdict(again + PAIR_PROOF_WAIT, far).len(), 1);
}

/// TASK-866: what shows that B holds the pair ends the probe: a service
/// proof, the proof of a message sent after it, an ack of a new pair. A
/// message sent before it shows nothing about it.
#[test]
fn a_working_pair_clears_the_service_probe() {
    let start = Instant::now();
    let later = start + Duration::from_secs(1);
    let probed = |sent_at: Instant| {
        let mut proofs = ProofWait::default();
        proofs.record_service(PEER, sent_at);
        proofs.note_life(&PEER, later);
        proofs
    };
    let dead = |mut proofs: ProofWait| proofs.verdict(later + PAIR_PROOF_WAIT, far).len();
    assert_eq!(dead(probed(start)), 1, "the control");

    let mut proofs = probed(start);
    proofs.on_service_proof(&PEER);
    assert_eq!(dead(proofs), 0, "a service proof");

    let mut proofs = probed(start);
    proofs.note_ack(&PEER);
    assert_eq!(dead(proofs), 0, "a new pair");

    let mut proofs = probed(start);
    proofs.record(PEER, key(1), vec![packet(1)], 1, later);
    assert!(proofs.on_proof(&packet(1)));
    assert_eq!(dead(proofs), 0, "a later message proved");

    let mut proofs = ProofWait::default();
    proofs.record(PEER, key(1), vec![packet(1)], 1, start);
    proofs.record_service(PEER, later);
    proofs.note_life(&PEER, later);
    assert!(proofs.on_proof(&packet(1)));
    assert_eq!(dead(proofs), 1, "an earlier message proves nothing of it");

    let mut proofs = ProofWait::default();
    proofs.record_service(PEER, start);
    proofs.expire(start + PAIR_RESEND_HORIZON);
    assert!(proofs.is_empty(), "gone at the horizon");
}

/// TASK-921: a contact back from a backup opens nothing sealed to its old
/// SPK. Two owed service messages on it, each a wait after a sign of life
/// with no ack, make it stale; no packet and no chat message is needed.
#[test]
fn unacked_service_transfers_make_the_spk_stale() {
    let wait = PAIR_PROOF_WAIT;
    let start = Instant::now();
    let sent = |alive: bool| {
        let mut proofs = ProofWait::default();
        for at in [start, start + Duration::from_secs(1), start + wait] {
            proofs.record_service_transfer(PEER, SPK, at);
            if alive {
                proofs.note_life(&PEER, at);
            }
        }
        proofs
    };
    let due = start + wait * 2;
    assert!(sent(false).stale_spks(due).is_empty(), "silence");
    let mut proofs = sent(true);
    assert_eq!(proofs.unproven(&PEER), 0, "no entry of the cap is taken");
    assert_eq!(proofs.transfer_spks(&PEER), [SPK], "a receipt may name it");
    assert!(
        proofs.stale_spks(due - Duration::from_millis(1)).is_empty(),
        "two within one wait are one miss"
    );
    let stale = proofs.stale_spks(due);
    assert_eq!(stale.len(), 1);
    assert!(stale[0].service && stale[0].resend.is_empty());
    assert!(proofs.spk_stale(&PEER, &SPK));

    let mut proofs = sent(true);
    proofs.note_ack(&PEER);
    assert!(proofs.stale_spks(due).is_empty(), "acked");
    let mut proofs = sent(true);
    proofs.note_alive(&PEER, &SPK);
    assert!(proofs.stale_spks(due).is_empty(), "B says the SPK lives");
    let mut proofs = sent(true);
    proofs.expire(start + wait + PAIR_RESEND_HORIZON);
    assert!(proofs.is_empty(), "gone at the horizon");
}

#[test]
fn service_probes_stop_at_the_peer_cap() {
    let mut proofs = ProofWait::default();
    let now = Instant::now();
    for n in 0..=PAIR_UNPROVEN_PEERS_MAX {
        let mut peer = [0u8; ADDRESS_LEN];
        peer[..8].copy_from_slice(&(n as u64).to_be_bytes());
        proofs.record_service(peer, now);
    }
    assert_eq!(proofs.probes.len(), PAIR_UNPROVEN_PEERS_MAX);
}

/// The wait these scenes are written for: the distance is not known.
fn far(_: &Address) -> Duration {
    pair_proof_wait(None)
}

/// TASK-478: a neighbour proves within a fraction of a second, so its lost message is
/// not held for as long as one to a peer many hops away.
#[test]
fn a_neighbour_is_waited_for_less_than_a_far_peer() {
    let secs = |hops| pair_proof_wait(hops).as_secs();
    assert_eq!([secs(Some(0)), secs(Some(1))], [10, 10]);
    assert_eq!([secs(Some(2)), secs(Some(4))], [12, 24]);
    assert_eq!([secs(Some(5)), secs(Some(255))], [30, 30], "never past it");
    assert_eq!(secs(None), 30, "not known is not near");

    let start = Instant::now();
    let judged = |hops, after: Duration| {
        let mut proofs = ProofWait::default();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.note_life(&PEER, start);
        proofs
            .verdict(start + after, |_| pair_proof_wait(hops))
            .len()
    };
    assert_eq!(judged(Some(1), Duration::from_millis(9_999)), 0);
    assert_eq!(judged(Some(1), Duration::from_secs(10)), 1);
    assert_eq!(judged(Some(4), Duration::from_secs(23)), 0);
    assert_eq!(judged(Some(4), Duration::from_secs(24)), 1);
    assert_eq!(judged(None, Duration::from_secs(29)), 0);
}

/// TASK-478: a neighbour's transfer keeps the whole wait, its ack comes after its bytes.
#[test]
fn a_transfer_to_a_neighbour_has_the_whole_wait() {
    let mut proofs = ProofWait::default();
    let start = Instant::now();
    proofs.record_transfer(PEER, key(1), [7; 32], start);
    proofs.note_life(&PEER, start);
    let near = |_: &Address| pair_proof_wait(Some(1));
    assert!(proofs
        .verdict(start + Duration::from_secs(29), near)
        .is_empty());
    assert_eq!(proofs.verdict(start + PAIR_PROOF_WAIT, near).len(), 1);
}
