// SPDX-License-Identifier: Apache-2.0
use super::*;

/// SEC-2: `clear_peer` removes the partial buffers of the specified
/// peer only and does not touch others'.
#[test]
fn clear_peer_removes_only_target_peer_buffers() {
    let peer_a: SenderId = [0xAA; ADDRESS_LEN];
    let peer_b: SenderId = [0xBB; ADDRESS_LEN];
    let mut reasm = BleReassembler::new();

    // Fill a partial for A: START fragment of packet 0..3 (total=3, seq=0).
    // The payload can be anything — the packet will not complete without seq=1,2.
    let frag_a_start = build_fragment(TYPE_START, 0, 3, &[0xA0, 0xA1]);
    assert_eq!(reasm.receive_fragment(&frag_a_start, peer_a), Ok(None));

    // Another partial for A with a different total — creates a second buffer key.
    let frag_a_other = build_fragment(TYPE_START, 0, 5, &[0xA2]);
    assert_eq!(reasm.receive_fragment(&frag_a_other, peer_a), Ok(None));

    // Partial for B: START total=2.
    let frag_b_start = build_fragment(TYPE_START, 0, 2, &[0xB0]);
    assert_eq!(reasm.receive_fragment(&frag_b_start, peer_b), Ok(None));

    assert_eq!(reasm.buffer_count_for_peer(peer_a), 2);
    assert_eq!(reasm.buffer_count_for_peer(peer_b), 1);

    // Clean up A.
    reasm.clear_peer(peer_a);

    // A is empty, B is untouched.
    assert_eq!(reasm.buffer_count_for_peer(peer_a), 0);
    assert_eq!(reasm.buffer_count_for_peer(peer_b), 1);

    // B can still assemble a packet: catch up with seq=1 (TYPE_END).
    let frag_b_end = build_fragment(TYPE_END, 1, 2, &[0xB1]);
    assert_eq!(
        reasm.receive_fragment(&frag_b_end, peer_b),
        Ok(Some(vec![0xB0, 0xB1]))
    );
    assert_eq!(reasm.buffer_count_for_peer(peer_b), 0);
}

/// `BLE-REASM-CHIMERA-ON-LOSS`: two packets of ONE size from one peer
/// have no right to complement each other if the radio lost different
/// fragments from each.
///
/// The scene is deterministic and constructed, not accidental: the buffer is keyed by
/// `(sender_id, total)`, there is no separate packet identifier on the wire,
/// so a missing fragment of packet A can arrive from packet B.
/// The reassembler catches a conflict on the same `seq` even today — but
/// NON-overlapping sets (A kept 0 and 1, B only 2) were assembled
/// into a chimera that went further up the stack as a genuine packet.
#[test]
fn interleaved_packets_of_equal_total_do_not_form_a_chimera() {
    let peer: SenderId = [0xCC; ADDRESS_LEN];
    let mut reasm = BleReassembler::new();
    let t0 = Instant::now();

    // Packet A (total=3): 0 and 1 arrived, fragment 2 was eaten by the radio.
    assert_eq!(
        reasm.receive_fragment_at(&build_fragment(TYPE_START, 0, 3, &[0xA0]), peer, t0),
        Ok(None)
    );
    assert_eq!(
        reasm.receive_fragment_at(
            &build_fragment(TYPE_CONTINUE, 1, 3, &[0xA1]),
            peer,
            t0 + Duration::from_millis(30)
        ),
        Ok(None)
    );

    // Packet B (total=3) — the NEXT send, after a pause: its 0 and 1 were eaten by the
    // radio, only the last one arrived. Previously it would land in A's hole.
    // The pause is counted from the LAST accepted fragment (t0+30 ms),
    // not from the start of the buffer — otherwise the window closes 30 ms earlier.
    let out = reasm.receive_fragment_at(
        &build_fragment(TYPE_END, 2, 3, &[0xB2]),
        peer,
        t0 + Duration::from_millis(30) + INTER_FRAGMENT_TIMEOUT + Duration::from_millis(1),
    );
    assert!(
        !matches!(out, Ok(Some(_))),
        "packet assembled from fragments of TWO different ones: {out:?}"
    );

    // The first packet's remnant did not survive the pause: the buffer restarted and holds
    // exactly one fragment of the NEW packet, not a mix of the two.
    assert_eq!(reasm.buffer_count_for_peer(peer), 1);
}

/// `BLE-REASM-CHIMERA-ON-LOSS`, a hole IN THE MIDDLE: a foreign fragment has no
/// right to fill it — the discriminator is the same, the pause.
///
/// The order CANNOT be the discriminator: out-of-order assembly is documented by the
/// reference (`ble_fragment_compat::reassemble_out_of_order_and_types`) and
/// is part of the BLE-interop red line — requiring order breaks it.
#[test]
fn middle_gap_is_not_filled_by_a_foreign_fragment_after_a_pause() {
    let peer: SenderId = [0xDD; ADDRESS_LEN];
    let mut reasm = BleReassembler::new();
    let t0 = Instant::now();

    assert_eq!(
        reasm.receive_fragment_at(&build_fragment(TYPE_START, 0, 3, &[0xA0]), peer, t0),
        Ok(None)
    );
    assert_eq!(
        reasm.receive_fragment_at(
            &build_fragment(TYPE_END, 2, 3, &[0xA2]),
            peer,
            t0 + Duration::from_millis(30)
        ),
        Ok(None),
        "out-of-order within one packet must reassemble — this is a red line"
    );
    // The radio ate seq=1 of its own packet; after the pause a FOREIGN seq=1 arrives.
    let out = reasm.receive_fragment_at(
        &build_fragment(TYPE_CONTINUE, 1, 3, &[0xB1]),
        peer,
        t0 + Duration::from_millis(30) + INTER_FRAGMENT_TIMEOUT + Duration::from_millis(1),
    );
    assert_eq!(out, Ok(None), "reassembly across a pause: {out:?}");
    assert_eq!(reasm.buffer_count_for_peer(peer), 1, "a new buffer started");
}

/// What the rule does NOT close is fixed by a test, not by default: two
/// packets back to back within [`INTER_FRAGMENT_TIMEOUT`] still get spliced
/// if the last fragment of the first is lost. There is no packet identifier on the
/// wire; locally this case is indistinguishable from a continuation — closing it
/// requires a field in the header, i.e. a decision on the BLE wire.
#[test]
fn back_to_back_packets_within_the_window_still_merge_known_residue() {
    let peer: SenderId = [0xEE; ADDRESS_LEN];
    let mut reasm = BleReassembler::new();
    let t0 = Instant::now();

    assert_eq!(
        reasm.receive_fragment_at(&build_fragment(TYPE_START, 0, 2, &[0xA0]), peer, t0),
        Ok(None)
    );
    // The last fragment of A is lost; fragment B arrives right after.
    let out = reasm.receive_fragment_at(
        &build_fragment(TYPE_END, 1, 2, &[0xB1]),
        peer,
        t0 + Duration::from_millis(10),
    );
    assert_eq!(
        out,
        Ok(Some(vec![0xA0, 0xB1])),
        "the remainder is acknowledged: reassembly is still possible within the window"
    );
}

/// TASK-741: a first fragment starts a new packet. P1 lost its first
/// fragment, so its second and third wait in the buffer of three-fragment
/// packets; P2's first fragment, right behind, used to complete that buffer
/// into a splice of P1 and P2, and P2's tail then waited for P3's first
/// fragment — one lost fragment spliced the whole stream until a pause.
/// The same with P1's last fragment lost: P2's first conflicted with P1's
/// and was dropped with the buffer. Now the first fragment drops what the
/// buffer holds, and P2 crosses whole in both scenes.
#[test]
fn a_start_fragment_drops_the_stale_buffer() {
    let peer: SenderId = [0x74; ADDRESS_LEN];
    let t0 = Instant::now();
    let ms = |n: u64| t0 + Duration::from_millis(n);
    let p2 = [
        build_fragment(TYPE_START, 0, 3, &[0xB0]),
        build_fragment(TYPE_CONTINUE, 1, 3, &[0xB1]),
        build_fragment(TYPE_END, 2, 3, &[0xB2]),
    ];
    let p1_lost_first = [
        build_fragment(TYPE_CONTINUE, 1, 3, &[0xA1]),
        build_fragment(TYPE_END, 2, 3, &[0xA2]),
    ];
    let p1_lost_last = [
        build_fragment(TYPE_START, 0, 3, &[0xA0]),
        build_fragment(TYPE_CONTINUE, 1, 3, &[0xA1]),
    ];
    let mut out_by_scene = Vec::new();
    for (scene, p1) in [("first lost", &p1_lost_first), ("last lost", &p1_lost_last)] {
        let mut reasm = BleReassembler::new();
        let mut at = 0;
        let mut out = Vec::new();
        for f in p1.iter().chain(p2.iter()) {
            at += 10;
            if let Ok(Some(packet)) = reasm.receive_fragment_at(f, peer, ms(at)) {
                out.push(packet);
            }
        }
        out_by_scene.push((scene, out));
    }
    assert_eq!(
        out_by_scene,
        vec![
            ("first lost", vec![vec![0xB0, 0xB1, 0xB2]]),
            ("last lost", vec![vec![0xB0, 0xB1, 0xB2]]),
        ],
        "(scene, packets out): P2 alone and whole"
    );
}

/// `clear_peer` on an empty/unknown peer — no-op.
#[test]
fn clear_peer_unknown_is_noop() {
    let mut reasm = BleReassembler::new();
    reasm.clear_peer([0x42; ADDRESS_LEN]);
    assert_eq!(reasm.buffer_count_for_peer([0x42; ADDRESS_LEN]), 0);
}

/// C3: cap on partial buffers — a new `total` key beyond
/// [`MAX_PARTIAL_BUFFERS`] is rejected; an existing key is completed.
///
/// The map is filled by DIFFERENT peers: with
/// [`MAX_PARTIAL_BUFFERS_PER_PEER`] one peer cannot exhaust the global ceiling,
/// and this is exactly what the fix for
/// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`.
#[test]
fn cap_rejects_new_total_keys_over_limit() {
    let t0 = Instant::now();
    let mut reasm = BleReassembler::new();

    // Fill the global cap with unique total keys (START seq=0 —
    // never completed without the rest of the seqs), per-peer share.
    let peers_needed = MAX_PARTIAL_BUFFERS.div_ceil(MAX_PARTIAL_BUFFERS_PER_PEER);
    let mut opened = 0usize;
    for p in 0..peers_needed {
        let peer: SenderId = [0xC0 + p as u8; ADDRESS_LEN];
        for k in 0..MAX_PARTIAL_BUFFERS_PER_PEER {
            if opened == MAX_PARTIAL_BUFFERS {
                break;
            }
            let total = 2 + k as u16;
            let f = build_fragment(TYPE_START, 0, total, &[0x00]);
            assert_eq!(reasm.receive_fragment_at(&f, peer, t0), Ok(None));
            opened += 1;
        }
    }
    assert_eq!(opened, MAX_PARTIAL_BUFFERS);

    // A new peer with a new total beyond the global cap — rejected.
    let newcomer: SenderId = [0xFE; ADDRESS_LEN];
    let over = build_fragment(TYPE_START, 0, 0xFFFF, &[0x00]);
    assert_eq!(
        reasm.receive_fragment_at(&over, newcomer, t0),
        Err(FragError::CapacityExhausted(MAX_PARTIAL_BUFFERS))
    );
    assert_eq!(reasm.buffer_count_for_peer(newcomer), 0);

    // The existing key (total=2 of the first peer) still accepts
    // fragments and completes — the cap does not block already open buffers.
    let first: SenderId = [0xC0; ADDRESS_LEN];
    let end = build_fragment(TYPE_END, 1, 2, &[0x11]);
    assert_eq!(
        reasm.receive_fragment_at(&end, first, t0),
        Ok(Some(vec![0x00, 0x11]))
    );
}

/// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`, first half: the ceiling
/// was computed over the WHOLE map, so one peer, having collected 64 incomplete
/// buffers, refused reception to a genuine neighbour. The scene is precisely about
/// eviction: first the greedy peer hits ITS OWN ceiling, then the neighbour
/// arrives at the free space.
///
/// Execution evidence: the buffer counters are taken for both peers, and the greedy one
/// is stopped exactly at [`MAX_PARTIAL_BUFFERS_PER_PEER`], not at
/// [`MAX_PARTIAL_BUFFERS`].
#[test]
fn one_peer_cannot_spend_the_whole_map_and_evict_a_real_neighbour() {
    let greedy: SenderId = [0x11; ADDRESS_LEN];
    let neighbour: SenderId = [0x22; ADDRESS_LEN];
    let t0 = Instant::now();
    let mut reasm = BleReassembler::new();

    // The greedy peer tries to open as many buffers as the whole
    // map holds. Exactly MAX_PARTIAL_BUFFERS_PER_PEER must be accepted.
    let mut accepted = 0usize;
    let mut refused = 0usize;
    for total in 2..(2 + MAX_PARTIAL_BUFFERS as u16) {
        let f = build_fragment(TYPE_START, 0, total, &[0x00]);
        match reasm.receive_fragment_at(&f, greedy, t0) {
            Ok(None) => accepted += 1,
            Err(FragError::CapacityExhausted(cap)) => {
                assert_eq!(cap, MAX_PARTIAL_BUFFERS_PER_PEER);
                refused += 1;
            }
            other => panic!("unexpected outcome at total={total}: {other:?}"),
        }
    }
    assert_eq!(accepted, MAX_PARTIAL_BUFFERS_PER_PEER);
    assert_eq!(refused, MAX_PARTIAL_BUFFERS - MAX_PARTIAL_BUFFERS_PER_PEER);
    assert_eq!(
        reasm.buffer_count_for_peer(greedy),
        MAX_PARTIAL_BUFFERS_PER_PEER
    );

    // The genuine neighbour comes after — and there is room for it.
    let start = build_fragment(TYPE_START, 0, 2, &[0xB0]);
    let end = build_fragment(TYPE_END, 1, 2, &[0xB1]);
    assert_eq!(reasm.receive_fragment_at(&start, neighbour, t0), Ok(None));
    assert_eq!(reasm.buffer_count_for_peer(neighbour), 1);
    assert_eq!(
        reasm.receive_fragment_at(&end, neighbour, t0),
        Ok(Some(vec![0xB0, 0xB1]))
    );
}

/// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`, second half: the TTL base
/// was reset by the attacker itself. The reset by [`INTER_FRAGMENT_TIMEOUT`] replaced
/// the buffer as a whole, along with `started`, so a peer dropping a fragment a bit more
/// often than once per 2 s held the slot indefinitely — `sweep` did not evict it
/// ever.
///
/// Execution evidence for "the path was traversed": each drip carries seq=0 with
/// DIFFERENT data. Had the reset not fired, the second such fragment would return
/// [`FragError::DuplicateConflict`]; `Ok(None)` at each step is the
/// proof that the reset branch was executed (12 times).
#[test]
fn a_dripping_peer_cannot_reset_the_ttl_of_its_own_buffer() {
    let peer: SenderId = [0x33; ADDRESS_LEN];
    let t0 = Instant::now();
    let mut reasm = BleReassembler::new();

    let step = INTER_FRAGMENT_TIMEOUT + Duration::from_millis(100);
    let drips = (PARTIAL_BUFFER_TTL.as_millis() / step.as_millis()) as u32 + 1;
    let mut now = t0;
    let mut resets = 0u32;
    for i in 0..drips {
        let f = build_fragment(TYPE_START, 0, 3, &[i as u8]);
        assert_eq!(
            reasm.receive_fragment_at(&f, peer, now),
            Ok(None),
            "drip {i}: the reset branch did not execute (otherwise it would be DuplicateConflict)"
        );
        if i > 0 {
            resets += 1;
        }
        now += step;
    }
    assert!(resets >= 1, "the scene did not run a single reset");
    assert_eq!(reasm.buffer_count_for_peer(peer), 1);
    // The age of the RECORD exceeds the TTL, although the last fragment has just arrived.
    assert!(now.saturating_duration_since(t0) > PARTIAL_BUFFER_TTL);

    reasm.sweep(now);
    assert_eq!(
        reasm.buffer_count_for_peer(peer),
        0,
        "the buffer survived the TTL: the attacker holds the reset base"
    );
}

/// C3: `sweep` evicts a stale incomplete buffer but does not touch
/// a fresh one (TTL by the creation time of the record).
#[test]
fn sweep_evicts_stale_keeps_fresh() {
    let peer: SenderId = [0xDD; ADDRESS_LEN];
    let t0 = Instant::now();
    let mut reasm = BleReassembler::new();

    // An old partial at t0.
    let stale = build_fragment(TYPE_START, 0, 3, &[0xA0]);
    assert_eq!(reasm.receive_fragment_at(&stale, peer, t0), Ok(None));

    // A fresh partial (another total key) after the TTL.
    let t_fresh = t0 + PARTIAL_BUFFER_TTL;
    let fresh = build_fragment(TYPE_START, 0, 4, &[0xB0]);
    assert_eq!(reasm.receive_fragment_at(&fresh, peer, t_fresh), Ok(None));
    assert_eq!(reasm.buffer_count_for_peer(peer), 2);

    // Sweep after TTL+1s from t0: the old one (age > TTL) is evicted,
    // the fresh one (age = 1s) survives.
    reasm.sweep(t_fresh + Duration::from_secs(1));
    assert_eq!(reasm.buffer_count_for_peer(peer), 1);
}

/// C3: a successful assembly within the limits is not broken (regression guard).
#[test]
fn assembly_within_limits_unbroken() {
    let peer: SenderId = [0xEE; ADDRESS_LEN];
    let t0 = Instant::now();
    let mut reasm = BleReassembler::new();

    let start = build_fragment(TYPE_START, 0, 2, &[0x01, 0x02]);
    let end = build_fragment(TYPE_END, 1, 2, &[0x03]);
    assert_eq!(reasm.receive_fragment_at(&start, peer, t0), Ok(None));
    assert_eq!(
        reasm.receive_fragment_at(&end, peer, t0),
        Ok(Some(vec![0x01, 0x02, 0x03]))
    );
    assert_eq!(reasm.buffer_count_for_peer(peer), 0);
}

/// memory-DoS guard: a buffer whose assembly exceeds MAX_REASSEMBLY_BYTES
/// is rejected on the overflowing fragment and reset.
#[test]
fn reassembly_over_cap_rejected_and_buffer_dropped() {
    let peer: SenderId = [0xDD; ADDRESS_LEN];
    let t0 = Instant::now();
    let mut reasm = BleReassembler::new();

    // Two fragments of 40 KB (total=2): the second will exceed 64 KB.
    let big = vec![0xAB; 40 * 1024];
    let f0 = build_fragment(TYPE_START, 0, 2, &big);
    let f1 = build_fragment(TYPE_END, 1, 2, &big);

    assert_eq!(reasm.receive_fragment_at(&f0, peer, t0), Ok(None));
    assert_eq!(reasm.buffer_count_for_peer(peer), 1);
    assert_eq!(
        reasm.receive_fragment_at(&f1, peer, t0),
        Err(FragError::ReassemblyTooLarge {
            have: 40 * 1024,
            add: 40 * 1024,
            cap: MAX_REASSEMBLY_BYTES,
        })
    );
    // The buffer is reset (it was not left pinned in memory).
    assert_eq!(reasm.buffer_count_for_peer(peer), 0);
}

fn build_fragment(frag_type: u8, seq: u16, total: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_SIZE + data.len());
    out.push(frag_type);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// `BLE-PARTIAL-BUFFERS-SHARE`: eight identities that each hold their full
/// share do not stop reassembly for a ninth peer. Before the cure the
/// global ceiling (64) was exactly eight shares, so the ninth got
/// `CapacityExhausted` until the TTL freed a buffer.
#[test]
fn eight_peers_holding_their_shares_do_not_stop_a_ninth() {
    let t0 = Instant::now();
    let mut reasm = BleReassembler::new();
    for p in 0..8u8 {
        let peer: SenderId = [0x40 + p; ADDRESS_LEN];
        for k in 0..MAX_PARTIAL_BUFFERS_PER_PEER {
            let f = build_fragment(TYPE_START, 0, 2 + k as u16, &[0x00]);
            assert_eq!(reasm.receive_fragment_at(&f, peer, t0), Ok(None));
        }
        assert_eq!(
            reasm.buffer_count_for_peer(peer),
            MAX_PARTIAL_BUFFERS_PER_PEER
        );
    }
    let ninth: SenderId = [0x99; ADDRESS_LEN];
    let start = build_fragment(TYPE_START, 0, 2, &[0xC0]);
    let end = build_fragment(TYPE_END, 1, 2, &[0xC1]);
    assert_eq!(reasm.receive_fragment_at(&start, ninth, t0), Ok(None));
    assert_eq!(
        reasm.receive_fragment_at(&end, ninth, t0),
        Ok(Some(vec![0xC0, 0xC1]))
    );
}
