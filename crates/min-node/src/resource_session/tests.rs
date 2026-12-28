// SPDX-License-Identifier: Apache-2.0
use super::*;

/// Pump sender↔receiver through two `ResourceLinkState`s over
/// a shared session key (as a Link Min↔Min), a driver loop without
/// a transport. **FIFO** (`VecDeque::pop_front`) — models
/// in-order TCP delivery (the R2 receiver assumes order;
/// LIFO would break window-scan — this is a property of the transport, not
/// of the protocol; the 2-node TCP integ test = the same flow over FIFO).
fn pump(a: &mut ResourceLinkState, b: &mut ResourceLinkState, first: OutPacket) -> Vec<u8> {
    use std::collections::VecDeque;
    let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    for _ in 0..2_000_000 {
        if let Some((ctx, p)) = to_b.pop_front() {
            let r = b.route(ctx, &p, 0.0);
            if let Some((_h, data)) = r.completed {
                return data;
            }
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            let r = a.route(ctx, &p, 0.0);
            to_b.extend(r.sends);
        } else {
            panic!("both queues empty — transfer did not converge");
        }
    }
    panic!("loop exhausted");
}

/// Like [`pump`], but with RUNNING clocks: each loop step advances time by
/// `step`. Without this the window round is not charged (`elapsed <= 0`), and
/// the cap tiering stays silent — exactly the state the driver lived in before
/// the `PKT-F3` activation.
fn pump_with_clock(
    a: &mut ResourceLinkState,
    b: &mut ResourceLinkState,
    first: OutPacket,
    step: f64,
) -> Vec<u8> {
    use std::collections::VecDeque;
    let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut now = 1.0f64;
    for _ in 0..2_000_000 {
        now += step;
        if let Some((ctx, p)) = to_b.pop_front() {
            let r = b.route(ctx, &p, now);
            if let Some((_h, data)) = r.completed {
                return data;
            }
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            let r = a.route(ctx, &p, now);
            to_b.extend(r.sends);
        } else {
            panic!("both queues empty — transfer did not converge");
        }
    }
    panic!("loop exhausted");
}

fn send_one(
    a: &mut ResourceLinkState,
    b: &mut ResourceLinkState,
    payload: &[u8],
    tag: u8,
    step: f64,
) {
    let (_h, first) = a
        .start_send(payload, &[tag; 4], &[tag ^ 0xFF; 4])
        .expect("start_send");
    let got = pump_with_clock(a, b, first, step);
    assert_eq!(got, payload, "the body must arrive byte-for-byte");
}

/// An incompressible body: zstd would collapse a one-byte pattern into one part,
/// and no window rounds would remain at all — the test would measure emptiness.
fn incompressible(len: usize, seed: u32) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = seed;
    for x in out.iter_mut() {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *x = (s >> 24) as u8;
    }
    out
}

/// `RES-CORRUPT-NO-RCL`: a reception that did not converge tells the sender so.
///
/// Scene: the two sides hold different Link keys, so the Resource
/// keystreams differ. The parts arrive and assemble, but the unwhitened
/// data fails the resource hash. That is `Corrupt`.
/// Before the fix the receiver vanished silently, and the sender found out only
/// by exhausting the retransmit budget.
#[test]
fn a_corrupt_assembly_tells_the_sender_instead_of_vanishing() {
    let mut a = ResourceLinkState::new([0x11u8; 64]);
    let mut b = ResourceLinkState::new([0x22u8; 64]); // another key
    let payload = incompressible(8_000, 0xC0FFEE);

    let (rhash, first) = a
        .start_send(&payload, &[0x7; 4], &[0x9; 4])
        .expect("start_send");

    use std::collections::VecDeque;
    let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut rcl_seen = false;
    for _ in 0..200_000 {
        if let Some((ctx, p)) = to_b.pop_front() {
            let r = b.route(ctx, &p, 0.0);
            assert!(
                r.completed.is_none(),
                "the body could not open with a foreign key — wrong scene"
            );
            if r.sends.iter().any(|(c, pl)| {
                *c == min_packet::RESOURCE_RCL_CONTEXT && pl.as_slice() == rhash.as_slice()
            }) {
                rcl_seen = true;
                break;
            }
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            to_b.extend(a.route(ctx, &p, 0.0).sends);
        } else {
            break;
        }
    }
    assert!(rcl_seen, "the receiver must refuse explicitly, not vanish");

    // And the refusal must be heard by the sender: its transfer has failed.
    let back = a.route(min_packet::RESOURCE_RCL_CONTEXT, &rhash, 0.0);
    assert_eq!(
        back.rejected.as_deref(),
        Some(rhash.as_slice()),
        "RCL must drop our transfer and be surfaced upward"
    );
}

/// `RES-WARM-WINDOW`: a second Resource on the same Link does not pay the ramp
/// again.
///
/// The unit of observation is the window from which reception starts, not time:
/// "faster" on a synthetic scene without an airtime model would mean nothing
/// (BLE RTT and airtime were not measured here). The starting window, however, is a direct
/// consequence of the carry-over and directly governs the number of REQ rounds.
#[test]
fn a_second_resource_on_the_same_link_starts_warm() {
    let dk = [0x21u8; 64];
    let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
    let payload = incompressible(40_000, 0x1234_5678);

    assert_eq!(
        b.last_incoming_window, None,
        "before the first accept there is nothing to carry over"
    );
    send_one(&mut a, &mut b, &payload, 0x11, 0.0);
    let warm = b
        .last_incoming_window
        .expect("first-accept window remembered");
    assert!(
        warm > min_resource::consts::WINDOW,
        "the first accept must have ramped the window above the cold start {}, got {warm}",
        min_resource::consts::WINDOW
    );

    // Second resource: we catch the window the receiver was CREATED with, before the first
    // growth — otherwise the measurement would not tell a warm start from a fast ramp.
    let (_h, first) = a
        .start_send(&payload, &[0x22; 4], &[0x33; 4])
        .expect("start_send");
    let (ctx, plain) = first;
    b.route(ctx, &plain, 1.0);
    let started_at = b
        .incoming
        .values()
        .next()
        .expect("receiver created")
        .window()
        .0;
    assert_eq!(
        started_at,
        warm,
        "the second Resource must start from the first one's window, not from the cold {}",
        min_resource::consts::WINDOW
    );
}

/// `PKT-F3` activation: with running clocks the window cap is raised by tiering.
/// Before the fix the driver called the clockless `take_request`/`on_part`, and
/// `WINDOW_MAX_FAST` lay dead in `consts.rs`.
#[test]
fn the_ceiling_only_moves_when_the_driver_supplies_a_clock() {
    let dk = [0x31u8; 64];
    let payload = incompressible(60_000, 0x9ABC_DEF0);

    // Clocks stopped — previous behaviour: the cap stays at its starting value.
    let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
    send_one(&mut a, &mut b, &payload, 0x44, 0.0);
    assert_eq!(
        b.last_incoming_window.expect("window remembered"),
        min_resource::consts::WINDOW_MAX_SLOW,
        "without clocks the window hits the start ceiling"
    );

    // Clocks run fast (round ≪ seconds) ⇒ the rate is above RATE_FAST,
    // the cap must rise and the window must go above WINDOW_MAX_SLOW.
    let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
    send_one(&mut a, &mut b, &payload, 0x55, 1e-6);
    let fast = b.last_incoming_window.expect("window remembered");
    assert!(
        fast > min_resource::consts::WINDOW_MAX_SLOW,
        "tiering did not fire: window {fast} did not exceed the start ceiling {}",
        min_resource::consts::WINDOW_MAX_SLOW
    );
}

/// TASK-791 AC#1: a Resource on a Link whose MTU a BLE hop narrowed asks
/// for no more parts at once than the BLE transmit queue holds, and the
/// declared queue of the hop it comes by narrows that further. The free arm
/// (no Link MTU given) is the live control: the same transfer climbs past
/// the queue.
#[test]
fn the_window_stays_under_the_narrowest_queue_of_the_path() {
    use min_transport::interface_kind::BLE_LINK_MTU;
    use min_transport::InterfaceKind;
    let dk = [0x37u8; 64];
    let payload = incompressible(200_000, 0x0BAD_F00D);
    let queue = InterfaceKind::Ble.tx_queue_depth();

    let (mut a, mut b) = (ResourceLinkState::new(dk), ResourceLinkState::new(dk));
    send_one(&mut a, &mut b, &payload, 0x61, 1e-6);
    let free = b.last_incoming_window.expect("window remembered");
    assert!(
        free > queue,
        "control: the free window {free} climbs past {queue}"
    );

    let mut a = ResourceLinkState::new(dk);
    let mut b = ResourceLinkState::new(dk).with_queue_floor_at(BLE_LINK_MTU);
    assert_eq!(b.window_cap(), queue);
    send_one(&mut a, &mut b, &payload, 0x62, 1e-6);
    let at_floor = b.last_incoming_window.expect("window remembered");
    assert!(
        at_floor <= queue,
        "a BLE-narrowed Link: window {at_floor} over the queue {queue}"
    );

    const HOP: usize = 8;
    let mut a = ResourceLinkState::new(dk);
    let mut b = ResourceLinkState::new(dk).with_queue_floor_at(BLE_LINK_MTU);
    b.set_hop_tx_queue(HOP);
    assert_eq!(b.window_cap(), HOP);
    send_one(&mut a, &mut b, &payload, 0x63, 1e-6);
    let at_hop = b.last_incoming_window.expect("window remembered");
    assert!(at_hop <= HOP, "a hop of {HOP}: window {at_hop}");
}

/// TASK-792 AC#1: the next Resource of the same Link (the next segment of
/// a file) starts from the window the last one ended on, past the starting
/// ceiling [`min_resource::consts::WINDOW_MAX_SLOW`], up to the path's
/// transmit queue and no further.
#[test]
fn a_segment_starts_from_the_last_window_up_to_the_queue() {
    use min_resource::consts::WINDOW_MAX_SLOW;
    use min_transport::interface_kind::{BLE_LINK_MTU, TCP_LINK_MTU};
    use min_transport::InterfaceKind;
    let dk = [0x39u8; 64];
    let payload = incompressible(200_000, 0x5EED_0792);

    // The window the second Resource is created with, and the first's last.
    fn second_starts_at(b: ResourceLinkState, payload: &[u8], tag: u8) -> (usize, usize) {
        let mut a = ResourceLinkState::new([0x39u8; 64]);
        let mut b = b;
        send_one(&mut a, &mut b, payload, tag, 1e-6);
        let last = b.last_incoming_window.expect("window remembered");
        let (_h, (ctx, plain)) = a
            .start_send(payload, &[tag ^ 0x0F; 4], &[tag ^ 0xF0; 4])
            .expect("start_send");
        b.route(ctx, &plain, 1.0);
        let start = b
            .incoming
            .values()
            .next()
            .expect("receiver created")
            .window()
            .0;
        (last, start)
    }

    let (last, start) = second_starts_at(
        ResourceLinkState::new(dk).with_queue_floor_at(TCP_LINK_MTU),
        &payload,
        0x71,
    );
    assert!(
        last > WINDOW_MAX_SLOW,
        "the first climbed past {WINDOW_MAX_SLOW}: {last}"
    );
    assert_eq!(start, last, "an all-TCP path carries the window whole");

    let queue = InterfaceKind::Ble.tx_queue_depth();
    let (last, start) = second_starts_at(
        ResourceLinkState::new(dk).with_queue_floor_at(BLE_LINK_MTU),
        &payload,
        0x72,
    );
    assert_eq!(last, queue, "the first climbed to the BLE queue");
    assert_eq!(
        start, queue,
        "the second starts there, not at {WINDOW_MAX_SLOW}"
    );
}

/// TASK-792, the review's case: the bound moves between two Resources of
/// one live Link. The driver sets the hop's queue on every Resource packet
/// from the hop it came by (`node/recv.rs`), so a Link whose route moved onto
/// a shallower hop has a lower bound for the next segment than the window
/// the last one grew to. The carried window starts at the new bound, not at
/// the old window.
#[test]
fn a_carried_window_starts_under_a_bound_that_fell_since() {
    use min_transport::interface_kind::TCP_LINK_MTU;
    let dk = [0x3Bu8; 64];
    let payload = incompressible(200_000, 0x5EED_0793);
    let mut a = ResourceLinkState::new(dk);
    let mut b = ResourceLinkState::new(dk).with_queue_floor_at(TCP_LINK_MTU);
    send_one(&mut a, &mut b, &payload, 0x75, 1e-6);
    let grown = b.last_incoming_window.expect("window remembered");

    const SHALLOW: usize = 8;
    assert!(
        grown > SHALLOW,
        "the first grew past the new bound: {grown}"
    );
    b.set_hop_tx_queue(SHALLOW);
    let (_h, (ctx, plain)) = a
        .start_send(&payload, &[0x76; 4], &[0x77; 4])
        .expect("start_send");
    b.route(ctx, &plain, 1.0);
    let (start, ceiling) = b
        .incoming
        .values()
        .next()
        .expect("receiver created")
        .window();
    assert!(
        start <= SHALLOW && ceiling <= SHALLOW,
        "carried {grown} under a bound of {SHALLOW}: window {start}, ceiling {ceiling}"
    );
}

#[test]
fn coupling_roundtrip_100kb() {
    let dk = [0x5Au8; 64];
    let mut a = ResourceLinkState::new(dk);
    let mut b = ResourceLinkState::new(dk);
    let mut payload = vec![0u8; 100_000];
    let mut s: u32 = 0xABCDEF01;
    for x in payload.iter_mut() {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *x = (s >> 24) as u8;
    }
    let (_h, adv) = a
        .start_send(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6])
        .expect("start_send");
    let got = pump(&mut a, &mut b, adv);
    assert_eq!(got, payload, "100KB Resource over coupling byte-equal");
}

#[test]
fn concurrent_two_resources_demux() {
    // advisor invariant: 2 simultaneous Resources over one
    // Link are demultiplexed by resource-hash (parts — by
    // map_hash with the correct random_hash).
    let dk = [0x33u8; 64];
    let mut a = ResourceLinkState::new(dk);
    let mut b = ResourceLinkState::new(dk);

    let p1: Vec<u8> = (0..50_000u32).map(|x| (x % 251) as u8).collect();
    let p2: Vec<u8> = (0..50_000u32).map(|x| ((x * 7 + 3) % 253) as u8).collect();

    let (_h1, adv1) = a.start_send(&p1, &[1, 1, 1, 1], &[2, 2, 2, 2]).unwrap();
    let (_h2, adv2) = a.start_send(&p2, &[3, 3, 3, 3], &[4, 4, 4, 4]).unwrap();

    // Interleave: both advs into the queue (FIFO = in-order TCP), a shared
    // loop until both are collected — the parts of the two Resources are mixed in
    // one stream, and the demultiplexer must separate them by resource-
    // hash / map_hash (ITS random_hash).
    use std::collections::VecDeque;
    let mut q_b: VecDeque<OutPacket> = VecDeque::from([adv1, adv2]);
    let mut q_a: VecDeque<OutPacket> = VecDeque::new();
    let mut got1: Option<Vec<u8>> = None;
    let mut got2: Option<Vec<u8>> = None;
    for _ in 0..8_000_000 {
        if got1.is_some() && got2.is_some() {
            break;
        }
        if let Some((ctx, p)) = q_b.pop_front() {
            let r = b.route(ctx, &p, 0.0);
            if let Some((h, data)) = r.completed {
                if h == _h1 {
                    got1 = Some(data);
                } else if h == _h2 {
                    got2 = Some(data);
                }
            }
            q_a.extend(r.sends);
        } else if let Some((ctx, p)) = q_a.pop_front() {
            let r = a.route(ctx, &p, 0.0);
            q_b.extend(r.sends);
        } else {
            break;
        }
    }
    assert_eq!(got1.as_deref(), Some(p1.as_slice()), "resource1 demux");
    assert_eq!(got2.as_deref(), Some(p2.as_slice()), "resource2 demux");
}

/// R4b-integ C1: production wrapper end-to-end through the ENCRYPTED
/// Link boundary (as node_loop). A REAL signed-LXMF with an attachment-
/// image (a multi-part Resource) travels A→B byte-for-byte +
/// parse+verify; A receives `delivered = (send_id, outbox_id)`
/// (the resource-hash binding, without which there is nothing to emit Delivered on).
#[test]
fn context_roundtrip_signed_lxmf_with_image_tracks_delivery() {
    use min_identity::{Destination, PrivateIdentity};
    use std::collections::VecDeque;

    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

    // ~6 KB image → a certainly multi-part Resource (SDU=431).
    let mut img = vec![0u8; 6144];
    let mut s: u32 = 0xC0FFEE11;
    for x in img.iter_mut() {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *x = (s >> 24) as u8;
    }
    let raw_lxmf = min_lxmf::build_with_attachments(
        &alice,
        bob_dest.hash,
        1.0,
        b"photo",
        None,
        None,
        Some(("png", &img)),
        &[],
    );

    let dk = [0x7Au8; 64];
    let link_id = [0x5Cu8; 16];
    let mut a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );

    let adv = a
        .start_send_tracked(&raw_lxmf, &[1, 2, 3, 4], &[9, 8, 7, 6], "snd-x".into(), 77)
        .expect("start_send_tracked")
        .expect("not queued (serialize_outgoing off)");

    // pump over on_link_packet (Link-encrypted boundary, FIFO =
    // in-order TCP, as the other tests do).
    let mut to_b: VecDeque<OutPacket> = VecDeque::from([adv]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut completed: Option<Vec<u8>> = None;
    let mut delivered: Option<(String, i64)> = None;
    for _ in 0..2_000_000 {
        if completed.is_some() && delivered.is_some() {
            break;
        }
        if let Some((ctx, p)) = to_b.pop_front() {
            let r = b.on_link_packet(ctx, &p, 0.0);
            if let Some(d) = r.completed_lxmf {
                completed = Some(d);
            }
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            let r = a.on_link_packet(ctx, &p, 0.0);
            if let Some(d) = r.delivered {
                delivered = Some(d);
            }
            to_b.extend(r.sends);
        } else {
            break;
        }
    }

    let got = completed.expect("B assembled the Resource");
    assert_eq!(got, raw_lxmf, "signed-LXMF byte-for-byte via Resource");
    let parsed = min_lxmf::parse(&got).expect("parse signed-LXMF");
    assert_eq!(parsed.content, b"photo");
    assert_eq!(parsed.image.as_ref().map(|(t, _)| t.as_str()), Some("png"));
    assert_eq!(
        parsed.image.as_ref().map(|(_, b)| b.as_slice()),
        Some(img.as_slice())
    );
    min_lxmf::verify(&parsed, &alice.public(), &got).expect("signature verifies");
    assert_eq!(
        delivered,
        Some(("snd-x".to_string(), 77)),
        "A emits Delivered with (send_id, outbox_id)"
    );
}

/// RESOURCE-RETRY: a driver loop with a lost part. The transport drops
/// one RESOURCE part — without the watchdog the reception would hang forever
/// (`outstanding>0`). `tick` of both sides, on part-timeout expiry,
/// re-requests the hole and the transfer converges byte-for-byte.
fn pump_lossy(
    a: &mut ResourceLinkState,
    b: &mut ResourceLinkState,
    first: OutPacket,
    drop_kth_part: usize,
) -> Vec<u8> {
    use std::collections::VecDeque;
    let timeout = min_resource::consts::PART_RTX_TIMEOUT;
    let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut now = 0.0f64;
    let mut part_seen = 0usize;
    let mut dropped = false;
    let mut empty_rounds = 0usize;
    for _ in 0..2_000_000 {
        if let Some((ctx, p)) = to_b.pop_front() {
            // Exactly one part packet is "lost" on the network.
            if ctx == RESOURCE_CONTEXT && !dropped {
                part_seen += 1;
                if part_seen == drop_kth_part {
                    dropped = true;
                    continue;
                }
            }
            let r = b.route(ctx, &p, 0.0);
            if let Some((_h, data)) = r.completed {
                return data;
            }
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            let r = a.route(ctx, &p, 0.0);
            to_b.extend(r.sends);
        } else {
            // Both queues are empty — the transfer is stuck on a lost part.
            // Advance the clock past the part-timeout and tick both sides.
            // The first tick only arms the deadline (Idle); the re-request arrives
            // on the next window ⇒ we allow several tick rounds.
            now += timeout + 0.5;
            let rb = b.tick(now);
            assert!(rb.failed_outgoing.is_empty(), "b has no outgoing");
            for s in rb.sends {
                to_a.push_back(s);
            }
            let ra = a.tick(now);
            for s in ra.sends {
                to_b.push_back(s);
            }
            if to_a.is_empty() && to_b.is_empty() {
                empty_rounds += 1;
                assert!(
                    empty_rounds <= min_resource::consts::MAX_RETRIES as usize + 5,
                    "tick did not recover (now={now})"
                );
            } else {
                empty_rounds = 0;
            }
        }
    }
    panic!("loop exhausted — recovery did not converge");
}

#[test]
fn lossy_part_recovered_via_tick() {
    let dk = [0x5Au8; 64];
    let mut a = ResourceLinkState::new(dk);
    let mut b = ResourceLinkState::new(dk);
    let mut payload = vec![0u8; 4000];
    let mut s: u32 = 0x0BADF00D;
    for x in payload.iter_mut() {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *x = (s >> 24) as u8;
    }
    let (_h, adv) = a
        .start_send(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6])
        .expect("start_send");
    let got = pump_lossy(&mut a, &mut b, adv, 3);
    assert_eq!(got, payload, "lost part recovered via tick re-request");
}

/// `SIM-FIND-13-S3`: the transport drops the advertisement ITSELF — and the transfer still
/// converges, because the sender tick repeats the ADV.
///
/// This is not a variant of `lossy_part_recovered_via_tick`: a lost part
/// is recovered by the receiver with its own `REQ`, while a lost ADV has NOBODY
/// to recover it — the receiver does not exist yet, it is born from this packet. Before
/// the fix such a loss killed the whole transfer (measurement `SIM-FIND-13`:
/// 29% of bundle replies died exactly so), and only a fresh request from above could redo it
/// — that is, all 17 parts again.
#[test]
fn lost_advertisement_recovered_via_readvertise() {
    use std::collections::VecDeque;
    let dk = [0x2Bu8; 64];
    let mut a = ResourceLinkState::new(dk);
    let mut b = ResourceLinkState::new(dk);
    let mut payload = vec![0u8; 6915]; // PQ-bundle size
    let mut s: u32 = 0x13571357;
    for x in payload.iter_mut() {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *x = (s >> 24) as u8;
    }
    let (_h, adv) = a
        .start_send(&payload, &[4, 4, 4, 4], &[5, 5, 5, 5])
        .expect("start_send");

    let timeout = min_resource::consts::PART_RTX_TIMEOUT;
    let mut to_b: VecDeque<OutPacket> = VecDeque::new();
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    // The first ADV does NOT arrive — we simply do not put it in the queue.
    drop(adv);
    let mut now = 0.0f64;
    let mut readvertised = 0usize;
    let mut got: Option<Vec<u8>> = None;
    for _ in 0..2_000_000 {
        if got.is_some() {
            break;
        }
        if let Some((ctx, p)) = to_b.pop_front() {
            if ctx == RESOURCE_ADV_CONTEXT {
                readvertised += 1;
            }
            let r = b.route(ctx, &p, 0.0);
            if let Some((_h, data)) = r.completed {
                got = Some(data);
            }
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            let r = a.route(ctx, &p, 0.0);
            to_b.extend(r.sends);
        } else {
            now += timeout + 0.5;
            for s in b.tick(now).sends {
                to_a.push_back(s);
            }
            let ra = a.tick(now);
            assert!(
                ra.failed_outgoing.is_empty(),
                "the send must not fail: ADV retries not yet exhausted (now={now})"
            );
            for s in ra.sends {
                to_b.push_back(s);
            }
            assert!(
                now < 600.0,
                "ADV repeat did not recover the transfer (readvertised={readvertised})"
            );
        }
    }
    assert_eq!(
        got.as_deref(),
        Some(payload.as_slice()),
        "transfer assembled after the advertisement was lost"
    );
    assert_eq!(
        readvertised, 1,
        "the receiver must see EXACTLY one ADV repeat: the first lost, the second opened the \
                transfer"
    );
}

/// `SIM-FIND-13-S3`, the other side: ADV repeats are not infinite. If
/// the receiver does not exist at all, the send must honestly fail after
/// `MAX_ADV_RETRIES`, rather than hang, repeating a 6.9 KB announce into the void.
#[test]
fn readvertise_gives_up_after_max_adv_retries() {
    let dk = [0x3Cu8; 64];
    let mut a = ResourceLinkState::new(dk);
    let (_h, _adv) = a
        .start_send(&[0xAB; 4000], &[6, 6, 6, 6], &[7, 7, 7, 7])
        .expect("start_send");

    let timeout = min_resource::consts::PART_RTX_TIMEOUT;
    let mut now = 0.0f64;
    let mut readvertise_count = 0usize;
    let mut failed = false;
    for _ in 0..64 {
        now += timeout + 0.5;
        let r = a.tick(now);
        readvertise_count += r
            .sends
            .iter()
            .filter(|(ctx, _)| *ctx == RESOURCE_ADV_CONTEXT)
            .count();
        if !r.failed_outgoing.is_empty() {
            failed = true;
            break;
        }
    }
    assert!(failed, "the send must fail, not hang");
    assert_eq!(
        readvertise_count,
        min_resource::consts::MAX_ADV_RETRIES as usize,
        "ADV retries must be exactly MAX_ADV_RETRIES before failure"
    );
}

/// Pump the transfer A→B up to assembly at B, **losing along the way every
/// `RESOURCE_PRF`**. Returns the number of dropped proofs.
///
/// This is the `PKT-F1` scene in its pure form: the data sits at the receiver,
/// and the sender does not know it.
fn pump_dropping_proof(
    a: &mut ResourceLinkState,
    b: &mut ResourceLinkState,
    first: OutPacket,
) -> (usize, Option<Vec<u8>>) {
    use std::collections::VecDeque;
    let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut dropped = 0usize;
    let mut got: Option<Vec<u8>> = None;
    for _ in 0..2_000_000 {
        if let Some((ctx, p)) = to_b.pop_front() {
            let r = b.route(ctx, &p, 0.0);
            if let Some((_h, data)) = r.completed {
                got = Some(data);
            }
            for (c, pl) in r.sends {
                if c == RESOURCE_PRF_CONTEXT {
                    dropped += 1;
                    continue;
                }
                to_a.push_back((c, pl));
            }
        } else if let Some((ctx, p)) = to_a.pop_front() {
            to_b.extend(a.route(ctx, &p, 0.0).sends);
        } else {
            return (dropped, got);
        }
    }
    panic!("loop exhausted");
}

/// `PKT-F1`: a single lost `RESOURCE_PRF` no longer buries
/// a delivered transfer.
///
/// Before the fix the cell was a dead end: the receiver built the proof exactly once
/// at assembly and was removed at once, and the sender in `AWAITING_PROOF` only
/// counted silent windows. Here the whole repair path is checked: a knock
/// with the last part → a TIME_WAIT trace → a repeat proof → the sender
/// COMPLETE. Plus the boundary: the trace is not eternal.
#[test]
fn lost_proof_is_repaired_by_a_knock() {
    let dk = [0x4Bu8; 64];
    let mut a = ResourceLinkState::new(dk);
    let mut b = ResourceLinkState::new(dk);
    let payload: Vec<u8> = (0..4000u32).map(|x| (x % 251) as u8).collect();
    let (rhash, adv) = a
        .start_send(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6])
        .expect("start_send");

    let (dropped, got) = pump_dropping_proof(&mut a, &mut b, adv);
    assert_eq!(dropped, 1, "exactly one proof — and it is lost");
    assert_eq!(
        got.as_deref(),
        Some(payload.as_slice()),
        "data AT THE RECEIVER"
    );

    // The sender does not understand silence: we tick until the first knock.
    let mut now = 0.0f64;
    let knock = loop {
        now += min_resource::consts::WATCHDOG_MAX_SLEEP;
        assert!(now < 1000.0, "the knock never happened");
        let t = a.tick(now);
        assert!(
            t.failed_outgoing.is_empty(),
            "refusal must not precede the knock"
        );
        if t.proof_knocks > 0 {
            assert_eq!(t.proof_knocks, 1, "one knock per window");
            break t
                .sends
                .into_iter()
                .find(|(c, _)| *c == RESOURCE_CONTEXT)
                .expect("the knock travels as an ordinary part");
        }
    };

    let echoed = b.route(knock.0, &knock.1, 0.0);
    assert!(echoed.proof_echo, "the receiver in TIME_WAIT must answer");
    let (pctx, proof) = echoed
        .sends
        .into_iter()
        .find(|(c, _)| *c == RESOURCE_PRF_CONTEXT)
        .expect("repeated proof");
    assert_eq!(
        a.route(pctx, &proof, 0.0).delivered,
        Some(rhash),
        "a repeated proof must complete the same transfer"
    );

    // Boundary: the trace lives for TIME_WAIT, no longer. Otherwise the node state would grow
    // with every accepted Resource.
    b.tick(now);
    b.tick(now + min_resource::consts::PROOF_ECHO_TIME_WAIT + 1.0);
    assert!(
        !b.route(knock.0, &knock.1, 0.0).proof_echo,
        "an expired trace must not answer"
    );
}

/// `PKT-F1` counterfactual: **the same binary** with `proof_knocks = 0` on the same
/// scene. Neither a knock nor a trace — the transfer, lying at the receiver in full,
/// is declared a failure, and `Failed` goes up (that is, the message
/// will be re-sent).
///
/// This test is not a duplicate of the previous one: it records that the measurement arm
/// really SWITCHES the mechanism off, rather than weakening it.
#[test]
fn without_knocks_the_delivered_transfer_is_declared_failed() {
    let dk = [0x4Bu8; 64];
    let link_id = [0x33u8; 16];
    let mut a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );
    a.set_proof_knocks(0);
    b.set_proof_knocks(0);

    let payload: Vec<u8> = (0..4000u32).map(|x| (x % 251) as u8).collect();
    let first = a
        .start_send_tracked(&payload, &[1, 2, 3, 4], &[9, 8, 7, 6], "snd-f1".into(), 11)
        .expect("start_send_tracked")
        .expect("not queued (serialize_outgoing off)");

    use std::collections::VecDeque;
    let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut completed = false;
    for _ in 0..2_000_000 {
        if let Some((ctx, p)) = to_b.pop_front() {
            let r = b.on_link_packet(ctx, &p, 0.0);
            completed |= r.completed_lxmf.is_some();
            for (c, pl) in r.sends {
                if c == RESOURCE_PRF_CONTEXT {
                    continue; // loss of that very one packet
                }
                to_a.push_back((c, pl));
            }
        } else if let Some((ctx, p)) = to_a.pop_front() {
            to_b.extend(a.on_link_packet(ctx, &p, 0.0).sends);
        } else {
            break;
        }
    }
    assert!(completed, "receiver assembled the resource");

    let mut now = 0.0f64;
    let mut failed: Vec<(String, i64)> = Vec::new();
    let mut knocks = 0u64;
    while now < 1000.0 && failed.is_empty() {
        now += min_resource::consts::WATCHDOG_MAX_SLEEP;
        let t = a.tick(now);
        knocks += t.proof_knocks;
        failed = t.failed;
    }
    assert_eq!(knocks, 0, "the OFF arm has no right to knock");
    assert_eq!(
        failed,
        vec![("snd-f1".to_string(), 11)],
        "a delivered transfer is declared a failure — this is the price of PKT-F1"
    );
}

/// `PKT-F8`: the receiver gave up and sent `RESOURCE_RCL` — the sender
/// must LEARN of it at once, not find out from the Link's death.
///
/// The scene as in production: A starts a tracked transfer, the ADV arrives, and
/// after that the sides go silent. Receiver B exhausts its retries and sends
/// RCL. Before the fix this packet fell into the `on_cancel` branch shared with ICL,
/// which silently dropped the sender: `outgoing_ids` kept the row,
/// `Failed` was not emitted, and `TxTick::Failed` for the already-removed sender
/// never came. The only way out was the teardown of the Link
/// by `STALE_TIME` (720 s) — which, with a live keepalive, never came at all.
#[test]
fn receiver_rcl_fails_the_tracked_send() {
    let dk = [0x6Eu8; 64];
    let link_id = [0xA1u8; 16];
    let mut a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );

    let (ctx, adv) = a
        .start_send_tracked(
            &[0x5Au8; 4000],
            &[1, 2, 3, 4],
            &[9, 8, 7, 6],
            "snd-r".into(),
            42,
        )
        .expect("start_send_tracked")
        .expect("not queued (serialize_outgoing off)");
    // The ADV arrived — B set up the receiver and asked for the first window.
    let _ = b.on_link_packet(ctx, &adv, 0.0);

    // Then silence: the parts do not reach B, his REQ does not reach A.
    // B ticks until it exhausts the retries and rejects the transfer.
    let timeout = min_resource::consts::PART_RTX_TIMEOUT;
    let mut now = 0.0f64;
    let mut rcl: Option<Vec<u8>> = None;
    for attempt in 0..(min_resource::consts::MAX_RETRIES as usize + 8) {
        // The scene step must FOLLOW the mechanism, not be a constant.
        // `RES-RETRY-NO-BACKOFF` made the window grow
        // (`retry_extra_wait = PER_RETRY_DELAY * retries`), and the former
        // constant step `timeout + 0.5` covered only the first back-off: already
        // on the second 1.0 s is required, and the receiver stopped exhausting
        // its retries — the arm turned red not on a defect, but on its own arithmetic.
        now += timeout + min_resource::consts::retry_extra_wait(attempt as u32) + 0.5;
        for (c, payload) in b.tick(now).sends {
            if c == RESOURCE_RCL_CONTEXT {
                rcl = Some(payload);
            }
        }
        if rcl.is_some() {
            break;
        }
    }
    let rcl = rcl.expect("the receiver must reject the transfer via RESOURCE_RCL");

    // An RCL on a foreign hash is not our failure: inventing it in the UI would be dishonest.
    let bogus = b.outer_seal(RESOURCE_RCL_CONTEXT, &[0xEEu8; RESOURCE_HASH_LEN]);
    assert!(
        a.on_link_packet(RESOURCE_RCL_CONTEXT, &bogus, 0.0)
            .rejected
            .is_none(),
        "RCL for an unknown resource-hash must not drop someone else's send"
    );

    let out = a.on_link_packet(RESOURCE_RCL_CONTEXT, &rcl, 0.0);
    assert_eq!(
        out.rejected,
        Some(("snd-r".to_string(), 42)),
        "RCL must return (send_id, outbox_id) for the Failed emit"
    );
    // The binding is removed ⇒ the teardown of the same Link will not report the failure
    // a SECOND time (a double Failed for one message).
    assert!(
        a.drain_outgoing().is_empty(),
        "a rejected transfer must not remain in outgoing_ids"
    );
}

/// `PKT-F8`, the second half of the split: `RESOURCE_ICL` is about an INCOMING
/// Resource and must not touch our outgoing one (`Link.py:1131-1138` runs
/// only over `incoming_resources`). Before the fix the shared branch removed
/// the sender on ICL too — so an honest timeout failure after that also
/// never happened: the transfer simply ceased to exist.
#[test]
fn icl_does_not_touch_our_outgoing_send() {
    let mut a = ResourceLinkState::new([0x1Du8; 64]);
    let (rhash, _adv) = a
        .start_send(&[0x11u8; 4000], &[1, 1, 1, 1], &[2, 2, 2, 2])
        .expect("start_send");

    let out = a.route(RESOURCE_ICL_CONTEXT, &rhash, 0.0);
    assert!(out.rejected.is_none(), "ICL is not a refusal of our send");

    // The sender is alive ⇒ it finishes the ADV repeats and fails HONESTLY,
    // reporting its rhash upward. The shared branch removed it silently, and
    // `failed_outgoing` never came.
    let timeout = min_resource::consts::PART_RTX_TIMEOUT;
    let mut now = 0.0f64;
    let mut failed: Vec<Vec<u8>> = Vec::new();
    for _ in 0..(min_resource::consts::MAX_ADV_RETRIES as usize + 8) {
        now += timeout + 0.5;
        failed = a.tick(now).failed_outgoing;
        if !failed.is_empty() {
            break;
        }
    }
    assert_eq!(
        failed,
        vec![rhash],
        "ICL must not have killed the sender — failure arrives by timeout"
    );
}

/// P2 (roadmap §4.3): a highly compressible Resource goes through zstd
/// (`start_send` sets `c=true`) and is assembled byte-for-byte.
/// A flag mismatch would give a hash-mismatch → `Corrupt` → pump
/// would not converge; a successful round-trip validates the compress↔
/// decompress seam across encryption/slicing.
#[test]
fn compressible_resource_roundtrips_via_zstd() {
    let dk = [0x77u8; 64];
    let mut a = ResourceLinkState::new(dk);
    let mut b = ResourceLinkState::new(dk);
    // 20 KB of repetition → zstd will compress it many times over (see the compress unit test).
    let payload = vec![0xCDu8; 20_000];
    let (_h, adv) = a
        .start_send(&payload, &[2, 2, 2, 2], &[7, 7, 7, 7])
        .expect("start_send");
    let got = pump(&mut a, &mut b, adv);
    assert_eq!(
        got, payload,
        "the compressed Resource assembled byte-for-byte"
    );
}

/// TASK-900: on a Link that lost its neighbour a transfer nobody asked a part
/// of goes away and frees its row; one the peer has asked for stays.
#[test]
fn only_an_unanswered_transfer_is_dropped() {
    let link = |role| ResourceLinkContext::new([0x7A; 64], [0x5C; 16], role, min_packet::RNS_MTU);
    let mut a = link(crate::events::LinkRole::Initiator);
    let mut b = link(crate::events::LinkRole::Responder);
    let (ctx, adv) = a
        .start_send_tracked(
            &incompressible(20_000, 1),
            &[1; 4],
            &[2; 4],
            "asked".into(),
            1,
        )
        .expect("start")
        .expect("not queued");
    for (ctx, req) in b.on_link_packet(ctx, &adv, 0.0).sends {
        a.on_link_packet(ctx, &req, 0.0);
    }
    a.start_send_tracked(
        &incompressible(20_000, 2),
        &[3; 4],
        &[4; 4],
        "silent".into(),
        2,
    )
    .expect("start")
    .expect("not queued");

    assert_eq!(a.drop_unanswered_outgoing(), 1);
    assert!(a.has_outgoing_for_outbox(1), "the peer asked for a part");
    assert!(!a.has_outgoing_for_outbox(2), "nobody answered");
}

/// `PKT-F20`/`PKT-F21`: the delivery-tick gate holds the transfer **from the moment
/// of the announce**, not from the first part handed out.
///
/// Previously the contract here was the reverse ("the ADV went, but the parts did not go ⇒
/// a repeat is allowed") — it compensated for the `PKT-F21` defect in the neighbouring branch
/// of the same tick and cost an extra full copy of the body per message: the window
/// between the ADV and the first REQ is always non-zero, and a tick that landed in it started
/// a second transfer. Measurement `attachment_e2e` after the fix: `resource_tx_started`
/// 2 → 1, deterministically.
///
/// The test holds both boundaries: the gate is closed right after `start_send_tracked`, and
/// stays closed when the parts have gone, — but answers only about ITS OWN
/// queue row.
#[test]
fn the_gate_holds_a_transfer_from_the_advertisement_on() {
    let dk = [0x5Au8; 64];
    let link_id = [0xC7u8; 16];
    let mut a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );

    let payload: Vec<u8> = (0..4000u32).map(|x| (x % 251) as u8).collect();
    let adv = a
        .start_send_tracked(&payload, &[3, 1, 4, 1], &[5, 9, 2, 6], "snd-g1".into(), 77)
        .expect("start_send_tracked")
        .expect("not queued (serialize_outgoing off)");

    assert!(
        a.has_outgoing_for_outbox(77),
        "ADV sent ⇒ the transfer already occupies the air, and a second copy only shares it"
    );
    assert!(
        !a.has_outgoing_for_outbox(78),
        "the gate must answer about ITS OWN queue row, not any"
    );

    // The receiver accepts the announce and asks for the first window ⇒ the parts go.
    let r = b.on_link_packet(adv.0, &adv.1, 0.0);
    for (ctx, pl) in r.sends {
        a.on_link_packet(ctx, &pl, 0.0);
    }

    assert!(
        a.has_outgoing_for_outbox(77),
        "the transfer went out — the gate is all the more closed"
    );
}

// ──────────── RES-INCOMING-UNCAPPED: incoming caps ────────────

/// An announce with a GIVEN declared size and a unique
/// resource-hash.
///
/// The size is forged, not built up by a real payload, and this is not
/// cutting a corner: the cap checks `adv.t`, that is exactly the value
/// that an adversary writes by hand. Building eight megabytes for it
/// would mean measuring the allocator instead of the cap.
fn advertisement_declaring(size: usize, tag: u8) -> ResourceAdvertisement {
    let (_tx, mut adv) = min_resource::sender::ResourceSender::new(
        &[0xC3u8; 8],
        &[0xC3u8; 8],
        false,
        &[1, 2, 3, 4],
        &[tag, tag, tag, tag],
        SDU,
        None,
        |p| p.to_vec(),
    )
    .expect("a tiny sender must assemble");
    adv.t = size as u64;
    adv.n = (size.div_ceil(SDU)) as u64;
    adv.h = vec![tag; min_packet::resource::RESOURCE_HASH_LEN];
    adv.o = adv.h.clone();
    adv
}

/// `HAS-PENDING-TRANSFERS-BLIND-TO-INBOUND`: the gate sees the incoming Resource.
///
/// The discriminator is precisely the SECOND arm: on the former code both gave `false`,
/// that is, "there are no incoming" and "there are incoming but they are not visible" were
/// indistinguishable, and removing the context on a proof for the outgoing half killed
/// reception midway. The first arm here is a positive control: it
/// proves that the gate is not stuck at `true`.
///
/// Execution evidence: `incoming_count` between the arms must pass
/// 0 → 1. Without it a green arm would not differ from an arm where the announce
/// did not arrive at all.
#[test]
fn a_link_receiving_a_resource_is_not_reported_as_idle() {
    let dk = [0x93u8; 64];
    let link_id = [0xC7u8; 16];
    let a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );

    assert_eq!(
        b.incoming_count(),
        0,
        "the scene did not start from an empty receiver"
    );
    assert!(
        !b.has_pending_transfers(),
        "an empty context must read as free, otherwise the gate is stuck on `true` and the \
                second arm would turn green by itself"
    );

    let adv = advertisement_declaring(4096, 0x11);
    let sealed = a.outer_seal(RESOURCE_ADV_CONTEXT, &adv.pack(0));
    let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
    assert_eq!(
        r.accepted, 1,
        "announcement not accepted — the scene did not run"
    );
    assert_eq!(
        b.incoming_count(),
        1,
        "the receiver did not open a session: nothing further to measure"
    );
    assert!(
        b.incoming_declared_bytes() > 0,
        "declared bytes not counted — the context teardown would leak from the global budget"
    );

    assert!(
        b.has_pending_transfers(),
        "Link with an incoming Resource declared free: a proof on the outgoing half would \
                tear the context down together with the receiver"
    );
}

/// TASK-270 NEW-5: a declared size near `u64::MAX` on top of an accepted
/// Resource is refused by the byte budget, not a panic of the sum.
#[test]
fn a_huge_declared_size_is_refused_without_overflow() {
    let dk = [0x5Au8; 64];
    let link_id = [0xA5u8; 16];
    let a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );
    let first = advertisement_declaring(4096, 0x21);
    let r = b.on_link_packet(
        RESOURCE_ADV_CONTEXT,
        &a.outer_seal(RESOURCE_ADV_CONTEXT, &first.pack(0)),
        0.0,
    );
    assert_eq!(r.accepted, 1, "the sum needs a nonzero first term");

    let mut huge = advertisement_declaring(4096, 0x22);
    huge.t = u64::MAX;
    let r = b.on_link_packet(
        RESOURCE_ADV_CONTEXT,
        &a.outer_seal(RESOURCE_ADV_CONTEXT, &huge.pack(0)),
        0.0,
    );
    assert_eq!(r.refused_bytes, 1);
    assert_eq!(b.incoming_count(), 1);
}

/// A stream of announces hits the count cap, not the byte budget.
///
/// The announces here are tiny on purpose: the `MAX_INCOMING_BYTES` budget
/// does not notice them, so only the session counter can stop the stream. Without
/// this separation the two arms would measure the same cap, and the second
/// would be decoration — yet they close different attacks.
#[test]
fn a_flood_of_tiny_advertisements_stops_at_the_session_cap() {
    let dk = [0x71u8; 64];
    let link_id = [0xB2u8; 16];
    let a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );

    const EXTRA: usize = 5;
    let mut refused_sessions = 0u64;
    let mut refused_other = 0u64;
    let mut accepted_counter = 0u64;
    let mut rcls = 0usize;
    for i in 0..(MAX_INCOMING_RESOURCES + EXTRA) {
        let adv = advertisement_declaring(64, i as u8);
        let sealed = a.outer_seal(RESOURCE_ADV_CONTEXT, &adv.pack(0));
        let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
        refused_sessions += r.refused_sessions;
        refused_other += r.refused_bytes + r.refused_oversize;
        accepted_counter += r.accepted;
        rcls += r
            .sends
            .iter()
            .filter(|(c, _)| *c == RESOURCE_RCL_CONTEXT)
            .count();
    }
    let accepted = b.incoming_count();

    assert_eq!(
        accepted, MAX_INCOMING_RESOURCES,
        "accepted not as many as the ceiling allows"
    );
    assert_eq!(
        refused_sessions, EXTRA as u64,
        "a refusal must be named by a NUMBER: without a counter the ceiling is visible only \
                by the absence of a transfer, which is indistinguishable from packet loss"
    );
    assert_eq!(
        refused_other, 0,
        "the wrong ceiling stopped the flow: tiny announcements must not hit either the byte \
                budget or the size"
    );
    assert_eq!(
        rcls, EXTRA,
        "every refusal must send RESOURCE_RCL: a silent refusal is discovered by the sender \
                through retransmits"
    );
    // `LINK-BUDGET-PRODUCT`: execution evidence for the receive counter.
    // Without it its zero in the snapshot would read as "there was no attack", not
    // as "the counter was not wired".
    assert_eq!(
        accepted_counter, accepted as u64,
        "the `accepted` counter diverged from the receiver map ({accepted_counter} vs \
                {accepted}) — the wiring counts something other than what happens"
    );
}

/// A dozen LARGE announces hit the byte budget, not the count.
///
/// A pair to the arm above and its discriminator: the accepted here are certainly FEWER
/// than the session cap, that is, it was the budget that stopped the stream. Without this arm
/// the cap on the count would look sufficient — yet 144 receivers at a megabyte
/// is 144 MiB per Link, that is, "the cap exists, exhaustion remains".
#[test]
fn a_few_huge_advertisements_stop_at_the_byte_budget() {
    let dk = [0x72u8; 64];
    let link_id = [0xB3u8; 16];
    let a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );

    let huge = min_resource::consts::MAX_TRANSFER_SIZE;
    let fits = MAX_INCOMING_BYTES / huge;
    let attempts = fits + 3;
    assert!(
        attempts < MAX_INCOMING_RESOURCES,
        "the scene must stay below the session ceiling, otherwise the arms measure the same \
                ceiling"
    );

    let mut refused_bytes = 0u64;
    let mut refused_other = 0u64;
    let mut accepted_counter = 0u64;
    for i in 0..attempts {
        let adv = advertisement_declaring(huge, i as u8);
        let sealed = a.outer_seal(RESOURCE_ADV_CONTEXT, &adv.pack(0));
        let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);
        refused_bytes += r.refused_bytes;
        refused_other += r.refused_sessions + r.refused_oversize;
        accepted_counter += r.accepted;
    }
    let accepted = b.incoming_count();
    assert_eq!(
        accepted_counter, accepted as u64,
        "the `accepted` counter diverged from the receiver map"
    );
    // `LINK-BUDGET-PRODUCT`: the same scene also covers the declared bytes —
    // the quantity on top of which the global budget will sit.
    assert_eq!(
        b.incoming_declared_bytes(),
        accepted * huge,
        "declared bytes diverged from what was accepted"
    );

    assert_eq!(
        accepted, fits,
        "the budget let through not as much as fits into it"
    );
    assert!(
        accepted * huge <= MAX_INCOMING_BYTES && (accepted + 1) * huge > MAX_INCOMING_BYTES,
        "accepted {accepted} × {huge} B — this is not the budget edge {MAX_INCOMING_BYTES}"
    );
    assert_eq!(
        refused_bytes,
        (attempts - fits) as u64,
        "a budget refusal must be named by a number"
    );
    assert_eq!(
        refused_other, 0,
        "the wrong thing stopped the flow — NOT the budget: large announcements must not hit \
                either the session count or the size of one"
    );
}

/// An announce larger than an honest sender can ever produce is refused,
/// and the refusal is VISIBLE.
///
/// Before this fix `accept` refused silently (`let Ok(rx) = … else
/// { return }`), that is, the cap on `total_parts`, already in place, was
/// visible to no run: zero in the report meant "not visible", not "not
/// there".
#[test]
fn an_oversized_advertisement_is_refused_out_loud() {
    let dk = [0x73u8; 64];
    let link_id = [0xB4u8; 16];
    let a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );

    let adv = advertisement_declaring(min_resource::consts::MAX_TRANSFER_SIZE + 1, 0x5C);
    let sealed = a.outer_seal(RESOURCE_ADV_CONTEXT, &adv.pack(0));
    let r = b.on_link_packet(RESOURCE_ADV_CONTEXT, &sealed, 0.0);

    assert_eq!(
        b.incoming_count(),
        0,
        "a rejected Resource must not take a slot"
    );
    assert_eq!(
        r.refused_oversize, 1,
        "a size refusal is not named by a number"
    );
    assert_eq!(
        r.refused_sessions + r.refused_bytes,
        0,
        "the refusal is attributed to the wrong reason — the counters are swapped"
    );
    assert_eq!(
        r.sends
            .iter()
            .filter(|(c, _)| *c == RESOURCE_RCL_CONTEXT)
            .count(),
        1,
        "a size refusal must also send RESOURCE_RCL"
    );
}

/// `STAGE-OVERTAKEN-BY-BODY`: a body sent while a handshake stage is in
/// flight on the Link starts only after that stage is proven — the peer
/// has then assembled the stage, and it opens the body under the session
/// the stage completed. Started concurrently, a body that overtook a
/// WELCOME with a lost part was proven undecryptable (`long_body` seed 9).
#[test]
fn a_body_waits_for_the_handshake_stage_in_flight() {
    let dk = [0x5Du8; 64];
    let link_id = [0x3Eu8; 16];
    let mut a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );
    let stage_adv = a
        .start_send_stage(&[0x57u8; 992], &[1, 2, 3, 4], &[5, 6, 7, 8])
        .expect("start_send_stage")
        .expect("not queued (serialize_outgoing off)");
    let deferred = a
        .start_send_tracked(
            &[0xB0u8; 4370],
            &[4, 3, 2, 1],
            &[8, 7, 6, 5],
            "wl-0".into(),
            1,
        )
        .expect("start_send_tracked");
    assert!(
        deferred.is_none(),
        "the body started while the stage was in flight"
    );
    assert!(
        a.tick(0.0).started.is_empty(),
        "the body started before the stage was proven"
    );

    let mut to_b: VecDeque<OutPacket> = VecDeque::from([stage_adv]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut stage_assembled = false;
    for _ in 0..10_000 {
        if let Some((ctx, p)) = to_b.pop_front() {
            let r = b.on_link_packet(ctx, &p, 0.0);
            stage_assembled |= r.completed_lxmf.is_some();
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            to_b.extend(a.on_link_packet(ctx, &p, 0.0).sends);
        } else {
            break;
        }
    }
    assert!(stage_assembled, "the stage transfer did not converge");

    let t = a.tick(0.0);
    assert_eq!(
        t.started.len(),
        1,
        "the stage is proven, the body starts now"
    );
    assert_eq!(
        t.started_tracked, 1,
        "and it counts as a started tracked send"
    );
}

/// `FILES-PULL-DUAL-PATH-STALL`: two paths between the same pair (Wi-Fi
/// AutoInterface plus a TCP relay) deliver every Link packet twice. A
/// duplicated REQ must not make the sender send its window again: over two
/// paths the sender emits exactly as many parts as over one, and the copies
/// are counted where they are dropped.
#[test]
fn a_packet_delivered_twice_is_handled_once() {
    use std::collections::VecDeque;

    // Runs one transfer where every packet arrives `copies` times; returns
    // the parts the sender emitted and the copies both sides dropped.
    let transfer = |copies: usize| -> (u64, u64) {
        let dk = [0x3Du8; 64];
        let link_id = [0x6Eu8; 16];
        let mut a = ResourceLinkContext::new(
            dk,
            link_id,
            crate::events::LinkRole::Initiator,
            min_packet::RNS_MTU,
        );
        let mut b = ResourceLinkContext::new(
            dk,
            link_id,
            crate::events::LinkRole::Responder,
            min_packet::RNS_MTU,
        );
        let data = incompressible(64 * 1024, 340);
        let adv = a
            .start_send_tracked(&data, &[1; 4], &[2; 4], "snd-dup".into(), 1)
            .expect("start_send_tracked")
            .expect("not queued");
        let mut to_b: VecDeque<OutPacket> = std::iter::repeat_n(adv, copies).collect();
        let mut to_a: VecDeque<OutPacket> = VecDeque::new();
        let (mut parts, mut dropped) = (0u64, 0u64);
        let mut completed = None;
        let mut delivered = false;
        while !(completed.is_some() && delivered) {
            if let Some((ctx, p)) = to_b.pop_front() {
                let r = b.on_link_packet(ctx, &p, 0.0);
                dropped += r.duplicate_drops;
                completed = completed.or(r.completed_lxmf);
                for s in r.sends {
                    to_a.extend(std::iter::repeat_n(s, copies));
                }
            } else if let Some((ctx, p)) = to_a.pop_front() {
                let r = a.on_link_packet(ctx, &p, 0.0);
                dropped += r.duplicate_drops;
                delivered |= r.delivered.is_some();
                for s in r.sends {
                    parts += u64::from(s.0 == RESOURCE_CONTEXT);
                    to_b.extend(std::iter::repeat_n(s, copies));
                }
            } else {
                break;
            }
        }
        assert_eq!(completed.as_deref(), Some(data.as_slice()), "assembled");
        assert!(delivered, "the sender saw the proof");
        (parts, dropped)
    };

    let (one_path, none) = transfer(1);
    let (two_paths, dropped) = transfer(2);
    assert_eq!(none, 0, "one path has nothing to drop");
    assert_eq!(
        two_paths, one_path,
        "a duplicated REQ must not resend the window"
    );
    assert!(dropped > 0, "the copies are counted where they are dropped");
}

/// TASK-375: `upgrade_progressed` marks only a step forward of an upgrade
/// transfer, so a peer that drips copies cannot keep the upgrade's silence
/// window open. Each step is followed by its two copies: the same sealed
/// packet (dropped by nonce) and the same plaintext sealed afresh (past the
/// nonce check, and a resent part or a repeated request for the router).
#[test]
fn only_a_new_step_of_an_upgrade_transfer_is_progress() {
    let dk = [0x4Bu8; 64];
    let link_id = [0x75u8; 16];
    let mut a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut b = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );
    let data = incompressible(4_000, 375);
    a.set_upgrade_gate(Vec::new());
    b.set_upgrade_gate(vec![data.len()]);

    // `to` takes the step `pkt`, then its replay and its resealed copy;
    // `from` sealed it. Returns what the step produced.
    let step_and_copies = |from: &ResourceLinkContext,
                           to: &mut ResourceLinkContext,
                           pkt: &OutPacket,
                           what: &str|
     -> ResourceRouteOutcome {
        let r = to.on_link_packet(pkt.0, &pkt.1, 0.0);
        assert!(r.upgrade_progressed, "{what}: the step itself");
        let replay = to.on_link_packet(pkt.0, &pkt.1, 0.0);
        assert_eq!(replay.duplicate_drops, 1, "{what}: the replay is seen");
        assert!(!replay.upgrade_progressed, "{what}: the replay");
        let plain = to.outer_open(pkt.0, &pkt.1).expect("opens");
        let copy = to.on_link_packet(pkt.0, &from.outer_seal(pkt.0, &plain), 0.0);
        assert!(copy.opened, "{what}: the copy opens");
        assert_eq!(
            copy.duplicate_drops, 0,
            "{what}: the copy is past the nonce"
        );
        assert!(!copy.upgrade_progressed, "{what}: the resealed copy");
        r
    };

    let adv = a
        .start_send_upgrade(&data, &[1; 4], &[2; 4])
        .expect("upgrade message starts");
    let r = step_and_copies(&a, &mut b, &adv, "advertisement");
    let req = r
        .sends
        .into_iter()
        .find(|s| s.0 == RESOURCE_REQ_CONTEXT)
        .expect("the receiver requests");
    let r = step_and_copies(&b, &mut a, &req, "request");
    let parts: Vec<OutPacket> = r
        .sends
        .into_iter()
        .filter(|s| s.0 == RESOURCE_CONTEXT)
        .collect();
    assert!(parts.len() > 1, "a window of parts, got {}", parts.len());
    step_and_copies(&a, &mut b, &parts[0], "part");

    // The rest of the transfer: assembly and proof are steps too.
    let mut to_b: std::collections::VecDeque<OutPacket> = parts[1..].iter().cloned().collect();
    let mut to_a = std::collections::VecDeque::new();
    let (mut assembled, mut proved) = (false, false);
    while let Some((from_a, (ctx, p))) = to_b
        .pop_front()
        .map(|x| (true, x))
        .or_else(|| to_a.pop_front().map(|x| (false, x)))
    {
        if from_a {
            let r = b.on_link_packet(ctx, &p, 0.0);
            if r.upgrade_message.is_some() {
                assert!(r.upgrade_progressed, "the assembly");
                assembled = true;
            }
            to_a.extend(r.sends);
        } else {
            let r = a.on_link_packet(ctx, &p, 0.0);
            if ctx == RESOURCE_PRF_CONTEXT {
                assert!(r.upgrade_progressed, "the proof");
                proved = true;
            }
            to_b.extend(r.sends);
        }
    }
    assert!(
        assembled && proved,
        "assembled {assembled}, proved {proved}"
    );
}

/// TASK-378: tick `ctx` every 0.25 s with nobody answering, from `from` up
/// to `until`; the readvertisements on the way and the tick an upgrade
/// sender's end was reported, if it was.
fn tick_silent(ctx: &mut ResourceLinkContext, from: f64, until: f64) -> (u64, Option<f64>) {
    let mut readvertised = 0;
    let mut now = from;
    while now < until {
        let t = ctx.tick(now);
        readvertised += t.readvertised;
        if t.upgrade_tx_failed {
            assert_eq!(
                t.upgrade_failure(),
                Some(crate::link::pq::LinkPqFailure::ResourceTx)
            );
            return (readvertised, Some(now));
        }
        now += 0.25;
    }
    (readvertised, None)
}

/// TASK-378: the sender of an upgrade message outlives the upgrade's silence
/// window — a 30 s cut that swallows the receiver's first request no longer
/// leaves the receiver asking a sender that gave up after the four RNS
/// advertisements — and when it does give up, the context says so once.
/// The fastest Link is the shortest horizon: `set_rtt` floors the windows.
#[test]
fn an_upgrade_sender_outlives_the_upgrade_silence_window() {
    let mut a = ResourceLinkContext::new(
        [0x4B; 64],
        [0x78; 16],
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    a.set_rtt(Some(0.001));
    a.set_upgrade_gate(Vec::new());
    a.start_send_upgrade(&incompressible(4_000, 378), &[1; 4], &[2; 4])
        .expect("upgrade message starts");
    let (readvertised, failed_at) = tick_silent(&mut a, 0.0, 600.0);
    let failed_at = failed_at.expect("the upgrade sender's end is reported");
    let window = min_ratchet::link_upgrade::LINK_PQ_UPGRADE_DEADLINE.as_secs_f64();
    assert!(
        failed_at >= window,
        "the sender gave up at {failed_at} s, inside the {window} s silence window"
    );
    assert_eq!(readvertised, u64::from(UPGRADE_ADV_RETRY_CAP));
    assert_eq!(
        tick_silent(&mut a, failed_at + 0.25, failed_at + 30.0).1,
        None,
        "reported once"
    );
}

/// TASK-378: only the end of the message the upgrade waits on is the
/// upgrade's failure. An older message is not: the peer answered it, or the
/// newer one would not exist. Nor is the current one once the peer's answer
/// to it has been admitted.
#[test]
fn only_the_unanswered_upgrade_message_fails_the_upgrade() {
    let dk = [0x4Bu8; 64];
    let link_id = [0x79u8; 16];
    let mut a = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    a.set_upgrade_gate(Vec::new());
    a.start_send_upgrade(&incompressible(4_000, 1), &[1; 4], &[2; 4])
        .expect("first message starts");
    let (_, older) = tick_silent(&mut a, 0.0, 20.0);
    assert_eq!(older, None, "the first message is still advertised");
    a.start_send_upgrade(&incompressible(4_000, 2), &[3; 4], &[4; 4])
        .expect("second message starts");
    let (_, newer) = tick_silent(&mut a, 20.0, 600.0);
    let newer = newer.expect("the newer message's end is the upgrade's");
    let (_, first_end) = {
        let mut b = ResourceLinkContext::new(
            dk,
            link_id,
            crate::events::LinkRole::Initiator,
            min_packet::RNS_MTU,
        );
        b.set_upgrade_gate(Vec::new());
        b.start_send_upgrade(&incompressible(4_000, 1), &[1; 4], &[2; 4])
            .expect("starts");
        tick_silent(&mut b, 0.0, 600.0)
    };
    assert!(
        first_end.expect("a lone message's end is reported") < newer,
        "the first message ended before the second, unreported"
    );

    // The peer's answer is admitted: the message it answers is no longer
    // waited on.
    let reply = incompressible(4_000, 3);
    let mut i = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    let mut r = ResourceLinkContext::new(
        dk,
        link_id,
        crate::events::LinkRole::Responder,
        min_packet::RNS_MTU,
    );
    i.set_upgrade_gate(vec![reply.len()]);
    r.set_upgrade_gate(Vec::new());
    i.start_send_upgrade(&incompressible(4_000, 4), &[5; 4], &[6; 4])
        .expect("I's message starts");
    let adv = r
        .start_send_upgrade(&reply, &[7; 4], &[8; 4])
        .expect("R's answer starts");
    i.on_link_packet(adv.0, &adv.1, 0.0);
    assert_eq!(tick_silent(&mut i, 0.0, 600.0).1, None);
}

/// TASK-767 (security review of the creation-order walk): the order the
/// Resource tick walks in never outgrows the maps it orders. A peer that
/// advertises and cancels (`RESOURCE_ICL`), or rejects our sends
/// (`RESOURCE_RCL`), between two ticks takes entries out of the maps at
/// sites the tick does not see; an order kept beside the maps grew with each
/// such cycle, and every insert walked it.
#[test]
fn the_walk_order_never_outgrows_the_maps() {
    const CYCLES: u32 = 200;
    let mut a = ResourceLinkState::new([0x1Du8; 64]);
    let mut b = ResourceLinkState::new([0x1Du8; 64]);
    let (mut accepted, mut rejected) = (0, 0);
    for i in 0..CYCLES {
        let (rhash, (_, adv)) = a
            .start_send(
                &incompressible(4000, i),
                &i.to_be_bytes(),
                &(!i).to_be_bytes(),
            )
            .expect("start_send");
        accepted += b.route(RESOURCE_ADV_CONTEXT, &adv, 0.0).accepted;
        b.route(RESOURCE_ICL_CONTEXT, &rhash, 0.0);
        rejected += usize::from(
            a.route(RESOURCE_RCL_CONTEXT, &rhash, 0.0)
                .rejected
                .is_some(),
        );
    }
    assert_eq!(
        (accepted as u32, rejected as u32),
        (CYCLES, CYCLES),
        "the scene: every advertisement accepted and cancelled, every send rejected"
    );
    assert_eq!(
        (a.order_entries(), b.order_entries()),
        (0, 0),
        "the walk order holds entries the maps no longer have"
    );
}
