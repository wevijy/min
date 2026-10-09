// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-SIZE-CLASS-VISIBLE` — the missing half (a): what a GABARIT-
//! SIZED (short) group-meta control message — a `min:member_block` (C4
//! retired `min:role_change`, the other class measured here) — would cost if forced onto Resource, against the
//! current single-packet path it actually takes today.
//!
//! # Why this can't be measured by running the node loop
//!
//! `node.rs`'s opportunistic-send path only calls
//! `push_group_meta_via_resource` when `min_packet::mtu::ensure_relayable`
//! REJECTS the single-packet wire (node.rs:10056-10082). A `role_change` /
//! `member_block` signed wire is short by construction (see measured sizes
//! below) and never crosses that gate — the Resource branch is dead code for
//! this message class today. There is therefore no scenario TOML that can
//! exercise it without changing production routing, which this probe is
//! explicitly not allowed to do.
//!
//! Instead this probe drives the SAME production Resource state machine the
//! node uses (`min_node::resource_session::ResourceLinkState`, the sans-io
//! core behind `push_group_meta_via_resource` / `ResourceLinkContext`) with
//! the SAME bytes `push_group_meta_via_resource` would hand it
//! (`signed_lxmf`, unmodified), over a lossless FIFO link (no transport, no
//! collision, no retry) — a best case / floor, not a worst case. The
//! opposite comparison arm (the single packet) is not simulated: its cost is
//! read directly off `min_packet::DataPacket` — one wire, one `broadcast()`
//! call, unconditionally, which is what `node.rs` already does today for
//! these messages.
//!
//! # Methodology
//!
//! * Real wire bytes, not synthetic ones: `min_lxmf::build_member_block`,
//!   same as `node/command.rs:2739` builds for the real fan-out.
//! * 5 payload variants per message class (varying `group_id`, target,
//!   role/blocked, timestamp) — not RNG seeds: this drive loop is
//!   deterministic (no simulated loss/jitter), so variance here checks
//!   "does size class hold across realistic inputs", not sampling noise.
//! * Frame count = every `(context, bytes)` tuple handed from one side's
//!   `route()`/`start_send()` to the other, counted at the point it is
//!   queued for delivery — i.e. actual wire transmissions, same accounting
//!   unit as `group_meta_arms.rs`'s `tx_by_ctx` (one broadcast = one frame).
//! * Completion = the SENDER side sees `RouterOut::delivered` (i.e. it
//!   received and processed the receiver's proof), not just the receiver
//!   assembling the payload — the full round trip, matching what
//!   `push_group_meta_via_resource`'s caller would wait for.
//!
//! # Boundary (stated, not hidden)
//!
//! This is a **lossless floor**. No packet loss, no RTT-driven retransmit,
//! no window contention, no collision retry (`attempt in 0..3` in
//! `push_group_meta_via_resource` is about starting the transfer at all, not
//! measured here). Real mesh conditions can only make Resource cost MORE
//! relative to a single packet, never less — a single dropped frame anywhere
//! in ADV/REQ/PART/PRF adds a full `part_rtx_timeout` round trip on top of
//! this floor, whereas the single-packet path either arrives in one
//! broadcast or doesn't (no in-protocol retry at this layer either way). The
//! ratio below is therefore a lower bound on how much more Resource costs a
//! short message, not an average.
//!
//! # How to run
//!
//! ```text
//! cargo run -p min-node --example group_meta_short_resource_cost
//! ```

#![allow(clippy::print_stdout)]

use std::collections::VecDeque;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::resource_session::{OutPacket, ResourceLinkState};
use min_packet::mtu;
use min_packet::resource::{
    RESOURCE_ADV_CONTEXT, RESOURCE_CONTEXT, RESOURCE_HMU_CONTEXT, RESOURCE_ICL_CONTEXT,
    RESOURCE_PRF_CONTEXT, RESOURCE_RCL_CONTEXT, RESOURCE_REQ_CONTEXT,
};

/// Same shared Link session key on both sides — a Resource-over-Link
/// transfer always has one key, derived once per Link (S4 wire crypto).
const LINK_KEY: [u8; 64] = [0x77u8; 64];

fn ctx_label(ctx: u8) -> &'static str {
    match ctx {
        RESOURCE_ADV_CONTEXT => "ADV",
        RESOURCE_REQ_CONTEXT => "REQ",
        RESOURCE_CONTEXT => "PART",
        RESOURCE_HMU_CONTEXT => "HMU",
        RESOURCE_PRF_CONTEXT => "PRF",
        RESOURCE_ICL_CONTEXT => "ICL",
        RESOURCE_RCL_CONTEXT => "RCL",
        other => {
            // Printed only when the class counter refuses — a fresh
            // context byte that is absent from the list above.
            println!("  !! unknown context byte {other}");
            "?"
        }
    }
}

/// Pump `payload` through a Resource over TWO `ResourceLinkState`
/// (a shared session key, like one Link) over a FIFO without loss and without RTT jitter
/// (`step` — a fixed clock step, only so that `now` grows monotonically).
/// Returns the frames in order `(context, len)` and confirms that the body
/// arrived byte for byte.
fn drive_to_completion(payload: &[u8], tag: u8, step: f64) -> Vec<(u8, usize)> {
    let mut a = ResourceLinkState::new(LINK_KEY);
    let mut b = ResourceLinkState::new(LINK_KEY);

    let (_rhash, first) = a
        .start_send(payload, &[tag; 4], &[tag ^ 0xFF; 4])
        .expect("start_send");

    let mut frames: Vec<(u8, usize)> = Vec::new();
    let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut now = 0.0f64;
    let mut assembled: Option<Vec<u8>> = None;

    for _ in 0..1_000_000 {
        now += step;
        if let Some((ctx, p)) = to_b.pop_front() {
            frames.push((ctx, p.len()));
            let r = b.route(ctx, &p, now);
            if let Some((_h, data)) = r.completed {
                assembled = Some(data);
            }
            to_a.extend(r.sends);
        } else if let Some((ctx, p)) = to_a.pop_front() {
            frames.push((ctx, p.len()));
            let r = a.route(ctx, &p, now);
            to_b.extend(r.sends);
            if r.delivered.is_some() {
                // The sender saw the proof — the full circle is complete, exactly what
                // the caller `push_group_meta_via_resource` is waiting for.
                let data = assembled.expect("delivered without completed on the receiver?!");
                assert_eq!(data, payload, "body must arrive byte-for-byte");
                return frames;
            }
        } else {
            panic!(
                "both queues are empty but delivered never arrived — transfer stalled (frames \
                    collected: {})",
                frames.len()
            );
        }
    }
    panic!("loop exhausted (1_000_000 steps) without delivered");
}

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

struct Case {
    label: &'static str,
    signed_lxmf: Vec<u8>,
}

fn member_block_cases() -> Vec<Case> {
    let alice = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&PrivateIdentity::generate());
    (0u8..5)
        .map(|i| {
            let group_id = [0x50u8 + i; 16];
            let target = [0x11u8 + i; ADDRESS_LEN];
            let blocked = i % 2 == 0;
            let signed_lxmf = min_lxmf::build_member_block(
                &alice,
                bob_dest,
                1_700_100_000.0 + i as f64,
                &group_id,
                &target,
                blocked,
            );
            Case {
                label: "member_block",
                signed_lxmf,
            }
        })
        .collect()
}

fn main() {
    println!(
        "Resource SDU (LINK_MDU) = {} B; single-packet budget (ORIGINATOR_WIRE_MAX) = {} B",
        min_resource::consts::SDU,
        mtu::ORIGINATOR_WIRE_MAX,
    );
    assert_eq!(
        min_resource::consts::SDU,
        mtu::LINK_MDU,
        "Resource SDU must match LINK_MDU (the same invariant as in wire_group_meta_budget.rs)"
    );

    let mut all_frame_counts: Vec<usize> = Vec::new();

    for case in member_block_cases() {
        let recipient = PrivateIdentity::generate();
        let dest = lxmf_dest(&recipient);
        // The single packet a send would take: the envelope under a pair
        // (TASK-170 §8), a fixture seed — its length is what counts.
        let envelope =
            min_crypto::pair_envelope::seal(&recipient.public(), &[0x5E; 32], &case.signed_lxmf);
        let single_packet_wire =
            min_packet::DataPacket::new(dest, envelope, min_packet::CONTEXT_NONE).to_bytes();

        let under_budget = mtu::ensure_relayable(&single_packet_wire).is_ok();

        let tag = (all_frame_counts.len() as u8).wrapping_add(1);
        let frames = drive_to_completion(&case.signed_lxmf, tag, 0.01);

        let mut counts: std::collections::BTreeMap<&'static str, usize> = Default::default();
        for (ctx, _) in &frames {
            *counts.entry(ctx_label(*ctx)).or_insert(0) += 1;
        }
        let total_bytes: usize = frames.iter().map(|(_, len)| len).sum();

        println!(
            "\n=== {} #{} ===",
            case.label,
            all_frame_counts.len() % 5 + 1
        );
        println!(
            "  signed_lxmf = {} B; single-packet wire = {} B; under the single-packet budget \
                (ORIGINATOR_WIRE_MAX)? {}",
            case.signed_lxmf.len(),
            single_packet_wire.len(),
            under_budget,
        );
        println!(
            "  Resource (best case, no losses): {} frames, {} B on the wire, composition {:?}",
            frames.len(),
            total_bytes,
            counts,
        );
        println!(
            "  comparison: 1 packet ({} B, 1 frame) vs Resource ({} frames) — ×{:.1} frames, \
                ×{:.2} bytes",
            single_packet_wire.len(),
            frames.len(),
            frames.len() as f64 / 1.0,
            total_bytes as f64 / single_packet_wire.len() as f64,
        );

        assert!(
            under_budget,
            "{} must be GABARIT-SIZED (short) — otherwise it is not the class that the \
                GROUP-META-SIZE-CLASS-VISIBLE question is about",
            case.label,
        );
        all_frame_counts.push(frames.len());
    }

    println!("\n=== total ===");
    let min = all_frame_counts.iter().min().unwrap();
    let max = all_frame_counts.iter().max().unwrap();
    println!(
        "  Resource frames for a short meta: min={min} max={max} (n={} runs — member_block, 5 \
            variants; comparison everywhere against 1 frame/packet)",
        all_frame_counts.len(),
    );
    println!(
        "  this is the BEST case (no losses, no RTT retransmit) — a real network only increases \
            this number, and a single packet has no comparable retry mechanism at this layer at \
            all."
    );
}
