//! `GROUP-META-SIZE-CLASS-VISIBLE` — the missing half (a): what a GABARIT-
//! SIZED (short) group-meta control message — a `min:role_change` or
//! `min:member_block` — would cost if forced onto Resource, against the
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
//! * Real wire bytes, not synthetic ones: `min_lxmf::build_role_change` /
//!   `build_member_block`, same as `node/command.rs:2494` /
//!   `node/command.rs:2739` build for the real fan-out.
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
            // Печатается только при отказе счётчика класса — свежий
            // context-байт, которого нет в перечне выше.
            println!("  !! неизвестный context-байт {other}");
            "?"
        }
    }
}

/// Прокачать `payload` через Resource поверх ДВУХ `ResourceLinkState`
/// (общий session key — как один Link) по FIFO без потерь и без RTT-джиттера
/// (`step` — фиксированный шаг часов, только чтобы `now` монотонно рос).
/// Возвращает кадры по порядку `(context, len)` и подтверждает, что тело
/// приехало байт-в-байт.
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
                // Отправитель увидел proof — полный круг завершён, ровно то,
                // чего ждёт вызывающий `push_group_meta_via_resource`.
                let data = assembled.expect("delivered без completed на приёмнике?!");
                assert_eq!(data, payload, "тело обязано доехать байт-в-байт");
                return frames;
            }
        } else {
            panic!(
                "обе очереди пусты, но delivered не пришёл — transfer завис \
                 (кадров собрано {})",
                frames.len()
            );
        }
    }
    panic!("петля исчерпана (1_000_000 шагов) без delivered");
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

fn role_change_cases() -> Vec<Case> {
    let alice = PrivateIdentity::generate();
    let bob_dest = lxmf_dest(&PrivateIdentity::generate());
    (0u8..5)
        .map(|i| {
            let group_id = [0x40u8 + i; 16];
            let target = [0x07u8 + i; ADDRESS_LEN];
            let role = 1 + (i % 3); // Member/Admin/Owner byte range, mirrors roles.rs
            let signed_lxmf = min_lxmf::build_role_change(
                &alice,
                bob_dest,
                1_700_000_000.0 + i as f64,
                &group_id,
                &target,
                role,
            );
            Case {
                label: "role_change",
                signed_lxmf,
            }
        })
        .collect()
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
        "Resource SDU (LINK_MDU) = {} Б; бюджет одного пакета (ORIGINATOR_WIRE_MAX) = {} Б",
        min_resource::consts::SDU,
        mtu::ORIGINATOR_WIRE_MAX,
    );
    assert_eq!(
        min_resource::consts::SDU,
        mtu::LINK_MDU,
        "SDU Resource'а обязан совпасть с LINK_MDU (тот же инвариант, что в wire_group_meta_budget.rs)"
    );

    let mut all_frame_counts: Vec<usize> = Vec::new();

    for case in role_change_cases().into_iter().chain(member_block_cases()) {
        let recipient = PrivateIdentity::generate();
        let dest = lxmf_dest(&recipient);
        let (single_packet_wire, _) = min_node::sender::build_datapacket_from_raw_lxmf(
            &recipient.public(),
            dest,
            &case.signed_lxmf,
        )
        .expect("single-packet wire builds");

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
            "  signed_lxmf = {} Б; single-packet wire = {} Б; \
             под бюджетом одного пакета (ORIGINATOR_WIRE_MAX)? {}",
            case.signed_lxmf.len(),
            single_packet_wire.len(),
            under_budget,
        );
        println!(
            "  Resource (лучший случай, без потерь): {} кадров, {} Б на проводе, состав {:?}",
            frames.len(),
            total_bytes,
            counts,
        );
        println!(
            "  сравнение: 1 пакет ({} Б, 1 кадр) против Resource ({} кадров) — \
             ×{:.1} кадров, ×{:.2} байт",
            single_packet_wire.len(),
            frames.len(),
            frames.len() as f64 / 1.0,
            total_bytes as f64 / single_packet_wire.len() as f64,
        );

        assert!(
            under_budget,
            "{} обязан быть GABARIT-SIZED (short) — иначе это не тот класс, \
             который задаёт вопрос GROUP-META-SIZE-CLASS-VISIBLE",
            case.label,
        );
        all_frame_counts.push(frames.len());
    }

    println!("\n=== итог ===");
    let min = all_frame_counts.iter().min().unwrap();
    let max = all_frame_counts.iter().max().unwrap();
    println!(
        "  кадров Resource на короткую мету: min={min} max={max} (n={} прогонов — \
         role_change + member_block, по 5 вариантов каждый; сравнение всюду \
         против 1 кадра/пакета)",
        all_frame_counts.len(),
    );
    println!(
        "  это ЛУЧШИЙ случай (без потерь, без RTT-ретрансмита) — реальная сеть \
         только увеличивает это число, а у одного пакета сравнимого механизма \
         повтора на этом слое нет вовсе."
    );
}
