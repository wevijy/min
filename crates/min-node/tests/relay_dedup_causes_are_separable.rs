// SPDX-License-Identifier: Apache-2.0
//! `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES` — a MEASUREMENT OF THE PREMISE (no fix here).
//!
//! One question: is the case reachable on the production relay path, where
//! `compute_packet_hash` returns `None`? Today this case is merged with a
//! genuine duplicate — for Data via `fresh = false`, for an announce literally via
//! `AnnounceRelay::Duplicate`.
//!
//! The instrument is an exhaustive corpus over the packet parameter space. Packets
//! pass a round-trip through parsing: only what could really have
//! arrived from the wire is counted.
//!
//! **A positive control is mandatory.** A separate entry shows that
//! `compute_packet_hash` can return `None` at all; without it a zero across the
//! corpus would mean "the instrument is broken", not "the case cannot happen".

#![allow(clippy::print_stdout)]

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::relay::{prepare_relayed_announce, prepare_relayed_data};
use min_packet::{compute_packet_hash, AnnouncePacket, DataPacket};

const OUR_ID: [u8; ADDRESS_LEN] = [0x9A; ADDRESS_LEN];

/// A pair "examined / came out None" — the examined counter is mandatory.
#[derive(Default, Debug)]
struct Tally {
    examined: usize,
    parsed: usize,
    none: usize,
}

#[test]
fn compute_packet_hash_can_return_none_at_all() {
    // POSITIVE CONTROL of the instrument: without it the zeros below are unreadable.
    assert_eq!(compute_packet_hash(&[]), None, "empty buffer");
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let full = DataPacket::new(dest.hash, vec![0x5A; 64], 0).to_bytes();
    // Truncate a real frame to a length certainly shorter than the threshold.
    let cut = &full[..10.min(full.len())];
    assert_eq!(
        compute_packet_hash(cut),
        None,
        "a truncated frame must yield None — otherwise the instrument cannot tell them apart"
    );
    println!("положительный контроль: None получен на 2 входах из 2");
}

#[test]
fn data_relay_corpus_never_unhashable() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let mut t = Tally::default();

    for token_len in 0..=96usize {
        for link_target in [false, true] {
            for incoming_relayed in [false, true] {
                t.examined += 1;
                let token = vec![0x5A; token_len];
                let mut d = if link_target {
                    DataPacket::new_for_link([0x7C; 16], token, 0)
                } else {
                    DataPacket::new(dest.hash, token, 0)
                };
                if incoming_relayed {
                    d.transport_id = Some([0x11; ADDRESS_LEN]);
                }
                // Round-trip: count only what would pass parsing from the wire.
                let Ok(incoming) = DataPacket::from_bytes(&d.to_bytes()) else {
                    continue;
                };
                t.parsed += 1;
                let relayed = prepare_relayed_data(&incoming, OUR_ID)
                    .expect("hops = 0, the ceiling has nothing to do with it here");
                if compute_packet_hash(&relayed.to_bytes()).is_none() {
                    t.none += 1;
                    println!(
                        "  None: token_len={token_len} link={link_target} relayed_in={incoming_relayed}"
                    );
                }
            }
        }
    }

    println!(
        "Data: рассмотрено {} / разобралось {} / None {}",
        t.examined, t.parsed, t.none
    );
    assert!(
        t.parsed > 0,
        "no case was decided — the instrument did not run"
    );
    assert_eq!(
        t.none, 0,
        "on the live relay path None IS reachable — there are two causes"
    );
}

#[test]
fn announce_relay_corpus_never_unhashable() {
    let mut t = Tally::default();
    for app_len in 0..=64usize {
        t.examined += 1;
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let a = AnnouncePacket::build(&id, &dest, [3u8; 10], &vec![0x41; app_len]);
        let Ok(incoming) = AnnouncePacket::from_bytes(&a.to_bytes()) else {
            continue;
        };
        t.parsed += 1;
        let relayed = prepare_relayed_announce(&incoming, OUR_ID)
            .expect("hops = 0, the ceiling has nothing to do with it here");
        if compute_packet_hash(&relayed.to_bytes()).is_none() {
            t.none += 1;
            println!("  None: app_len={app_len}");
        }
    }
    println!(
        "Announce: рассмотрено {} / разобралось {} / None {}",
        t.examined, t.parsed, t.none
    );
    assert!(
        t.parsed > 0,
        "no case was decided — the instrument did not run"
    );
    assert_eq!(
        t.none, 0,
        "on the live relay path None IS reachable — there are two causes"
    );
}

/// Threshold length inside `compute_packet_hash` for HEADER_2 — **as a literal**:
/// 2 (flags + hops) + 24 (`transport_id`, which the relay always sets) + 16
/// (minimum possible address field = `link_id`) + 1 (context).
///
/// A literal, not a constant name: binding by name would follow the value and
/// on an address-width change would not turn red (the same argument as for the hop ceiling in
/// `relay_hop_gates_uniform.rs`).
const HASH_THRESHOLD_HEADER2: usize = 43;

/// The shortest frame the relay is capable of emitting for Data at all —
/// as a literal. Less than this number the production path does not produce, and this is
/// exactly why
/// `Unhashable` has no counter.
///
/// The number was MEASURED by the instrument below, not derived: my derivation "2 + 24 + 16 + 41"
/// gave 83, the test showed 84 — the context byte after the address
/// field was not accounted for. The margin to the threshold only grew as a result (84 against 43).
const SHORTEST_RELAYED_DATA: usize = 84;

/// The unreachability guard: it holds the decision "we do not introduce a counter".
///
/// It checks TWO things, and both are needed: where exactly the threshold sits (otherwise the
/// margin would be computed from an invented number) and what the shortest production frame is.
/// If the address width, the frame layout or the threshold changes — it turns red, and the
/// decision must be reconsidered, not inherited silently.
#[test]
fn unhashable_stays_out_of_reach_of_any_real_frame() {
    // Threshold: HEADER_2 is set by the high bits of the flags (`(flags >> 6) & 0b11`).
    let mut buf = vec![0u8; HASH_THRESHOLD_HEADER2];
    buf[0] = 0x40;
    assert!(
        compute_packet_hash(&buf).is_some(),
        "at the threshold {HASH_THRESHOLD_HEADER2} the hash must be counted"
    );
    assert_eq!(
        compute_packet_hash(&buf[..HASH_THRESHOLD_HEADER2 - 1]),
        None,
        "one byte shorter than the threshold the hash must not be counted — the threshold is not where it is recorded"
    );

    // The shortest production frame: enumerate the same space as the corpus,
    // and take the minimum over the RELAYED bytes.
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let mut shortest = usize::MAX;
    let mut examined = 0usize;
    for token_len in 0..=96usize {
        for link_target in [false, true] {
            examined += 1;
            let token = vec![0x5A; token_len];
            let d = if link_target {
                DataPacket::new_for_link([0x7C; 16], token, 0)
            } else {
                DataPacket::new(dest.hash, token, 0)
            };
            let Ok(incoming) = DataPacket::from_bytes(&d.to_bytes()) else {
                continue;
            };
            let relayed = prepare_relayed_data(&incoming, OUR_ID)
                .expect("hops = 0, the ceiling has nothing to do with it here")
                .to_bytes();
            shortest = shortest.min(relayed.len());
        }
    }
    println!("порог {HASH_THRESHOLD_HEADER2}, кратчайший релеенный кадр {shortest} (из {examined} кандидатов)");
    assert_eq!(
        shortest, SHORTEST_RELAYED_DATA,
        "the frame layout changed — the margin to the threshold is derived again"
    );
    assert!(
        shortest >= HASH_THRESHOLD_HEADER2,
        "a live frame became shorter than the threshold — `Unhashable` is REACHABLE, the counter is needed"
    );
}
