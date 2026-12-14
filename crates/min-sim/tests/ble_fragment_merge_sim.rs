// SPDX-License-Identifier: Apache-2.0
//! TASK-652 p.7: what a lost BLE fragment costs the packets after it.
//!
//! The simulator's BLE loss is per packet: `LossModel::PerFragment` loses a
//! packet of `n` fragments with `1 − (1 − p)^n`, each packet on its own. The
//! field's reassembler (`min_transport::ble::fragment`) keys a buffer by the
//! sender and the fragment count, so after a lost fragment the next packet
//! of the same count, within two seconds, lands in the same buffer. This
//! arm runs the real fragmenter and reassembler over a stream of packets
//! with independent fragment loss and counts what comes out whole.

#![allow(clippy::print_stdout)]

use std::time::{Duration, Instant};

use min_sim::LossModel;
use min_transport::ble::fragment::{BleFragmenter, BleReassembler, SenderId, TYPE_START};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

/// GATT MTU of the `ble` preset (`min_sim::presets::BLE_MTU`).
const GATT_MTU: u16 = 185;
/// Fragment loss of the `ble` preset.
const P_FRAG: f64 = 0.02;
/// Packets per stream.
const PACKETS: usize = 10_000;
/// Between two fragments on the air: one connection interval or less.
const FRAGMENT_GAP: Duration = Duration::from_millis(5);

/// What a stream of same-length packets became at the reassembler.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Outcome {
    whole: usize,
    chimeras: usize,
}

/// `start_resets`: the arm of the proposed transport fix, emulated here —
/// a first fragment drops what the sender's buffers hold. TASK-741 put the
/// fix in the reassembler, so both arms now print the same.
fn stream(len: usize, seed: u64, start_resets: bool) -> Outcome {
    let frag = BleFragmenter::new(GATT_MTU);
    let mut reasm = BleReassembler::new();
    let peer: SenderId = [0x5A; min_identity::ADDRESS_LEN];
    let mut rng = StdRng::seed_from_u64(seed);
    let t0 = Instant::now();
    let mut at = Duration::ZERO;
    let mut out = Outcome {
        whole: 0,
        chimeras: 0,
    };
    for i in 0..PACKETS {
        // Every packet differs, as sealed packets do.
        let packet: Vec<u8> = (0..len)
            .map(|b| (i * 31 + b * 7) as u8 ^ (i >> 8) as u8)
            .collect();
        for f in frag.fragment_packet(&packet) {
            at += FRAGMENT_GAP;
            if rng.random_bool(P_FRAG) {
                continue;
            }
            if start_resets && f[0] == TYPE_START {
                reasm.clear_peer(peer);
            }
            if let Ok(Some(got)) = reasm.receive_fragment_at(&f, peer, t0 + at) {
                if got == packet {
                    out.whole += 1;
                } else {
                    out.chimeras += 1;
                }
            }
        }
    }
    out
}

/// Loss share of the stream against the simulator's per-packet model.
fn compare(len: usize, start_resets: bool) -> (f64, f64, Outcome) {
    let frag = BleFragmenter::new(GATT_MTU);
    let n = frag.fragment_packet(&vec![0; len]).len();
    let model = LossModel::PerFragment {
        frag_payload: frag.payload_size(),
        p_frag: P_FRAG,
    }
    .packet_loss_p(len);
    let o = stream(len, 652, start_resets);
    let field = 1.0 - o.whole as f64 / PACKETS as f64;
    println!(
        "len {len} B, {n} fragments, start_resets={start_resets}: lost {field:.4} at the \
         reassembler, {model:.4} in the model; {} whole, {} chimeras of {PACKETS}",
        o.whole, o.chimeras
    );
    (field, model, o)
}

/// TASK-652 p.7 arm, run by hand: prints the loss of both lengths.
#[test]
#[ignore = "measurement arm, TASK-652 p.7; prints"]
fn measure_fragment_loss_against_the_model() {
    for start_resets in [false, true] {
        for len in [499, 187] {
            compare(len, start_resets);
        }
    }
}
