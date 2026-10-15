// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-SIZE-CLASS-VISIBLE` — half (b): what it costs, per group
//! participant, to raise the secure 1-1 session `push_group_meta_via_resource`
//! requires (`RatchetRegistry::established_link_id`, `node.rs:10169`) before
//! it can push a short group-meta control message (`role_change` /
//! `member_block`) to that participant over Resource-over-Link.
//!
//! # Why this is measured separately from half (a)
//!
//! Half (a) (`group_meta_short_resource_cost.rs`) measured the cost of the
//! Resource transfer of the SHORT META ITSELF, assuming a Link session
//! already exists (`LINK_KEY = [0x77; 64]` there is a fixture, not a derived
//! key). It does not answer what it costs to GET a session established with
//! each of N group members in the first place — the thing
//! `established_link_id` gates on. That number existed only as a byproduct
//! of a different measurement (`min-sim/examples/group_meta_arms.rs`'s
//! `control-nogroup` arm: `Ratchet 135 + Lrrtt 25 + LinkRequest 25 +
//! LinkProof 25 = 210 frames / 5 seeds / 5 members = 8.4 frames/participant`),
//! and that number bundles several different things (transport-Link
//! handshake, MLS/PQXDH-ratchet handshake, an automatic RTT probe that
//! `push_group_meta_via_resource` does not require, and the warm-up 1-1
//! APPLICATION message itself). This probe isolates and re-measures the
//! handshake alone, component by component.
//!
//! # A finding this probe made, not assumed
//!
//! The FIRST version of this probe wrapped each ratchet handshake stage
//! (`BUNDLE_REQUEST`/`RESPONSE_AND_KP`/`WELCOME`) into a single raw
//! `DataPacket` and measured that. It compiled and ran, and it was WRONG: the
//! real `plain` payloads (this build carries the ML-KEM-1024 hybrid PQXDH
//! material — `WIRE-CRYPTO-2`) are 1.6-2.0 KB, several times `LINK_MDU`
//! (414 B). Production never sends a frame like that —
//! `node.rs::oversized_handshake_stage` catches exactly this case and routes
//! the stage through Resource instead (`node.rs::send_ratchet_stage`,
//! ~4682-4734). This probe was corrected to mirror that branch for real
//! (§Methodology below); the first, wrong, single-frame number is not
//! reported anywhere in this file's output.
//!
//! # Methodology (same as half (a): direct drive of production structures)
//!
//! * **Transport Link.** [`min_node::link::initiator::build_direct_link_request`]
//!   is the SAME function all six production initiator call sites use.
//!   [`min_node::handlers::handle_incoming_link_request`] is the SAME
//!   function `node/recv_link.rs` dispatches an incoming `LinkRequest` to —
//!   driven for real here against a capturing `Transport` stub
//!   (`TapTransport`, mirrors `node/tests.rs`'s private `TapTransport`) to
//!   get the real `LinkProof` wire bytes it sends.
//!   [`min_node::link::initiator::complete_initiated_link`] derives the real
//!   session key from the real LP, exactly as `node.rs`'s six initiator
//!   sites do.
//! * **Ratchet/MLS session, raw path.** [`min_node::ratchet_session::
//!   RatchetRegistry`] (`start_initiator` → `on_link_established_as_initiator`
//!   → `on_link_message`) is the exact state machine `node.rs` drives,
//!   wrapped with the real `wrap_for_ratchet` and framed with the real
//!   `DataPacket::new_for_link(.., CONTEXT_RATCHET)` — this is the path
//!   `node.rs::send_ratchet_stage` takes when a stage fits in one frame, and
//!   the same call sequence `node/tests.rs::established_sender` (private,
//!   same-crate test) already exercises.
//! * **Ratchet/MLS session, oversized path (the one actually taken here).**
//!   When `plain.len() > LINK_MDU`, `node.rs::send_ratchet_stage` sends a raw
//!   announce marker (`F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`, BUNDLE_REQUEST
//!   only — the one stage the receiver has no `dest_for_link` for yet) and
//!   then drives the stage through
//!   [`min_node::resource_session::ResourceLinkState`] — the SAME sans-io
//!   Resource state machine half (a) drives directly, fed
//!   `min_node::ratchet_session::wrap_handshake_resource(plain)` (the exact
//!   wrapper `send_ratchet_stage` applies). The receiving side then calls
//!   [`min_node::ratchet_session::RatchetRegistry::
//!   on_resource_handshake_message`] — the exact function `node.rs` calls
//!   for a Resource-delivered handshake stage. This probe's own
//!   `drive_resource_transfer` helper is a straight copy of half (a)'s
//!   `drive_to_completion` (same accounting: one `(context, bytes)` tuple per
//!   wire transmission, lossless FIFO, no RTT jitter).
//! * **LRRTT.** [`min_node::link::state::build_lrrtt_packet`] is the same
//!   helper `node.rs`'s `note_and_send_link_rtt` calls, UNCONDITIONALLY,
//!   right after LP, from all six initiator call sites — included as a
//!   SEPARATE, labelled line because it is automatic in production but NOT a
//!   precondition of `push_group_meta_via_resource` (the gate reads
//!   `established_link_id` and `derived_key`/`role` only; `rtt()` feeds
//!   Resource retransmit timing, not the go/no-go — `node.rs:10169-10186`).
//! * **WELCOME.** The MLS handshake's third stage. The initiator reaches
//!   `Established` (and `push_group_meta_via_resource` becomes usable for
//!   it) already at RESPONSE_AND_KP — WELCOME is returned by the SAME
//!   `on_link_message`/`on_resource_handshake_message` call alongside
//!   `Established` (`ratchet_session.rs:1017-1027`) and is what production
//!   code actually sends in the same turn. Reported separately because the
//!   initiator's own gate does not wait for it, but bob cannot decrypt
//!   anything the owner then sends without it.
//!
//! # Boundary (stated, not hidden)
//!
//! Lossless floor, same as half (a): no LR/LP loss, no dropped handshake
//! stage or Resource part, no retransmit, no collision. A single dropped
//! frame anywhere in this chain adds a full handshake-stage retransmit
//! (`HS_RETRANSMIT_BASE` backoff, up to `HS_RETRANSMIT_MAX_ATTEMPTS`) or a
//! Resource ARQ round trip; real mesh conditions can only make this MORE
//! expensive, never less. This probe also does not model concurrent-init
//! tiebreak, rekey, or restore-LR — different code paths for a session that
//! already existed once.
//!
//! # How to run
//!
//! ```text
//! cargo run -p min-node --example group_meta_link_session_cost
//! ```

#![allow(clippy::print_stdout)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::clock::Clock;
use min_node::handlers::handle_incoming_link_request;
use min_node::link::initiator::{build_direct_link_request, complete_initiated_link};
use min_node::link::state::{build_lrrtt_packet, LinkRegistry};
use min_node::ratchet_session::{
    wrap_for_ratchet, wrap_handshake_resource, RatchetAction, RatchetRegistry,
};
use min_node::resource_session::{OutPacket, ResourceLinkState};
use min_packet::link::LinkProof;
use min_packet::resource::{
    RESOURCE_ADV_CONTEXT, RESOURCE_CONTEXT, RESOURCE_HMU_CONTEXT, RESOURCE_ICL_CONTEXT,
    RESOURCE_PRF_CONTEXT, RESOURCE_RCL_CONTEXT, RESOURCE_REQ_CONTEXT,
};
use min_packet::{DataPacket, CONTEXT_RATCHET};
use min_transport::{Transport, TransportAddr, TransportEvent};

/// Captures everything that the production `handle_incoming_link_request` actually
/// sends (`transport.send_to`), and sends nowhere itself — the same technique as the
/// private `TapTransport` in `node/tests.rs::
/// group_meta_resource_push` (not reachable from here: the example does not share with it
/// the module, `cfg(test)` code is not linked into the library).
#[derive(Default, Clone)]
struct TapTransport {
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl TapTransport {
    fn drain(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.sent.lock().expect("mutex"))
    }
}

impl Transport for TapTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> std::io::Result<()> {
        self.sent.lock().expect("mutex").push(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        None
    }
}

fn lxmf_dest(pid: &PrivateIdentity) -> Destination {
    Destination::single_input(&pid.public(), "lxmf", &["delivery"]).expect("destination")
}

fn ctx_label(ctx: u8) -> &'static str {
    match ctx {
        RESOURCE_ADV_CONTEXT => "ADV",
        RESOURCE_REQ_CONTEXT => "REQ",
        RESOURCE_CONTEXT => "PART",
        RESOURCE_HMU_CONTEXT => "HMU",
        RESOURCE_PRF_CONTEXT => "PRF",
        RESOURCE_ICL_CONTEXT => "ICL",
        RESOURCE_RCL_CONTEXT => "RCL",
        _ => "?",
    }
}

/// A direct copy of half (a)'s `drive_to_completion`
/// (`group_meta_short_resource_cost.rs`): pump `payload` through a Resource
/// over TWO `ResourceLinkState` (a shared session key, like one Link) over a
/// FIFO without loss and without RTT jitter. Returns the frames in order
/// `(context, len)` and confirms that the body arrived byte for byte.
fn drive_resource_transfer(payload: &[u8], link_key: [u8; 64], tag: u8) -> Vec<(u8, usize)> {
    let mut a = ResourceLinkState::new(link_key);
    let mut b = ResourceLinkState::new(link_key);

    let (_rhash, first) = a
        .start_send(payload, &[tag; 4], &[tag ^ 0xFF; 4])
        .expect("start_send");

    let mut frames: Vec<(u8, usize)> = Vec::new();
    let mut to_b: VecDeque<OutPacket> = VecDeque::from([first]);
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();
    let mut now = 0.0f64;
    let mut assembled: Option<Vec<u8>> = None;

    for _ in 0..1_000_000 {
        now += 0.01;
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
                let data = assembled.expect("delivered without completed on the receiver?!");
                assert_eq!(data, payload, "Resource payload must arrive byte-for-byte");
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

/// A frame actually sent onto the "air" — with a label saying what it is, and whether it
/// is part of the precondition of `push_group_meta_via_resource` (`established_link_id` +
/// `derived_key`/`role`), or goes out in the same operation but the gate does not
/// ask about it (Lrrtt, WELCOME).
struct Frame {
    label: String,
    bytes: usize,
    gates_push: bool,
}

/// Send one handshake stage EXACTLY by the route that `node.rs::send_ratchet_stage`
/// uses: as a raw single frame if `plain` fits under `LINK_MDU`, otherwise (only for
/// BUNDLE_REQUEST) a raw announce marker + the stage itself as a Resource. Puts all
/// frames actually sent into `frames`; returns `true` if it went as a Resource (the
/// calling code decides which method to feed the receiving side with).
#[allow(clippy::too_many_arguments)]
fn send_stage(
    frames: &mut Vec<Frame>,
    link_id: [u8; 16],
    link_key: [u8; 64],
    dir: u8,
    wrapper_flags: u8,
    plain: &[u8],
    stage_name: &str,
    needs_announce: bool,
    gates_push: bool,
    resource_tag: u8,
) -> bool {
    if plain.len() <= min_packet::mtu::LINK_MDU {
        let wire = wrap_for_ratchet(plain, &link_id, dir, wrapper_flags, &link_key);
        let pkt = DataPacket::new_for_link(link_id, wire, CONTEXT_RATCHET);
        frames.push(Frame {
            label: format!("{stage_name} (raw, fits under LINK_MDU)"),
            bytes: pkt.to_bytes().len(),
            gates_push,
        });
        return false;
    }
    if needs_announce {
        let marker = wrap_for_ratchet(
            &[],
            &link_id,
            dir,
            min_crypto::wrapper::flags::F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
            &link_key,
        );
        let marker_pkt = DataPacket::new_for_link(link_id, marker, CONTEXT_RATCHET);
        frames.push(Frame {
            label: format!("{stage_name}: announce marker (raw, before Resource)"),
            bytes: marker_pkt.to_bytes().len(),
            gates_push,
        });
    }
    let resource_payload = wrap_handshake_resource(plain);
    for (ctx, len) in drive_resource_transfer(&resource_payload, link_key, resource_tag) {
        frames.push(Frame {
            label: format!("{stage_name}: Resource {}", ctx_label(ctx)),
            bytes: len,
            gates_push,
        });
    }
    true
}

/// Pump the REAL handshake (Link + Ratchet/MLS) between two fresh identities through
/// the production functions of `min_node`, counting each frame they put onto the
/// transport. Returns the frames in send order.
fn establish_one_session() -> Vec<Frame> {
    let alice_pid = PrivateIdentity::generate();
    let bob_pid = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice_pid);
    let bob_dest = lxmf_dest(&bob_pid);
    let alice_hash = alice_dest.hash;
    let bob_hash = bob_dest.hash;
    let alice_pub = alice_pid.public().sign_pub_bytes();
    let bob_pub = bob_pid.public().sign_pub_bytes();

    let mut frames: Vec<Frame> = Vec::new();

    // --- 1) LinkRequest / LinkProof: transport-Link handshake, the same
    //     functions as all six production initiator sites in node.rs. ---
    let built = build_direct_link_request(bob_hash, bob_pid.public().to_bytes());
    frames.push(Frame {
        label: "LinkRequest".into(),
        bytes: built.lr.to_bytes().len(),
        gates_push: true,
    });

    let mut bob_links = LinkRegistry::new();
    let tap = TapTransport::default();
    let dummy_addr = TransportAddr::Tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let outcome = rt.block_on(handle_incoming_link_request(
        Clock::real(),
        &built.lr,
        &bob_pid,
        &bob_dest,
        None,
        &tap,
        dummy_addr,
        &mut bob_links,
    ));
    assert!(
        outcome.is_some(),
        "handle_incoming_link_request must accept a valid LR for its own destination"
    );
    let sent = tap.drain();
    assert_eq!(
        sent.len(),
        1,
        "responder must send exactly one LP frame for a valid LR"
    );
    let lp_wire = sent.into_iter().next().unwrap();
    frames.push(Frame {
        label: "LinkProof".into(),
        bytes: lp_wire.len(),
        gates_push: true,
    });

    let lp = LinkProof::from_bytes(&lp_wire).expect("LP parses byte-for-byte");
    let link_key = complete_initiated_link(&built.pending, &lp).expect("LP must pass verify");
    let link_id = built.pending.expected_link_id;
    let bob_key = bob_links
        .derived_key(&link_id)
        .expect("bob stores its derived_key under the same link_id");
    assert_eq!(
        link_key, *bob_key,
        "ECDH must yield an identical session key on both sides"
    );

    // --- 2) LRRTT: `node.rs::note_and_send_link_rtt` sends it UNCONDITIONALLY
    //     right after LP at all six production initiator sites — but
    //     `push_group_meta_via_resource` does not ask for it (see the module doc). ---
    let lrrtt_pkt = build_lrrtt_packet(link_id, &link_key, 0.05);
    frames.push(Frame {
        label: "Lrrtt (automatic on the initiator, NOT the push gate)".into(),
        bytes: lrrtt_pkt.to_bytes().len(),
        gates_push: false,
    });

    // --- 3) Ratchet/MLS handshake: the same RatchetRegistry as node.rs,
    //     the same call order as `node/tests.rs::established_sender`
    //     (a private test of the same crate — rebuilt here as a separate,
    //     counted, cross-crate instrument), but with the real raw-vs-Resource branching
    //     by the actual size of each stage. ---
    let mut alice_ratchet = RatchetRegistry::new(alice_hash);
    let mut bob_ratchet = RatchetRegistry::new(bob_hash);
    let mut store_a = min_store::Store::open_in_memory().expect("store-a");
    let mut store_b = min_store::Store::open_in_memory().expect("store-b");

    alice_ratchet
        .start_initiator(bob_hash, &alice_pid)
        .expect("start_initiator");
    let acts = alice_ratchet
        .on_link_established_as_initiator(bob_hash, link_id)
        .expect("on_link_established_as_initiator");
    let RatchetAction::SendOnLink {
        wrapper_flags,
        plain: bundle_req,
        ..
    } = &acts[0]
    else {
        panic!("expected SendOnLink(BUNDLE_REQUEST)");
    };
    let bundle_req = bundle_req.clone();
    let bundle_flags = *wrapper_flags;

    let bundle_via_resource = send_stage(
        &mut frames,
        link_id,
        link_key,
        min_crypto::LINK_DIR_INITIATOR,
        bundle_flags,
        &bundle_req,
        "BUNDLE_REQUEST",
        true, // the only stage with the announce marker
        true,
        0x11,
    );
    let bob_acts = if bundle_via_resource {
        bob_ratchet.on_resource_handshake_message(
            link_id,
            &link_key,
            &bundle_req,
            None,
            &bob_pid,
            move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_hash).then_some(alice_pub),
            &mut store_b,
        )
    } else {
        let wire = wrap_for_ratchet(
            &bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            bundle_flags,
            &link_key,
        );
        bob_ratchet.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            None,
            &bob_pid,
            move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_hash).then_some(alice_pub),
            &mut store_b,
        )
    }
    .expect("bob handles BUNDLE_REQUEST");
    let RatchetAction::SendOnLink {
        wrapper_flags: rf,
        plain: response_kp,
        ..
    } = &bob_acts[0]
    else {
        panic!("expected SendOnLink(RESPONSE_AND_KP)");
    };
    let response_kp = response_kp.clone();
    let response_flags = *rf;

    let response_via_resource = send_stage(
        &mut frames,
        link_id,
        link_key,
        min_crypto::LINK_DIR_RESPONDER,
        response_flags,
        &response_kp,
        "RESPONSE_AND_KP",
        false, // dest_for_link is already known to the receiver from BUNDLE_REQUEST
        true,
        0x22,
    );
    let alice_acts = if response_via_resource {
        alice_ratchet.on_resource_handshake_message(
            link_id,
            &link_key,
            &response_kp,
            None,
            &alice_pid,
            move |dh: &[u8; ADDRESS_LEN]| (*dh == bob_hash).then_some(bob_pub),
            &mut store_a,
        )
    } else {
        let wire = wrap_for_ratchet(
            &response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            response_flags,
            &link_key,
        );
        alice_ratchet.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_RESPONDER,
            &wire,
            None,
            &alice_pid,
            move |dh: &[u8; ADDRESS_LEN]| (*dh == bob_hash).then_some(bob_pub),
            &mut store_a,
        )
    }
    .expect("alice handles RESPONSE_AND_KP");

    assert!(
        alice_acts
            .iter()
            .any(|a| matches!(a, RatchetAction::Established { .. })),
        "the initiator must reach Established within this same call — this is the \
            `established_link_id` that push_group_meta_via_resource reads"
    );
    assert_eq!(
        alice_ratchet.established_link_id(&bob_hash),
        Some(link_id),
        "established_link_id must point at THIS link_id"
    );

    let welcome = alice_acts.iter().find_map(|a| match a {
        RatchetAction::SendOnLink {
            wrapper_flags,
            plain,
            ..
        } => Some((*wrapper_flags, plain.clone())),
        _ => None,
    });
    let (wf, welcome_plain) =
        welcome.expect("RESPONSE_AND_KP must return SendOnLink(WELCOME) together with Established");

    let welcome_via_resource = send_stage(
        &mut frames,
        link_id,
        link_key,
        min_crypto::LINK_DIR_INITIATOR,
        wf,
        &welcome_plain,
        "WELCOME",
        false,
        false, // not the push gate on the initiator — established_link_id is already Some
        0x33,
    );
    let bob_final = if welcome_via_resource {
        bob_ratchet.on_resource_handshake_message(
            link_id,
            &link_key,
            &welcome_plain,
            None,
            &bob_pid,
            move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_hash).then_some(alice_pub),
            &mut store_b,
        )
    } else {
        let wire = wrap_for_ratchet(
            &welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            wf,
            &link_key,
        );
        bob_ratchet.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            None,
            &bob_pid,
            move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_hash).then_some(alice_pub),
            &mut store_b,
        )
    }
    .expect("bob handles WELCOME");
    assert!(
        bob_final
            .iter()
            .any(|a| matches!(a, RatchetAction::Established { .. })),
        "responder must also reach Established after WELCOME"
    );

    frames
}

fn main() {
    println!(
        "LINK_MDU = {} B (ORIGINATOR_WIRE_MAX = {} B) — the same single wire-frame ceiling that \
            half (a) reads",
        min_packet::mtu::LINK_MDU,
        min_packet::mtu::ORIGINATOR_WIRE_MAX,
    );

    const RUNS: usize = 10;
    let mut full_frames: Vec<usize> = Vec::new();
    let mut full_bytes: Vec<usize> = Vec::new();
    let mut gate_frames: Vec<usize> = Vec::new();
    let mut gate_bytes: Vec<usize> = Vec::new();

    for run in 1..=RUNS {
        let frames = establish_one_session();
        println!("\n=== session establishment #{run} (fresh identity pair) ===");
        let mut total_bytes = 0usize;
        let mut g_frames = 0usize;
        let mut g_bytes = 0usize;
        for f in &frames {
            println!(
                "  {}: {} B{}",
                f.label,
                f.bytes,
                if f.gates_push {
                    ""
                } else {
                    "  [not the push gate]"
                }
            );
            total_bytes += f.bytes;
            if f.gates_push {
                g_frames += 1;
                g_bytes += f.bytes;
            }
        }
        println!(
            "  total FULL operation: {} frames, {} B; of which push GATE: {} frames, {} B",
            frames.len(),
            total_bytes,
            g_frames,
            g_bytes,
        );
        full_frames.push(frames.len());
        full_bytes.push(total_bytes);
        gate_frames.push(g_frames);
        gate_bytes.push(g_bytes);
    }

    println!("\n=== total ({RUNS} independent session establishments, distinct identities) ===");
    println!(
        "  GATE push_group_meta_via_resource \
            (LinkRequest+LinkProof+BUNDLE_REQUEST[+announce]+RESPONSE_AND_KP, Resource parts \
            where a stage does not fit under LINK_MDU), frames per member: min={} max={}; \
            bytes: min={} max={}",
        gate_frames.iter().min().unwrap(),
        gate_frames.iter().max().unwrap(),
        gate_bytes.iter().min().unwrap(),
        gate_bytes.iter().max().unwrap(),
    );
    println!(
        "  FULL operation (+ Lrrtt + WELCOME, actually sent in the same operation but not part \
            of the gate), frames per member: min={} max={}; bytes: min={} max={}",
        full_frames.iter().min().unwrap(),
        full_frames.iter().max().unwrap(),
        full_bytes.iter().min().unwrap(),
        full_bytes.iter().max().unwrap(),
    );
    println!(
        "  This is the BEST case (no losses, no retransmit of a stage/Resource part) — a real \
            network only increases these numbers."
    );

    // --- Combination with half (a): a 6- and 12-member group, a short
    //     group meta sent to EACH member by a separate Resource push over a Link. ---
    // The numbers of half (a) were measured SEPARATELY (`171ddd61`,
    // `group_meta_short_resource_cost.rs`, 10 of 10 runs): exactly 4 frames
    // (ADV+REQ+PART+PRF) and 453 B per EACH meta object as a Resource, against 1
    // frame / 292-293 B as one packet. Not re-measured here — cited.
    const HALF_A_FRAMES_PER_META: usize = 4;
    const HALF_A_BYTES_PER_META: usize = 453;
    const HALF_A_SINGLE_PACKET_BYTES_WORST: usize = 293;

    let gate_frames_worst = *gate_frames.iter().max().unwrap();
    let gate_bytes_worst = *gate_bytes.iter().max().unwrap();
    let full_frames_worst = *full_frames.iter().max().unwrap();
    let full_bytes_worst = *full_bytes.iter().max().unwrap();

    println!(
        "\n=== half (a) + half (b): each member over its own Link, meta not yet sent to ANYONE \
            (cold group) ==="
    );
    for &n in &[6usize, 12] {
        let cold_gate_frames = n * (gate_frames_worst + HALF_A_FRAMES_PER_META);
        let cold_gate_bytes = n * (gate_bytes_worst + HALF_A_BYTES_PER_META);
        let cold_full_frames = n * (full_frames_worst + HALF_A_FRAMES_PER_META);
        let cold_full_bytes = n * (full_bytes_worst + HALF_A_BYTES_PER_META);
        let single_packet_baseline_bytes = n * HALF_A_SINGLE_PACKET_BYTES_WORST;
        println!(
            "  N={n}: cold start (no sessions with anyone) — gate minimum {cold_gate_frames} \
                frames / {cold_gate_bytes} B; with Lrrtt+WELCOME {cold_full_frames} frames / \
                {cold_full_bytes} B."
        );
        println!(
            "        for comparison: the same payload as one packet to each (no Link, no \
                Resource) — ~{single_packet_baseline_bytes} B, {n} frames."
        );
        println!(
            "        warm group (sessions already exist) — half (a) only: {} frames / {} B for \
                THIS meta object.",
            n * HALF_A_FRAMES_PER_META,
            n * HALF_A_BYTES_PER_META,
        );
    }
    println!(
        "  The session is paid ONCE per member, not per meta object: a second or third \
            role_change/member_block to the same people no longer carries half (b) frames. What \
            to do with these numbers is a decision, not this instrument's call."
    );
}
