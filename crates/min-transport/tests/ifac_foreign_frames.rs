// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` — the same instrument, now as acceptance.
//!
//! The instrument was built as a MEASUREMENT: a node WITHOUT an IFAC segment receives a frame of a
//! neighbour
//! WITH a segment, `apply_inbound(None, ..)` hands the bytes over as is, parsing goes
//! by the MASKED `flags` byte, and 6.93% of frames go upward as junk
//! packets. After the fix (the gate `ifac::has_ifac_wrapped_bit` in
//! `try_parse_packet`) the same instrument is asked THE SAME question — how many
//! of N frames go upward and what they turn out to be.
//!
//! The expected remainder is named before the run and is not "approximately": upward must go
//! EXACTLY those frames whose masked first byte matched
//! `PREAUTH_FRAG_MARKER`. While the marker was `0xFF`, it carried the wrapper bit legitimately,
//! the marker branch sat ABOVE the gate, and the remainder was 1 in 128 by construction
//! of the mask: the measurement of 2026-08-25 gave `199` out of `25000`. After
//! `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` the marker is `0x0A`, and the masked byte
//! (`| 0x80`) cannot match it under any key, the gate sits first,
//! and the remainder is **0 of 25000** (measurement of 2026-08-26 with this same instrument). Not
//! one
//! relayable packet.
//!
//! The examined counter is printed: N fed, K gone upward, breakdown
//! by variant, plus the suppression counter. Zero without this pair would read as
//! "the instrument did not execute the transition".

// Printing to stdout/stderr here is the PURPOSE of the file (a measurement rig), not a
// debug trace. The rule "only tracing in the library" (the workspace lint
// print_stdout) does not apply to it, so it is lifted by address, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::{Destination, PrivateIdentity};
use min_packet::{AnnouncePacket, DataTarget};
use min_transport::foreign_segment_frames_dropped;
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::{try_parse_packet, IncomingPacket, PREAUTH_FRAG_MARKER};

/// How many frames to feed the instrument. The same N as in the original offline measurement
/// (1731 of 25000), so that the numbers are directly comparable.
const FRAMES: usize = 25_000;

/// One announce of a neighbour WITH a segment — exactly in the form in which it goes onto
/// the wire (`AutoInterfaceHandle::broadcast` → `apply_outbound` → `send_to`).
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    apply_outbound(Some(tx_ifac), &raw)
        .expect("frame fits IFAC")
        .into_owned()
}

#[derive(Default, Debug)]
struct Census {
    fed: usize,
    parsed: usize,
    announce: usize,
    data: usize,
    path_request: usize,
    link_request: usize,
    link_proof: usize,
    proof: usize,
    preauth_fragment: usize,
    // The `Data` breakdown — it decides which branch of the node will execute.
    data_target_link: usize,
    data_target_single: usize,
    data_transport_id_some: usize,
    data_hops_under_max: usize,
    data_ratchet_context: usize,
    /// Frames whose masked first byte matched `PREAUTH_FRAG_MARKER`.
    /// The remainder must consist of EXACTLY those — not "approximately as many".
    marker_first_byte: usize,
    /// The increment of the suppression counter over the census.
    gated: u64,
}

fn census(frames: usize) -> Census {
    let theirs = IfacContext::new(Some("alpha"), Some("pw"), 16);
    let mut c = Census::default();
    let before = foreign_segment_frames_dropped();
    for _ in 0..frames {
        let framed = wrapped_announce(&theirs);
        c.fed += 1;
        if framed[0] == PREAUTH_FRAG_MARKER {
            c.marker_first_byte += 1;
        }
        // A receiver WITHOUT its own segment: bytes as is.
        let Some(raw) = apply_inbound(None, framed) else {
            continue;
        };
        let Some(pkt) = try_parse_packet(&raw) else {
            continue;
        };
        c.parsed += 1;
        match pkt {
            IncomingPacket::Announce(_) => c.announce += 1,
            IncomingPacket::PathRequest(_) => c.path_request += 1,
            IncomingPacket::LinkRequest(_) => c.link_request += 1,
            IncomingPacket::LinkProof(_) => c.link_proof += 1,
            IncomingPacket::Proof(_) => c.proof += 1,
            IncomingPacket::PreauthFragment(_) => c.preauth_fragment += 1,
            IncomingPacket::Data(d) => {
                c.data += 1;
                match d.target {
                    DataTarget::Link(_) => c.data_target_link += 1,
                    DataTarget::Single(_) => c.data_target_single += 1,
                }
                if d.transport_id.is_some() {
                    c.data_transport_id_some += 1;
                }
                // `min_node::relay::MAX_HOPS` = 128; min-transport does not look at
                // min-node, so the number is a literal here and is named in the report.
                if d.hops < 128 {
                    c.data_hops_under_max += 1;
                }
                // `min_node::ratchet_session::CONTEXT_RATCHET` = 0x10.
                if d.context == 0x10 {
                    c.data_ratchet_context += 1;
                }
            }
        }
    }
    c.gated = foreign_segment_frames_dropped() - before;
    c
}

/// The census. Prints the counter of what was examined; the assertions are those that distinguish
/// "the gate works" from "the instrument is silent".
///
/// **Measurement BEFORE the fix 2026-08-25** (`FRAMES` frames): 1732 parsed (6.93%),
/// of them `Data` 1523, `PreauthFragment` 199, `Announce` 10; `transport_id`
/// was present in all 1523 (`wrap_outbound` forces the wrapper bit, and a foreign frame always
/// was read as HEADER_2 "already relayed"), `hops < MAX_HOPS` in 788 —
/// the masked `hops` byte is uniformly random, hence exactly half.
///
/// **After the fix with the gate** only `PreauthFragment`s went upward, and their
/// number MATCHED the number of frames whose first byte equals
/// `PREAUTH_FRAG_MARKER` (199 of 25000). This is not an estimate of a share, but an identity:
/// the remainder is fully accounted for.
///
/// **After the marker change** (`IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`) the identity
/// holds at zero: `0x0A` has no wrapper bit, and masking sets it
/// unconditionally, so there are no matches under any segment key. The identity
/// is left as it is, but next to it stands a separate assertion about zero — otherwise
/// `0 == 0` would hold for a broken instrument too; "the instrument is alive" is answered by
/// the suppression counter.
///
/// `#[ignore]` because of the cost: the census is a rig, and the phenomenon is guarded by the
/// ordinary test
/// [`foreign_frames_no_longer_reach_a_real_socket`]. Run:
/// `cargo test -p min-transport --test ifac_foreign_frames -- --ignored --nocapture`.
#[test]
#[ignore = "rig ~70 s; guards the phenomenon foreign_frames_no_longer_reach_a_real_socket"]
fn foreign_frames_census() {
    let c = census(FRAMES);
    println!("== IFAC foreign-frame census ==");
    println!("frames fed                 : {}", c.fed);
    println!("  first byte == marker      : {}", c.marker_first_byte);
    println!(
        "went up as a packet        : {} ({:.2}%)",
        c.parsed,
        100.0 * c.parsed as f64 / c.fed as f64
    );
    println!("  Announce                 : {}", c.announce);
    println!("  Data                     : {}", c.data);
    println!("  PathRequest              : {}", c.path_request);
    println!("  LinkRequest              : {}", c.link_request);
    println!("  LinkProof                : {}", c.link_proof);
    println!("  Proof                    : {}", c.proof);
    println!("  PreauthFragment          : {}", c.preauth_fragment);
    println!("  Data → target=Link       : {}", c.data_target_link);
    println!("  Data → target=Single     : {}", c.data_target_single);
    println!("  Data → transport_id=Some : {}", c.data_transport_id_some);
    println!("  Data → hops < MAX_HOPS   : {}", c.data_hops_under_max);
    println!("  Data → context=RATCHET   : {}", c.data_ratchet_context);
    println!("dropped by the gate (counter): {}", c.gated);

    assert!(
        c.fed == FRAMES,
        "the instrument did not feed the declared number of frames"
    );
    assert_eq!(
        c.parsed, c.preauth_fragment,
        "something other than a preauth fragment went up: the gate leaks"
    );
    assert_eq!(
        c.preauth_fragment, c.marker_first_byte,
        "the remainder does not match frames whose first byte == PREAUTH_FRAG_MARKER"
    );
    assert_eq!(
        c.marker_first_byte, 0,
        "the masked byte matched the marker {} times — the marker again carries \
         the wrapper bit, and the marker branch again bypasses the gate",
        c.marker_first_byte
    );
    assert_eq!(
        c.gated as usize,
        c.fed - c.marker_first_byte,
        "the drop counter does not match the number of dropped frames"
    );
    assert!(
        c.gated > 0,
        "zero drops on {FRAMES} frames: the instrument did not execute the transition, \
         the numbers above must not be read"
    );
}

/// Instrument #1b: the same question on REAL sockets.
///
/// The full production TCP plumbing (`serve` ↔ `TcpAnnounceClient`), a real
/// socket, HDLC framing, `apply_inbound`/`try_parse_packet`, the
/// server event channel. The server WITHOUT a segment, the client WITH a segment.
///
/// Before the fix the server handed up 151 packets of 2000 (7.55%). After — it must
/// hand up only `PreauthFragment`s.
///
/// **A positive control in the same arm**: a second client, WITHOUT a segment,
/// sends to the same server and must be heard in full. Without it, "zero packets"
/// would be indistinguishable from a dead plumbing.
#[tokio::test]
async fn foreign_frames_no_longer_reach_a_real_socket() {
    use min_transport::{serve, ServerEvent, TcpAnnounceClient};

    /// How many wrapped frames to send. With a remainder of 1/128 we expect ≈16
    /// preauth fragments — but the assertion does not rest on this number, but on
    /// the identity "gone upward == suppressed by the gate + gone, total SENT".
    const SENT: usize = 2000;
    /// How many frames the positive control will send.
    const CONTROL: usize = 20;

    fn announce_for(app_data: &[u8]) -> AnnouncePacket {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        AnnouncePacket::build(&id, &dest, [3u8; 10], app_data)
    }

    /// Collect the packets of one client until its disconnection. `None` — the channel
    /// of server events died before the outcome.
    async fn collect(server: &mut min_transport::ServerHandle) -> Option<[usize; 7]> {
        let mut by_kind = [0usize; 7];
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(120), async {
            loop {
                match server.events.recv().await {
                    Some(ServerEvent::Packet { packet, .. }) => {
                        by_kind[match *packet {
                            IncomingPacket::Announce(_) => 0,
                            IncomingPacket::Data(_) => 1,
                            IncomingPacket::PathRequest(_) => 2,
                            IncomingPacket::LinkRequest(_) => 3,
                            IncomingPacket::LinkProof(_) => 4,
                            IncomingPacket::Proof(_) => 5,
                            IncomingPacket::PreauthFragment(_) => 6,
                        }] += 1;
                    }
                    Some(ServerEvent::PeerDisconnected { .. }) => return Some(by_kind),
                    Some(_) => continue,
                    None => return None,
                }
            }
        })
        .await;
        outcome.ok().flatten()
    }

    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();

    // --- arm: client WITH a segment to a server WITHOUT a segment
    let before = foreign_segment_frames_dropped();
    let theirs = IfacContext::new(Some("alpha"), Some("pw"), 16);
    let mut client = TcpAnnounceClient::connect(&addr, Some(theirs))
        .await
        .expect("client connect");
    for _ in 0..SENT {
        client
            .send_announce(&announce_for(b"s3c"))
            .await
            .expect("send announce");
    }
    client.close().await.expect("client half-close");
    let foreign = collect(&mut server).await.expect(
        "INSTRUMENT BROKEN: the server did not emit PeerDisconnected for the wrapped client — \
         the numbers must not be read",
    );
    let gated = foreign_segment_frames_dropped() - before;
    let passed_up: usize = foreign.iter().sum();

    // --- positive control: client WITHOUT a segment to the same server
    let mut plain = TcpAnnounceClient::connect(&addr, None)
        .await
        .expect("control connect");
    for _ in 0..CONTROL {
        plain
            .send_announce(&announce_for(b"ctl"))
            .await
            .expect("send control announce");
    }
    plain.close().await.expect("control half-close");
    let control = collect(&mut server).await.expect(
        "INSTRUMENT BROKEN: the server did not emit PeerDisconnected for the control client — \
         the numbers must not be read",
    );

    println!("== IFAC foreign frames over a REAL TCP socket ==");
    println!("sent by the client WITH a segment   : {SENT}");
    println!(
        "server WITHOUT a segment passed up     : {passed_up} ({:.2}%)",
        100.0 * passed_up as f64 / SENT as f64
    );
    println!(
        "  Announce {} · Data {} · PathRequest {} · LinkRequest {} · \
         LinkProof {} · Proof {} · PreauthFragment {}",
        foreign[0], foreign[1], foreign[2], foreign[3], foreign[4], foreign[5], foreign[6]
    );
    println!("dropped by the gate (counter)              : {gated}");
    println!(
        "positive control: sent {CONTROL}, Announce accepted {}",
        control[0]
    );

    assert_eq!(
        control[0], CONTROL,
        "INSTRUMENT BROKEN or GATE TOUCHED LEGITIMATE TRAFFIC: the client WITHOUT a segment \
         did not deliver its announces to the same server"
    );
    assert_eq!(
        passed_up, foreign[6],
        "a relayable packet of a foreign segment went up: {foreign:?}"
    );
    assert_eq!(
        gated as usize + passed_up,
        SENT,
        "frames did not reconcile exactly: dropped {gated}, went up {passed_up}, \
         sent {SENT}"
    );
    assert!(
        gated > 0,
        "zero drops on {SENT} frames through a real socket: the gate did not run"
    );
}
