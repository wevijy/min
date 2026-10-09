// SPDX-License-Identifier: Apache-2.0
//! ACCEPTANCE of the fix for `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`: a preauth fragment
//! survives its own IFAC segment.
//!
//! **What this file used to be.** A measurement of the defect: `wrap_outbound` sets the bit
//! of the IFAC wrapper unconditionally (`raw[0] | 0x80`, `ifac.rs:154`), and `unwrap_inbound`
//! clears it just as unconditionally (`unmasked[0] & 0x7F`, `:213`). For a frame that
//! had the bit set ORIGINALLY, this is not a round-trip operation: the marker `0xFF`
//! was restored as `0x7F`, the signature was computed over other bytes already, the token
//! did not match, and the frame died inside its own segment. Measurement: **0 fragments
//! of 3** with a segment versus 3 of 3 without it.
//!
//! **What changed.** Branch C: the marker moved to `0x0A` (no bit 7), and
//! the pre-auth discriminator became double — the marker AND the structural zeros of the header
//! (`preauth_frag::header_high_bytes_are_free`). IFAC was not touched by a single
//! line, so the foreign-segment gate and the golden vectors stayed green.
//! Measurement after the fix: **3 of 3** with a segment.
//!
//! The arm stayed end-to-end — the real `serve` and `connect_persistent`,
//! a real socket, the production `PreauthFragmenter` and the production marker byte
//! (`min_node::pq_link::frame_fragment`). Two arms, both read, differ
//! by EXACTLY one thing: whether both sides have an IFAC segment. In each arm —
//! a positive control over the same socket, otherwise "arrived" is indistinguishable from
//! "the socket worked".

// Printing is the purpose of the file (a measurement rig), not a debug trace.
#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;
use min_transport::preauth_frag::PreauthFragmenter;
use min_transport::tcp_client::{connect_persistent, PREAUTH_FRAG_MARKER};
use min_transport::{serve, IfacContext, IncomingPacket, ServerEvent};

/// How many fragments `PAYLOAD` gives at `MTU`.
const FRAGMENTS: usize = 3;
const MTU: usize = 400;
const PAYLOAD: usize = 900;

fn seg(name: &str) -> IfacContext {
    IfacContext::new(Some(name), Some("pw"), 16)
}

/// Production fragment bytes: the same `PreauthFragmenter` that calls
/// `min_node::pq_link::frame_fragment`, plus the marker byte in front.
fn framed_fragments() -> Vec<Vec<u8>> {
    PreauthFragmenter::new(MTU)
        .fragment([9u8; 16], &vec![0xA7u8; PAYLOAD])
        .iter()
        .map(|f: &Vec<u8>| {
            let mut out = vec![PREAUTH_FRAG_MARKER];
            out.extend_from_slice(f);
            out
        })
        .collect()
}

struct Arm {
    sent: usize,
    fragments: usize,
    control: usize,
    other: usize,
}

/// Send `FRAGMENTS` fragments and one announce control via the real
/// TCP; return what the receiver saw.
///
/// The control goes LAST and over the same socket: the TCP stream is ordered, and
/// the server parses frames one by one, so its arrival means that all
/// the fragments above have already been processed. Without it, zero fragments would be
/// indistinguishable from "the socket did not deliver".
async fn arm(server_ifac: Option<IfacContext>, client_ifac: Option<IfacContext>) -> Arm {
    let mut server = serve("127.0.0.1:0", server_ifac).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let client = connect_persistent(&addr, client_ifac)
        .await
        .expect("client connect");
    let tx = client.sender();

    let frags = framed_fragments();
    for f in &frags {
        assert_eq!(
            f[0], PREAUTH_FRAG_MARKER,
            "a production fragment must go out with the marker byte"
        );
        tx.send(f.clone()).await.expect("send fragment");
    }

    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let control = AnnouncePacket::build(&id, &dest, [3u8; 10], b"ctl").to_bytes();
    tx.send(control).await.expect("send control");

    let mut out = Arm {
        sent: frags.len(),
        fragments: 0,
        control: 0,
        other: 0,
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, server.events.recv()).await {
            Ok(Some(ServerEvent::Packet { packet, .. })) => match *packet {
                IncomingPacket::PreauthFragment(_) => out.fragments += 1,
                IncomingPacket::Announce(_) => {
                    out.control += 1;
                    break;
                }
                _ => out.other += 1,
            },
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    out
}

fn dump(label: &str, a: &Arm) {
    println!("--- {label} ---");
    println!("preauth fragments sent         : {}", a.sent);
    println!("receiver saw PreauthFragment    : {}", a.fragments);
    println!("positive control Announce       : {}", a.control);
    println!("other                           : {}", a.other);
}

#[tokio::test]
async fn a_preauth_fragment_survives_its_own_ifac_segment() {
    println!("== preauth fragment over real TCP ==");

    let plain = arm(None, None).await;
    dump("both sides WITHOUT a segment (instrument control)", &plain);
    assert_eq!(
        plain.control, 1,
        "INSTRUMENT BROKEN: the control announce did not arrive even without IFAC"
    );
    assert_eq!(
        plain.fragments, FRAGMENTS,
        "INSTRUMENT BROKEN: without IFAC all fragments must arrive — \
         the second arm's numbers must not be read after this"
    );

    let segmented = arm(Some(seg("alpha")), Some(seg("alpha"))).await;
    dump("both sides WITH ONE segment", &segmented);
    assert_eq!(
        segmented.control, 1,
        "INSTRUMENT BROKEN: the control announce did not arrive inside the segment, \
         so zero fragments below is about the socket, not the wrapper"
    );
    assert_eq!(
        segmented.fragments, FRAGMENTS,
        "REGRESSION `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`: inside its own segment \
         {} fragments of {} arrived — its own segment again breaks its own \
         PQ handshake",
        segmented.fragments, FRAGMENTS
    );
    assert_eq!(
        segmented.other, 0,
        "the fragment arrived as something else — the marker was recognised by the wrong arm"
    );
}
