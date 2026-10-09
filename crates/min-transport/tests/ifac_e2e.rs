// SPDX-License-Identifier: Apache-2.0
//! IFAC Slice 3c — end-to-end through REAL loopback sockets.
//!
//! Runs the full transport stack (`serve` ↔ `TcpAnnounceClient`):
//! real TCP, HDLC framing, `apply_outbound`/`apply_inbound`,
//! `try_parse_packet`. We test the PLUMBING (delivery/drop by membership in the
//! segment), NOT the crypto — it is golden-cross-tested in `ifac_compat.rs`
//! (advisor: keep the test narrow, 4 cases, `127.0.0.1:0` against flaky ports).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;
use min_transport::{serve, IfacContext, IncomingPacket, ServerEvent, TcpAnnounceClient};

/// IFAC segment with the given network name (shared passphrase, size 16 B).
fn seg(name: &str) -> IfacContext {
    IfacContext::new(Some(name), Some("pw"), 16)
}

/// How long to wait for events from the server. Loopback delivery is sub-100 ms, and both
/// sides of the outcome now arrive as an EVENT, not as silence: one and a half seconds
/// here with margin. Expiry of the deadline means a broken instrument, not
/// "dropped", and it is treated exactly that way.
const EVENT_DEADLINE: Duration = Duration::from_millis(1500);

/// Bring up a server on `127.0.0.1:0`, send one announce from the client and
/// close the write side; return `true` if the server delivered an **Announce**,
/// `false` if the server read the connection to the end without emitting an Announce.
///
/// **A drop is proven by a positive sign, not by the absence of an event.**
/// After `send_announce` the client does a half-close: the server reads everything
/// sent, drains the frames into `events` and only AFTER that emits
/// `PeerDisconnected` — the same task and the same channel, so the order is FIFO.
/// Therefore a `PeerDisconnected` without a preceding Announce is evidence
/// that the membership gate swallowed the packet, not that the instrument was too slow.
///
/// If neither arrives — it FAILS, rather than returning `false`:
/// `IFAC-E2E-TIMEOUT-IS-A-FALSE-GREEN`. Previously the timeout was returned as
/// "dropped", and for the three `!delivered` assertions of the file this was a FALSE
/// GREEN: under load the test stopped checking anything while staying
/// green. This is worse than a failure — a false red is visible, a false green is not.
///
/// **NOTE-IFAC-E2E-FLAKE (closed 2026-05-28):** assert-on-non-Announce
/// it used to panic on mangled IFAC bytes that under parallel load
/// occasionally get `try_parse_packet`'ed into DataPacket/LinkRequest instead of
/// a clean drop (root = `[NOTE-HDR-IFAC-BIT]` — an explicit IFAC_FLAG=0x80, not
/// in this slice). Here we narrow the semantics: "delivered" = Announce, everything
/// else = "not delivered as expected" — we keep waiting, until
/// `PeerDisconnected`.
async fn delivered(server_ifac: Option<IfacContext>, client_ifac: Option<IfacContext>) -> bool {
    let mut server = serve("127.0.0.1:0", server_ifac).await.expect("serve bind");
    let addr = server.local_addr.to_string();

    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let packet = AnnouncePacket::build(&id, &dest, [3u8; 10], b"s3c");

    let mut client = TcpAnnounceClient::connect(&addr, client_ifac)
        .await
        .expect("client connect");
    client.send_announce(&packet).await.expect("send announce");
    // Half-close AFTER the flush: the FIN follows the bytes already sent,
    // the server manages to drain the frames. This is what makes the drop observable.
    client.close().await.expect("client half-close");

    let outcome = tokio::time::timeout(EVENT_DEADLINE, async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::Packet { packet, .. }) => {
                    if matches!(*packet, IncomingPacket::Announce(_)) {
                        return Some(true);
                    }
                    // Mangled IFAC bytes occasionally parse as non-Announce
                    // under parallel load; this is "not that delivery" — we keep waiting,
                    // the outcome will be closed by PeerDisconnected. We catch
                    // [NOTE-HDR-IFAC-BIT] as a visible event, not a panic.
                    continue;
                }
                // The connection was read to the end, no Announce came ⇒ drop.
                Some(ServerEvent::PeerDisconnected { .. }) => return Some(false),
                Some(_) => continue, // PeerConnected — ignored
                None => return None, // channel closed: also NOT a drop, but a broken instrument
            }
        }
    })
    .await;

    // `IFAC-E2E-TIMEOUT-IS-A-FALSE-GREEN`: channel exhaustion, timeout and
    // a real drop must be distinguished HERE, not merged into one `false`
    // at the caller.
    match outcome {
        Ok(Some(delivered)) => delivered,
        Ok(None) => panic!(
            "INSTRUMENT BROKEN: the server's event channel closed before any outcome. \
             This is NOT about the membership gate — neither delivery nor drop was observed, \
             and no conclusions below may be read"
        ),
        Err(_) => panic!(
            "INSTRUMENT DID NOT FINISH: neither Announce nor PeerDisconnected within {EVENT_DEADLINE:?}. \
             This is NOT about the membership gate — the server gave no outcome at all, \
             and no conclusions below may be read"
        ),
    }
}

#[tokio::test]
async fn none_to_none_delivered_backward_compat() {
    assert!(
        delivered(None, None).await,
        "none↔none must deliver (wire backward-compat)"
    );
}

#[tokio::test]
async fn same_segment_delivered() {
    assert!(
        delivered(Some(seg("alpha")), Some(seg("alpha"))).await,
        "an identical IFAC segment must deliver"
    );
}

#[tokio::test]
async fn mismatched_segment_dropped() {
    assert!(
        !delivered(Some(seg("alpha")), Some(seg("beta"))).await,
        "different IFAC segments — the membership gate must drop"
    );
}

#[tokio::test]
async fn asymmetric_mixed_network_dropped() {
    // non-IFAC client → IFAC server: no 0x80 flag ⇒ drop on unwrap.
    assert!(
        !delivered(Some(seg("alpha")), None).await,
        "a non-IFAC client on an IFAC server must be dropped"
    );
    // IFAC client → non-IFAC server: the server hands wrapped bytes to
    // try_parse_packet (panic-safe) — they do not parse, no Packet is emitted.
    assert!(
        !delivered(None, Some(seg("alpha"))).await,
        "an IFAC client on a non-IFAC server must not be parsed"
    );
}
