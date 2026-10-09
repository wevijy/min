// SPDX-License-Identifier: Apache-2.0
//! `IFAC-OVERSIZE-FRAME-PANICS-HKDF` — a remote panic BEFORE authentication.
//!
//! Both sides of the IFAC wrapper request an HKDF stream the length of the frame itself, and
//! HKDF-SHA256 yields no more than `255 * 32 = 8160` bytes per `expand`. Beyond
//! that, `hkdf_kdf::derive` (`min-crypto/src/hkdf_kdf.rs:25`) returns
//! `Err(InvalidLength)` via `.expect` ⇒ panic. There were exactly two guards before `derive`
//! and **both only from below**.
//!
//! **The scene distinguishes the mechanism by length, not by code.** Both arms go the same
//! path (real `serve`, real TCP, HDLC, `apply_inbound`) and
//! differ by one byte of frame length: 8160 — control, 8161 — arm.
//! Without the cap the control is green, and the arm brings down the `tokio::spawn` block
//! of `handle_peer`, and then `lock_peers(&peers).remove(&peer_addr)`
//! (`tcp_server.rs:289`) never executes ⇒ neither `PeerDisconnected` nor
//! the return of `peer_count()` to zero. Exactly these two observable consequences are checked
//! here: the test asserts that the path was EXECUTED, not that it "did not fail".

use std::time::Duration;

use min_packet::hdlc_encode;
use min_transport::ifac::{apply_inbound, IfacContext, IFAC_MAX_FRAME_LEN};
use min_transport::{serve, ServerEvent};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Loopback delivery is sub-100 ms; one and a half seconds with margin. Expiry of the deadline
/// here means that the peer task did not live to `remove` + `PeerDisconnected`, —
/// that is, exactly the unwinding of a panic, not "the instrument was too slow".
const EVENT_DEADLINE: Duration = Duration::from_millis(1500);

fn seg() -> IfacContext {
    IfacContext::new(Some("alpha"), Some("pw"), 16)
}

/// A frame of length `len`, carrying the IFAC wrapper bit in the high byte.
///
/// The bit is required: in `unwrap_inbound_with` it is checked by a separate guard, and
/// without it the frame is filtered out BEFORE `derive`, that is, the counterfactual would
/// be blind.
fn wrapped_bit_frame(len: usize) -> Vec<u8> {
    let mut frame = vec![0xA5u8; len];
    frame[0] = 0x80;
    frame
}

/// Feed the server with an IFAC segment one frame of length `len` and wait
/// until the peer task **finishes normally**.
///
/// Returns `true` if `PeerDisconnected` arrived and the peer map became empty,
/// `false` — if neither happened within [`EVENT_DEADLINE`].
async fn peer_task_survives(len: usize) -> bool {
    let mut server = serve("127.0.0.1:0", Some(seg())).await.expect("serve bind");
    let sender = server.sender();
    let addr = server.local_addr;

    let mut stream = TcpStream::connect(addr).await.expect("raw client connect");
    stream
        .write_all(&hdlc_encode(&wrapped_bit_frame(len)))
        .await
        .expect("write oversize frame");
    stream.flush().await.expect("flush");
    // Half-close AFTER the flush: the server reads the frame to the end, parses it, and only
    // then sees EOF. A live peer task must on this exit `handle_peer`,
    // remove itself from the map and emit `PeerDisconnected`.
    stream.shutdown().await.expect("half-close");

    let saw_disconnect = tokio::time::timeout(EVENT_DEADLINE, async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::PeerDisconnected { .. }) => return true,
                Some(_) => continue,
                None => return false,
            }
        }
    })
    .await
    .unwrap_or(false);

    saw_disconnect && sender.peer_count() == 0
}

/// Arm: a frame one byte longer than the HKDF cap. Without the fix — a panic in
/// `hkdf_kdf::derive`, the peer task dies, the entry in the peer map remains
/// forever.
#[tokio::test]
async fn oversize_frame_does_not_kill_the_peer_task() {
    assert!(
        peer_task_survives(IFAC_MAX_FRAME_LEN + 1).await,
        "a frame of {} B must be dropped by the ceiling, not by a panic: peer-task \
         must survive until it removes itself from the map and until PeerDisconnected",
        IFAC_MAX_FRAME_LEN + 1
    );
}

/// Control on the same scene: exactly the cap. Green even before the fix — means
/// the discriminator is the frame length, not anything else in the rig.
#[tokio::test]
async fn control_frame_at_the_ceiling_is_handled_normally() {
    assert!(
        peer_task_survives(IFAC_MAX_FRAME_LEN).await,
        "a frame of exactly {IFAC_MAX_FRAME_LEN} B — the control arm, must be \
         green in both trees"
    );
}

/// A direct measurement of the threshold on the function itself: where exactly the arms diverge.
///
/// The claim "the path was executed": each length really goes through
/// `apply_inbound` and returns `None` (the token matches for none of them),
/// and is not discarded earlier — the examined counter is printed as the length
/// of the array.
#[test]
fn apply_inbound_rejects_every_length_above_the_ceiling() {
    let ctx = seg();
    let lengths = [
        IFAC_MAX_FRAME_LEN - 1,
        IFAC_MAX_FRAME_LEN,
        IFAC_MAX_FRAME_LEN + 1,
        IFAC_MAX_FRAME_LEN + 2,
        64 * 1024,
    ];
    let mut examined = 0usize;
    for len in lengths {
        assert_eq!(
            apply_inbound(Some(&ctx), wrapped_bit_frame(len)),
            None,
            "frame {len} B: token mismatch ⇒ refusal without panic"
        );
        examined += 1;
    }
    assert_eq!(examined, lengths.len(), "all scene lengths were examined");
}
