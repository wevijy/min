// SPDX-License-Identifier: Apache-2.0
//! `TCP-SERVER-SHARED-EVENT-CHANNEL` — a measurement that the line did not have before.
//!
//! All connected peers put events into ONE channel of
//! [`SERVER_EVENTS_CAPACITY`] slots (`tcp_server::serve`). `drain_frames`
//! put them there via `try_send` and silently dropped on overflow, so the slots
//! were a shared resource with no share per source: they were taken by whoever managed
//! first, and the packets of the others were lost.
//!
//! The line was opened by reasoning ("⚠️ There is no measurement"), and the premise is checked
//! here. The observable is chosen so as to be deterministic in BOTH
//! outcomes: not "did the quiet peer get lucky catching a free slot" (that is a lottery),
//! but **how many of the submitted packets reached the top**. A peer that submitted more than
//! the channel's slots loses the difference by construction with `try_send`.

use std::time::Duration;

use min_packet::hdlc_encode;
use min_transport::tcp_server::SERVER_EVENTS_CAPACITY;
use min_transport::{serve, IncomingPacket, ServerEvent, PREAUTH_FRAG_MARKER};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// Cap on the convergence wait. Not a sleep, but a deadline: a fixed sleep
/// turns a slow machine into a flaky one.
const CONVERGENCE_DEADLINE: Duration = Duration::from_secs(30);

/// The noisy peer's tag in the frame body.
const NOISY_TAG: u8 = 0xAA;
/// The quiet peer's tag.
const QUIET_TAG: u8 = 0xBB;
/// How many frames the quiet peer submits.
const QUIET_FRAMES: usize = 8;

/// A frame that `try_parse_packet` accepts and turns into
/// `IncomingPacket::PreauthFragment`: a marker + a 20-byte header, in which
/// the high bytes of `seq`/`total` are zero. No crypto is needed — the scene is about
/// the event queue, not about parsing. The source is distinguished BY BODY, not by
/// address: the address would have to be returned from the task, and the arm would depend on
/// the order of its start.
fn parseable_frame(tag: u8) -> Vec<u8> {
    let mut raw = vec![PREAUTH_FRAG_MARKER];
    let mut header = [0u8; 20];
    header[..16].fill(tag); // hs_id
    header[17] = 1; // seq low  = 1
    header[19] = 1; // total low = 1
    raw.extend_from_slice(&header);
    hdlc_encode(&raw)
}

/// A separate task writes the frames: under backpressure the server stops reading
/// the socket, and `write_all` in the test body would block the receive itself.
///
/// Returns both the handle (to keep the connection open) and a signal "all
/// frames written" — that is the stall discriminator below.
fn spawn_writer(
    addr: std::net::SocketAddr,
    tag: u8,
    frames: usize,
) -> (tokio::task::JoinHandle<()>, oneshot::Receiver<()>) {
    let (done_tx, done_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let mut sock = TcpStream::connect(addr).await.expect("connect");
        let frame = parseable_frame(tag);
        for _ in 0..frames {
            sock.write_all(&frame).await.expect("write");
        }
        sock.flush().await.expect("flush");
        let _ = done_tx.send(());
        // Keep the connection open while the arm drains the channel.
        tokio::time::sleep(CONVERGENCE_DEADLINE).await;
    });
    (handle, done_rx)
}

/// The noisy peer has no right to eat the quiet one's slots — and has no right to
/// lose its own.
///
/// Execution proof — a count of what was EXAMINED in both directions: `examined`
/// (how many events were parsed), `noisy` and `quiet` (how many packets arrived from
/// each). A zero for `quiet` without `examined` would read as "nobody sent".
#[tokio::test]
async fn a_flood_neither_starves_the_other_peer_nor_loses_its_own_packets() {
    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr;

    // The noisy one submits four times more than there are slots in the shared channel — with
    // `try_send` the difference was lost by construction, with no lottery at all.
    let noisy_frames = SERVER_EVENTS_CAPACITY * 4;
    let (noisy_task, noisy_done) = spawn_writer(addr, NOISY_TAG, noisy_frames);
    let (quiet_task, _quiet_done) = spawn_writer(addr, QUIET_TAG, QUIET_FRAMES);

    // A PRECONDITION of the scene, without which the mechanism is not visible: the consumer must
    // fall behind the producer. While the arm does not drain the channel, `try_send`
    // hits the cap and everything beyond it is lost FOREVER — there is no resend
    // at this layer.
    //
    // We wait not for "some amount", but for the discriminator: "the noisy one has finished writing
    // everything".
    // The top-up via `try_send` is not slowed by anything, so there this signal
    // arrives at once and means that all 4×1024 frames have already passed through
    // the cap of 1024 slots. Under backpressure it does not arrive at all — there
    // is a cutoff by `STALL`, and this is the only place in the arm that depends on
    // time. A miss in this direction is one-sided: a short `STALL` can
    // only weaken the counterfactual, but it cannot turn a tree that lost packets green.
    const STALL: Duration = Duration::from_millis(300);
    const SETTLE: Duration = Duration::from_millis(300);
    tokio::select! {
        _ = noisy_done => {}
        _ = tokio::time::sleep(STALL) => {}
    }
    // Written to the socket does not yet mean "read by the server": the kernel buffer on
    // loopback holds the whole flood in full, so the "finished writing" signal arrives
    // before the server has reached those bytes. `SETTLE` is the time for it to
    // reach them and hit the channel cap.
    tokio::time::sleep(SETTLE).await;

    let mut noisy = 0usize;
    let mut quiet = 0usize;
    let mut examined = 0usize;
    let outcome = tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        while noisy < noisy_frames || quiet < QUIET_FRAMES {
            match server.events.recv().await {
                Some(ServerEvent::Packet { packet, .. }) => {
                    examined += 1;
                    match *packet {
                        IncomingPacket::PreauthFragment(body) if body[0] == NOISY_TAG => noisy += 1,
                        IncomingPacket::PreauthFragment(body) if body[0] == QUIET_TAG => quiet += 1,
                        other => {
                            panic!("INSTRUMENT BROKEN: a foreign packet in the scene: {other:?}")
                        }
                    }
                }
                Some(_) => examined += 1,
                None => panic!("INSTRUMENT BROKEN: the event channel closed before an outcome"),
            }
        }
    })
    .await;

    assert!(
        outcome.is_ok(),
        "within {CONVERGENCE_DEADLINE:?} {noisy} of {noisy_frames} noisy packets reached the top \
         and {quiet} of {QUIET_FRAMES} quiet ones (examined {examined} events). \
         The shared channel with {SERVER_EVENTS_CAPACITY} slots dropped everything that did not \
         fit into it"
    );
    assert_eq!(noisy, noisy_frames, "noisy delivered in full");
    assert_eq!(
        quiet, QUIET_FRAMES,
        "the quiet share does not depend on the noisy one"
    );

    noisy_task.abort();
    quiet_task.abort();
    drop(server);
}
