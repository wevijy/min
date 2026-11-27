// SPDX-License-Identifier: Apache-2.0
//! `PKT-F12-mtu-policy` (formerly: PQ-BODY-1 P1b fail-closed gate): a large 1-1
//! attachment **arrives** — as a Resource over the secure Link. Previously this file
//! recorded exactly the opposite: `Resource-over-secure-Link = carry`, and a large
//! attachment got an honest `Failed`. The wiring of the receiving arm lifted
//! that verdict.
//!
//! What remained a red line and is checked here: **there is no silent opportunistic
//! fallback**. The attachment travels over the MLS session (both sides see
//! `SecureSessionEstablished` before delivery) and arrives with `resource_rhash_hex =
//! Some`, i.e. as a Resource, not as an oversized single packet.
//!
//! The boundary did not vanish, it moved: a body larger than `MAX_EFFICIENT_SIZE` still
//! gives an honest `Failed` — step 6.
//!
//! Two FULL `node_loop`s over REAL loopback TCP sockets.
//! node-B = `serve()` (responder), node-A = `connect_persistent()`
//! (initiator). node-B announces its delivery dest → node-A path HIT;
//! mutual announce → source verify.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// A deterministic pseudo-random "image" of ~200 KB —
/// certainly > `SECURE_BODY_LXMF_MAX` (268) ⇒ it does not fit into a secure single packet
/// ⇒ `PKT-F12-mtu-policy` picks a Resource over the secure Link.
fn make_image(seed: u32, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut s = seed;
    for x in v.iter_mut() {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *x = (s >> 24) as u8;
    }
    v
}

fn fast_announce_config() -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1; // the peer learns about us quickly
    c
}

/// What the node-B collector lifts up from its `events_tx`.
enum BMsg {
    AliceAnnounced,
    /// `PKT-F12-mtu-policy`: delivery MUST now happen, so we carry
    /// both the payload (byte-equal) and `rhash` (the transport discriminator).
    Lxmf {
        image: Option<(String, Vec<u8>)>,
        rhash: Option<String>,
    },
    SecureEstablished,
}

/// `PKT-F12-mtu-policy`: a large 1-1 attachment arrives as a Resource over the
/// secure Link — byte-equal and over the MLS session. The PQ-BODY-1 red line holds:
/// there is no silent opportunistic fallback. The boundary moved to
/// `MAX_EFFICIENT_SIZE` (step 6), it did not disappear.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_1to1_attachment_rides_secure_resource() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;

    // --- node-B: TCP server + node_loop (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("b"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // node-B collector: forwards the alice announce + LxmfReceived.
    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(16);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == alice_dest_hash => {
                    let _ = b_tx.send(BMsg::AliceAnnounced).await;
                }
                NodeEvent::LxmfReceived {
                    image,
                    resource_rhash_hex,
                    ..
                } => {
                    let _ = b_tx
                        .send(BMsg::Lxmf {
                            image,
                            rhash: resource_rhash_hex,
                        })
                        .await;
                }
                NodeEvent::SecureSessionEstablished { dest_hash, .. }
                    if dest_hash == alice_dest_hash =>
                {
                    let _ = b_tx.send(BMsg::SecureEstablished).await;
                }
                _ => {}
            }
        }
    });

    // --- node-A: TCP client + node_loop (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let store_a = Store::open(tmp_db("a"), None).unwrap();
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. Wait until node-A learns the path to bob (HIT precondition).
    let bob_dest_hash = bob_lxmf.hash;
    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events closed before bob-announce"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_bob)
        .await
        .expect("node-A must receive node-B's announce (path HIT)");

    // 2. Wait until node-B learns alice (source-verify precondition).
    let saw_alice = async {
        // No loops: the first message must be an announce.
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::Lxmf { .. }) => panic!("LXMF before the command?!"),
            Some(BMsg::SecureEstablished) => panic!("secure session before the command?!"),
            None => panic!("node-B collector closed before alice-announce"),
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice)
        .await
        .expect("node-B must receive node-A's announce (verify)");

    // 3. node-A sends a ~200 KB image as a plain 1-1 SendLxmf (channel None).
    //    After the P1b flip this is intercepted by secure routing.
    let img = make_image(0xA77AC4ED, 200_000);
    let send_id = "attach-1".to_string();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: b"big photo".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: Some(("png".to_string(), img.clone())),
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    // 4. node-B receives the attachment — and receives it OVER THE MLS SESSION. The order
    //    of events at the receiver is load-bearing: `SecureSessionEstablished` must
    //    arrive BEFORE the body. A silent opportunistic fallback (red line
    //    PQ-BODY-1) would not bring the session up at all — it would simply bypass it.
    let got = async {
        let mut secure_seen = false;
        loop {
            match b_rx.recv().await {
                Some(BMsg::SecureEstablished) => secure_seen = true,
                Some(BMsg::Lxmf { image, rhash }) => break (image, rhash, secure_seen),
                Some(BMsg::AliceAnnounced) => continue,
                None => panic!("node-B collector closed before delivery"),
            }
        }
    };
    let (got_image, got_rhash, secure_seen) = tokio::time::timeout(Duration::from_secs(30), got)
        .await
        .expect("node-B must receive a large attachment via Resource over the secure Link");
    assert!(
        secure_seen,
        "PQ-BODY-1 red-line: the body arrived WITHOUT an established MLS session — \
         this is a silent opportunistic fallback"
    );
    let (kind, bytes) = got_image.expect("the attachment must be in LxmfReceived.image");
    assert_eq!(kind, "png");
    assert_eq!(
        bytes, img,
        "PKT-F12-mtu-policy: large attachment byte-equal via MLS+Resource"
    );
    assert!(
        got_rhash.is_some(),
        "PKT-F12-mtu-policy: the attachment must travel as a Resource"
    );

    // 5. The sender must not see a refusal — the former carry-`Failed` is removed.
    let receipt = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt {
                    send_id: ref s,
                    ref status,
                }) if s == &send_id => break status.clone(),
                Some(_) => continue,
                None => panic!("node-A events closed before SendReceipt"),
            }
        }
    };
    let status = tokio::time::timeout(Duration::from_secs(15), receipt)
        .await
        .expect("node-A must see SendReceipt");
    assert!(
        !matches!(status, SendStatus::Failed { .. }),
        "PKT-F12-mtu-policy: the large attachment is no longer Failed, got {status:?}"
    );

    // 6. The boundary did not vanish, it moved: a body larger than `MAX_EFFICIENT_SIZE`
    //    cannot be assembled as a Resource ⇒ an honest `Failed` BEFORE the handshake and BEFORE
    //    encrypt (otherwise `ResourceSender::new` would fail internally, and the ratchet
    //    would have advanced over an unsent message). TASK-332: one inline
    //    attachment is held to the inline cap first, so the ceiling is reached
    //    by an image and a file, each at the cap.
    let cap = min_node::file_policy::INLINE_MAX_BYTES as usize;
    let mut refusals = Vec::new();
    for (huge_id, image_len, file_len) in [
        (
            "attach-over-cap",
            min_resource::consts::MAX_EFFICIENT_SIZE + 4096,
            None,
        ),
        ("attach-huge", cap, Some(cap)),
    ] {
        cmd_tx
            .send(NodeCommand::SendLxmf {
                send_id: huge_id.to_string(),
                recipient_hash: bob_dest_hash,
                title: Vec::new(),
                content: b"too big even for Resource".to_vec(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                image: Some(("png".to_string(), make_image(0x0BADF00D, image_len))),
                files: file_len
                    .map(|len| vec![("big.bin".to_string(), make_image(0x0F11E, len))])
                    .unwrap_or_default(),
                channel_id_hex: None,
                rel_from_hex: None,
            })
            .await
            .unwrap();
        let huge_reason = async {
            loop {
                match eva_rx.recv().await {
                    Some(NodeEvent::SendReceipt {
                        send_id: ref s,
                        status: SendStatus::Failed { ref reason },
                    }) if s == huge_id => break reason.clone(),
                    Some(NodeEvent::SendReceipt {
                        send_id: ref s,
                        status: SendStatus::Delivered { .. },
                    }) if s == huge_id => {
                        panic!("{huge_id}: a body above the cap cannot be Delivered")
                    }
                    Some(_) => continue,
                    None => panic!("node-A events closed before Failed ({huge_id})"),
                }
            }
        };
        let reason = tokio::time::timeout(Duration::from_secs(20), huge_reason)
            .await
            .expect("node-A must see an honest Failed for a body above the cap");
        refusals.push(reason);
    }
    assert!(
        refusals[0].contains("inline cap"),
        "expected a refusal at the inline cap, got: {}",
        refusals[0]
    );
    assert!(
        refusals[1].contains("MAX_EFFICIENT_SIZE"),
        "expected a refusal at the Resource ceiling, got: {}",
        refusals[1]
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}
