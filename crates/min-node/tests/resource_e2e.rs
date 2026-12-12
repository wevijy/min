// SPDX-License-Identifier: Apache-2.0
//! RES-R4a load-bearing gate: **2-node Resource transfer over
//! REAL loopback-TCP sockets** (a mirror of the `ifac_e2e` shape,
//! as the advisor prescribed for the gate). It runs the full stack:
//! TCP+HDLC+DataPacket-framing + Link-handshake (`link::initiator`
//! ↔ inline-responder) + the Resource protocol (`resource_session`).
//!
//! It proves 'file transfer works end-to-end at the protocol level':
//! node-A initiates a direct Link to node-B, sends a 100 KB
//! Resource, node-B assembles it byte-for-byte. Concurrent demux is separately
//! locked by `resource_session::tests` (the same `route` logic).
//!
//! HDLC: `client.send_data` and the server per-peer writer frame by themselves —
//! so the test passes RAW `to_bytes()` (NOT pre-encoded).

use min_identity::ADDRESS_LEN;
use std::time::Duration;

use min_identity::PrivateIdentity;
use min_node::link::initiator::{build_direct_link_request, complete_initiated_link};
use min_node::resource_session::ResourceLinkState;
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, RNS_MTU, SIGNALLING_MODE,
};
use min_packet::DataPacket;
use min_transport::{serve, IncomingPacket, ServerEvent, TcpAnnounceClient};
use tokio::sync::oneshot;

/// Inline-responder node-B (a mirror of `handlers.rs::
/// handle_incoming_link_request` crypto; the addressing check is omitted
/// — it is covered by its tests, here we test the Resource transport).
fn responder_lp(lr: &min_packet::link::LinkRequest, me: &PrivateIdentity) -> (LinkProof, [u8; 64]) {
    let link_id = compute_link_id(lr);
    let eph = PrivateIdentity::generate();
    let x = eph.public().encryption_pub_bytes();
    let lt_ed = me.public().sign_pub_bytes();
    let shared = eph.diffie_hellman(&lr.initiator_x25519_pub);
    let dk = min_crypto::derive_session_key(&shared, &link_id);
    let sig = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
    let signed = signed_data_for_proof(&link_id, &x, &lt_ed, Some(&sig));
    (
        LinkProof {
            link_id,
            hops: 0,
            signature: me.sign(&signed),
            responder_x25519_pub: x,
            signalling: Some(sig),
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        },
        dk,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resource_2node_loopback_100kb_byte_equal() {
    let b_id = PrivateIdentity::generate();
    let b_pub64 = b_id.public().to_bytes();

    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let sender = server.sender();

    let mut payload = vec![0u8; 100_000];
    let mut s: u32 = 0x0BADF00D;
    for x in payload.iter_mut() {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *x = (s >> 24) as u8;
    }
    let expected = payload.clone();

    let (done_tx, done_rx) = oneshot::channel::<Vec<u8>>();

    let b_task = tokio::spawn(async move {
        let mut st: Option<(ResourceLinkState, [u8; min_packet::LINK_ID_LEN], [u8; 64])> = None;
        let mut done_tx = Some(done_tx);
        loop {
            match tokio::time::timeout(Duration::from_secs(25), server.events.recv()).await {
                Ok(Some(ServerEvent::Packet { from, packet })) => match *packet {
                    IncomingPacket::LinkRequest(lr) => {
                        let (lp, dk) = responder_lp(&lr, &b_id);
                        let lid = compute_link_id(&lr);
                        st = Some((ResourceLinkState::new(dk), lid, dk));
                        sender
                            .send_to_peer(from, lp.to_bytes())
                            .await
                            .expect("send LP");
                    }
                    IncomingPacket::Data(dp) => {
                        let Some((rls, lid, dk)) = st.as_mut() else {
                            continue;
                        };
                        let Ok((_, plain)) = min_crypto::open_link(
                            dk,
                            lid,
                            min_crypto::LINK_DIR_INITIATOR,
                            dp.context,
                            &dp.encrypted_token,
                        ) else {
                            continue;
                        };
                        let r = rls.route(dp.context, &plain, 0.0);
                        for (ctx, pl) in r.sends {
                            let sealed = min_crypto::seal_link(
                                dk,
                                lid,
                                min_crypto::LINK_DIR_RESPONDER,
                                ctx,
                                0,
                                &pl,
                            );
                            let wire = DataPacket::new_for_link(*lid, sealed, ctx).to_bytes();
                            sender.send_to_peer(from, wire).await.expect("send pkt");
                        }
                        if let Some((_h, data)) = r.completed {
                            if let Some(tx) = done_tx.take() {
                                let _ = tx.send(data);
                            }
                        }
                    }
                    _ => {}
                },
                Ok(Some(_)) => continue, // PeerConnected/Disconnected — ignored
                Ok(None) | Err(_) => break, // channel closed / timeout
            }
        }
    });

    let mut client = TcpAnnounceClient::connect(&addr, None)
        .await
        .expect("connect");

    let built = build_direct_link_request([0xB0; ADDRESS_LEN], b_pub64);
    client.send_link_request(&built.lr).await.expect("send LR");

    let dk_a = loop {
        match client.recv_packet(Duration::from_secs(10)).await {
            Ok(Some(IncomingPacket::LinkProof(lp))) => {
                break complete_initiated_link(&built.pending, &lp)
                    .expect("LP must validate (symmetric session key)");
            }
            Ok(Some(_)) => continue,
            Ok(None) => panic!("timeout waiting LP"),
            Err(e) => panic!("recv LP: {e:?}"),
        }
    };

    let lid = built.pending.expected_link_id;
    let seal_a = |ctx: u8, pl: &[u8]| {
        min_crypto::seal_link(&dk_a, &lid, min_crypto::LINK_DIR_INITIATOR, ctx, 0, pl)
    };
    let mut a_state = ResourceLinkState::new(dk_a);
    let (_h, (ctx0, adv0)) = a_state
        .start_send(
            &payload,
            &[0xA1, 0xA2, 0xA3, 0xA4],
            &[0xC1, 0xC2, 0xC3, 0xC4],
        )
        .expect("start_send");
    let adv_pkt = DataPacket::new_for_link(lid, seal_a(ctx0, &adv0), ctx0);
    client.send_data(&adv_pkt).await.expect("send ADV");

    let drive = async {
        loop {
            match client.recv_packet(Duration::from_secs(25)).await {
                Ok(Some(IncomingPacket::Data(dp))) => {
                    let Ok((_, plain)) = min_crypto::open_link(
                        &dk_a,
                        &lid,
                        min_crypto::LINK_DIR_RESPONDER,
                        dp.context,
                        &dp.encrypted_token,
                    ) else {
                        continue;
                    };
                    let r = a_state.route(dp.context, &plain, 0.0);
                    for (ctx, pl) in r.sends {
                        let pkt = DataPacket::new_for_link(lid, seal_a(ctx, &pl), ctx);
                        if client.send_data(&pkt).await.is_err() {
                            return;
                        }
                    }
                }
                Ok(Some(_)) => continue,
                Ok(None) => return,
                Err(_) => return,
            }
        }
    };

    let got = tokio::select! {
        d = done_rx => d.expect("node-B channel"),
        _ = drive => panic!("node-A driver exited before completion"),
        _ = tokio::time::sleep(Duration::from_secs(45)) => panic!("e2e timeout"),
    };

    assert_eq!(got, expected, "100KB Resource over loopback-TCP byte-equal");
    b_task.abort();
}
