// SPDX-License-Identifier: Apache-2.0
//! RES-R4a load-bearing gate: **2-node Resource transfer поверх
//! РЕАЛЬНЫХ loopback-TCP сокетов** (зеркало `ifac_e2e` shape,
//! advisor-предписанный гейт). Прогоняет полный стек:
//! TCP+HDLC+DataPacket-framing + Link-handshake (`link_initiator`
//! ↔ inline-responder) + Resource протокол (`resource_session`).
//!
//! Доказывает «file transfer работает end-to-end на уровне
//! протокола»: node-A инициирует direct-Link к node-B, шлёт 100 KB
//! Resource, node-B собирает байт-в-байт. Concurrent-demux отдельно
//! залочен `resource_session::tests` (та же `route`-логика).
//!
//! HDLC: `client.send_data` и server per-peer writer фреймят сами —
//! в тест передаём RAW `to_bytes()` (НЕ pre-encode).

use min_identity::ADDRESS_LEN;
use std::time::Duration;

use min_identity::PrivateIdentity;
use min_node::link_initiator::{build_direct_link_request, complete_initiated_link};
use min_node::resource_session::ResourceLinkState;
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, RNS_MTU, SIGNALLING_MODE,
};
use min_packet::DataPacket;
use min_transport::{serve, IncomingPacket, ServerEvent, TcpAnnounceClient};
use tokio::sync::oneshot;

/// Inline-responder node-B (зеркало `handlers.rs::
/// handle_incoming_link_request` крипто; addressing-проверка опущена
/// — покрыта его тестами, здесь тестируем Resource-transport).
fn responder_lp(lr: &min_packet::link::LinkRequest, me: &PrivateIdentity) -> (LinkProof, [u8; 64]) {
    let link_id = compute_link_id(lr);
    let eph = PrivateIdentity::generate();
    let x = eph.public().encryption_pub_bytes();
    let mut lt_ed = [0u8; 32];
    lt_ed.copy_from_slice(&me.public().to_bytes()[32..]);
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
                Ok(Some(_)) => continue, // PeerConnected/Disconnected — игнор
                Ok(None) | Err(_) => break, // канал закрыт / timeout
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
    let seal_a =
        |pl: &[u8]| min_crypto::seal_link(&dk_a, &lid, min_crypto::LINK_DIR_INITIATOR, 0, pl);
    let mut a_state = ResourceLinkState::new(dk_a);
    let (_h, (ctx0, adv0)) = a_state
        .start_send(
            &payload,
            &[0xA1, 0xA2, 0xA3, 0xA4],
            &[0xC1, 0xC2, 0xC3, 0xC4],
        )
        .expect("start_send");
    let adv_pkt = DataPacket::new_for_link(lid, seal_a(&adv0), ctx0);
    client.send_data(&adv_pkt).await.expect("send ADV");

    let drive = async {
        loop {
            match client.recv_packet(Duration::from_secs(25)).await {
                Ok(Some(IncomingPacket::Data(dp))) => {
                    let Ok((_, plain)) = min_crypto::open_link(
                        &dk_a,
                        &lid,
                        min_crypto::LINK_DIR_RESPONDER,
                        &dp.encrypted_token,
                    ) else {
                        continue;
                    };
                    let r = a_state.route(dp.context, &plain, 0.0);
                    for (ctx, pl) in r.sends {
                        let pkt = DataPacket::new_for_link(lid, seal_a(&pl), ctx);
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
