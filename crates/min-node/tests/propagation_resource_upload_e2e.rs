//! PQ-BODY-1 **P2-A**: propagation upload leg switched single-packet →
//! **Link+Resource**. Доказывает, что крупный (multi-part) SEC-3 envelope
//! заливается на propagation-ноду через direct-Link + Resource-нарезку, а
//! нода сохраняет его **opaque** (decrypt НЕ может — нет приватного ключа
//! получателя). Это снимает single-packet size-лимит, из-за которого
//! PQ-конверт ver=3 (ML-KEM CT 1568B) не проходил.
//!
//! Топология (mirror `resource_e2e.rs` inline-driver ↔ реальный сервер, но
//! сервер = ПОЛНЫЙ `node_loop` prop-нода):
//!   node-C = TCP-server `node_loop`, `my_propagation_dest = Some(C.prop)`.
//!   A      = inline `TcpAnnounceClient` — сам гонит LR→LP→Resource ADV/parts,
//!            имитируя upload-плечо `try_pq_offline_propagation` с точным
//!            контролем над байтами (envelope-agnostic transport).
//!
//! Приёмная ветка (Edit D) — генуинно новый код: Resource поверх
//! Propagation-link несёт `0xC0`-envelope, node.rs роутит его в
//! `ingest_propagation_envelope`, НЕ пытаясь parse'ить как LXMF.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::link_initiator::{build_direct_link_request, complete_initiated_link};
use min_node::resource_session::ResourceLinkContext;
use min_node::{node_loop, NodeContext};
use min_packet::DataPacket;
use min_store::Store;
use min_transport::{Iface, IncomingPacket, MultiTransport, TcpAnnounceClient};
use tokio_util::sync::CancellationToken;

/// Стоимость PoW для этого прогона: и у отправителя, и у ноды. Продуктовые
/// 13 бит стоят секунды (`stamp_cost_price_measured`) — в e2e это был бы налог,
/// а не проверка.
const UPLOAD_STAMP_COST: u32 = 4;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-p2a-upload-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn propagation_upload_resource_multipart_opaque() {
    // --- участники ---
    let sender = PrivateIdentity::generate(); // A (offline-отправитель)
    let bob = PrivateIdentity::generate(); // B (офлайн-получатель, только цель envelope)
    let node = PrivateIdentity::generate(); // C (propagation-нода)
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let node_prop_hash = node_prop.hash;
    let node_pub64 = node.public().to_bytes();

    // Крупный SEC-3 envelope (>single-part) — заставляет Resource нарезать.
    // Тело ~3 KB моделирует размер PQ-конверта (ML-KEM CT 1568B + LXMF).
    let big_content = vec![0x5Au8; 3000];
    let lxmf_raw = min_lxmf::build(&sender, bob_dest, 1_700.0, &big_content);
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    // `PKT-F10b`: заливаем то, что заливает production по дефолту — оплаченный
    // `ver=4`. Стоимость тестовая (перебор обязан быть мгновенным), нода ниже
    // сконфигурирована на неё же: разойдись эти два числа — заливку отвергнут.
    let mut envelope = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
        &bob_dest,
        &bob.public().encryption_pub_bytes(),
        &ek,
        &lxmf_raw,
    )
    .expect("seal ver=4 envelope body");
    let material = min_node::stamp::envelope_stamp_material(&envelope);
    envelope.extend_from_slice(&min_node::stamp::generate_envelope_stamp(
        &material,
        UPLOAD_STAMP_COST,
    ));
    assert_eq!(envelope[0], 0xC0, "seal_offline_envelope → 0xC0 prefix");
    assert!(
        envelope.len() > 1500,
        "envelope должен быть multi-part (>single-packet MDU): {}",
        envelope.len()
    );

    // --- node-C: полный node_loop как propagation-нода (TCP-server) ---
    let c_db = tmp_db("c");
    let server = min_transport::serve("127.0.0.1:0", None)
        .await
        .expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let mut config = Config::default();
    config.propagation.enabled = true;
    // Анти-спам остаётся ВКЛЮЧЁННЫМ (прод-дефолт) — снижена только цена
    // перебора: тест про транспорт конверта, а не про стоимость работы.
    config.propagation.stamp_cost = UPLOAD_STAMP_COST;
    let c_lxmf =
        Destination::single_input(&PrivateIdentity::generate().public(), "lxmf", &["delivery"])
            .unwrap();
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(node_prop),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config,
        events_tx: None,
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let tc = MultiTransport::new(vec![Iface::Server(server)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    // --- A: inline-драйвер (upload-плечо) ---
    let mut client = TcpAnnounceClient::connect(&c_addr, None)
        .await
        .expect("A connect to C");

    // 1. LR к prop-dest ноды (node_pub нужен для link-хэндшейка — в реале
    //    берётся из path_table после prop self-announce).
    let built = build_direct_link_request(node_prop_hash, node_pub64);
    client.send_link_request(&built.lr).await.expect("send LR");

    // 2. LP от C → derive session key.
    let dk_a = loop {
        match client.recv_packet(Duration::from_secs(10)).await {
            Ok(Some(IncomingPacket::LinkProof(lp))) => {
                break complete_initiated_link(&built.pending, &lp)
                    .expect("LP must validate (symmetric session key)");
            }
            Ok(Some(_)) => continue,
            Ok(None) => panic!("timeout waiting LP from prop-node"),
            Err(e) => panic!("recv LP: {e:?}"),
        }
    };
    let lid = built.pending.expected_link_id;

    // 3. Resource ADV с envelope как payload. Используем ResourceLinkContext
    //    (НЕ ResourceLinkState) — его seal_link/open_link (WIRE-CRYPTO-2 S4
    //    directional AEAD) совпадает с тем, что ждёт node_loop C; ручной
    //    Token::encrypt (CBC) сюда не подходит.
    let mut a_ctx = ResourceLinkContext::new(dk_a, lid, min_node::events::LinkRole::Initiator);
    let (ctx0, adv0) = a_ctx
        .start_send_tracked(
            &envelope,
            &[0xA1, 0xA2, 0xA3, 0xA4],
            &[0xC1, 0xC2, 0xC3, 0xC4],
            "upload".to_string(),
            1,
        )
        .expect("start_send envelope");
    client
        .send_data(&DataPacket::new_for_link(lid, adv0, ctx0))
        .await
        .expect("send ADV");

    // 4. Гоним REQ↔parts до тишины (loopback multi-part оседает <1s; 3s
    //    без пакета от C = transfer settled → C уже ingest'нул в loop).
    loop {
        match client.recv_packet(Duration::from_secs(3)).await {
            Ok(Some(IncomingPacket::Data(dp))) => {
                let out = a_ctx.on_link_packet(dp.context, &dp.encrypted_token, 0.0);
                for (ctx, pl) in out.sends {
                    if client
                        .send_data(&DataPacket::new_for_link(lid, pl, ctx))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            Ok(Some(_)) => continue,
            Ok(None) => break, // тишина = transfer завершён
            Err(_) => break,
        }
    }

    // 5. Останавливаем C, переоткрываем db, проверяем opaque-ingest.
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    let store_c = Store::open(&c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest");
    assert_eq!(q.len(), 1, "prop-нода C должна сохранить ровно 1 envelope");
    assert_eq!(
        q[0].payload, envelope,
        "сохранённый payload byte-equal залитому envelope (opaque pass-through)"
    );
    assert_eq!(
        q[0].payload[0], 0xC0,
        "хранится как opaque envelope (0xC0), НЕ расшифрован"
    );
    // C decrypt НЕ может (нет B's priv) — структурно; parse_outer видит
    // только маршрутный dest_hash (= B).
    let outer =
        min_crypto::propagation::parse_envelope_outer(&q[0].payload).expect("parse_envelope_outer");
    assert_eq!(
        outer.dest_hash, bob_dest,
        "outer dest_hash = получатель B (маршрутизация), тело недоступно ноде"
    );
}
