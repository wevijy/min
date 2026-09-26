// SPDX-License-Identifier: Apache-2.0
//! PQ-BODY-1 **P2-A.2**: propagation **delivery** leg switched single-packet →
//! **Link+Resource** с **delete-on-proof**. Доказывает полный round-trip:
//! propagation-нода C, имея хранимый opaque-конверт для офлайн-получателя B,
//! при появлении B онлайн (его Announce) инициирует **direct-Link** к B и
//! заливает конверт через **Resource**, а хранимую запись удаляет ТОЛЬКО по
//! Resource-proof получателя (не оптимистично при broadcast).
//!
//! Топология (2 полных `node_loop` поверх loopback-TCP, зеркало
//! `two_node_loopback_persist.rs`):
//!   node-C = TCP-server `node_loop`, `my_propagation_dest = Some(C.prop)`,
//!            `propagation.enabled`, store pre-seeded конвертом для B.
//!   node-B = TCP-client `node_loop`, `my_lxmf_dest = B.delivery`. Само-
//!            анонсится (fast config) → C триггерит delivery; отвечает на
//!            inbound LR (responder-LP) и принимает Resource, шлёт proof.
//!
//! B конверт открыть НЕ может (opaque `0xC0`; `open_offline_envelope` = P3-D) —
//! но Resource-proof он шлёт по факту сборки, что и триггерит delete на C.
//! Assert: после round-trip очередь C для B пуста (delete-on-proof сработал).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::LinkRole;
use min_node::{node_loop, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

fn fast_announce_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn propagation_delivery_resource_deletes_on_proof() {
    let bob = PrivateIdentity::generate(); // B — офлайн-получатель (потом онлайн)
    let alice = PrivateIdentity::generate(); // A — исходный отправитель (конверт)
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;

    // Крупный (multi-part) opaque-конверт A→B — заставляет Resource нарезать
    // (моделирует размер PQ-конверта ver=3; delivery envelope-agnostic).
    let big = vec![0x5Au8; 3000];
    let lxmf_raw = min_lxmf::build(&alice, bob_dest, 1_700.0, &big);
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
        &bob_dest,
        &bob.public().encryption_pub_bytes(),
        &ek,
        &lxmf_raw,
    )
    .expect("seal ver=3 envelope");
    let tid = min_lxmf::transient_id(&lxmf_raw);
    assert_eq!(envelope[0], 0xC0, "seal_offline_envelope → 0xC0 prefix");
    assert!(
        envelope.len() > 1500,
        "конверт multi-part: {}",
        envelope.len()
    );

    // --- node-C: propagation-нода (server), pre-seeded конвертом для B ---
    let c_db = tmp_db("c");
    {
        let s = Store::open(&c_db, None).unwrap();
        assert!(s
            .propagation_store(&tid, &bob_dest, &envelope, 1000, None)
            .unwrap());
    }
    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let mut c_config = fast_announce_config();
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- node-B: получатель (client), само-анонсится → C триггерит delivery ---
    let b_db = tmp_db("b");
    let cancel_b = CancellationToken::new();
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: None,
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

    // C инициирует delivery-Link к B при его Announce → LinkEstablished{Initiator}.
    // C — чистая propagation-нода, единственный её initiator-Link = delivery.
    let wait_link = async {
        loop {
            match evc_rx.recv().await {
                Some(NodeEvent::LinkEstablished {
                    role: LinkRole::Initiator,
                    ..
                }) => {
                    break;
                }
                Some(_) => continue,
                None => panic!("C events закрыты до delivery LinkEstablished"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_link)
        .await
        .expect("C поднял delivery-Link к B (LR/LP round-trip)");

    // Resource ADV→REQ→parts→proof идёт сразу после Link-up (loopback multi-part
    // < 1s); даём щедрый settle-запас для proof→delete перед снятием C.
    // `TEST-SLEEP-W2` (замер 2026-08-10): НЕ карго-культ — без него **0 из 3**,
    // то есть детерминированное падение. Самый дорогой sleep инвентаря (3 с)
    // оказался и самым нужным.
    tokio::time::sleep(Duration::from_secs(3)).await;

    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // Delete-on-proof: после подтверждённой Resource-доставки очередь C пуста.
    let store_c = Store::open(&c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest");
    assert!(
        q.is_empty(),
        "delete-on-proof: конверт удалён после Resource-proof получателя (осталось {})",
        q.len()
    );
    // `PROP-SEEN-TABLE`: the live delete-on-proof site records the id as seen,
    // so the same envelope coming back later is a duplicate, not new mail.
    assert!(
        store_c.propagation_seen_contains(&tid).unwrap(),
        "delete-on-proof did not record the delivered id in propagation_seen"
    );

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
}
