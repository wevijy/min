// SPDX-License-Identifier: Apache-2.0
//! `LINK-COUNT-UNCAPPED`: у числа непрошеных Link-сессий не было потолка.
//!
//! `LinkRegistry` — голый `HashMap`, а снимал сессию только watchdog, через
//! `STALE_TIME + STALE_GRACE` = 725 с молчания. Значит установившийся размер
//! карты был равен `частота LinkRequest × 725 с`: удалённая сторона растила и
//! реестр, и его спутников в `node_loop` (`resource_links`, `bundle_served`),
//! просто открывая сессии. Замерено: одна сессия стоит ~1.4 КБ резидентной
//! памяти при 94 Б `LinkRequest` на проводе.
//!
//! Ожидание: реестр встаёт РОВНО в потолок и дальше не растёт, а узел остаётся
//! достижимым — новый LR обслуживается всегда (вытесняем, а не отказываем).

use min_identity::{Destination, PrivateIdentity};
use min_node::handlers::handle_incoming_link_request;
use min_node::link_initiator::build_direct_link_request;
use min_node::link_state::{LinkRegistry, MAX_RESPONDER_LINKS};
use min_node::Clock;
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};

struct MockTransport {
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for MockTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> std::io::Result<()> {
        self.sent.lock().unwrap().push(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn from_addr() -> TransportAddr {
    TransportAddr::Tcp("127.0.0.1:4242".parse().unwrap())
}

#[tokio::test]
async fn a_flood_of_link_requests_parks_the_registry_at_the_cap_instead_of_growing() {
    let clock = Clock::real();
    let responder = PrivateIdentity::generate();
    let dest = Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransport { sent: sent.clone() };
    let mut registry = LinkRegistry::new();

    // Заполняем ровно до потолка настоящим responder-путём (каждый LR — свой
    // ephemeral ⇒ свой link_id).
    let mut first_link_id = None;
    for n in 0..MAX_RESPONDER_LINKS {
        let built = build_direct_link_request(dest.hash, responder.public().to_bytes());
        let outcome = handle_incoming_link_request(
            clock,
            &built.lr,
            &responder,
            &dest,
            None,
            &transport,
            from_addr(),
            &mut registry,
        )
        .await
        .expect("LR адресован нам ⇒ сессия поднята");
        assert_eq!(
            outcome.evicted_link_id, None,
            "пока есть место, вытеснять нечего (n={n})"
        );
        if n == 0 {
            first_link_id = Some(outcome.link_id);
        }
    }
    assert_eq!(registry.responder_len(), MAX_RESPONDER_LINKS);
    assert_eq!(registry.len(), MAX_RESPONDER_LINKS);

    // Ещё десять LR: реестр НЕ растёт ни на одну сессию.
    let mut evicted_ids = Vec::new();
    for _ in 0..10 {
        let built = build_direct_link_request(dest.hash, responder.public().to_bytes());
        let outcome = handle_incoming_link_request(
            clock,
            &built.lr,
            &responder,
            &dest,
            None,
            &transport,
            from_addr(),
            &mut registry,
        )
        .await
        .expect("узел обязан обслужить LR и на полном реестре");
        evicted_ids.push(outcome.evicted_link_id.expect("кап обязан вытеснить"));
        assert_eq!(
            registry.responder_len(),
            MAX_RESPONDER_LINKS,
            "размер реестра зафиксирован потолком"
        );
    }

    // Первой ушла самая молчащая — та, что поднялась раньше всех.
    assert_eq!(evicted_ids[0], first_link_id.unwrap());
    assert!(
        registry.get(&first_link_id.unwrap()).is_none(),
        "вытесненная сессия снята с реестра"
    );

    // Доступность: на КАЖДЫЙ LR ушёл LinkProof. Отказ в обслуживании сделал бы
    // флуд способом закрыть узел для остальных на 725 с — ровно то, чего кап
    // не должен допускать.
    assert_eq!(
        sent.lock().unwrap().len(),
        MAX_RESPONDER_LINKS + 10,
        "ни один LR не остался без LP"
    );
}
