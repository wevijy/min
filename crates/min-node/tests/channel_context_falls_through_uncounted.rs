#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `PKT-F13-channel-unwired` — прибор к утверждению записи.
//!
//! Запись говорит: «приёмного арма для `CHANNEL_CONTEXT` в `min-node` нет ⇒
//! пакет **провалился бы** в catch-all». Сослагательное наклонение здесь не
//! случайность: на ветке стоял один `tracing::debug!`, то есть ни один прогон
//! не мог ни подтвердить утверждение, ни опровергнуть его. Барьер требует
//! назвать прибор — вот он.
//!
//! Рука НЕ подключает `min-channel` и не притворяется, что подключила.
//! Подключение — отдельная работа с собственным потребителем: без него
//! приёмный арм маршрутизировал бы пакеты в `Channel`, который никто не
//! читает, а это ровно тот спекулятивный код, который запрещён правилами
//! проекта. Здесь снимается сослагательное наклонение и заводится число.
//!
//! Оба исхода прочитаны ДО прогона:
//! · пакет доходит до catch-all ⇒ утверждение записи верно и теперь
//!   наблюдаемо, а строка ждёт своего потребителя;
//! · пакет туда НЕ доходит ⇒ его гасит что-то раньше, и запись надо
//!   переписывать, потому что она указывает не на тот механизм.

use min_node::config::PropagationConfig;
use min_node::events::LinkRole;
use min_node::handlers::handle_incoming_link_data;
use min_node::link_state::{LinkRegistry, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::channel::CHANNEL_CONTEXT;
use min_packet::DataPacket;
use min_store::Store;
use std::time::Instant;
use zeroize::Zeroizing;

const LINK_ID: [u8; 16] = [0x77; 16];
const KEY: [u8; 64] = [0xCD; 64];

fn gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

fn session() -> LinkSession {
    let now = Instant::now();
    LinkSession {
        link_id: LINK_ID,
        derived_key: Zeroizing::new(KEY),
        role: LinkRole::Responder,
        target_kind: LinkTargetKind::Propagation,
        state: LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
    }
}

fn link_packet(context: u8, plain: &[u8]) -> DataPacket {
    let encrypted = min_crypto::seal_link(&KEY, &LINK_ID, LinkRole::Responder.rx_dir(), 0, plain);
    DataPacket::new_for_link(LINK_ID, encrypted, context)
}

/// Channel-пакет по ЖИВОМУ Link'у доходит до catch-all и теперь считается.
///
/// Живой Link — половина утверждения, без которой рука мерила бы «нет
/// сессии», а не «нет арма»: `no_live_link` проверяется отдельно.
#[test]
fn a_channel_packet_on_a_live_link_reaches_the_catch_all() {
    let store = Store::open_in_memory().unwrap();
    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());
    let mut tracker = NonceTracker::new();

    let pkt = link_packet(CHANNEL_CONTEXT, b"channel envelope bytes");
    let out = handle_incoming_link_data(
        min_node::Clock::real(),
        &pkt,
        &mut reg,
        Some(&store),
        &mut tracker,
        1000,
        &gate(),
    );

    println!(
        "MEASURE CHANNEL_CONTEXT=0x{CHANNEL_CONTEXT:02x} по живому Link'у ⇒ \
         unknown_context={:?} no_live_link={}",
        out.unknown_context, out.no_live_link
    );
    assert!(
        !out.no_live_link,
        "справка об исполнении: Link живой — иначе рука мерила бы отсутствие \
         сессии, а не отсутствие арма"
    );
    assert_eq!(
        out.unknown_context,
        Some(CHANNEL_CONTEXT),
        "утверждение записи: пакет проваливается в catch-all"
    );
}

/// Контроль прибора: известный context в catch-all НЕ попадает.
///
/// Без него `Some(_)` читалось бы как «сюда попадает всё подряд», и число
/// ничего не говорило бы про `min-channel`.
#[test]
fn a_known_context_does_not_reach_the_catch_all() {
    let store = Store::open_in_memory().unwrap();
    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session());
    let mut tracker = NonceTracker::new();

    let pkt = link_packet(min_packet::CONTEXT_KEEPALIVE, &[0xFF]);
    let out = handle_incoming_link_data(
        min_node::Clock::real(),
        &pkt,
        &mut reg,
        Some(&store),
        &mut tracker,
        1000,
        &gate(),
    );
    println!(
        "MEASURE контроль: CONTEXT_KEEPALIVE ⇒ unknown_context={:?}",
        out.unknown_context
    );
    assert_eq!(
        out.unknown_context, None,
        "известный context обязан разбираться своим армом"
    );
}
