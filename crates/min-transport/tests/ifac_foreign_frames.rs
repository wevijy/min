//! `IFAC-NO-SEGMENT-PARSES-FOREIGN-FRAMES` — ЗАМЕР, лечения здесь нет.
//!
//! Прибор №1: перепись кадров. Узел БЕЗ IFAC-сегмента получает кадр соседа
//! С сегментом; `apply_inbound(None, ..)` отдаёт байты как есть, и разбор
//! идёт по ЗАМАСКИРОВАННОМУ байту `flags`. Считаем, сколько кадров из N
//! разбираются и ЧЕМ они оказываются — от этого зависит, какие ветки узла
//! вообще достижимы.
//!
//! Счётчик рассмотренного печатается: N скормлено, K разобрано, разбивка по
//! вариантам. Ноль разборов читался бы как «прибор не исполнил переход».

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (замерный стенд), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::{Destination, PrivateIdentity};
use min_packet::{AnnouncePacket, DataTarget};
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::{try_parse_packet, IncomingPacket};

/// Сколько кадров скормить прибору. То же N, что в исходном офлайн-замере
/// (1731 из 25000), чтобы числа были сравнимы напрямую.
const FRAMES: usize = 25_000;

/// Один announce соседа С сегментом — ровно в том виде, в каком он уходит на
/// провод (`AutoInterfaceHandle::broadcast` → `apply_outbound` → `send_to`).
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    apply_outbound(Some(tx_ifac), &raw).into_owned()
}

#[derive(Default, Debug)]
struct Census {
    fed: usize,
    parsed: usize,
    announce: usize,
    data: usize,
    path_request: usize,
    link_request: usize,
    link_proof: usize,
    proof: usize,
    preauth_fragment: usize,
    // Разбивка `Data` — она решает, какая ветка узла исполнится.
    data_target_link: usize,
    data_target_single: usize,
    data_transport_id_some: usize,
    data_hops_under_max: usize,
    data_ratchet_context: usize,
}

fn census(frames: usize) -> Census {
    let theirs = IfacContext::new(Some("alpha"), Some("pw"), 16);
    let mut c = Census::default();
    for _ in 0..frames {
        let framed = wrapped_announce(&theirs);
        c.fed += 1;
        // Приёмник БЕЗ своего сегмента: байты как есть.
        let Some(raw) = apply_inbound(None, framed) else {
            continue;
        };
        let Some(pkt) = try_parse_packet(&raw) else {
            continue;
        };
        c.parsed += 1;
        match pkt {
            IncomingPacket::Announce(_) => c.announce += 1,
            IncomingPacket::PathRequest(_) => c.path_request += 1,
            IncomingPacket::LinkRequest(_) => c.link_request += 1,
            IncomingPacket::LinkProof(_) => c.link_proof += 1,
            IncomingPacket::Proof(_) => c.proof += 1,
            IncomingPacket::PreauthFragment(_) => c.preauth_fragment += 1,
            IncomingPacket::Data(d) => {
                c.data += 1;
                match d.target {
                    DataTarget::Link(_) => c.data_target_link += 1,
                    DataTarget::Single(_) => c.data_target_single += 1,
                }
                if d.transport_id.is_some() {
                    c.data_transport_id_some += 1;
                }
                // `min_node::relay::MAX_HOPS` = 128; min-transport на min-node
                // не смотрит, поэтому число здесь литералом и названо в отчёте.
                if d.hops < 128 {
                    c.data_hops_under_max += 1;
                }
                // `min_node::ratchet_session::CONTEXT_RATCHET` = 0x10.
                if d.context == 0x10 {
                    c.data_ratchet_context += 1;
                }
            }
        }
    }
    c
}

/// Перепись. Печатает счётчик рассмотренного; сами утверждения — только те,
/// что отличают «прибор исполнился» от «прибор молчит».
///
/// **Замер 2026-08-25** (`FRAMES` кадров, сборка PQ-announce'а — 2.7 мс на
/// кадр, отсюда ~70 с прогона):
///
/// | что | сколько |
/// |---|---|
/// | скормлено кадров | 25000 |
/// | разобралось как пакет | 1732 (6.93%) |
/// | из них `Data` | 1523 |
/// | из них `PreauthFragment` | 199 |
/// | из них `Announce` | 10 |
/// | `PathRequest` / `LinkRequest` / `LinkProof` / `Proof` | 0 |
/// | `Data` → `target=Link` / `target=Single` | 762 / 761 |
/// | `Data` → `transport_id=Some` | 1523 из 1523 |
/// | `Data` → `hops < MAX_HOPS` | 788 |
/// | `Data` → `context=RATCHET` | 4 |
///
/// `transport_id` есть у ВСЕХ: `wrap_outbound` форсит бит `0x80`, поэтому
/// чужой кадр всегда читается как HEADER_2 «уже отрелеенный». `hops` берётся
/// из замаскированного байта, то есть равномерно случаен, — отсюда ровно
/// половина под `MAX_HOPS`.
///
/// `#[ignore]` из-за цены: перепись — стенд, а сторожит явление обычный тест
/// [`foreign_frames_reach_a_real_socket`] (9 с). Запуск:
/// `cargo test -p min-transport --test ifac_foreign_frames -- --ignored --nocapture`.
#[test]
#[ignore = "стенд ~70 с; сторожит явление foreign_frames_reach_a_real_socket"]
fn foreign_frames_census() {
    let c = census(FRAMES);
    println!("== IFAC foreign-frame census ==");
    println!("скормлено кадров           : {}", c.fed);
    println!(
        "разобрано как пакет        : {} ({:.2}%)",
        c.parsed,
        100.0 * c.parsed as f64 / c.fed as f64
    );
    println!("  Announce                 : {}", c.announce);
    println!("  Data                     : {}", c.data);
    println!("  PathRequest              : {}", c.path_request);
    println!("  LinkRequest              : {}", c.link_request);
    println!("  LinkProof                : {}", c.link_proof);
    println!("  Proof                    : {}", c.proof);
    println!("  PreauthFragment          : {}", c.preauth_fragment);
    println!("  Data → target=Link       : {}", c.data_target_link);
    println!("  Data → target=Single     : {}", c.data_target_single);
    println!("  Data → transport_id=Some : {}", c.data_transport_id_some);
    println!("  Data → hops < MAX_HOPS   : {}", c.data_hops_under_max);
    println!("  Data → context=RATCHET   : {}", c.data_ratchet_context);

    assert!(c.fed == FRAMES, "прибор не скормил заявленное число кадров");
    assert!(
        c.parsed > 0,
        "ноль разборов на {FRAMES} кадрах: прибор не исполнил переход, \
         числа после этого читать нельзя"
    );
}

/// Прибор №1b: тот же вопрос на НАСТОЯЩИХ сокетах.
///
/// Исход 3 пред-регистрации — «6.9% есть артефакт офлайн-стенда» — проверяется
/// здесь и только здесь: полный боевой водопровод TCP (`serve` ↔
/// `TcpAnnounceClient`), настоящий сокет, HDLC-кадрирование,
/// `apply_inbound`/`try_parse_packet`, канал событий сервера. Сервер БЕЗ
/// сегмента, клиент С сегментом.
///
/// TCP взят намеренно: на нём достижимость не зависит от discovery вообще —
/// клиент просто соединяется. Ноль доставленных пакетов здесь означал бы, что
/// офлайн-число не переносится на боевой слой.
#[tokio::test]
async fn foreign_frames_reach_a_real_socket() {
    use min_transport::{serve, ServerEvent, TcpAnnounceClient};

    /// Сколько announce'ов отправить. При доле ≈6.9% ждём ≈138 разборов;
    /// ноль при такой базе невозможен случайно (p ≈ 0.931^2000 ≈ 1e-63).
    const SENT: usize = 2000;

    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();

    let theirs = IfacContext::new(Some("alpha"), Some("pw"), 16);
    let mut client = TcpAnnounceClient::connect(&addr, Some(theirs))
        .await
        .expect("client connect");

    for _ in 0..SENT {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let packet = AnnouncePacket::build(&id, &dest, [3u8; 10], b"s3c");
        client.send_announce(&packet).await.expect("send announce");
    }
    client.close().await.expect("client half-close");

    let mut parsed = 0usize;
    let mut by_kind = [0usize; 7];
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        loop {
            match server.events.recv().await {
                Some(ServerEvent::Packet { packet, .. }) => {
                    parsed += 1;
                    by_kind[match *packet {
                        IncomingPacket::Announce(_) => 0,
                        IncomingPacket::Data(_) => 1,
                        IncomingPacket::PathRequest(_) => 2,
                        IncomingPacket::LinkRequest(_) => 3,
                        IncomingPacket::LinkProof(_) => 4,
                        IncomingPacket::Proof(_) => 5,
                        IncomingPacket::PreauthFragment(_) => 6,
                    }] += 1;
                }
                Some(ServerEvent::PeerDisconnected { .. }) => return Some(()),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await;

    println!("== IFAC foreign frames over a REAL TCP socket ==");
    println!("отправлено кадров клиентом С сегментом : {SENT}");
    println!(
        "сервер БЕЗ сегмента отдал наверх пакетов: {parsed} ({:.2}%)",
        100.0 * parsed as f64 / SENT as f64
    );
    println!(
        "  Announce {} · Data {} · PathRequest {} · LinkRequest {} · \
         LinkProof {} · Proof {} · PreauthFragment {}",
        by_kind[0], by_kind[1], by_kind[2], by_kind[3], by_kind[4], by_kind[5], by_kind[6]
    );
    match outcome {
        Ok(Some(())) => {}
        Ok(None) => panic!(
            "ПРИБОР СЛОМАН: канал событий сервера закрылся раньше исхода — \
             числа выше читать нельзя"
        ),
        Err(_) => panic!(
            "ПРИБОР НЕ ДОЖДАЛСЯ: сервер не отдал PeerDisconnected — \
             числа выше читать нельзя"
        ),
    }
    assert!(
        parsed > 0,
        "ноль пакетов на {SENT} кадрах через настоящий сокет: либо посылка мертва, \
         либо прибор не исполнился — различить обязан следующий заход"
    );
}
