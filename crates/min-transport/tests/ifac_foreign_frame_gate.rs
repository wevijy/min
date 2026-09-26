// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` — приёмка гейта, не замер.
//!
//! Гейт стоит в `try_parse_packet` и гасит кадр, у которого стоит
//! [`min_transport::IFAC_WRAPPED_BIT`], — то есть кадр ЧУЖОГО IFAC-сегмента,
//! дошедший до разбора необёрнутым. Здесь проверяется четыре вещи, и каждая
//! рукой:
//!
//! 1. признак не задевает законный трафик — все 128 законных байтов `flags`
//!    перечислены поимённо;
//! 2. признак действительно стоит на КАЖДОМ обёрнутом кадре — не по имени
//!    константы, а по кадру, построенному настоящим `apply_outbound`;
//! 3. узел без сегмента гасит чужие кадры и СЧИТАЕТ их;
//! 4. три соседних случая не сломаны: свой сегмент слышит своих, свой сегмент
//!    по-прежнему отбивает чужих на токене, сеть без IFAC не задета вовсе.
//!
//! Счётчик процессный, поэтому руки, читающие его, сериализованы [`SERIAL`];
//! утверждения — о ПРИРОСТЕ, а не об абсолюте, кроме одного
//! порядко-независимого: как только в процессе случилось хоть одно гашение,
//! «сказано вслух» равно единице навсегда.

// Печать в stdout — назначение файла: счётчик рассмотренного обязан быть
// виден, иначе ноль читается как «не видно», а не как «не было».
#![allow(clippy::print_stdout)]

use std::sync::Mutex;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_packet::{
    AnnouncePacket, DataPacket, HeaderType, PacketDestinationType, PacketFlags, PacketType,
    TransportType,
};
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::{try_parse_packet, IncomingPacket, PREAUTH_FRAG_MARKER};
use min_transport::{
    foreign_segment_frames_dropped, foreign_segment_frames_spoken, has_ifac_wrapped_bit,
    IFAC_WRAPPED_BIT,
};

/// Счётчик гашений один на процесс, а руки утверждают о его приросте —
/// значит идти они обязаны по одной.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn seg(name: &str) -> IfacContext {
    IfacContext::new(Some(name), Some("pw"), 16)
}

/// Announce ровно в том виде, в каком он уходит на провод у узла с сегментом
/// `tx_ifac` (`AutoInterfaceHandle::broadcast` → `apply_outbound` → `send_to`).
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    apply_outbound(Some(tx_ifac), &plain_announce()).into_owned()
}

/// Законный announce БЕЗ всякой обёртки — так говорит сеть, где IFAC не
/// пользуется никто.
fn plain_announce() -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    AnnouncePacket::build(&id, &dest, [3u8; 10], b"gate").to_bytes()
}

// ------------------------------------------------------- 1. признак не ложный

/// Ни один законный байт `flags` не несёт бит обёртки. Перечислены ВСЕ
/// 2×2×2×4×4 = 128 комбинаций: «ноль совпадений» здесь читается только вместе
/// со счётчиком рассмотренного.
#[test]
fn all_128_legal_flags_bytes_are_free_of_the_wrapped_bit() {
    let mut considered = 0usize;
    let mut carrying = Vec::new();
    for header in [HeaderType::Header1, HeaderType::Header2] {
        for context_flag in [false, true] {
            for transport in [TransportType::Broadcast, TransportType::Transport] {
                for dest in [
                    PacketDestinationType::Single,
                    PacketDestinationType::Group,
                    PacketDestinationType::Plain,
                    PacketDestinationType::Link,
                ] {
                    for ptype in [
                        PacketType::Data,
                        PacketType::Announce,
                        PacketType::LinkRequest,
                        PacketType::Proof,
                    ] {
                        let byte = PacketFlags {
                            header_type: header,
                            context_flag,
                            transport_type: transport,
                            destination_type: dest,
                            packet_type: ptype,
                        }
                        .pack();
                        considered += 1;
                        if has_ifac_wrapped_bit(&[byte]) {
                            carrying.push(byte);
                        }
                    }
                }
            }
        }
    }
    println!("законных flags-байтов рассмотрено: {considered}");
    println!("из них с битом обёртки           : {}", carrying.len());
    assert_eq!(considered, 128, "перебор неполон, ноль читать нельзя");
    assert!(
        carrying.is_empty(),
        "признак совпал с законным flags-байтом: {carrying:02x?}"
    );
}

// ------------------------------------------------- 2. признак стоит на кадре

/// Признак привязан к МЕХАНИЗМУ, а не к имени константы: кадры строит
/// настоящий `apply_outbound`, и бит проверяется на них. Если `wrap_outbound`
/// перестанет форсить бит, эта рука покраснеет, а `IFAC_WRAPPED_BIT` останется
/// прежним.
#[test]
fn every_frame_apply_outbound_produces_carries_the_wrapped_bit() {
    const FRAMES: usize = 200;
    let theirs = seg("alpha");
    let mut without = 0usize;
    for _ in 0..FRAMES {
        let framed = wrapped_announce(&theirs);
        if framed[0] & IFAC_WRAPPED_BIT == 0 {
            without += 1;
        }
    }
    println!("обёрнутых кадров построено : {FRAMES}");
    println!("из них без бита обёртки    : {without}");
    assert_eq!(without, 0, "бит стоит не на всех кадрах — гейт дырявый");
}

// ------------------------------------ 3. узел без сегмента гасит и считает

/// Главная рука. Узел БЕЗ сегмента получает `FRAMES` кадров соседа С
/// сегментом. После гейта наверх обязано уезжать ТОЛЬКО то, у чего первый байт
/// совпал с `PREAUTH_FRAG_MARKER` (он законно несёт тот же бит, и ветка
/// маркера стоит выше гейта) — то есть ни одного `Data`, ни одного
/// `Announce`, ничего релеемого.
#[test]
fn a_node_without_a_segment_drops_foreign_frames_and_counts_them() {
    const FRAMES: usize = 4000;
    let _guard = serial();

    let theirs = seg("alpha");
    let before = foreign_segment_frames_dropped();

    let mut passed_up = 0usize;
    let mut preauth = 0usize;
    let mut relayable = 0usize;
    let mut marker_bytes = 0usize;
    for _ in 0..FRAMES {
        let framed = wrapped_announce(&theirs);
        if framed[0] == PREAUTH_FRAG_MARKER {
            marker_bytes += 1;
        }
        let raw = apply_inbound(None, framed).expect("без своего сегмента байты идут как есть");
        let Some(pkt) = try_parse_packet(&raw) else {
            continue;
        };
        passed_up += 1;
        match pkt {
            IncomingPacket::PreauthFragment(_) => preauth += 1,
            _ => relayable += 1,
        }
    }
    let gated = foreign_segment_frames_dropped() - before;

    println!("== узел БЕЗ сегмента, кадры соседа С сегментом ==");
    println!("скормлено кадров              : {FRAMES}");
    println!("первый байт == 0xFF (маркер)  : {marker_bytes}");
    println!(
        "уехало наверх                 : {passed_up} ({:.2}%)",
        100.0 * passed_up as f64 / FRAMES as f64
    );
    println!("  из них PreauthFragment      : {preauth}");
    println!("  из них релеемых пакетов     : {relayable}");
    println!("погашено гейтом (счётчик)     : {gated}");

    assert_eq!(
        relayable, 0,
        "чужой кадр всё ещё уезжает наверх релеемым пакетом"
    );
    assert_eq!(
        preauth, marker_bytes,
        "остаток обязан состоять РОВНО из кадров с маркерным первым байтом"
    );
    assert_eq!(
        gated as usize,
        FRAMES - marker_bytes,
        "счётчик обязан сойтись с числом фактически погашенных кадров"
    );
    assert!(
        gated > 0,
        "ноль гашений на {FRAMES} кадрах: гейт не исполнился, числа выше читать нельзя"
    );
    // Порядко-независимо: как только в процессе случилось хоть одно гашение,
    // «сказано вслух» равно единице и остаётся ею.
    assert_eq!(
        foreign_segment_frames_spoken(),
        1,
        "предупредить обязано ровно один раз, а не на каждый кадр"
    );
}

// ---------------------------------------------- 4. три соседних случая целы

/// Сосед 1: узел С сегментом получает СВОЙ кадр. Обязан получить его целым, и
/// гейт при этом обязан молчать — `unwrap_inbound` снимает бит.
#[test]
fn a_node_with_the_same_segment_still_receives_its_own() {
    const FRAMES: usize = 50;
    let _guard = serial();

    let ours = seg("alpha");
    let before = foreign_segment_frames_dropped();

    let mut delivered = 0usize;
    for _ in 0..FRAMES {
        let framed = wrapped_announce(&ours);
        let raw = apply_inbound(Some(&ours), framed).expect("свой сегмент — токен сходится");
        assert!(
            !has_ifac_wrapped_bit(&raw),
            "unwrap_inbound обязан снять бит обёртки"
        );
        if matches!(try_parse_packet(&raw), Some(IncomingPacket::Announce(_))) {
            delivered += 1;
        }
    }
    let gated = foreign_segment_frames_dropped() - before;

    println!("== узел С сегментом, свой кадр ==");
    println!("доставлено announce'ов : {delivered} из {FRAMES}");
    println!("погашено гейтом        : {gated}");
    assert_eq!(delivered, FRAMES, "свой сегмент потерял свои же кадры");
    assert_eq!(gated, 0, "гейт задел законный трафик своего сегмента");
}

/// Сосед 2: узел С сегментом получает ЧУЖОЙ кадр. Он и раньше гасился — на
/// несовпадении токена, ДО разбора. Гейт этого не отменяет и в эту ветку не
/// вмешивается: его счётчик обязан остаться нулевым.
#[test]
fn a_node_with_a_different_segment_still_drops_at_the_token() {
    const FRAMES: usize = 50;
    let _guard = serial();

    let theirs = seg("alpha");
    let ours = seg("beta");
    let before = foreign_segment_frames_dropped();

    let mut dropped_at_token = 0usize;
    for _ in 0..FRAMES {
        let framed = wrapped_announce(&theirs);
        if apply_inbound(Some(&ours), framed).is_none() {
            dropped_at_token += 1;
        }
    }
    let gated = foreign_segment_frames_dropped() - before;

    println!("== узел С сегментом, чужой кадр ==");
    println!("погашено на токене : {dropped_at_token} из {FRAMES}");
    println!("погашено гейтом    : {gated}");
    assert_eq!(
        dropped_at_token, FRAMES,
        "чужой кадр прошёл проверку токена"
    );
    assert_eq!(
        gated, 0,
        "до гейта дело дойти не должно — токен отбивает раньше"
    );
}

/// Сосед 3: сеть, где IFAC не пользуется НИКТО. Все законные типы кадров
/// проходят разбор ровно как раньше, гейт молчит.
#[test]
fn a_network_without_ifac_is_untouched() {
    let _guard = serial();
    let before = foreign_segment_frames_dropped();

    let announce = plain_announce();
    let data = DataPacket::new([7u8; ADDRESS_LEN], vec![0x5Au8; 160], 0).to_bytes();
    // Настоящий фрагмент, а не заглушка: различитель pre-auth стал двойным
    // (маркер И структурные нули заголовка) — см. `PREAUTH_FRAG_MARKER`.
    let mut fragment = vec![PREAUTH_FRAG_MARKER];
    fragment.extend_from_slice(&[0x11u8; 16]); // hs_id
    fragment.extend_from_slice(&0u16.to_be_bytes()); // seq = 0
    fragment.extend_from_slice(&1u16.to_be_bytes()); // total = 1
    fragment.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);

    let cases: [(&str, &[u8]); 3] = [
        ("Announce", &announce),
        ("Data", &data),
        ("PreauthFragment", &fragment),
    ];
    let mut parsed = 0usize;
    for (name, raw) in cases {
        // Тот же водопровод, что у узла без сегмента: байты идут как есть.
        let passed = apply_inbound(None, raw.to_vec()).expect("без сегмента — как есть");
        let outcome = try_parse_packet(&passed);
        println!(
            "{name:<16}: первый байт {:#04x}, разобрано {}",
            raw[0],
            outcome.is_some()
        );
        assert!(outcome.is_some(), "{name} перестал разбираться после гейта");
        parsed += 1;
    }
    let gated = foreign_segment_frames_dropped() - before;

    println!("законных кадров рассмотрено : {parsed}");
    println!("погашено гейтом             : {gated}");
    assert_eq!(parsed, 3, "рассмотрены не все случаи");
    assert_eq!(
        gated, 0,
        "гейт задел сеть, в которой IFAC не пользуется никто"
    );
}
