// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` — тот же прибор, теперь приёмка.
//!
//! Прибор строился как ЗАМЕР: узел БЕЗ IFAC-сегмента получает кадр соседа
//! С сегментом, `apply_inbound(None, ..)` отдаёт байты как есть, разбор идёт
//! по ЗАМАСКИРОВАННОМУ байту `flags`, и 6.93% кадров уезжают наверх мусорным
//! пакетом. После лечения (гейт `ifac::has_ifac_wrapped_bit` в
//! `try_parse_packet`) тому же прибору задаётся ТОТ ЖЕ вопрос — сколько
//! кадров из N уезжает наверх и чем они оказываются.
//!
//! Ожидаемый остаток назван до прогона и не «примерно»: наверх обязаны
//! уезжать РОВНО те кадры, у которых замаскированный первый байт совпал с
//! `PREAUTH_FRAG_MARKER`. Пока маркер был `0xFF`, он нёс бит обёртки законно,
//! ветка маркера стояла ВЫШЕ гейта, и остаток был 1 из 128 по построению
//! маски: замер 2026-08-25 дал `199` из `25000`. После
//! `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` маркер — `0x0A`, замаскированный байт
//! (`| 0x80`) совпасть с ним не может ни при каком ключе, гейт стоит первым,
//! и остаток — **0 из 25000** (замер 2026-08-26 этим же прибором). Ни одного
//! релеемого пакета.
//!
//! Счётчик рассмотренного печатается: N скормлено, K уехало наверх, разбивка
//! по вариантам, плюс счётчик гашений. Ноль без этой пары читался бы как
//! «прибор не исполнил переход».

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (замерный стенд), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use min_identity::{Destination, PrivateIdentity};
use min_packet::{AnnouncePacket, DataTarget};
use min_transport::foreign_segment_frames_dropped;
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::{try_parse_packet, IncomingPacket, PREAUTH_FRAG_MARKER};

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
    /// Кадры, чей замаскированный первый байт совпал с `PREAUTH_FRAG_MARKER`.
    /// Остаток обязан состоять РОВНО из них — не «примерно столько же».
    marker_first_byte: usize,
    /// Прирост счётчика гашений за перепись.
    gated: u64,
}

fn census(frames: usize) -> Census {
    let theirs = IfacContext::new(Some("alpha"), Some("pw"), 16);
    let mut c = Census::default();
    let before = foreign_segment_frames_dropped();
    for _ in 0..frames {
        let framed = wrapped_announce(&theirs);
        c.fed += 1;
        if framed[0] == PREAUTH_FRAG_MARKER {
            c.marker_first_byte += 1;
        }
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
    c.gated = foreign_segment_frames_dropped() - before;
    c
}

/// Перепись. Печатает счётчик рассмотренного; утверждения — те, что отличают
/// «гейт работает» от «прибор молчит».
///
/// **Замер ДО лечения 2026-08-25** (`FRAMES` кадров): разобралось 1732 (6.93%),
/// из них `Data` 1523, `PreauthFragment` 199, `Announce` 10; `transport_id`
/// был у всех 1523 (`wrap_outbound` форсит бит обёртки, и чужой кадр всегда
/// читался как HEADER_2 «уже отрелеенный»), `hops < MAX_HOPS` у 788 —
/// замаскированный байт `hops` равномерно случаен, отсюда ровно половина.
///
/// **После лечения гейтом** наверх уезжали только `PreauthFragment`'ы, и их
/// число СОВПАДАЛО с числом кадров, у которых первый байт равен
/// `PREAUTH_FRAG_MARKER` (199 из 25000). Это не оценка доли, а тождество:
/// остаток разложен без остатка.
///
/// **После смены маркера** (`IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`) тождество
/// держится на нуле: `0x0A` не имеет бита обёртки, а маскирование ставит его
/// безусловно, поэтому совпадений нет ни при каком ключе сегмента. Тождество
/// оставлено как есть, но рядом стоит отдельное утверждение про ноль — иначе
/// `0 == 0` выполнялось бы и у сломанного прибора; за «прибор жив» отвечает
/// счётчик гашений.
///
/// `#[ignore]` из-за цены: перепись — стенд, а сторожит явление обычный тест
/// [`foreign_frames_no_longer_reach_a_real_socket`]. Запуск:
/// `cargo test -p min-transport --test ifac_foreign_frames -- --ignored --nocapture`.
#[test]
#[ignore = "стенд ~70 с; сторожит явление foreign_frames_no_longer_reach_a_real_socket"]
fn foreign_frames_census() {
    let c = census(FRAMES);
    println!("== IFAC foreign-frame census ==");
    println!("скормлено кадров           : {}", c.fed);
    println!("  первый байт == маркер    : {}", c.marker_first_byte);
    println!(
        "уехало наверх пакетом      : {} ({:.2}%)",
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
    println!("погашено гейтом (счётчик)  : {}", c.gated);

    assert!(c.fed == FRAMES, "прибор не скормил заявленное число кадров");
    assert_eq!(
        c.parsed, c.preauth_fragment,
        "наверх уехало что-то кроме preauth-фрагмента: гейт дырявый"
    );
    assert_eq!(
        c.preauth_fragment, c.marker_first_byte,
        "остаток не сошёлся с кадрами, у которых первый байт == PREAUTH_FRAG_MARKER"
    );
    assert_eq!(
        c.marker_first_byte, 0,
        "замаскированный байт совпал с маркером {} раз — маркер снова несёт \
         бит обёртки, и ветка маркера снова обходит гейт",
        c.marker_first_byte
    );
    assert_eq!(
        c.gated as usize,
        c.fed - c.marker_first_byte,
        "счётчик гашений не сошёлся с числом погашенных кадров"
    );
    assert!(
        c.gated > 0,
        "ноль гашений на {FRAMES} кадрах: прибор не исполнил переход, \
         числа выше читать нельзя"
    );
}

/// Прибор №1b: тот же вопрос на НАСТОЯЩИХ сокетах.
///
/// Полный боевой водопровод TCP (`serve` ↔ `TcpAnnounceClient`), настоящий
/// сокет, HDLC-кадрирование, `apply_inbound`/`try_parse_packet`, канал
/// событий сервера. Сервер БЕЗ сегмента, клиент С сегментом.
///
/// До лечения сервер отдавал наверх 151 пакет из 2000 (7.55%). После — обязан
/// отдавать только `PreauthFragment`'ы.
///
/// **Положительный контроль в той же руке**: второй клиент, БЕЗ сегмента,
/// шлёт на тот же сервер и обязан быть услышан весь. Без него «ноль пакетов»
/// было бы неотличимо от мёртвого водопровода.
#[tokio::test]
async fn foreign_frames_no_longer_reach_a_real_socket() {
    use min_transport::{serve, ServerEvent, TcpAnnounceClient};

    /// Сколько обёрнутых кадров отправить. При остатке 1/128 ждём ≈16
    /// preauth-фрагментов — но утверждение стоит не на этом числе, а на
    /// тождестве «уехало наверх == погашено гейтом + уехало, всего SENT».
    const SENT: usize = 2000;
    /// Сколько кадров пошлёт положительный контроль.
    const CONTROL: usize = 20;

    fn announce_for(app_data: &[u8]) -> AnnouncePacket {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        AnnouncePacket::build(&id, &dest, [3u8; 10], app_data)
    }

    /// Собрать пакеты одного клиента до его отключения. `None` — канал
    /// событий сервера умер раньше исхода.
    async fn collect(server: &mut min_transport::ServerHandle) -> Option<[usize; 7]> {
        let mut by_kind = [0usize; 7];
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(120), async {
            loop {
                match server.events.recv().await {
                    Some(ServerEvent::Packet { packet, .. }) => {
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
                    Some(ServerEvent::PeerDisconnected { .. }) => return Some(by_kind),
                    Some(_) => continue,
                    None => return None,
                }
            }
        })
        .await;
        outcome.ok().flatten()
    }

    let mut server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();

    // --- рука: клиент С сегментом на сервер БЕЗ сегмента
    let before = foreign_segment_frames_dropped();
    let theirs = IfacContext::new(Some("alpha"), Some("pw"), 16);
    let mut client = TcpAnnounceClient::connect(&addr, Some(theirs))
        .await
        .expect("client connect");
    for _ in 0..SENT {
        client
            .send_announce(&announce_for(b"s3c"))
            .await
            .expect("send announce");
    }
    client.close().await.expect("client half-close");
    let foreign = collect(&mut server).await.expect(
        "ПРИБОР СЛОМАН: сервер не отдал PeerDisconnected обёрнутого клиента — \
         числа читать нельзя",
    );
    let gated = foreign_segment_frames_dropped() - before;
    let passed_up: usize = foreign.iter().sum();

    // --- положительный контроль: клиент БЕЗ сегмента на тот же сервер
    let mut plain = TcpAnnounceClient::connect(&addr, None)
        .await
        .expect("control connect");
    for _ in 0..CONTROL {
        plain
            .send_announce(&announce_for(b"ctl"))
            .await
            .expect("send control announce");
    }
    plain.close().await.expect("control half-close");
    let control = collect(&mut server).await.expect(
        "ПРИБОР СЛОМАН: сервер не отдал PeerDisconnected контрольного клиента — \
         числа читать нельзя",
    );

    println!("== IFAC foreign frames over a REAL TCP socket ==");
    println!("отправлено клиентом С сегментом        : {SENT}");
    println!(
        "сервер БЕЗ сегмента отдал наверх       : {passed_up} ({:.2}%)",
        100.0 * passed_up as f64 / SENT as f64
    );
    println!(
        "  Announce {} · Data {} · PathRequest {} · LinkRequest {} · \
         LinkProof {} · Proof {} · PreauthFragment {}",
        foreign[0], foreign[1], foreign[2], foreign[3], foreign[4], foreign[5], foreign[6]
    );
    println!("погашено гейтом (счётчик)              : {gated}");
    println!(
        "положительный контроль: отправлено {CONTROL}, принято Announce {}",
        control[0]
    );

    assert_eq!(
        control[0], CONTROL,
        "ПРИБОР СЛОМАН либо ГЕЙТ ЗАДЕЛ ЗАКОННЫЙ ТРАФИК: клиент БЕЗ сегмента \
         не доставил свои announce'ы тому же серверу"
    );
    assert_eq!(
        passed_up, foreign[6],
        "наверх уехал релеемый пакет чужого сегмента: {foreign:?}"
    );
    assert_eq!(
        gated as usize + passed_up,
        SENT,
        "кадры не сошлись без остатка: погашено {gated}, уехало наверх {passed_up}, \
         отправлено {SENT}"
    );
    assert!(
        gated > 0,
        "ноль гашений на {SENT} кадрах через настоящий сокет: гейт не исполнился"
    );
}
