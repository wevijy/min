// SPDX-License-Identifier: Apache-2.0
//! `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES` — ЗАМЕР ПОСЫЛКИ (лечения здесь нет).
//!
//! Вопрос один: достижим ли на боевом пути релея случай, когда
//! `compute_packet_hash` возвращает `None`? Сегодня этот случай сливается с
//! настоящим дублем — у Data через `fresh = false`, у визитки буквально через
//! `AnnounceRelay::Duplicate`.
//!
//! Прибор — исчерпывающий корпус по пространству параметров пакета. Пакеты
//! проходят round-trip через разбор: считается только то, что и вправду могло
//! прийти с провода.
//!
//! **Положительный контроль обязателен.** Отдельным входом показано, что
//! `compute_packet_hash` вообще умеет возвращать `None`; без него ноль по
//! корпусу означал бы «прибор сломан», а не «случай не бывает».

#![allow(clippy::print_stdout)]

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::relay::{prepare_relayed_announce, prepare_relayed_data};
use min_packet::{compute_packet_hash, AnnouncePacket, DataPacket};

const OUR_ID: [u8; ADDRESS_LEN] = [0x9A; ADDRESS_LEN];

/// Пара «рассмотрено / вышло None» — счётчик рассмотренного обязателен.
#[derive(Default, Debug)]
struct Tally {
    examined: usize,
    parsed: usize,
    none: usize,
}

#[test]
fn compute_packet_hash_can_return_none_at_all() {
    // ПОЛОЖИТЕЛЬНЫЙ КОНТРОЛЬ прибора: без него нули ниже нечитаемы.
    assert_eq!(compute_packet_hash(&[]), None, "пустой буфер");
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let full = DataPacket::new(dest.hash, vec![0x5A; 64], 0).to_bytes();
    // Обрезаем настоящий кадр до длины заведомо короче порога.
    let cut = &full[..10.min(full.len())];
    assert_eq!(
        compute_packet_hash(cut),
        None,
        "обрезанный кадр обязан давать None — иначе прибор не различает"
    );
    println!("положительный контроль: None получен на 2 входах из 2");
}

#[test]
fn data_relay_corpus_never_unhashable() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let mut t = Tally::default();

    for token_len in 0..=96usize {
        for link_target in [false, true] {
            for incoming_relayed in [false, true] {
                t.examined += 1;
                let token = vec![0x5A; token_len];
                let mut d = if link_target {
                    DataPacket::new_for_link([0x7C; 16], token, 0)
                } else {
                    DataPacket::new(dest.hash, token, 0)
                };
                if incoming_relayed {
                    d.transport_id = Some([0x11; ADDRESS_LEN]);
                }
                // Round-trip: считаем только то, что прошло бы разбор с провода.
                let Ok(incoming) = DataPacket::from_bytes(&d.to_bytes()) else {
                    continue;
                };
                t.parsed += 1;
                let relayed = prepare_relayed_data(&incoming, OUR_ID)
                    .expect("hops = 0, потолок здесь ни при чём");
                if compute_packet_hash(&relayed.to_bytes()).is_none() {
                    t.none += 1;
                    println!(
                        "  None: token_len={token_len} link={link_target} relayed_in={incoming_relayed}"
                    );
                }
            }
        }
    }

    println!(
        "Data: рассмотрено {} / разобралось {} / None {}",
        t.examined, t.parsed, t.none
    );
    assert!(
        t.parsed > 0,
        "ни один случай не разобрался — прибор не исполнился"
    );
    assert_eq!(t.none, 0, "на боевом пути релея None ДОСТИЖИМ — причин две");
}

#[test]
fn announce_relay_corpus_never_unhashable() {
    let mut t = Tally::default();
    for app_len in 0..=64usize {
        t.examined += 1;
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let a = AnnouncePacket::build(&id, &dest, [3u8; 10], &vec![0x41; app_len]);
        let Ok(incoming) = AnnouncePacket::from_bytes(&a.to_bytes()) else {
            continue;
        };
        t.parsed += 1;
        let relayed = prepare_relayed_announce(&incoming, OUR_ID)
            .expect("hops = 0, потолок здесь ни при чём");
        if compute_packet_hash(&relayed.to_bytes()).is_none() {
            t.none += 1;
            println!("  None: app_len={app_len}");
        }
    }
    println!(
        "Announce: рассмотрено {} / разобралось {} / None {}",
        t.examined, t.parsed, t.none
    );
    assert!(
        t.parsed > 0,
        "ни один случай не разобрался — прибор не исполнился"
    );
    assert_eq!(t.none, 0, "на боевом пути релея None ДОСТИЖИМ — причин две");
}

/// Порог длины внутри `compute_packet_hash` для HEADER_2 — **литералом**:
/// 2 (flags + hops) + 24 (`transport_id`, его релей ставит всегда) + 16
/// (минимально возможное адресное поле = `link_id`) + 1 (контекст).
///
/// Литерал, а не имя константы: привязка по имени ехала бы за значением и от
/// смены ширины адреса не покраснела бы (тот же довод, что у потолка хопов в
/// `relay_hop_gates_uniform.rs`).
const HASH_THRESHOLD_HEADER2: usize = 43;

/// Самый короткий кадр, который релей Data способен выдать вообще, —
/// литералом. Меньше этого числа боевой путь не порождает, и именно поэтому
/// у `Unhashable` нет счётчика.
///
/// Число ЗАМЕРЕНО прибором ниже, а не выведено: моя выкладка «2 + 24 + 16 + 41»
/// дала 83, тест показал 84 — не был учтён байт контекста после адресного
/// поля. Запас до порога от этого только вырос (84 против 43).
const SHORTEST_RELAYED_DATA: usize = 84;

/// Страж недостижимости: он и держит решение «счётчика не заводим».
///
/// Проверяет ДВЕ вещи, и обе нужны: где именно стоит порог (иначе запас
/// считался бы от выдуманного числа) и каков самый короткий боевой кадр.
/// Поменяется ширина адреса, раскладка кадра или порог — покраснеет, и
/// решение придётся пересматривать, а не унаследовать молча.
#[test]
fn unhashable_stays_out_of_reach_of_any_real_frame() {
    // Порог: HEADER_2 задаётся старшими битами флагов (`(flags >> 6) & 0b11`).
    let mut buf = vec![0u8; HASH_THRESHOLD_HEADER2];
    buf[0] = 0x40;
    assert!(
        compute_packet_hash(&buf).is_some(),
        "на пороге {HASH_THRESHOLD_HEADER2} хеш обязан считаться"
    );
    assert_eq!(
        compute_packet_hash(&buf[..HASH_THRESHOLD_HEADER2 - 1]),
        None,
        "на байт короче порога хеш обязан не считаться — порог не там, где записан"
    );

    // Самый короткий боевой кадр: перебираем то же пространство, что корпус,
    // и берём минимум по РЕЛЕЕННЫМ байтам.
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let mut shortest = usize::MAX;
    let mut examined = 0usize;
    for token_len in 0..=96usize {
        for link_target in [false, true] {
            examined += 1;
            let token = vec![0x5A; token_len];
            let d = if link_target {
                DataPacket::new_for_link([0x7C; 16], token, 0)
            } else {
                DataPacket::new(dest.hash, token, 0)
            };
            let Ok(incoming) = DataPacket::from_bytes(&d.to_bytes()) else {
                continue;
            };
            let relayed = prepare_relayed_data(&incoming, OUR_ID)
                .expect("hops = 0, потолок здесь ни при чём")
                .to_bytes();
            shortest = shortest.min(relayed.len());
        }
    }
    println!("порог {HASH_THRESHOLD_HEADER2}, кратчайший релеенный кадр {shortest} (из {examined} кандидатов)");
    assert_eq!(
        shortest, SHORTEST_RELAYED_DATA,
        "раскладка кадра изменилась — запас до порога перевыводится заново"
    );
    assert!(
        shortest >= HASH_THRESHOLD_HEADER2,
        "боевой кадр стал короче порога — `Unhashable` ДОСТИЖИМ, счётчик нужен"
    );
}
