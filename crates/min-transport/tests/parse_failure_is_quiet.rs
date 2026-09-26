// SPDX-License-Identifier: Apache-2.0
//! `PARSE-FAILURE-WARNS-PER-PACKET` — гашение кадра говорит один раз, а не N.
//!
//! Замер, которым строка заведена: 2000 негодных кадров на боевом
//! `target/debug/min` → лог +2003 строки, 427 696 байт при ~8 Б на кадр на
//! проводе, то есть усиление записи на диск ≈26× от неаутентифицированного
//! пира. Дефолтный фильтр CLI (`EnvFilter::new("info")`) WARN пропускает.
//!
//! **Файл живёт отдельным бинарём намеренно.** Счётчики процессные (у
//! `try_parse_packet` нет состояния интерфейса — та же причина, что у
//! `ifac::note_foreign_segment_frame`), поэтому абсолютные числа честны
//! только там, где по этой причине не стучит никто другой.
//!
//! По той же причине руки здесь ОДНА, а не две. Разложенные по двум `#[test]`,
//! они делят процесс и потому гонятся: перебор причин добавлял к счётчику
//! `Announce` свои два вызова, и поток кадров видел 2002 вместо 2000 — ровно
//! настолько, насколько успевал соседний поток. Порядок половин теперь задан.

use min_transport::{parse_failures, parse_failures_spoken, ParseFailure, PARSE_FAILURE_KINDS};

/// Негодный, но структурно «адресованный» кадр: байт `flags` объявляет
/// Announce+Single, а тела нет — ровно то, чем полтора байта на проводе
/// превращались в строку лога.
fn unparseable_announce() -> Vec<u8> {
    // flags: packet_type = Announce (0b01), destination_type = Single (0b00).
    vec![0x01, 0x00]
}

/// Половина первая: N кадров — N в счётчике, ОДНА строка вслух.
/// Половина вторая: причины разделены, одноразовость одной не гасит другую.
///
/// Обе обязательны. Рост счётчика без «сказано ровно раз» зеленел бы и на
/// старом безусловном `warn!`; «сказано раз» без счётчика зеленело бы на коде,
/// который вообще перестал разбирать кадры.
#[test]
fn a_flood_speaks_once_and_every_cause_keeps_its_own_first_word() {
    const FRAMES: u64 = 2000;

    assert_eq!(
        parse_failures(ParseFailure::Announce),
        0,
        "контроль: до прогона по этой причине не стучал никто"
    );

    let frame = unparseable_announce();
    let mut examined = 0u64;
    for _ in 0..FRAMES {
        assert!(
            min_transport::try_parse_packet(&frame).is_none(),
            "кадр обязан быть негодным — иначе рука мерит не тот путь"
        );
        examined += 1;
    }

    assert_eq!(
        examined, FRAMES,
        "счётчик рассмотренного: прогнаны все кадры"
    );
    assert_eq!(
        parse_failures(ParseFailure::Announce),
        FRAMES,
        "погашены все {FRAMES} — счётчик обязан видеть каждый"
    );
    assert_eq!(
        parse_failures_spoken(ParseFailure::Announce),
        1,
        "сказать обязано РОВНО один раз: это и есть вся строка"
    );

    // Счётчик рассмотренного здесь — длина [`PARSE_FAILURE_KINDS`]: перебор
    // идёт по перечислению, а не по тем причинам, что вспомнил автор руки.
    let mut kinds_examined = 0usize;
    for kind in PARSE_FAILURE_KINDS {
        // Дважды: первый вызов обязан сказать, второй — промолчать.
        let first = min_transport::note_parse_failure(kind);
        let second = min_transport::note_parse_failure(kind);
        if kind == ParseFailure::Announce {
            // Эту причину уже израсходовал поток выше — здесь молчат оба.
            assert!(!first && !second, "{kind:?}: первое слово уже сказано");
        } else {
            assert!(first, "{kind:?}: первый случай обязан быть сказан");
            assert!(!second, "{kind:?}: второй случай обязан молчать");
        }
        assert_eq!(
            parse_failures_spoken(kind),
            1,
            "{kind:?}: вслух ровно один раз за процесс"
        );
        kinds_examined += 1;
    }
    assert_eq!(
        kinds_examined,
        PARSE_FAILURE_KINDS.len(),
        "перебраны все причины перечисления"
    );
}
