// SPDX-License-Identifier: Apache-2.0
//! `PARSE-FAILURE-WARNS-PER-PACKET` — suppressing a frame speaks once, not N times.
//!
//! The measurement that opened this line: 2000 bad frames on the real
//! `target/debug/min` → log +2003 lines, 427 696 bytes at ~8 B per frame on the
//! wire, that is, a disk-write amplification of ≈26× from an unauthenticated
//! peer. The CLI default filter (`EnvFilter::new("info")`) lets WARN through.
//!
//! **This file lives as a separate binary on purpose.** The counters are per process (
//! `try_parse_packet` has no interface state — the same reason as for
//! `ifac::note_foreign_segment_frame`), so the absolute numbers are honest
//! only where no one else hits the counter for this cause.
//!
//! For the same reason there is ONE arm here, not two. Split across two `#[test]`s,
//! they share the process and therefore race: the cause iteration added to the counter
//! `Announce` its own two calls, and the frame stream saw 2002 instead of 2000 — exactly
//! as far as the neighbouring thread managed to go. The order of the halves is now fixed.

use min_transport::{parse_failures, parse_failures_spoken, ParseFailure, PARSE_FAILURE_KINDS};

/// A bad but structurally "addressed" frame: the `flags` byte declares
/// Announce+Single, and there is no body — exactly what a byte and a half on the wire
/// turned into a log line.
fn unparseable_announce() -> Vec<u8> {
    // flags: packet_type = Announce (0b01), destination_type = Single (0b00).
    vec![0x01, 0x00]
}

/// The first half: N frames — N in the counter, ONE line aloud.
/// The second half: the causes are separate, the one-off nature of one does not suppress another.
///
/// Both are required. A growing counter without "said exactly once" would be green even on the
/// old unconditional `warn!`; "said once" without a counter would be green on code
/// that had stopped parsing frames at all.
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

    // The examined counter here is the length of [`PARSE_FAILURE_KINDS`]: the iteration
    // goes over the enumeration, not over the causes the arm's author happened to remember.
    let mut kinds_examined = 0usize;
    for kind in PARSE_FAILURE_KINDS {
        // Twice: the first call must speak, the second must stay silent.
        let first = min_transport::note_parse_failure(kind);
        let second = min_transport::note_parse_failure(kind);
        if kind == ParseFailure::Announce {
            // This cause was already used up by the thread above — both stay silent here.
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
