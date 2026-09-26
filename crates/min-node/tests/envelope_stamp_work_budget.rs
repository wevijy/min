#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY` — красно-зелёная пара к
//! лечению, а не к находке.
//!
//! Находку меряет соседний файл (`envelope_stamp_cost_asymmetry.rs`): цена
//! ОДНОЙ проверки против положительного контроля. Здесь мерится другое и
//! именно то, что лечится, — **сколько workblock'ов покупает поток мусора**.
//! Цена одной проверки лечением не меняется и не может: проверяющий обязан
//! считать работу раньше, чем узнает, платил ли отправитель.
//!
//! Справка об исполнении: рука утверждает не «не упало», а что путь пройден —
//! каждый конверт **дошёл до вердикта** (`InvalidStamp` = workblock посчитан,
//! `Throttled` = ведро отказало ДО workblock'а), и сумма двух счётчиков равна
//! числу поданных конвертов. Ноль в любом из них читается как «не видно»
//! только вместе с этой суммой.
//!
//! Сцена зафиксирована: часы стоят (`NOW_MS` не растёт), поэтому ведро не
//! пополняется в ходе прогона и число зелёной руки детерминировано.

use min_crypto::propagation::{
    ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_HEADER_LEN, PROPAGATION_ENVELOPE_PREFIX,
    PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_node::config::PropagationConfig;
use min_node::propagation::{
    ingest_propagation_envelope, IngestOutcome, PropagationGate, UploadReject,
    STAMP_WORK_BURST_SECS, STAMP_WORK_CHECKS_PER_SEC,
};
use min_store::Store;
use std::time::Instant;

/// Момент времени сцены. Один и тот же на все заливки: часы стоят ⇒ ведро
/// пополняется ровно на ноль, и то, что прошло, прошло из стартового burst'а.
const NOW_MS: i64 = 1_700_000_000_000;

/// Сколько конвертов подаёт поток. Заметно больше ёмкости ведра — иначе
/// зелёная рука не отличалась бы от красной по построению.
const FLOOD: usize = 160;

/// Минимальный конверт, который проходит разбор заголовка и не несёт ни
/// одного осмысленного байта: prefix, `ver=4`, дальше мусор. 58 + 32 = 90 Б.
/// `seed` делает конверты различными — чтобы дедуп по `SHA-256(конверт)` не
/// закрыл поток вместо ведра и не подменил собой различитель.
fn garbage_envelope(seed: u16) -> Vec<u8> {
    let mut v = vec![0x5A; PROPAGATION_ENVELOPE_HEADER_LEN + ENVELOPE_STAMP_LEN];
    v[0] = PROPAGATION_ENVELOPE_PREFIX;
    v[1] = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;
    v[2] = seed as u8;
    v[3] = (seed >> 8) as u8;
    v
}

/// Гейт с боевым дефолтом анти-спама: `enforce_stamps = true`, допуск `Open`.
/// Ровно та политика, при которой снят замер строки.
fn enforcing_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig::default())
}

/// Поток мусора от анонима покупает не больше одного всплеска работы.
///
/// **ДО лечения** (`171852f`): 160 конвертов — 160 посчитанных workblock'ов,
/// отказов ведра ноль, потому что ведра не было.
/// **ПОСЛЕ**: workblock'ов ровно `burst`, остальное отвергнуто до работы.
#[test]
fn a_flood_of_garbage_buys_only_one_burst_of_work() {
    let store = Store::open_in_memory().expect("in-memory store");
    let gate = enforcing_gate();

    let mut paid_workblock = 0usize;
    let mut refused_before_work = 0usize;
    let mut other = 0usize;

    let started = Instant::now();
    for seed in 0..FLOOD as u16 {
        let envelope = garbage_envelope(seed);
        match ingest_propagation_envelope(
            &store,
            &envelope,
            NOW_MS,
            gate.anonymous(),
            &mut gate.stamp_work(),
        ) {
            IngestOutcome::Rejected(UploadReject::InvalidStamp) => paid_workblock += 1,
            IngestOutcome::Rejected(UploadReject::Throttled) => refused_before_work += 1,
            _ => other += 1,
        }
    }
    let elapsed = started.elapsed();

    // Справка об исполнении: путь пройден каждым конвертом, посторонних
    // исходов нет, и счётчики не молчат оба сразу.
    assert_eq!(
        paid_workblock + refused_before_work + other,
        FLOOD,
        "рука исполнила {FLOOD} заливок"
    );
    assert_eq!(other, 0, "посторонних исходов на этой сцене быть не должно");

    // Ёмкость ведра выводится из той же константы, что и прод-ставка, а не
    // повторяется числом: тест, следующий за константой, от смены значения
    // не краснеет, но здесь сторожится НЕ значение, а то, что поток
    // ограничен всплеском, а не длиной потока.
    let burst = STAMP_WORK_CHECKS_PER_SEC * STAMP_WORK_BURST_SECS;
    println!(
        "MEASURE flood={FLOOD} workblock'ов={paid_workblock} \
         отказов_до_работы={refused_before_work} elapsed={elapsed:?}"
    );
    assert!(
        (paid_workblock as f64) <= burst,
        "поток мусора купил {paid_workblock} workblock'ов из {FLOOD} — \
         ведро либо отсутствует, либо шире всплеска ({burst})"
    );
    assert!(
        refused_before_work > 0,
        "ни один конверт не отвергнут ДО работы — ведро не сработало"
    );
}

/// Контрфакт на той же сцене: со снятым ведром поток покупает **всё**.
///
/// Без этой руки «160 → 62» не отличить от «сцена сама по себе короткая»:
/// она подменяет ровно один рычаг и читает оба исхода.
#[test]
fn with_the_budget_removed_the_same_flood_buys_every_workblock() {
    let store = Store::open_in_memory().expect("in-memory store");
    let gate = enforcing_gate();
    let mut unlimited = min_node::propagation::StampWorkBudget::unlimited();

    let mut paid_workblock = 0usize;
    for seed in 0..FLOOD as u16 {
        let envelope = garbage_envelope(seed);
        if let IngestOutcome::Rejected(UploadReject::InvalidStamp) =
            ingest_propagation_envelope(&store, &envelope, NOW_MS, gate.anonymous(), &mut unlimited)
        {
            paid_workblock += 1;
        }
    }
    assert_eq!(
        paid_workblock, FLOOD,
        "контрфакт: со снятым ведром платится каждый конверт"
    );
}

/// Ставка живая, а не только всплеск: часы идут — ведро пополняется.
///
/// Читается вместе с предыдущей рукой: там часы стоят и после всплеска не
/// проходит ничто; здесь между заливками проходит секунда, и проходит ровно
/// то, что за неё накопилось.
#[test]
fn the_bucket_refills_with_the_clock() {
    let store = Store::open_in_memory().expect("in-memory store");
    let gate = enforcing_gate();

    // Выжечь стартовый всплеск.
    let burst = (STAMP_WORK_CHECKS_PER_SEC * STAMP_WORK_BURST_SECS).ceil() as u16 + 1;
    for seed in 0..burst {
        let _ = ingest_propagation_envelope(
            &store,
            &garbage_envelope(seed),
            NOW_MS,
            gate.anonymous(),
            &mut gate.stamp_work(),
        );
    }
    let drained = ingest_propagation_envelope(
        &store,
        &garbage_envelope(u16::MAX),
        NOW_MS,
        gate.anonymous(),
        &mut gate.stamp_work(),
    );
    assert_eq!(
        drained,
        IngestOutcome::Rejected(UploadReject::Throttled),
        "всплеск выжжен — следующая заливка отвергается до работы"
    );

    // Секунда спустя — ставка вернула право считать.
    let after_a_second = ingest_propagation_envelope(
        &store,
        &garbage_envelope(u16::MAX - 1),
        NOW_MS + 1_000,
        gate.anonymous(),
        &mut gate.stamp_work(),
    );
    assert_eq!(
        after_a_second,
        IngestOutcome::Rejected(UploadReject::InvalidStamp),
        "за секунду накопилось {STAMP_WORK_CHECKS_PER_SEC} проверок — \
         заливка снова доходит до workblock'а"
    );
}
