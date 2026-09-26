// SPDX-License-Identifier: Apache-2.0
//! `PROP-ENVELOPE-SINGLE-PACKET-SKIPS-REPLAY-GATE`: повтор конверта не платит
//! за PoW-проверку.
//!
//! Различитель — **порядок**, а не время. Второй заход подаёт тот же конверт
//! под заведомо непроходимой стоимостью штампа: если оплата проверяется
//! раньше дедупа, вердикт обязан быть `Rejected(InvalidStamp)`; если раньше
//! стоит дедуп — `Duplicate`, и workblock не считается вовсе. Часы в этом
//! не участвуют, поэтому рука не бывает flaky.
//!
//! Цена, которую это снимает, названа замером соседней строки
//! (`ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`): один workblock — 1000
//! раундов HKDF-SHA256 над 256 000 байт, единицы миллисекунд, и он считался
//! на КАЖДЫЙ повторённый пакет.

use min_crypto::propagation::{
    PROPAGATION_ENVELOPE_HEADER_LEN, PROPAGATION_ENVELOPE_PREFIX,
    PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_node::propagation::{
    ingest_propagation_envelope, IngestOutcome, IngestPolicy, StampWorkBudget, UploadReject,
};
use min_node::stamp::{envelope_stamp_material, generate_envelope_stamp};
use min_store::Store;

/// Дешёвая стоимость: рука обязана считаться за миллисекунды.
const PAID_COST: u32 = 4;
/// Заведомо непроходимая стоимость — тот же конверт под ней штамп не сходится.
/// Проверка стоит РОВНО столько же, сколько при `PAID_COST` (workblock от
/// стоимости не зависит), поэтому подмена не удешевляет сцену, а только
/// меняет вердикт.
const UNREACHABLE_COST: u32 = 200;

fn policy(cost: u32) -> IngestPolicy {
    IngestPolicy {
        enforce_stamps: true,
        stamp_cost: cost,
        uploader_allowed_unstamped: false,
        admitted: true,
        max_queue_bytes: 0,
        max_queue_bytes_per_dest: 0,
    }
}

/// Оплаченный конверт минимальной формы: штампу безразлично содержимое тела —
/// он считается по байтам (см. `stamp.rs`).
fn paid_envelope(dest_fill: u8) -> Vec<u8> {
    let mut body = vec![dest_fill; PROPAGATION_ENVELOPE_HEADER_LEN + 64];
    body[0] = PROPAGATION_ENVELOPE_PREFIX;
    body[1] = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;
    let material = envelope_stamp_material(&body);
    let stamp = generate_envelope_stamp(&material, PAID_COST);
    body.extend_from_slice(&stamp);
    body
}

#[test]
fn duplicate_envelope_is_recognised_before_the_stamp_is_checked() {
    let store = Store::open_in_memory().unwrap();
    let envelope = paid_envelope(0x31);

    // Справка об исполнении шага 1: конверт РЕАЛЬНО лёг в очередь, то есть
    // дальше сравнивается дубль, а не «ничего не нашли».
    // Ведро проверок штампа снято: рычаг этой сцены — дедуп, и ограничитель
    // частоты (`ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY`) на трёх заливках
    // всё равно не сработал бы, но выключен он здесь явно, а не по счёту.
    let mut work = StampWorkBudget::unlimited();

    let first = ingest_propagation_envelope(&store, &envelope, 1_000, policy(PAID_COST), &mut work);
    assert_eq!(
        first,
        IngestOutcome::Stored,
        "первый заход обязан сохранить"
    );

    // Тот же конверт под непроходимой стоимостью. До лечения здесь
    // считался workblock и вердикт был `Rejected(InvalidStamp)`.
    let second = ingest_propagation_envelope(
        &store,
        &envelope,
        1_001,
        policy(UNREACHABLE_COST),
        &mut work,
    );
    assert_eq!(
        second,
        IngestOutcome::Duplicate,
        "дубль обязан быть опознан РАНЬШЕ проверки штампа"
    );

    // Контроль посылки: под той же непроходимой стоимостью НЕ дубль
    // по-прежнему отвергается штампом — то есть проверка не выключена,
    // а лишь пропущена там, где отвечать на неё уже нечем.
    let other = paid_envelope(0x77);
    let fresh =
        ingest_propagation_envelope(&store, &other, 1_002, policy(UNREACHABLE_COST), &mut work);
    assert_eq!(
        fresh,
        IngestOutcome::Rejected(UploadReject::InvalidStamp),
        "новый неоплаченный по этой цене конверт обязан быть отвергнут"
    );
}
