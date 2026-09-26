#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `PROP-ENVELOPE-SINGLE-PACKET-SKIPS-REPLAY-GATE` — прибор к остатку строки.
//!
//! Несущую половину записи («дедуп стоит ПОСЛЕ проверки штампа, поэтому на
//! каждый повтор считается workblock») дерево уже опровергает само:
//! `propagation.rs` зовёт `propagation_contains` на `:720`, а
//! `validate_envelope_stamp` — на `:743`. Порядок обратный тому, что описано.
//!
//! Остаётся то, что запись назвала «инлайновой CPU/IO-нагрузкой без
//! ограничителя частоты», но числом не закрыла. Здесь это число: цена ОДНОГО
//! повтора уже принятого конверта против того же положительного контроля,
//! которым мерилась цена штампа, — «дешёвый разбор заголовка».
//!
//! Справка об исполнении: рука утверждает, что исполнила именно путь повтора,
//! а не что не упала — первый заход обязан вернуть `Stored`, все последующие
//! `Duplicate`, и счётчик повторов сверяется с числом заходов.

use min_crypto::propagation::{
    parse_envelope_outer, PROPAGATION_ENVELOPE_HEADER_LEN, PROPAGATION_ENVELOPE_PREFIX,
    PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_node::propagation::{
    ingest_propagation_envelope, IngestOutcome, IngestPolicy, StampWorkBudget,
};
use min_node::stamp::{envelope_stamp_material, generate_envelope_stamp};
use min_store::Store;
use std::time::{Duration, Instant};

/// Дешёвая стоимость: сцену надо построить за миллисекунды, а мерится не она.
const PAID_COST: u32 = 4;
/// Повторов на замер.
const SAMPLES: usize = 200;

fn median(mut xs: Vec<Duration>) -> Duration {
    xs.sort_unstable();
    xs[xs.len() / 2]
}

fn policy() -> IngestPolicy {
    IngestPolicy {
        enforce_stamps: true,
        stamp_cost: PAID_COST,
        uploader_allowed_unstamped: false,
        admitted: true,
        max_queue_bytes: 0,
        max_queue_bytes_per_dest: 0,
    }
}

/// Оплаченный конверт боевого размера: заголовок + ML-KEM-хвост ≈ 1.7 КБ.
/// Размер здесь важен, в отличие от замера штампа: повтор платит SHA-256 по
/// ВСЕМ байтам конверта, и на 90 байтах эта половина была бы занижена.
fn paid_envelope() -> Vec<u8> {
    let mut body = vec![0x31; PROPAGATION_ENVELOPE_HEADER_LEN + 1632];
    body[0] = PROPAGATION_ENVELOPE_PREFIX;
    body[1] = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;
    let material = envelope_stamp_material(&body);
    let stamp = generate_envelope_stamp(&material, PAID_COST);
    body.extend_from_slice(&stamp);
    body
}

/// Повтор уже принятого конверта не доходит ни до штампа, ни до диска.
///
/// Сторож, а не замер: держит порядок «дедуп раньше оплаты». Сломай его — и
/// повтор снова начнёт стоить workblock, то есть строка вернётся в том виде,
/// в каком была подана.
#[test]
fn a_replay_reaches_neither_the_stamp_nor_the_disk() {
    let store = Store::open_in_memory().expect("in-memory store");
    let envelope = paid_envelope();
    let mut work = StampWorkBudget::unlimited();

    assert_eq!(
        ingest_propagation_envelope(&store, &envelope, 1_000, policy(), &mut work),
        IngestOutcome::Stored,
        "справка об исполнении: сцена построена — конверт лежит в очереди"
    );

    // Повтор под ЗАВЕДОМО непроходимой стоимостью: дойди он до штампа —
    // вердикт был бы `Rejected(InvalidStamp)`, а не `Duplicate`.
    let mut unreachable = policy();
    unreachable.stamp_cost = 200;
    let mut replays = 0usize;
    for i in 0..8 {
        let outcome =
            ingest_propagation_envelope(&store, &envelope, 1_001 + i, unreachable, &mut work);
        assert_eq!(
            outcome,
            IngestOutcome::Duplicate,
            "повтор {i} обязан опознаться дедупом до оплаты"
        );
        replays += 1;
    }
    assert_eq!(replays, 8, "рука исполнила 8 повторов");
}

/// Цена одного повтора против положительного контроля.
///
/// Читаются ОБА исхода, и порог назван ДО прогона: отношение того же порядка,
/// что у `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY` (×60 000), означало бы
/// вторую строку той же природы; отношение на порядки меньше означает, что
/// остаток строки — обычная стоимость обработки пакета, и лечения он не
/// стоит.
#[test]
#[ignore = "замер, только --release"]
fn cost_of_a_replay_vs_parsing_it() {
    let store = Store::open_in_memory().expect("in-memory store");
    let envelope = paid_envelope();
    let mut work = StampWorkBudget::unlimited();
    assert_eq!(
        ingest_propagation_envelope(&store, &envelope, 1_000, policy(), &mut work),
        IngestOutcome::Stored
    );

    let mut replay = Vec::with_capacity(SAMPLES);
    let mut parse = Vec::with_capacity(SAMPLES);
    for i in 0..SAMPLES {
        let t = Instant::now();
        let outcome =
            ingest_propagation_envelope(&store, &envelope, 1_001 + i as i64, policy(), &mut work);
        replay.push(t.elapsed());
        assert_eq!(outcome, IngestOutcome::Duplicate, "рука исполнила повтор");

        let t = Instant::now();
        let outer = parse_envelope_outer(&envelope);
        parse.push(t.elapsed());
        assert!(outer.is_ok(), "рука исполнила разбор");
    }
    let (r, p) = (median(replay), median(parse));
    println!("MEASURE samples={SAMPLES} envelope={} B", envelope.len());
    println!("MEASURE replay ingest       p50 = {r:?}");
    println!("MEASURE parse_envelope_outer p50 = {p:?}");
    println!(
        "MEASURE ratio = ×{:.0}; ns на байт злоумышленника = {:.1}",
        r.as_secs_f64() / p.as_secs_f64(),
        r.as_nanos() as f64 / envelope.len() as f64
    );

    // Вторая половина цены повтора живёт не в ingest'е, а у вызывающего:
    // `Duplicate.accepted()` ⇒ нода подписывает свежий PROOF
    // (`handlers.rs`). Без этого числа замер был бы занижен.
    let me = min_identity::PrivateIdentity::generate();
    let packet_hash = [0x5Au8; min_identity::TRUNCATED_HASH_LEN];
    let _ = min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Packet, &me);
    let mut proof = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t = Instant::now();
        let pkt = min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Packet, &me);
        proof.push(t.elapsed());
        assert_eq!(pkt.hops, 0, "рука исполнила подпись PROOF'а");
    }
    let pr = median(proof);
    let total = r + pr;
    println!("MEASURE ProofPacket::build  p50 = {pr:?}");
    println!(
        "MEASURE повтор целиком = {total:?}; всё вместе ×{:.0}; ns на байт = {:.1}",
        total.as_secs_f64() / p.as_secs_f64(),
        total.as_nanos() as f64 / envelope.len() as f64
    );
}
