#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `ENVELOPE-STAMP-CHECK-INVERTS-POW-ASYMMETRY` — приборы к строке.
//!
//! Строка подана с замером, но у того замера названа **граница**: мерилась
//! транскрипция `stamp_workblock`, слинкованная с боевыми rlib, а не сам
//! прод-вызов. Здесь прибор гоняет ровно прод-код (`min_node::stamp::
//! validate_envelope_stamp`) и рядом — положительный контроль, «дешёвый разбор
//! заголовка», с которым док и сравнивает.
//!
//! Вторая рука снимает `UNCONFIRMED` строки: «похоже на доминирование трёх
//! аллокаций на раунд; аллокационно-свободный вариант срезал бы константу».
//! Различитель — А/Б двух транскрипций на одной сцене.
//!
//! # Снято, 3 прогона × N=200, release, worktree на `ea368d0`
//!
//! - `validate_envelope_stamp` на 90 байтах мусора, p50 = **3.021 / 3.031 /
//!   3.019 мс** — прод-код, не транскрипция. Замер строки (2.78 мс) при своей
//!   границе подтверждён.
//! - Положительный контроль `parse_envelope_outer`, p50 = **50 нс во всех
//!   трёх прогонах**, неподвижен ⇒ 3 мс — свойство workblock'а, а не машины.
//!   Отношение **×60 400**, **≈33 600 нс на байт злоумышленника**.
//! - `UNCONFIRMED` строки **опровергнут**: аллокационно-свободный workblock
//!   даёт **6.0 / 6.0 / 6.2 %**, а не порядок. Константа упирается в
//!   компрессии SHA-256 (≈27 тыс. на workblock), а не в три аллокации на
//!   раунд, — поэтому переписывать байт-точный порт под 6 % не за что, и в
//!   дереве остался прежний вариант. Асимметрия этим не лечится тем более.
//!
//! Обе временные руки `#[ignore]`: они мерят, а не сторожат, и осмысленны
//! только в `--release`.
//! ```text
//! cargo test -p min-node --release --test envelope_stamp_cost_asymmetry \
//!     -- --ignored --nocapture
//! ```

use min_crypto::hkdf_kdf;
use min_crypto::propagation::{
    parse_envelope_outer, ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_HEADER_LEN,
    PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_identity::full_hash;
use min_node::stamp::{stamp_workblock, umsgpack_packb_uint, validate_envelope_stamp, PN_ROUNDS};
use std::time::{Duration, Instant};

/// HKDF-чанк на раунд — копия `stamp.rs::WB_CHUNK` (там он приватный).
const WB_CHUNK: usize = 256;
/// Продовая стоимость штампа (`config.rs::DEFAULT_STAMP_COST`) — берётся
/// числом, потому что мерится цена ОТКАЗА, а она от стоимости не зависит.
const STAMP_COST: u32 = 10;
/// Сколько повторов на руку замера.
const SAMPLES: usize = 200;

/// Минимальный конверт, который проходит разбор и не несёт ни одного
/// осмысленного байта: prefix, `ver=4`, дальше мусор. 58 + 32 = 90 Б.
fn garbage_envelope() -> Vec<u8> {
    let mut v = vec![0x5A; PROPAGATION_ENVELOPE_HEADER_LEN + ENVELOPE_STAMP_LEN];
    v[0] = PROPAGATION_ENVELOPE_PREFIX;
    v[1] = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;
    v
}

fn median(mut xs: Vec<Duration>) -> Duration {
    xs.sort_unstable();
    xs[xs.len() / 2]
}

// ------------------------------------------------- достижимость (сторож)

/// Справка об исполнении к строке: 90 байт мусора **доходят** до PoW.
///
/// Утверждается не «не упало», а что путь пройден: разбор принял конверт,
/// материал штампа — свёрнутое в 32 байта тело, workblock над ним ровно
/// 256 000 Б, и вердикт `validate_envelope_stamp` — `false`, то есть вся
/// работа посчитана ДО того, как стало известно, что отправитель не платил.
#[test]
fn ninety_bytes_of_garbage_reach_the_workblock() {
    let envelope = garbage_envelope();
    assert_eq!(
        envelope.len(),
        90,
        "минимальный штампованный конверт = 90 Б"
    );

    let outer = parse_envelope_outer(&envelope).expect("мусор проходит разбор заголовка");
    assert!(outer.stamp.is_some(), "ver=4 ⇒ хвостовые 32 байта — штамп");
    let material = full_hash(outer.stamp_material);
    assert_eq!(
        stamp_workblock(&material).len(),
        PN_ROUNDS as usize * WB_CHUNK,
        "workblock исполнен целиком: 1000 раундов × 256 Б"
    );
    assert!(
        !validate_envelope_stamp(&envelope, STAMP_COST),
        "мусор не оплачен — но вердикт приходит ПОСЛЕ workblock'а"
    );
}

// ------------------------------------------------- А/Б аллокаций (сторож)

/// Транскрипция сегодняшнего прод-варианта: три аллокации на раунд
/// (`salt_in`, `umsgpack_packb_uint`, `derive` → `Vec`).
fn workblock_allocating(material: &[u8]) -> Vec<u8> {
    let mut wb = Vec::with_capacity(PN_ROUNDS as usize * WB_CHUNK);
    for n in 0..PN_ROUNDS {
        let mut salt_in = Vec::with_capacity(material.len() + 4);
        salt_in.extend_from_slice(material);
        salt_in.extend_from_slice(&umsgpack_packb_uint(n));
        let salt = full_hash(&salt_in);
        wb.extend_from_slice(&hkdf_kdf::derive(material, Some(&salt), &[], WB_CHUNK));
    }
    wb
}

/// Тот же workblock без аллокаций в цикле: буфер соли переиспользуется,
/// длина чанка известна на этапе компиляции (`derive_array`).
fn workblock_alloc_free(material: &[u8]) -> Vec<u8> {
    let mut wb = vec![0u8; PN_ROUNDS as usize * WB_CHUNK];
    let mut salt_in = Vec::with_capacity(material.len() + 5);
    for n in 0..PN_ROUNDS {
        salt_in.clear();
        salt_in.extend_from_slice(material);
        // umsgpack для 0..=999: fixint / uint8 / uint16 — без Vec.
        if n <= 0x7f {
            salt_in.push(n as u8);
        } else if n <= 0xff {
            salt_in.extend_from_slice(&[0xcc, n as u8]);
        } else {
            salt_in.extend_from_slice(&[0xcd, (n >> 8) as u8, n as u8]);
        }
        let salt = full_hash(&salt_in);
        let chunk = hkdf_kdf::derive_array::<WB_CHUNK>(material, Some(&salt), &[]);
        let at = n as usize * WB_CHUNK;
        wb[at..at + WB_CHUNK].copy_from_slice(&chunk[..]);
    }
    wb
}

/// Обе транскрипции обязаны совпасть с прод-функцией **побайтно**: иначе А/Б
/// сравнивал бы разные вычисления, а не разную их запись. Корпус, а не один
/// материал — граница `umsgpack` проходит по 0x7f/0xff внутри одного прогона,
/// но материал меняет соль каждого раунда.
#[test]
fn both_transcriptions_are_byte_identical_to_production() {
    let materials = [[0u8; 32], [0xFFu8; 32], full_hash(b"min"), full_hash(&[])];
    for (i, m) in materials.iter().enumerate() {
        let prod = stamp_workblock(m);
        assert_eq!(prod.len(), PN_ROUNDS as usize * WB_CHUNK);
        assert_eq!(
            workblock_allocating(m),
            prod,
            "материал {i}: транскрипция А"
        );
        assert_eq!(
            workblock_alloc_free(m),
            prod,
            "материал {i}: транскрипция Б"
        );
    }
}

// ------------------------------------------------- замеры (`#[ignore]`)

/// Цена отказа против положительного контроля — прод-кодом, не транскрипцией.
#[test]
#[ignore = "замер, только --release"]
fn cost_of_rejecting_garbage_vs_parsing_it() {
    let envelope = garbage_envelope();

    // Прогрев: первый вызов платит за страницы аллокатора.
    let _ = validate_envelope_stamp(&envelope, STAMP_COST);

    let mut check = Vec::with_capacity(SAMPLES);
    let mut parse = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t = Instant::now();
        let verdict = validate_envelope_stamp(&envelope, STAMP_COST);
        check.push(t.elapsed());
        assert!(!verdict, "рука исполнила отказ, а не пропуск");

        let t = Instant::now();
        let outer = parse_envelope_outer(&envelope);
        parse.push(t.elapsed());
        assert!(outer.is_ok(), "рука исполнила разбор");
    }
    let (c, p) = (median(check), median(parse));
    println!(
        "MEASURE samples={SAMPLES} cost={STAMP_COST} envelope={} B",
        envelope.len()
    );
    println!("MEASURE validate_envelope_stamp p50 = {c:?}");
    println!("MEASURE parse_envelope_outer     p50 = {p:?}");
    println!(
        "MEASURE ratio = ×{:.0}; ns на байт злоумышленника = {:.0}",
        c.as_secs_f64() / p.as_secs_f64(),
        c.as_nanos() as f64 / envelope.len() as f64
    );
}

/// `UNCONFIRMED` строки: аллокации ли это. Одна сцена, два варианта подряд.
///
/// Читаются ОБА исхода, и порог назван до прогона: выигрыш заметно больше
/// четверти означал бы, что переписывать стоит; меньше — что константа не в
/// аллокациях. Снято 6.0-6.2 % ⇒ второе, имя руки этому и соответствует.
#[test]
#[ignore = "замер, только --release"]
fn allocations_are_not_the_constant() {
    let material = full_hash(b"scene");
    let _ = workblock_allocating(&material);
    let _ = workblock_alloc_free(&material);

    let mut alloc = Vec::with_capacity(SAMPLES);
    let mut free = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t = Instant::now();
        let a = workblock_allocating(&material);
        alloc.push(t.elapsed());
        let t = Instant::now();
        let b = workblock_alloc_free(&material);
        free.push(t.elapsed());
        assert_eq!(a.len(), b.len(), "обе руки исполнили полный workblock");
    }
    let (a, b) = (median(alloc), median(free));
    println!("MEASURE workblock allocating  p50 = {a:?}");
    println!("MEASURE workblock alloc-free  p50 = {b:?}");
    println!(
        "MEASURE выигрыш = {:.1}%",
        100.0 * (1.0 - b.as_secs_f64() / a.as_secs_f64())
    );
}
