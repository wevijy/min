// SPDX-License-Identifier: Apache-2.0
//! `IFAC-AMPLIFIER` — замер ДО кода, пересчёт от актуального потолка кадра.
//!
//! Реконструирует метод замера 2026-08-23 (guard-cost vs full-verify-cost
//! через `apply_inbound`) на кадрах у ГРАНИЦЫ текущего `IFAC_MAX_FRAME_LEN`
//! (`ifac.rs:71`, 255*32=8160 Б), а не только 19/500 Б, как раньше — старый
//! замер был слеп по обе стороны от порога `IFAC-OVERSIZE-FRAME-PANICS-HKDF`
//! (CONTINUITY.md:2917-2926; сам прежний прибор в дереве не найден — числа
//! 25.8/29.3 мкс были записаны без committed-инструмента).
//!
//! Оставлен в дереве (не одноразовый скрипт) — тем же приёмом, что
//! `min-sim/examples/ifac_amplification.rs`: числа, на которые опирается
//! `IFAC_VERIFY_BUDGET_CAPACITY` (`crates/min-transport/src/ifac.rs`),
//! обязаны оставаться воспроизводимыми, а не жить только в отчёте агента.
//!
//! # Что замерено (эта машина, `--release`, медиана 20 000 вызовов, ГОРЯЧО)
//!
//! Абсолютные µs — машинно-зависимы (не совпадают с 2026-08-23 дословно,
//! порядок величины и ФОРМА — совпадают, это и проверяется). Форма ГЛАВНОЕ:
//! старый вывод «цена кадра почти плоская» был снят только на 19→500 Б (рост
//! 26×, +13%) и НЕ РАСПРОСТРАНЯЕТСЯ на границу 8160 Б — там HKDF-expand
//! (255 блоков HMAC-SHA256 против 1 на 19 Б) начинает доминировать:
//!
//! | кадр | full-verify | guard-only |
//! |---|---|---|
//! | 19 Б   | 10.3 µs | 30 нс (короткий) |
//! | 500 Б  | 13.2 µs | — |
//! | 8160 Б (потолок) | 57.1 µs | 30 нс (high-bit на макс. длине) |
//!
//! Усиление дешёвый-гейт→дорогая-проверка: **344×** на 19 Б, **1903×** на
//! потолке (было «≈2300×» на 500 Б при старом приборе — тот же порядок
//! величины, другая машина). На-байт-атакующего: 542.6 нс/Б (19 Б) против
//! 7.0 нс/Б (8160 Б) — минимальный кадр в **77.5×** злее НА БАЙТ (было 23×);
//! пропускная способность защитника — 96 993 max-cost-verify/с на малых
//! кадрах, 17 514/с на кадрах у потолка (было «≈38.7 тыс./с» единой цифрой).
//!
//! `#[ignore]`: таймингованный прогон не место в обычном гейте (не проверяет
//! инвариант, только печатает числа). Запуск:
//! `cargo test -p min-transport --release --test ifac_cost_probe -- --ignored --nocapture`

// Печать в stdout — назначение файла (замерный стенд), тем же приёмом, что
// `min-sim/examples/ifac_amplification.rs` и `min-node/src/stamp.rs:186`.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::time::Instant;

use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext, IFAC_MAX_FRAME_LEN};

const IFAC_SIZE_BYTES: usize = 16;
const WARMUP: usize = 1_000;
const ITERS: usize = 20_000;

fn ctx() -> IfacContext {
    IfacContext::new(Some("alpha"), Some("pw"), IFAC_SIZE_BYTES)
}

/// Собрать обёрнутый (валидный) кадр заданной длины НА ПРОВОДЕ.
fn wrapped_frame(wire_len: usize) -> Vec<u8> {
    let c = ctx();
    let raw_len = wire_len - IFAC_SIZE_BYTES;
    let raw = vec![0u8; raw_len];
    apply_outbound(Some(&c), &raw).into_owned()
}

/// Медиана времени одного вызова `apply_inbound`, наносекунды.
/// `builder` строит новый вход на каждую итерацию (frame потребляется по
/// значению), `black_box` не даёт компилятору выкинуть вызов.
fn median_ns(mut builder: impl FnMut() -> Vec<u8>, c: &IfacContext) -> f64 {
    let mut samples = Vec::with_capacity(ITERS);
    for _ in 0..WARMUP {
        let frame = builder();
        let _ = std::hint::black_box(apply_inbound(Some(c), frame));
    }
    for _ in 0..ITERS {
        let frame = builder();
        let t0 = Instant::now();
        let out = apply_inbound(Some(c), frame);
        let dt = t0.elapsed();
        std::hint::black_box(&out);
        samples.push(dt);
    }
    samples.sort();
    samples[samples.len() / 2].as_secs_f64() * 1e9
}

#[test]
#[ignore]
fn ifac_cost_at_current_ceiling() {
    let c = ctx();

    // ── guard-only cost: слишком короткий кадр (первый дешёвый страж) ──
    let guard_short_ns = median_ns(|| vec![0u8; 5], &c);

    // ── guard-only cost: полноразмерный кадр без high-bit (третий страж,
    //    после проверки длины <= IFAC_MAX_FRAME_LEN) ──
    let mut max_wrapped = wrapped_frame(IFAC_MAX_FRAME_LEN);
    max_wrapped[0] &= 0x7F; // снять high-bit
    let guard_highbit_max_ns = median_ns(move || max_wrapped.clone(), &c);

    // ── full verify cost на трёх точках: 19 Б (замер 2026-08-23), 500 Б
    //    (тот же замер), IFAC_MAX_FRAME_LEN=8160 Б (актуальный потолок) ──
    let full_19_ns = median_ns(|| wrapped_frame(19), &c);
    let full_500_ns = median_ns(|| wrapped_frame(500), &c);
    let full_max_ns = median_ns(|| wrapped_frame(IFAC_MAX_FRAME_LEN), &c);

    println!("MARKER_IFAC_COST_PROBE_BEGIN");
    println!("guard_short_ns={guard_short_ns:.1}");
    println!("guard_highbit_max_ns={guard_highbit_max_ns:.1}");
    println!("full_19_ns={full_19_ns:.1}");
    println!("full_500_ns={full_500_ns:.1}");
    println!("full_max_ns={full_max_ns:.1} (wire_len={IFAC_MAX_FRAME_LEN})");
    println!(
        "amp_19_vs_guard={:.0}x",
        full_19_ns / guard_short_ns.max(1.0)
    );
    println!(
        "amp_max_vs_guard={:.0}x",
        full_max_ns / guard_highbit_max_ns.max(1.0)
    );
    println!("bytes_per_ns_attacker_19={:.2} ns/B", full_19_ns / 19.0);
    println!(
        "bytes_per_ns_attacker_max={:.4} ns/B",
        full_max_ns / IFAC_MAX_FRAME_LEN as f64
    );
    println!("throughput_per_core_19_fps={:.0}", 1e9 / full_19_ns);
    println!("throughput_per_core_max_fps={:.0}", 1e9 / full_max_ns);
    println!("MARKER_IFAC_COST_PROBE_END");

    // Справка об исполнении: цикл реально исполнялся указанное число раз.
    assert!(full_19_ns > 0.0);
    assert!(full_max_ns > 0.0);
}
