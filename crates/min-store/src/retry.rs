//! Adaptive retry policy для Outbox.
//!
//! Pure-функция: на вход — счётчик неуспешных попыток, на выход — Duration до
//! следующей попытки (или None = exhausted, mark as dead).
//!
//! Wiring: при mark_failed caller считает `next_attempt_at_ms = now_ms + backoff_ms`
//! и передаёт в `outbox_mark_failed(Some(...))`. None → `outbox_mark_failed(None)`.
//!
//! ──────────────────────────────────────────────────────────────────────────────
//! ## TASK #39 — твоя контрибуция (5-10 строк)
//!
//! Реализуй `next_backoff(attempt) -> Option<Duration>` так, чтобы:
//! 1. `attempt >= MAX_ATTEMPTS` → `None` (mark as dead).
//! 2. Иначе `Some(duration)` где `BASE/2 <= duration <= MAX + JITTER`.
//! 3. Рост ОТ attempt — монотонный в среднем (exponential): `BASE * 2^(attempt-1)`,
//!    clamped at MAX.
//! 4. Должна включать jitter — иначе после рестарта все outbox-сообщения
//!    проснутся одновременно (thundering herd).
//!
//! Подсказки:
//! - `attempt = 1` (первый fail) → ~ `BASE + jitter`.
//! - `attempt = N` → `min(BASE * 2^(N-1), MAX) + jitter`.
//! - Полный jitter (`0..JITTER`) даёт более равномерное распределение под нагрузкой,
//!   чем симметричный (`±JITTER`). Какой выберешь — твоё решение.
//! - Random: `rand::thread_rng().gen_range(...)` из crate `rand`.
//!   Нужно будет добавить `rand = { workspace = true }` в `min-store/Cargo.toml`.
//!
//! Тесты ниже в `#[cfg(test)] mod tests` стоят на `#[ignore]` — после реализации
//! убери `#[ignore]` чтобы они валидировали твою логику.

use std::time::Duration;

use rand::Rng;

/// Базовый интервал — первый retry через ~BASE после первого fail.
pub const BASE: Duration = Duration::from_secs(30);

/// Потолок интервала.
pub const MAX: Duration = Duration::from_secs(60 * 60);

/// Размах jitter.
pub const JITTER: Duration = Duration::from_secs(10);

/// Сколько попыток сделать до сдачи (включая первую). После `MAX_ATTEMPTS`
/// неуспехов — mark dead, ручной resurrect.
pub const MAX_ATTEMPTS: u32 = 10;

/// Backoff до следующей попытки.
///
/// `attempt` — число уже случившихся неуспешных попыток (1 = первый fail).
pub fn next_backoff(attempt: u32) -> Option<Duration> {
    if attempt >= MAX_ATTEMPTS {
        return None;
    }
    // Exponential: BASE * 2^(attempt-1), clamped at MAX. saturating_sub защищает
    // от attempt=0 (контрактом не предусмотрено, но не падаем). .min(20) — потолок
    // shift'а: 2^20 ≈ 1M, дальше всё равно clamp на MAX.
    let shift = attempt.saturating_sub(1).min(20);
    let exp = BASE.saturating_mul(1u32 << shift);
    let capped = exp.min(MAX);
    // Симметричный jitter: capped ± JITTER/2.
    let span_ms = JITTER.as_millis() as u64;
    let offset_ms = rand::thread_rng().gen_range(0..span_ms);
    let final_ms = capped.as_millis() as u64 + offset_ms - span_ms / 2;
    Some(Duration::from_millis(final_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_none_at_or_above_max_attempts() {
        assert!(next_backoff(MAX_ATTEMPTS).is_none());
        assert!(next_backoff(MAX_ATTEMPTS + 5).is_none());
    }

    #[test]
    fn grows_exponentially_on_average() {
        // Усреднение по 50 прогонам, чтобы jitter не дал false positive.
        fn avg(attempt: u32) -> u64 {
            (0..50)
                .map(|_| next_backoff(attempt).unwrap().as_millis() as u64)
                .sum::<u64>()
                / 50
        }
        let a1 = avg(1);
        let a2 = avg(2);
        let a3 = avg(3);
        assert!(a2 > a1, "a2={} must be > a1={}", a2, a1);
        assert!(a3 > a2, "a3={} must be > a2={}", a3, a2);
    }

    #[test]
    fn capped_at_max_plus_jitter() {
        for attempt in 1..MAX_ATTEMPTS {
            let d = next_backoff(attempt).unwrap();
            assert!(
                d <= MAX + JITTER,
                "attempt={}: {:?} > MAX+JITTER ({:?})",
                attempt,
                d,
                MAX + JITTER
            );
        }
    }

    #[test]
    fn has_jitter() {
        // Same attempt должен давать разные значения (с большой вероятностью).
        let samples: Vec<u64> = (0..20)
            .map(|_| next_backoff(3).unwrap().as_millis() as u64)
            .collect();
        let unique: std::collections::HashSet<_> = samples.iter().collect();
        assert!(
            unique.len() > 1,
            "no jitter detected: all 20 samples == {}",
            samples[0]
        );
    }
}
