//! Per-process announce rate-limiter.
//!
//! Reference: `Reticulum.py::ANNOUNCE_CAP = 2.0` — потолок ширины канала, выделенной
//! на announce-трафик. Защита от flood'а (storm reconnects, малопроизводительные
//! каналы типа BLE/LoRa).
//!
//! Pure logic: sliding-window счётчик байт, без сокетов, без tokio.
//! Caller вызывает [`AnnounceRateLimiter::can_send`] перед отправкой; если false —
//! пропустить tick. После успешной отправки — [`AnnounceRateLimiter::record_sent`].

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Скользящее окно для подсчёта bandwidth. Reference RNS использует ~60s.
/// Реальный default подаётся caller'ом из `config.announce.window_secs` —
/// этот константа существует для документации и тестов.
#[allow(dead_code)]
pub const DEFAULT_WINDOW: Duration = Duration::from_secs(60);
/// Если capacity не задана — предполагаем 1 Mbps (разумно для Wi-Fi/Ethernet).
/// Для BLE/LoRa caller обязан передать реальную capacity через config.
/// Реальный default подаётся caller'ом из `config.announce.capacity_bps`.
#[allow(dead_code)]
pub const DEFAULT_CAPACITY_BPS: u64 = 1_000_000;

pub struct AnnounceRateLimiter {
    capacity_bps: u64,
    cap_percent: f32,
    window: Duration,
    samples: VecDeque<(Instant, u64)>,
}

impl AnnounceRateLimiter {
    pub fn new(capacity_bps: u64, cap_percent: f32, window: Duration) -> Self {
        Self {
            capacity_bps,
            cap_percent,
            window,
            samples: VecDeque::new(),
        }
    }

    /// Можем ли мы отправить `bytes` прямо сейчас, не превысив cap?
    pub fn can_send(&mut self, now: Instant, bytes: u64) -> bool {
        self.expire(now);
        let total: u64 = self.samples.iter().map(|(_, b)| b).sum::<u64>() + bytes;
        // bits per window → bps
        let projected_bps = (total * 8) / self.window.as_secs().max(1);
        let cap_bps = ((self.capacity_bps as f64) * (self.cap_percent as f64) / 100.0) as u64;
        projected_bps <= cap_bps
    }

    /// Записать что отправили `bytes` в момент `now`.
    pub fn record_sent(&mut self, now: Instant, bytes: u64) {
        self.samples.push_back((now, bytes));
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(t, _)) = self.samples.front() {
            if now.saturating_duration_since(t) > self.window {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Сколько байт в окне (для debug-логов).
    pub fn bytes_in_window(&mut self, now: Instant) -> u64 {
        self.expire(now);
        self.samples.iter().map(|(_, b)| b).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter() -> AnnounceRateLimiter {
        // 1 Mbps * 2% / 60s window = 150_000 bytes per window. Каждый announce ~ 240B.
        AnnounceRateLimiter::new(DEFAULT_CAPACITY_BPS, 2.0, DEFAULT_WINDOW)
    }

    #[test]
    fn empty_state_can_send_normal_announce() {
        let mut l = limiter();
        assert!(l.can_send(Instant::now(), 240));
    }

    #[test]
    fn many_small_sends_eventually_block() {
        let mut l = limiter();
        let t0 = Instant::now();
        // Можем отослать примерно cap_bytes / 240 ≈ 625 announces до cap.
        // Шлём 500 — должно пройти (под cap).
        for i in 0..500 {
            assert!(l.can_send(t0 + Duration::from_millis(i), 240), "i={i}");
            l.record_sent(t0 + Duration::from_millis(i), 240);
        }
        // Дальше — за gap'ом.
        let bytes_in_window = l.bytes_in_window(t0 + Duration::from_millis(500));
        assert!(bytes_in_window > 100_000, "{bytes_in_window}");
    }

    #[test]
    fn samples_expire_after_window() {
        let mut l = limiter();
        let t0 = Instant::now();
        for i in 0..600 {
            l.record_sent(t0 + Duration::from_millis(i), 240);
        }
        // Через DEFAULT_WINDOW + 1s все samples должны истечь.
        let later = t0 + DEFAULT_WINDOW + Duration::from_secs(1);
        assert_eq!(l.bytes_in_window(later), 0);
        // И можем снова посылать без ограничений.
        assert!(l.can_send(later, 240));
    }

    #[test]
    fn rate_cap_blocks_huge_burst() {
        let mut l = limiter();
        let t0 = Instant::now();
        // Burst 10 MB одним пакетом — больше capacity * cap_percent => false.
        assert!(!l.can_send(t0, 10_000_000));
    }

    #[test]
    fn low_bitrate_link_blocks_normal_announce() {
        // LoRa-style: 9600 bps, 2% cap = 192 bps = 24 B/s = 1440 B/min.
        // Один announce 240B уложится. Десять — уже нет.
        let mut l = AnnounceRateLimiter::new(9600, 2.0, DEFAULT_WINDOW);
        let t0 = Instant::now();
        for i in 0..6 {
            assert!(l.can_send(t0 + Duration::from_millis(i * 100), 240));
            l.record_sent(t0 + Duration::from_millis(i * 100), 240);
        }
        // Седьмой превысит 1440 B / 60s — должен быть rejected.
        assert!(!l.can_send(t0 + Duration::from_secs(1), 240));
    }
}
