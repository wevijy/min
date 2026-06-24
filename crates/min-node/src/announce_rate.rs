//! Per-process announce rate-limiter.
//!
//! Reference: `Reticulum.py::ANNOUNCE_CAP = 2.0` — потолок ширины канала, выделенной
//! на announce-трафик. Защита от flood'а (storm reconnects, малопроизводительные
//! каналы типа BLE/LoRa).
//!
//! Pure logic: sliding-window счётчик байт, без сокетов, без tokio.
//! Caller вызывает [`AnnounceRateLimiter::can_send`] перед отправкой; если false —
//! пропустить tick. После успешной отправки — [`AnnounceRateLimiter::record_sent`].
//!
//! [`IncomingPerSourceLimiter`] — отдельная защита: pre-verify ограничение
//! announce-frequency на входящем пути, ключуется по адресу-источнику transport-
//! level'а. CPU-вектор Ed25519-verify закрывается ДО самого verify (иначе
//! verify становится DoS-усилителем).

use std::collections::HashMap;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use min_transport::TransportAddr;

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

// ───────────────────────────────────────────────────────────────────────────
// SEC-10 carry: per-source incoming rate-limiter.
// ───────────────────────────────────────────────────────────────────────────

/// Дефолтный потолок incoming announces от одного transport-source за окно.
/// 10/60s покрывает легитимный темп (RNS reference ANNOUNCE_RATE_TARGET ≈ 1/35s
/// = ~1.7/60s; ×6 запас на peer-churn/reconnect-storm), но обрезает flood.
pub const PER_SOURCE_ANNOUNCE_CAPACITY: u32 = 10;
/// Окно подсчёта per-source — то же 60s, что и outgoing-limiter.
pub const PER_SOURCE_ANNOUNCE_WINDOW: Duration = Duration::from_secs(60);
/// Cap на количество tracked sources (зеркало `MAX_KNOWN_DESTINATIONS=4096`
/// в `min-path::PathTable`). При переполнении — LRU-evict по `window_start`.
pub const PER_SOURCE_MAX_SOURCES: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct SourceBucket {
    /// Сколько announces принято в текущем окне.
    count: u32,
    /// Начало текущего окна.
    window_start: Instant,
}

/// Per-source rate-limiter для INCOMING announces. Ключуется по
/// transport-source (`TransportAddr` из `TransportEvent::Packet { from, .. }`):
/// Tcp/Udp по SocketAddr/Ipv6+scope, BLE по identity-hash. Защита pre-verify:
/// вызов до Ed25519-verify и до relay-broadcast, чтобы flood не амплифицировался
/// через verify-CPU + broadcast-IO.
pub struct IncomingPerSourceLimiter {
    buckets: HashMap<TransportAddr, SourceBucket>,
    capacity: u32,
    window: Duration,
    max_sources: usize,
}

impl Default for IncomingPerSourceLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl IncomingPerSourceLimiter {
    pub fn new() -> Self {
        Self {
            buckets: HashMap::new(),
            capacity: PER_SOURCE_ANNOUNCE_CAPACITY,
            window: PER_SOURCE_ANNOUNCE_WINDOW,
            max_sources: PER_SOURCE_MAX_SOURCES,
        }
    }

    /// Тестовая инъекция cap'ов — production-call всегда `new()`.
    pub fn with_caps(capacity: u32, window: Duration, max_sources: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            capacity,
            window,
            max_sources,
        }
    }

    /// `true` — пакет принять; `false` — отказать. Семантика fixed-window:
    /// при пересечении окна — счёт сбрасывается в 1 и пропуск.
    pub fn allow(&mut self, from: TransportAddr, now: Instant) -> bool {
        if let Some(bucket) = self.buckets.get_mut(&from) {
            if now.saturating_duration_since(bucket.window_start) > self.window {
                bucket.count = 1;
                bucket.window_start = now;
                return true;
            }
            if bucket.count >= self.capacity {
                return false;
            }
            bucket.count += 1;
            return true;
        }
        // Новый source — учесть cap на размер карты перед insert.
        self.evict_oldest_if_full();
        self.buckets.insert(
            from,
            SourceBucket {
                count: 1,
                window_start: now,
            },
        );
        true
    }

    fn evict_oldest_if_full(&mut self) {
        if self.buckets.len() < self.max_sources {
            return;
        }
        if let Some((oldest_key, _)) = self
            .buckets
            .iter()
            .min_by_key(|(_, b)| b.window_start)
            .map(|(k, b)| (*k, *b))
        {
            self.buckets.remove(&oldest_key);
        }
    }

    #[cfg(test)]
    pub fn tracked_sources(&self) -> usize {
        self.buckets.len()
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

    // ─── SEC-10 carry: IncomingPerSourceLimiter ─────────────────────────────

    fn ip(octet: u8) -> TransportAddr {
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        TransportAddr::Tcp(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 168, 0, octet),
            5000,
        )))
    }

    #[test]
    fn sec10_per_source_blocks_after_capacity() {
        let mut l = IncomingPerSourceLimiter::with_caps(3, Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), t0));
        assert!(l.allow(ip(1), t0));
        assert!(l.allow(ip(1), t0));
        // 4-й от того же source за то же окно — отказ.
        assert!(!l.allow(ip(1), t0));
    }

    #[test]
    fn sec10_per_source_isolates_sources() {
        // Один source не должен забирать бюджет другого.
        let mut l = IncomingPerSourceLimiter::with_caps(2, Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), t0));
        assert!(l.allow(ip(1), t0));
        assert!(!l.allow(ip(1), t0));
        // ip(2) свеж, со своим бюджетом:
        assert!(l.allow(ip(2), t0));
        assert!(l.allow(ip(2), t0));
        assert!(!l.allow(ip(2), t0));
    }

    #[test]
    fn sec10_per_source_window_resets() {
        let window = Duration::from_secs(60);
        let mut l = IncomingPerSourceLimiter::with_caps(2, window, 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), t0));
        assert!(l.allow(ip(1), t0));
        assert!(!l.allow(ip(1), t0));
        // После окна — счёт сбрасывается.
        assert!(l.allow(ip(1), t0 + window + Duration::from_secs(1)));
    }

    #[test]
    fn sec10_per_source_lru_evicts_oldest_when_full() {
        let mut l = IncomingPerSourceLimiter::with_caps(10, Duration::from_secs(60), 2);
        let t0 = Instant::now();
        // 2 source'а заняли cap.
        assert!(l.allow(ip(1), t0));
        assert!(l.allow(ip(2), t0 + Duration::from_secs(1)));
        assert_eq!(l.tracked_sources(), 2);
        // Третий source триггерит LRU-evict ip(1) (наименьший window_start).
        assert!(l.allow(ip(3), t0 + Duration::from_secs(2)));
        assert_eq!(l.tracked_sources(), 2);
        // ip(1) выселен ⇒ если вернётся, считается с чистого листа.
        assert!(l.allow(ip(1), t0 + Duration::from_secs(3)));
    }
}
