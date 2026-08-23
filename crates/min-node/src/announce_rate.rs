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

use min_identity::ADDRESS_LEN;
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
///
/// `ANNOUNCE-CAP-BANDWIDTH`, первая половина: канал для реальной полосы
/// теперь есть — [`min_transport::Transport::capacity_bps`], — и бюджет
/// считается через [`effective_capacity_bps`]. Прежний carry (`SIM-FIND-7`)
/// описывал ровно его отсутствие: на LoRa (5 кбит/с) разрешённые 2% от
/// подразумеваемого 1 Мбит/с = 20 кбит/с, то есть **вчетверо больше всей
/// полосы канала** — лимитер не ограничивал ничего именно там, где нужен.
///
/// Вторая половина открыта: ни один продакшн-транспорт свою полосу пока НЕ
/// сообщает (все отвечают `None` явно, с разбором почему), так что на
/// сегодня значение по-прежнему приходит из конфига. Числа, доказывающего
/// срабатывание, тоже пока нет — его даёт сцена симулятора.
#[allow(dead_code)]
pub const DEFAULT_CAPACITY_BPS: u64 = 1_000_000;

/// `ANNOUNCE-CAP-BANDWIDTH`: полоса, от которой считается бюджет announce'ов.
///
/// Берём **меньшее** из того, что сказал транспорт, и того, что стоит в
/// конфиге. Не «транспорт главнее» и не «конфиг главнее»: оба числа — верхние
/// границы, и лимитер обязан уважать более тесную. Оператор, поставивший
/// 5 кбит/с, выразил «не шуметь больше этого», и физически быстрый интерфейс
/// не даёт права это перекрыть; транспорт, сообщивший 5 кбит/с, констатирует
/// факт, и щедрый конфиг его не отменяет. При любом раскладе бюджет не может
/// оказаться ВЫШЕ каждого из входов — это и есть свойство, ради которого
/// выбран `min`.
///
/// `None` от транспорта означает «не знаю» и потому не участвует вовсе:
/// неизвестное не имеет права ни поднять оценку, ни обнулить её.
pub fn effective_capacity_bps(from_transport: Option<u64>, from_config: u64) -> u64 {
    match from_transport {
        Some(measured) => measured.min(from_config),
        None => from_config,
    }
}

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

/// SIM-FIND-5: потолок incoming announces от одного transport-СОСЕДА за окно.
/// Сосед в multi-hop mesh легитимно ретранслирует announces МНОГИХ авторов:
/// line-12 даёт через hub-соседа 11 авторов × 6/мин = 66/60s + PATH_RESPONSE-
/// бурсты конвергенции; 128 ≈ 2× запас. CPU-бюджет цел: 128/мин ≈ 2.1
/// verify/s (Ed25519+ML-DSA-65) на соседа — SEC-10 CPU-DoS-цель сохранена.
/// (Было 10 — душило конвергенцию: дальние узлы не получали путей.)
pub const PER_NEIGHBOR_ANNOUNCE_CAPACITY: u32 = 128;
/// SIM-FIND-5: потолок по АВТОРУ announce (`destination_hash`) за окно —
/// сеть-inbound суммарно, через сколько бы соседей копии ни пришли (глобальный
/// ключ ограничивает relay-амплификацию: k соседей ≠ k×10/мин). Семантика
/// прежних 10/60s SEC-10 (RNS ANNOUNCE_RATE_TARGET ≈ 1.7/60s, ×6 запас).
/// Residual (принято): dest_hash pre-verify НЕ аутентифицирован — атакующий
/// может выжечь inner-бюджет жертвы на ≤1 окно; стоимость для нас ограничена
/// внешним per-neighbor cap'ом, путь жертвы обычно уже в PathTable.
///
/// # ANNOUNCE-A6: пере-калибровка не потребовалась (проверено контрфактом)
///
/// A6 S2 опустил нижнюю границу интервала визитки до 60 с, и арифметика
/// говорила, что кап начнёт бить: узел степени `d` получает `d + 1` копий
/// каждой визитки за раунд (соседи ретранслируют её по разу), то есть при
/// `d ≥ 9` десяти допусков на окно уже не хватает. Замер это подтвердил —
/// `ble_crowd` N=15 c `relay_all` и интервалом 60 с даёт
/// `announce_suppressed = 1114` из `rx = 8134` (13.7%), тогда как
/// `ble_sparse` (степень ≈5, интервал 240 с) даёт ровно ноль.
///
/// **Но подъём капа не помогает.** Контрфакт `PER_ORIGINATOR = 64` на тех же
/// 3 seed'ах: доставка **0.143** [0.130..0.210] против **0.270**
/// [0.133..0.323] при капе 10, доля announce в эфире не сдвинулась
/// (1.2% против 1.1%). Причина в том, ЧТО именно гасится: лишние копии —
/// дубликаты ОДНОГО раунда, пришедшие от разных соседей, и первая из них уже
/// дала и путь, и повод к возобновлению. Сцена ломается не визитками, а
/// данными (91% эфира, занятость 100%), поэтому допустить больше копий
/// значит лишь добавить работы в уже перегруженную среду.
///
/// Остаточная цена, принятая осознанно: среди погашенных копий может
/// оказаться пришедшая по БОЛЕЕ КОРОТКОМУ пути, и тогда улучшение маршрута
/// теряется молча. Открытым `SIM-FIND`-ом не заводится — эффект не отделён от
/// шума ни на одной из измеренных сцен; если однажды понадобится, чинить его
/// надо не капом, а тем, чтобы более короткая копия имела приоритет над
/// дубликатом (у relay-дедупа такое правило уже есть: `hops` строго меньше).
pub const PER_ORIGINATOR_ANNOUNCE_CAPACITY: u32 = 10;
/// Окно подсчёта (обе оси) — то же 60s, что и outgoing-limiter.
pub const PER_SOURCE_ANNOUNCE_WINDOW: Duration = Duration::from_secs(60);
/// Cap на количество tracked sources (зеркало `MAX_KNOWN_DESTINATIONS=4096`
/// в `min-path::PathTable`). При переполнении — LRU-evict по `window_start`.
pub const PER_SOURCE_MAX_SOURCES: usize = 4096;
/// Cap на количество tracked авторов (originator-ось; forged dest_hash flood
/// не должен раздуть карту). LRU-evict по `window_start`, как per-source.
pub const MAX_TRACKED_ORIGINATORS: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct SourceBucket {
    /// Сколько announces принято в текущем окне.
    count: u32,
    /// Начало текущего окна.
    window_start: Instant,
}

/// SIM-FIND-5: гибридный rate-limiter для INCOMING announces. Две оси:
/// - **per-neighbor** (`TransportAddr` из `TransportEvent::Packet { from }`):
///   Tcp/Udp по SocketAddr/Ipv6+scope, BLE по identity-hash. Внешний CPU-DoS
///   guard (высокий cap — сосед легитимно ретранслирует многих авторов).
/// - **per-originator** (`destination_hash` announce'а, парсится pre-verify
///   бесплатно): семантика прежних 10/60s SEC-10, глобально по сети-inbound.
///
/// Допуск = обе оси под cap; инкремент обеих ТОЛЬКО при допуске (отказ одной
/// оси не выжигает бюджет другой). Защита pre-verify: вызов до Ed25519/ML-DSA-
/// verify и до relay-broadcast, чтобы flood не амплифицировался через
/// verify-CPU + broadcast-IO.
pub struct IncomingPerSourceLimiter {
    buckets: HashMap<TransportAddr, SourceBucket>,
    originators: HashMap<[u8; ADDRESS_LEN], SourceBucket>,
    capacity: u32,
    originator_capacity: u32,
    window: Duration,
    max_sources: usize,
    max_originators: usize,
}

/// Fixed-window peek: `true` если ключ под cap (окно при пересечении
/// сбрасывается; новый ключ вставляется с count=0, LRU-evict при переполнении).
/// Инкремент — отдельным [`bump`] ТОЛЬКО при допуске обеих осей.
fn bucket_under_cap<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, SourceBucket>,
    key: K,
    cap: u32,
    window: Duration,
    max_entries: usize,
    now: Instant,
) -> bool {
    if let Some(bucket) = map.get_mut(&key) {
        if now.saturating_duration_since(bucket.window_start) > window {
            bucket.count = 0;
            bucket.window_start = now;
        }
        return bucket.count < cap;
    }
    evict_oldest_if_full(map, max_entries);
    map.insert(
        key,
        SourceBucket {
            count: 0,
            window_start: now,
        },
    );
    cap > 0
}

fn bump<K: Copy + Eq + std::hash::Hash>(map: &mut HashMap<K, SourceBucket>, key: K) {
    if let Some(bucket) = map.get_mut(&key) {
        bucket.count += 1;
    }
}

fn evict_oldest_if_full<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, SourceBucket>,
    max_entries: usize,
) {
    if map.len() < max_entries {
        return;
    }
    if let Some(oldest_key) = map
        .iter()
        .min_by_key(|(_, b)| b.window_start)
        .map(|(k, _)| *k)
    {
        map.remove(&oldest_key);
    }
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
            originators: HashMap::new(),
            capacity: PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            originator_capacity: PER_ORIGINATOR_ANNOUNCE_CAPACITY,
            window: PER_SOURCE_ANNOUNCE_WINDOW,
            max_sources: PER_SOURCE_MAX_SOURCES,
            max_originators: MAX_TRACKED_ORIGINATORS,
        }
    }

    /// Тестовая инъекция cap'ов — production-call всегда `new()`.
    pub fn with_caps(
        capacity: u32,
        originator_capacity: u32,
        window: Duration,
        max_sources: usize,
        max_originators: usize,
    ) -> Self {
        Self {
            buckets: HashMap::new(),
            originators: HashMap::new(),
            capacity,
            originator_capacity,
            window,
            max_sources,
            max_originators,
        }
    }

    /// `true` — пакет принять; `false` — отказать. `originator` =
    /// `destination_hash` announce'а (стабильный per-author ключ, доступен
    /// pre-verify). Fixed-window по обеим осям.
    pub fn allow(
        &mut self,
        from: TransportAddr,
        originator: [u8; ADDRESS_LEN],
        now: Instant,
    ) -> bool {
        let neighbor_ok = bucket_under_cap(
            &mut self.buckets,
            from,
            self.capacity,
            self.window,
            self.max_sources,
            now,
        );
        let originator_ok = bucket_under_cap(
            &mut self.originators,
            originator,
            self.originator_capacity,
            self.window,
            self.max_originators,
            now,
        );
        if neighbor_ok && originator_ok {
            bump(&mut self.buckets, from);
            bump(&mut self.originators, originator);
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub fn tracked_sources(&self) -> usize {
        self.buckets.len()
    }

    #[cfg(test)]
    pub fn tracked_originators(&self) -> usize {
        self.originators.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A6: числа в тестах ниже — в единицах РЕАЛЬНОЙ визитки. До A5 здесь
    /// стояло «announce ~ 240 Б», и это занижало её вдвое ещё тогда (реальная
    /// была 7008 Б); после слима она **187 Б** (golden-vector 175 Б пакета +
    /// 12 Б профиля v2). Калибровка теста, разошедшаяся с проводом, охраняет
    /// не то, что ездит.
    const ANNOUNCE_WIRE_BYTES: u64 = 187;

    fn limiter() -> AnnounceRateLimiter {
        // 1 Mbps * 2% / 60s window = 150_000 байт на окно ⇒ ~800 визиток.
        AnnounceRateLimiter::new(DEFAULT_CAPACITY_BPS, 2.0, DEFAULT_WINDOW)
    }

    #[test]
    fn empty_state_can_send_normal_announce() {
        let mut l = limiter();
        assert!(l.can_send(Instant::now(), ANNOUNCE_WIRE_BYTES));
    }

    #[test]
    fn many_small_sends_eventually_block() {
        let mut l = limiter();
        let t0 = Instant::now();
        // Бюджет окна = 1 Мбит/с × 2% × 60 с / 8 = 150_000 Б ⇒ ~802 визитки.
        // Шлём 700 — должно пройти (под cap).
        for i in 0..700 {
            assert!(
                l.can_send(t0 + Duration::from_millis(i), ANNOUNCE_WIRE_BYTES),
                "i={i}"
            );
            l.record_sent(t0 + Duration::from_millis(i), ANNOUNCE_WIRE_BYTES);
        }
        // Дальше — за gap'ом.
        let bytes_in_window = l.bytes_in_window(t0 + Duration::from_millis(700));
        assert!(bytes_in_window > 100_000, "{bytes_in_window}");
    }

    #[test]
    fn samples_expire_after_window() {
        let mut l = limiter();
        let t0 = Instant::now();
        for i in 0..600 {
            l.record_sent(t0 + Duration::from_millis(i), ANNOUNCE_WIRE_BYTES);
        }
        // Через DEFAULT_WINDOW + 1s все samples должны истечь.
        let later = t0 + DEFAULT_WINDOW + Duration::from_secs(1);
        assert_eq!(l.bytes_in_window(later), 0);
        // И можем снова посылать без ограничений.
        assert!(l.can_send(later, ANNOUNCE_WIRE_BYTES));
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
        // LoRa-style: 9600 бит/с, 2% = 192 бит/с = 24 Б/с = 1440 Б/мин.
        // Слим-визитка (187 Б) укладывается семь раз, восьмая уже нет.
        let mut l = AnnounceRateLimiter::new(9600, 2.0, DEFAULT_WINDOW);
        let t0 = Instant::now();
        for i in 0..7 {
            assert!(l.can_send(t0 + Duration::from_millis(i * 100), ANNOUNCE_WIRE_BYTES));
            l.record_sent(t0 + Duration::from_millis(i * 100), ANNOUNCE_WIRE_BYTES);
        }
        // Восьмая превысит 1440 Б / 60 с — отказ.
        assert!(!l.can_send(t0 + Duration::from_secs(1), ANNOUNCE_WIRE_BYTES));
    }

    // ─── SEC-10 carry: IncomingPerSourceLimiter ─────────────────────────────

    fn ip(octet: u8) -> TransportAddr {
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        TransportAddr::Tcp(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 168, 0, octet),
            5000,
        )))
    }

    /// Автор (destination_hash) с уникальным номером — чтобы тесты
    /// per-neighbor-оси не упирались в originator-cap.
    fn dst(n: u8) -> [u8; ADDRESS_LEN] {
        [n; ADDRESS_LEN]
    }

    /// with_caps c просторной originator-осью (тестируем neighbor-ось).
    fn neighbor_limiter(
        cap: u32,
        window: Duration,
        max_sources: usize,
    ) -> IncomingPerSourceLimiter {
        IncomingPerSourceLimiter::with_caps(cap, u32::MAX, window, max_sources, 4096)
    }

    #[test]
    fn sec10_per_source_blocks_after_capacity() {
        let mut l = neighbor_limiter(3, Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(1), t0));
        assert!(l.allow(ip(1), dst(2), t0));
        assert!(l.allow(ip(1), dst(3), t0));
        // 4-й от того же source за то же окно — отказ.
        assert!(!l.allow(ip(1), dst(4), t0));
    }

    #[test]
    fn sec10_per_source_isolates_sources() {
        // Один source не должен забирать бюджет другого.
        let mut l = neighbor_limiter(2, Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(1), t0));
        assert!(l.allow(ip(1), dst(2), t0));
        assert!(!l.allow(ip(1), dst(3), t0));
        // ip(2) свеж, со своим бюджетом:
        assert!(l.allow(ip(2), dst(4), t0));
        assert!(l.allow(ip(2), dst(5), t0));
        assert!(!l.allow(ip(2), dst(6), t0));
    }

    #[test]
    fn sec10_per_source_window_resets() {
        let window = Duration::from_secs(60);
        let mut l = neighbor_limiter(2, window, 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(1), t0));
        assert!(l.allow(ip(1), dst(2), t0));
        assert!(!l.allow(ip(1), dst(3), t0));
        // После окна — счёт сбрасывается.
        assert!(l.allow(ip(1), dst(4), t0 + window + Duration::from_secs(1)));
    }

    #[test]
    fn sec10_per_source_lru_evicts_oldest_when_full() {
        let mut l = neighbor_limiter(10, Duration::from_secs(60), 2);
        let t0 = Instant::now();
        // 2 source'а заняли cap.
        assert!(l.allow(ip(1), dst(1), t0));
        assert!(l.allow(ip(2), dst(2), t0 + Duration::from_secs(1)));
        assert_eq!(l.tracked_sources(), 2);
        // Третий source триггерит LRU-evict ip(1) (наименьший window_start).
        assert!(l.allow(ip(3), dst(3), t0 + Duration::from_secs(2)));
        assert_eq!(l.tracked_sources(), 2);
        // ip(1) выселен ⇒ если вернётся, считается с чистого листа.
        assert!(l.allow(ip(1), dst(4), t0 + Duration::from_secs(3)));
    }

    // ─── SIM-FIND-5: гибридная originator-ось ───────────────────────────────

    #[test]
    fn hybrid_many_originators_one_neighbor_all_pass() {
        // line-12 shape: 12 авторов × 6 announces через ОДНОГО соседа за окно.
        // При прежнем per-neighbor cap=10 проходило только 10 из 72.
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        let mut admitted = 0;
        for round in 0..6u8 {
            for author in 0..12u8 {
                if l.allow(
                    ip(1),
                    dst(author),
                    t0 + Duration::from_secs(round as u64 * 10),
                ) {
                    admitted += 1;
                }
            }
        }
        assert_eq!(admitted, 72, "все легитимные multi-hop announces проходят");
    }

    #[test]
    fn hybrid_single_originator_capped() {
        // Один автор упирается в PER_ORIGINATOR_ANNOUNCE_CAPACITY,
        // даже когда neighbor-ось далека от cap'а.
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        for _ in 0..PER_ORIGINATOR_ANNOUNCE_CAPACITY {
            assert!(l.allow(ip(1), dst(7), t0));
        }
        assert!(
            !l.allow(ip(1), dst(7), t0),
            "11-й от того же автора — отказ"
        );
        // Другой автор через того же соседа — проходит.
        assert!(l.allow(ip(1), dst(8), t0));
    }

    #[test]
    fn hybrid_originator_cap_is_global_across_neighbors() {
        // Копии одного автора через k соседей НЕ дают k×cap (анти-relay-
        // амплификация): ключ глобальный.
        let mut l = IncomingPerSourceLimiter::with_caps(100, 4, Duration::from_secs(60), 16, 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(7), t0));
        assert!(l.allow(ip(2), dst(7), t0));
        assert!(l.allow(ip(3), dst(7), t0));
        assert!(l.allow(ip(1), dst(7), t0));
        assert!(
            !l.allow(ip(2), dst(7), t0),
            "5-я копия автора суммарно по всем соседям — отказ"
        );
    }

    #[test]
    fn hybrid_forged_dest_flood_capped_by_neighbor_cap() {
        // Flood с выдуманными dest_hash не обходит внешний per-neighbor cap.
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        let mut admitted = 0u32;
        for i in 0..=PER_NEIGHBOR_ANNOUNCE_CAPACITY {
            if l.allow(
                ip(1),
                dst((i % 250) as u8),
                t0 + Duration::from_millis(i as u64),
            ) {
                admitted += 1;
            }
        }
        assert_eq!(
            admitted, PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            "129-й (сверх cap) отклонён"
        );
    }

    #[test]
    fn hybrid_denial_does_not_burn_other_axis_budget() {
        // Отказ по originator-оси НЕ инкрементит neighbor-бюджет.
        let mut l = IncomingPerSourceLimiter::with_caps(2, 1, Duration::from_secs(60), 16, 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(7), t0));
        // dst(7) исчерпан → отказ; neighbor-бюджет должен остаться 1/2.
        assert!(!l.allow(ip(1), dst(7), t0));
        assert!(!l.allow(ip(1), dst(7), t0));
        // Второй допуск по соседу всё ещё доступен (другой автор).
        assert!(l.allow(ip(1), dst(8), t0));
    }

    #[test]
    fn hybrid_originator_window_resets() {
        let window = Duration::from_secs(60);
        let mut l = IncomingPerSourceLimiter::with_caps(100, 2, window, 16, 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(7), t0));
        assert!(l.allow(ip(1), dst(7), t0));
        assert!(!l.allow(ip(1), dst(7), t0));
        assert!(l.allow(ip(1), dst(7), t0 + window + Duration::from_secs(1)));
    }

    #[test]
    fn hybrid_originator_map_lru_bounded() {
        let mut l =
            IncomingPerSourceLimiter::with_caps(u32::MAX, 10, Duration::from_secs(60), 16, 2);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(1), t0));
        assert!(l.allow(ip(1), dst(2), t0 + Duration::from_secs(1)));
        assert_eq!(l.tracked_originators(), 2);
        // Третий автор → LRU-evict dst(1).
        assert!(l.allow(ip(1), dst(3), t0 + Duration::from_secs(2)));
        assert_eq!(l.tracked_originators(), 2);
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`, приёмка «на дефолте ничего не меняется»:
    /// транспорт, не знающий своей полосы, обязан оставить значение конфига
    /// нетронутым. Сегодня так отвечают ВСЕ продакшн-транспорты, то есть это
    /// поведение всего парка, а не крайний случай.
    #[test]
    fn unknown_transport_capacity_leaves_the_config_value_untouched() {
        assert_eq!(
            effective_capacity_bps(None, DEFAULT_CAPACITY_BPS),
            DEFAULT_CAPACITY_BPS
        );
        assert_eq!(effective_capacity_bps(None, 5_000), 5_000);
    }

    /// Побеждает более тесная граница, с какой бы стороны она ни пришла.
    /// Обе руки нужны: правило «транспорт главнее» прошло бы только первую,
    /// «конфиг главнее» — только вторую, и оба молча разрешали бы бюджет выше
    /// одного из объявленных потолков.
    #[test]
    fn the_narrower_bound_wins_from_either_side() {
        assert_eq!(
            effective_capacity_bps(Some(5_000), DEFAULT_CAPACITY_BPS),
            5_000,
            "медленный интерфейс не даёт шуметь по щедрому конфигу"
        );
        assert_eq!(
            effective_capacity_bps(Some(DEFAULT_CAPACITY_BPS), 5_000),
            5_000,
            "быстрый интерфейс не отменяет запрет оператора"
        );
    }

    /// Вырожденный вход: полоса ноль. Проверяем не «красиво», а что бюджет не
    /// становится БОЛЬШЕ нуля — иначе «интерфейс молчит» превратилось бы в
    /// разрешение слать.
    #[test]
    fn zero_capacity_is_not_widened() {
        assert_eq!(effective_capacity_bps(Some(0), DEFAULT_CAPACITY_BPS), 0);
        assert_eq!(effective_capacity_bps(None, 0), 0);
    }
}
