// SPDX-License-Identifier: Apache-2.0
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
/// ⚠️ **Прежний residual ОПРОВЕРГНУТ замером, а не переспорен**
/// (`ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`, рука C, 2026-09-01).
/// Он звучал так: «dest_hash pre-verify не аутентифицирован — атакующий может
/// выжечь inner-бюджет жертвы на ≤1 окно; стоимость для нас ограничена внешним
/// per-neighbor cap'ом». Контрфакт по ЕДИНСТВЕННОМУ рычагу — источнику —
/// показал, что внешний cap не ограничивает ничего: при фиксированном
/// источнике принято **128 из 300**, при меняющемся — **300 из 300**. Ключ
/// внешней оси (`TransportAddr::Udp { addr, scope_id }`) на `auto_iface`
/// выбирает сам атакующий, и смена младших битов адреса заводит новое ведро.
///
/// Поэтому ось автора больше не заряжается ЗАЯВЛЕННЫМ адресом: допуск
/// ([`IncomingPerSourceLimiter::allow`]) её только СПРАШИВАЕТ, а зачитывает
/// визитку автору [`IncomingPerSourceLimiter::charge_originator`] — после
/// `verify()`. Так же устроен эталон: RNS проверяет подпись до зачёта
/// (`Transport.py:1676-1679`).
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

/// `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`, verify-budget remnant: node-
/// wide cap on admitted-path `verify()` calls per window. Four times
/// [`PER_NEIGHBOR_ANNOUNCE_CAPACITY`] — enough headroom for several
/// simultaneously busy real neighbours (each individually far under its own
/// 128/min cap on every measured scene, per that constant's own doc) while
/// still bounding a Sybil attacker's TOTAL admitted-path verify cost no
/// matter how many distinct addresses they present. Not re-derived from a
/// fresh sim run: `cargo test --workspace` (`capacity_gate`,
/// `relay_storm_gate`, `announce_hold_sim`) is the regression check — their
/// pinned floors are on delivery ratios, not this number, and it only matters
/// here if one of them goes red.
pub const ANNOUNCE_VERIFY_BUDGET_CAPACITY: u32 = 4 * PER_NEIGHBOR_ANNOUNCE_CAPACITY;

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
/// Допуск = обе оси под cap. Заряжается при допуске **только ось соседа**:
/// она ключуется на том, что видно из транспорта. Ось автора при допуске
/// только спрашивается — до `verify()` `destination_hash` это ЗАЯВЛЕНИЕ
/// отправителя, а не факт, и списывать по нему чужой бюджет значит отдать
/// атакующему рычаг против конкретной жертвы. Зачёт автора — отдельным
/// [`IncomingPerSourceLimiter::charge_originator`] после успешного `verify()`.
///
/// Защита pre-verify цела: допуск по-прежнему вызывается ДО Ed25519/ML-DSA-
/// verify и до relay-broadcast, и ось соседа заряжается там же, где заряжалась.
///
/// Потолок работы для атакующего расщепление НЕ поднимает, и это замер, а не
/// довод: поток с меняющихся источников уже сегодня проходит целиком, если
/// называть РАЗНЫХ авторов (300 из 300, рука
/// `announce_limiter_forged_originator`). Ось автора никогда не ограничивала
/// такой поток — она ограничивала только его прицельный вариант, тот самый,
/// который бил по жертве.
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

/// Только ЧТЕНИЕ: ключ под cap? Ни вставки, ни сброса окна, ни инкремента.
///
/// Отдельная функция, а не флаг у [`bucket_under_cap`]: вставка по
/// ЗАЯВЛЕННОМУ ключу — это половина того же дефекта. Атакующий, назвавший
/// `MAX_TRACKED_ORIGINATORS` чужих адресов, иначе вытеснил бы по LRU ведра
/// настоящих авторов, и кап перестал бы считать именно там, где он нужен.
/// В карте авторов теперь живут только те, чью подпись мы проверили.
fn bucket_peek_under_cap<K: Eq + std::hash::Hash>(
    map: &HashMap<K, SourceBucket>,
    key: &K,
    cap: u32,
    window: Duration,
    now: Instant,
) -> bool {
    match map.get(key) {
        // Ведра нет ⇒ в этом окне автору ещё ничего не зачли.
        None => cap > 0,
        // Окно истекло ⇒ счётчик всё равно обнулится при первом зачёте.
        Some(bucket) if now.saturating_duration_since(bucket.window_start) > window => cap > 0,
        Some(bucket) => bucket.count < cap,
    }
}

fn bump<K: Copy + Eq + std::hash::Hash>(map: &mut HashMap<K, SourceBucket>, key: K) {
    if let Some(bucket) = map.get_mut(&key) {
        bucket.count += 1;
    }
}

/// `EVICT-OLDEST-THIRD-COPY`: сама выборка минимума живёт одной копией в
/// [`crate::relay::evict_oldest`]; здесь остаётся только условие переполнения.
fn evict_oldest_if_full<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, SourceBucket>,
    max_entries: usize,
) {
    if map.len() < max_entries {
        return;
    }
    crate::relay::evict_oldest(map, |b: &SourceBucket| b.window_start);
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

    /// Допуск pre-verify. `true` — пакет принять; `false` — отказать.
    ///
    /// `originator` = `destination_hash`, каким его НАЗВАЛ отправитель. До
    /// `verify()` это заявление, поэтому ось автора здесь только
    /// спрашивается: настоящий автор, исчерпавший своё окно, по-прежнему
    /// отсекается, а подделка чужой бюджет не тратит. Зачёт — отдельным
    /// [`Self::charge_originator`] после успешного `verify()`.
    ///
    /// Ось соседа заряжается здесь: она ключуется на том, что даёт транспорт,
    /// и ждать по ней нечего.
    pub fn allow(
        &mut self,
        from: TransportAddr,
        originator: [u8; ADDRESS_LEN],
        now: Instant,
    ) -> bool {
        let originator_ok = bucket_peek_under_cap(
            &self.originators,
            &originator,
            self.originator_capacity,
            self.window,
            now,
        );
        let neighbor_ok = bucket_under_cap(
            &mut self.buckets,
            from,
            self.capacity,
            self.window,
            self.max_sources,
            now,
        );
        if neighbor_ok && originator_ok {
            bump(&mut self.buckets, from);
            true
        } else {
            false
        }
    }

    /// Зачесть визитку АВТОРУ. Звать только там, где авторство доказано:
    /// после `verify()` (у визитки) либо там, где доказывать нечего и допуск
    /// сам является событием (path-request подписи не несёт вовсе).
    ///
    /// Разделение с [`Self::allow`] — суть лечения
    /// `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`: пока зачёт шёл по
    /// заявленному адресу, бюджет жертвы выжигался кем угодно.
    pub fn charge_originator(&mut self, originator: [u8; ADDRESS_LEN], now: Instant) {
        // Результат не нужен: допуск уже состоялся выше. Вызов здесь ради
        // вставки ведра и сброса истёкшего окна — счётчик обязан отражать то,
        // что реально прошло verify, даже если это последняя визитка в окне.
        let _ = bucket_under_cap(
            &mut self.originators,
            originator,
            self.originator_capacity,
            self.window,
            self.max_originators,
            now,
        );
        bump(&mut self.originators, originator);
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

/// `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`, verify-budget remnant:
/// [`IncomingPerSourceLimiter::allow`] only bounds the per-neighbour axis
/// (keyed on `TransportAddr`) and the per-originator axis (keyed on a
/// pre-verify claim, and only ever tightening, never widening, the total).
/// Neither axis has a node-wide ceiling, so an attacker presenting N distinct
/// transport addresses — Sybil TCP connections, or spoofed UDP source tuples
/// on `auto_iface`, the same lever `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-
/// ADDR` used against the originator axis — gets N × `PER_NEIGHBOR_ANNOUNCE_
/// CAPACITY` worth of Ed25519+ML-DSA-65 `verify()` admitted, unbounded in N
/// (`tests::without_a_global_budget_the_neighbor_axis_alone_scales_with_
/// address_count`).
///
/// This budget adds a third axis, keyed on nothing (one counter for the whole
/// node), checked in ADDITION to the per-source gate, not instead of it. An
/// announce that clears the per-source gate but finds this budget spent is
/// held exactly like a per-source refusal
/// (`crate::announce_hold::HeldAnnounces`): refused work still gets a later
/// chance, it is just not free to `verify()` on demand.
///
/// Charged at admission (`try_consume`), not after `verify()`: unlike the
/// originator axis — whose key is an unauthenticated claim until verified —
/// the resource this bounds is the `verify()` CPU work itself, spent the
/// moment we decide to call it regardless of whether the signature turns out
/// valid.
pub struct AnnounceVerifyBudget {
    capacity: u32,
    window: Duration,
    count: u32,
    window_start: Option<Instant>,
}

impl AnnounceVerifyBudget {
    pub fn new(capacity: u32, window: Duration) -> Self {
        Self {
            capacity,
            window,
            count: 0,
            window_start: None,
        }
    }

    /// `true` and charges the budget if the current window still has room;
    /// `false` and leaves the budget untouched otherwise. Fixed window, reset
    /// on the first call after it elapses — same semantics as
    /// [`bucket_under_cap`], without the `HashMap` indirection a keyless,
    /// node-wide counter does not need.
    pub fn try_consume(&mut self, now: Instant) -> bool {
        match self.window_start {
            Some(start) if now.saturating_duration_since(start) <= self.window => {}
            _ => {
                self.window_start = Some(now);
                self.count = 0;
            }
        }
        if self.count >= self.capacity {
            return false;
        }
        self.count += 1;
        true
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

    /// Боевой поток ОДНОЙ ПОДЛИННОЙ визитки: допуск, затем зачёт автора —
    /// ровно то, что делает `node_loop` (`node.rs`: `allow` перед relay,
    /// `charge_originator` внутри `if let Some(outcome) =
    /// handle_incoming_announce`, то есть после `verify()`).
    ///
    /// Руки про кап АВТОРА зовут этот помощник, а не голый `allow`: кап
    /// считает проверенное, и прогонять его голым допуском значило бы
    /// сторожить не тот механизм (`ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`).
    fn admit_verified(
        l: &mut IncomingPerSourceLimiter,
        from: TransportAddr,
        author: [u8; ADDRESS_LEN],
        now: Instant,
    ) -> bool {
        if l.allow(from, author, now) {
            l.charge_originator(author, now);
            true
        } else {
            false
        }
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
            assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        }
        assert!(
            !admit_verified(&mut l, ip(1), dst(7), t0),
            "11-й от того же автора — отказ"
        );
        // Другой автор через того же соседа — проходит.
        assert!(admit_verified(&mut l, ip(1), dst(8), t0));
    }

    #[test]
    fn hybrid_originator_cap_is_global_across_neighbors() {
        // Копии одного автора через k соседей НЕ дают k×cap (анти-relay-
        // амплификация): ключ глобальный.
        let mut l = IncomingPerSourceLimiter::with_caps(100, 4, Duration::from_secs(60), 16, 16);
        let t0 = Instant::now();
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(admit_verified(&mut l, ip(2), dst(7), t0));
        assert!(admit_verified(&mut l, ip(3), dst(7), t0));
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(
            !admit_verified(&mut l, ip(2), dst(7), t0),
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
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        // dst(7) исчерпан → отказ; neighbor-бюджет должен остаться 1/2.
        assert!(!admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(!admit_verified(&mut l, ip(1), dst(7), t0));
        // Второй допуск по соседу всё ещё доступен (другой автор).
        assert!(admit_verified(&mut l, ip(1), dst(8), t0));
    }

    #[test]
    fn hybrid_originator_window_resets() {
        let window = Duration::from_secs(60);
        let mut l = IncomingPerSourceLimiter::with_caps(100, 2, window, 16, 16);
        let t0 = Instant::now();
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(!admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(admit_verified(
            &mut l,
            ip(1),
            dst(7),
            t0 + window + Duration::from_secs(1)
        ));
    }

    #[test]
    fn hybrid_originator_map_lru_bounded() {
        let mut l =
            IncomingPerSourceLimiter::with_caps(u32::MAX, 10, Duration::from_secs(60), 16, 2);
        let t0 = Instant::now();
        assert!(admit_verified(&mut l, ip(1), dst(1), t0));
        assert!(admit_verified(
            &mut l,
            ip(1),
            dst(2),
            t0 + Duration::from_secs(1)
        ));
        assert_eq!(l.tracked_originators(), 2);
        // Третий автор → LRU-evict dst(1).
        assert!(admit_verified(
            &mut l,
            ip(1),
            dst(3),
            t0 + Duration::from_secs(2)
        ));
        assert_eq!(l.tracked_originators(), 2);
    }

    /// `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`, приёмка: подделки с
    /// адресом жертвы не тратят её бюджет.
    ///
    /// Замер ДО лечения (рука C, `announce_limiter_forged_originator`): из 30
    /// подделок лимитер принимал ровно 10 — то есть весь бюджет автора
    /// сгорал, — и честная визитка жертвы после этого ДРОПАЛАСЬ на 60 с.
    #[test]
    fn a_forged_flood_does_not_burn_the_victims_author_budget() {
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        let victim = dst(0x7E);

        // Подделки идут с МЕНЯЮЩИХСЯ источников: внешняя ось не срабатывает
        // ни разу, её ведро каждый раз новое.
        let forgeries = PER_ORIGINATOR_ANNOUNCE_CAPACITY * 3;
        let mut admitted = 0u32;
        for i in 0..forgeries {
            if l.allow(ip((i % 250) as u8), victim, t0) {
                admitted += 1;
            }
            // verify() у подделки падает ⇒ `charge_originator` не зовётся.
        }
        // Справка об исполнении: подделки ДОШЛИ до допуска, а не отсеялись
        // раньше по внешней оси — иначе рука зеленела бы мимо механизма.
        assert_eq!(
            admitted, forgeries,
            "все подделки обязаны пройти допуск: их режет verify, а не бюджет жертвы"
        );

        // Эффект, ради которого всё: настоящая визитка жертвы от честного
        // соседа проходит и зачитывается ей.
        assert!(
            admit_verified(&mut l, ip(200), victim, t0),
            "визитка жертвы обязана пройти после потока подделок"
        );
        assert_eq!(
            l.tracked_originators(),
            1,
            "в карте авторов обязан появиться ровно один — проверенный"
        );
    }

    /// Обратная половина, без которой лечение неотличимо от «ось автора
    /// удалили»: ПРОВЕРЕННЫЙ автор по-прежнему упирается в свой кап.
    #[test]
    fn the_author_cap_still_bites_for_verified_announces() {
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        for i in 0..PER_ORIGINATOR_ANNOUNCE_CAPACITY {
            assert!(
                admit_verified(&mut l, ip((i % 250) as u8), dst(7), t0),
                "визитка {i} проверенного автора обязана пройти"
            );
        }
        assert!(
            !l.allow(ip(200), dst(7), t0),
            "исчерпавший окно автор отсекается ДО verify — кап жив"
        );
        // И он глобален по соседям: смена источника его не обходит.
        assert!(!l.allow(ip(201), dst(7), t0));
    }

    /// Вторая половина того же дефекта: заявленный адрес больше не заводит
    /// ведро. Иначе поток из `MAX_TRACKED_ORIGINATORS` выдуманных авторов
    /// вытеснил бы по LRU настоящих, и кап перестал бы считать там, где нужен.
    #[test]
    fn a_forged_flood_does_not_populate_the_author_map() {
        let mut l =
            IncomingPerSourceLimiter::with_caps(u32::MAX, 10, Duration::from_secs(60), 16, 2);
        let t0 = Instant::now();
        for i in 0..50u32 {
            assert!(
                l.allow(ip(1), dst((i % 250) as u8), t0),
                "допуск не зависит от заявленного автора"
            );
        }
        assert_eq!(
            l.tracked_originators(),
            0,
            "ни одно ведро автора не заведено заявлением"
        );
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

    /// `ANNOUNCE-RATE-CAP-ACCEPTS-NEGATIVE-AND-NAN`, половина «что именно
    /// ломается». Замер снят здесь, боевым типом, а не зондом на `rustc`:
    /// `cap_bps = (capacity * percent / 100.0) as u64`, приведение `f64 → u64`
    /// в Rust **насыщающее**, поэтому отрицательный процент и `NaN` дают ровно
    /// `0`, а при нулевом потолке `can_send` ложно для ЛЮБОЙ реальной визитки
    /// (187 Б в окне 60 с = 24 bps > 0). Узел перестаёт объявлять себя вовсе.
    ///
    /// Рука остаётся зелёной и после лечения: она сторожит арифметику
    /// лимитера, а не загрузчик. Отсечь такой процент обязан конфиг
    /// (`Config::validate_numeric`) — здесь доказывается, ЗАЧЕМ.
    #[test]
    fn negative_or_nan_cap_percent_silences_the_node() {
        let control = limiter().can_send(Instant::now(), ANNOUNCE_WIRE_BYTES);
        assert!(control, "контроль: при 2% реальная визитка проходит");

        for percent in [-1.0f32, f32::NAN] {
            let mut l = AnnounceRateLimiter::new(DEFAULT_CAPACITY_BPS, percent, DEFAULT_WINDOW);
            assert!(
                !l.can_send(Instant::now(), ANNOUNCE_WIRE_BYTES),
                "percent={percent}: визитка обязана быть зарезана нулевым потолком"
            );
        }
    }

    // ─── ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING: AnnounceVerifyBudget ────

    /// Control: WITHOUT a node-wide budget, the per-neighbour axis alone lets
    /// admitted verify work scale linearly with how many distinct transport
    /// addresses the attacker presents — each address gets its own,
    /// independent `PER_NEIGHBOR_ANNOUNCE_CAPACITY`.
    #[test]
    fn without_a_global_budget_the_neighbor_axis_alone_scales_with_address_count() {
        let mut l = neighbor_limiter(
            PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            PER_SOURCE_ANNOUNCE_WINDOW,
            4096,
        );
        let t0 = Instant::now();
        let addresses: u8 = 8;
        let mut admitted = 0u32;
        for addr in 0..addresses {
            for author in 0..PER_NEIGHBOR_ANNOUNCE_CAPACITY {
                if l.allow(ip(addr), dst((author % 250) as u8), t0) {
                    admitted += 1;
                }
            }
        }
        assert_eq!(
            admitted,
            u32::from(addresses) * PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            "8 адресов дают ровно 8x потолок одного — по этой оси суммарный расход не ограничен"
        );
    }

    /// Treatment: WITH the global budget consulted alongside the per-source
    /// gate, the same 8-address flood (1024 admits without a ceiling) is
    /// capped at [`ANNOUNCE_VERIFY_BUDGET_CAPACITY`] regardless of how the
    /// traffic is spread across addresses.
    #[test]
    fn a_global_verify_budget_caps_admits_across_however_many_neighbor_addresses() {
        let mut l = neighbor_limiter(
            PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            PER_SOURCE_ANNOUNCE_WINDOW,
            4096,
        );
        let mut budget =
            AnnounceVerifyBudget::new(ANNOUNCE_VERIFY_BUDGET_CAPACITY, PER_SOURCE_ANNOUNCE_WINDOW);
        let t0 = Instant::now();
        let addresses: u8 = 8; // 8 × 128 = 1024, well above the 512 budget ceiling
        let mut admitted = 0u32;
        for addr in 0..addresses {
            for author in 0..PER_NEIGHBOR_ANNOUNCE_CAPACITY {
                if l.allow(ip(addr), dst((author % 250) as u8), t0) && budget.try_consume(t0) {
                    admitted += 1;
                }
            }
        }
        assert_eq!(
            admitted, ANNOUNCE_VERIFY_BUDGET_CAPACITY,
            "8 адресов (без потолка дали бы 1024) всё равно упираются в узловой потолок"
        );
    }

    #[test]
    fn verify_budget_resets_after_the_window() {
        let mut budget = AnnounceVerifyBudget::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(budget.try_consume(t0));
        assert!(budget.try_consume(t0));
        assert!(!budget.try_consume(t0), "потолок исчерпан внутри окна");
        assert!(
            budget.try_consume(t0 + Duration::from_secs(61)),
            "окно истекло — счётчик сброшен"
        );
    }
}
