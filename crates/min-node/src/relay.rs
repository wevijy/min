//! Pure-logic helpers для `transport-mode = on` relay-логики.
//!
//! Reference: `RNS/Transport.py::transport_outgoing` (~строки 1100-1200).
//!
//! При relay:
//! 1. `hops++`. Если `hops > MAX_HOPS` → drop (loop guard).
//! 2. HEADER_1 → HEADER_2: впихиваем `transport_id` = hash промежуточного узла
//!    (наш long-term identity hash).
//! 3. Анти-цикл tag-cache для path-request: одну `(target_hash, tag)` пару
//!    форвардим только раз в окне.
//!
//! Pure logic — без сокетов, без I/O, без tokio. Caller вызывает helpers,
//! применяет (или нет) выводы, шлёт через `ServerSender::broadcast_except`.

use min_identity::{ADDRESS_LEN, TRUNCATED_HASH_LEN};
use min_packet::TAG_LEN;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_packet::{AnnouncePacket, DataPacket, LinkProof, LinkRequest, PathRequest, ProofPacket};

/// Reference RNS `Transport.PATHFINDER_E = 1`-ish — мы используем 128 как safety.
/// На практике mesh из 5-10 hop'ов — это уже много; 128 — overkill.
///
/// **ANNOUNCE-A6: понижать НЕ нужно, проверено замером.** Задумывался
/// адаптивный потолок по степени узла (тактика BitChat: TTL 7, при степени ≥6
/// клампится до 5). Гистограмма хопов на самой тяжёлой релейной сцене
/// (`ble_sparse` r=60, `--trace packets`, 112 тыс. pkt-событий) показала
/// максимум **10** хопов, причём на `hops ≥ 7` приходится 1.1% событий, на
/// `hops ≥ 8` — 0.3%. После подавления дублей (SIM-FIND-10 для `Data`,
/// A6 для announce) флуд гасит ДЕДУП, а не этот счётчик: каждый узел
/// ретранслирует пакет примерно однажды, и суммарная цена ≈ N независимо от
/// потолка. Потолок режет только те floods, чей диаметр его превышает, — то
/// есть выигрыш ≤1% эфира, а платят за него ровно дальние доставки
/// (`line_conv_L12` — 11 хопов). Безопасности он тоже не добавляет:
/// атакующий с `hops = 0` и так получает ≤N ретрансляций, его связывает дедуп.
pub const MAX_HOPS: u8 = 128;

/// Time-to-live для записей tag-cache. Reference RNS `PR_TAG_WINDOW = 30s`.
pub const TAG_CACHE_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-13: сколько помним идентичность уже отрелеенного `LinkRequest`.
///
/// Смысл тот же, что у [`DATA_RELAY_MEMORY_TTL`]: это НЕ окно подавления —
/// подавляет счётчик хопов ([`PacketDedup`]), — а только предел жизни записи
/// в таблице, и потому берётся длинным.
///
/// **Почему здесь было окно и почему это оказалось ошибкой.** SIM-FIND-4 гасил
/// LR-дубли окном 500 мс, выбранным МЕНЬШЕ базы retransmit-backoff инициатора
/// (1 с), чтобы не съесть намеренный повтор. Ровно про эту конструкцию
/// предупреждает doc [`DATA_RELAY_MEMORY_TTL`] («короткое окно пропускает
/// вернувшуюся по петле копию»), но сам LR остался на ней: SIM-FIND-10 перевёл
/// на хопы `Data`, A6 — announce, а этот арм не тронул никто.
/// Замер `ble_sparse` r=30 (степень 15.9, `--trace packets`): **394 оригинала
/// LR порождали 530 163 ретрансляции** — усиление ×1346 и ровное плато копий
/// по ВСЕМ 128 уровням хопов, то есть 72% эфира сцены. Копия обходит меш
/// дольше 500 мс, к её возвращению окно истекает, и петля открывается заново
/// на каждом узле.
pub const LR_RELAY_MEMORY_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-10: сколько помним идентичность отрелеенного Data.
///
/// Это НЕ «окно подавления» — подавлением управляет счётчик хопов (см.
/// [`PacketDedup`]), а TTL нужен только чтобы таблица не росла вечно. Поэтому
/// его можно брать длинным: он обязан переживать оборот копии по петле (под
/// congestion кадр стоит в очереди секунды — замер `ble_sparse` r=60: ожидание
/// 4.1e6 мс на 3e5 кадров, p95 глубины очереди = 32 кадра).
///
/// ПОЧЕМУ НЕ ОКНО. Окно по одной идентичности не работает ни в одну сторону:
/// короткое (500ms, как у LR) пропускает вернувшуюся по петле копию — ровно
/// это и давало шторм; длинное съедает ЧЕСТНЫЙ ретрансмит, потому что
/// ре-отправка побайтово совпадает с оригиналом (`outbox_retry_frame` хранит
/// готовый ciphertext, ratchet ре-шлёт стадии handshake'а через
/// `HS_RETRANSMIT_BASE` = 1s). Разделяет их не время, а `hops`.
pub const DATA_RELAY_MEMORY_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-10: минимальный зазор между релеями копий, пришедших на ТОМ ЖЕ
/// расстоянии в хопах. Такие копии приносят равноудалённые соседи в пределах
/// одной вспышки флуда (десятки ms) — их гасим; настоящий ретрансмит приходит
/// не раньше `HS_RETRANSMIT_BASE` (1s), поэтому проходит.
///
/// ИНВАРИАНТ: строго МЕНЬШЕ и `HS_RETRANSMIT_BASE`, и
/// `RATCHET_LR_RETRANSMIT_BASE` (обе 1s) — иначе релей съедает намеренный
/// повтор инициатора. С SIM-FIND-13 этот зазор общий для `Data`, announce и
/// `LinkRequest`: все три различают петлю и ретрансмит одинаково.
pub const SAME_HOPS_RELAY_GAP: Duration = Duration::from_millis(500);

/// ANNOUNCE-A6: сколько помним идентичность уже отрелеенной визитки.
///
/// Отдельная константа от [`DATA_RELAY_MEMORY_TTL`], потому что у announce
/// другой источник повтора. Байт-идентичный Data приходит снова как ЧЕСТНЫЙ
/// ретрансмит (тот же ciphertext), и там TTL — компромисс. У announce повтора
/// не бывает вовсе: `random_hash` несёт 5 случайных байт + метку времени,
/// поэтому каждая новая визитка даёт другой ключ по конструкции, а один и тот
/// же ключ означает ровно одно — копия, вернувшаяся по сети. Значит TTL нужен
/// только чтобы пережить оборот копии по диаметру меша под congestion
/// (замер `ble_sparse` r=60: ожидание эфира до единиц секунд на кадр), и
/// длинный здесь безопаснее короткого: короткий заново открывает петлю, а
/// длинный лишь занимает место в таблице с cap'ом.
pub const ANNOUNCE_RELAY_MEMORY_TTL: Duration = Duration::from_secs(60);

/// SIM-FIND-10: TTL записи обратного пути. Покрывает окно ожидания LP
/// инициатором (`RATCHET_LINK_TTL` = 10s) и окно ожидания delivery-proof
/// отправителем (30s) с запасом на очереди.
pub const REVERSE_PATH_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-10: предел записей обратной таблицы. Flood LR/Data от чужого узла
/// иначе растит её неограниченно (memory-DoS). При переполнении вытесняем
/// СТАРЕЙШУЮ запись: свежий обратный путь ценнее просроченного.
pub const REVERSE_PATH_CAP: usize = 4096;

/// SIM-FIND-13 S2: сколько помним путь Link'а, проходящий через нас.
///
/// Ровно столько, сколько живёт сам Link: `link_state::STALE_TIME` = 720 с
/// (`KEEPALIVE` 360 с × 2). Короче нельзя — запись истекала бы посреди живой
/// сессии, и трафик Link'а возвращался бы к широковещательному флуду, то есть
/// ровно к тому, от чего S2 уходит. Обновляется каждым прошедшим пакетом,
/// поэтому потолок задевает только простаивающие линки. Переполнение
/// ограничено [`REVERSE_PATH_CAP`] с вытеснением старейшей записи: чужой флуд
/// LR иначе растил бы таблицу без предела (тот же memory-DoS, что у обратных
/// путей).
pub const LINK_PATH_TTL: Duration = Duration::from_secs(720);

/// Кеш `(target_hash, tag) → first_seen` для anti-loop path-request.
pub struct TagCache {
    seen: HashMap<([u8; ADDRESS_LEN], [u8; TAG_LEN]), Instant>,
    ttl: Duration,
}

impl Default for TagCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TagCache {
    pub fn new() -> Self {
        Self::with_ttl(TAG_CACHE_TTL)
    }

    /// Кеш с нестандартным окном.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            seen: HashMap::new(),
            ttl,
        }
    }

    /// Записать `(target, tag)` как seen. Возвращает `true` если это новая запись
    /// (caller должен форвардить), `false` если дубликат в окне.
    pub fn try_record(
        &mut self,
        target: [u8; ADDRESS_LEN],
        tag: [u8; TAG_LEN],
        now: Instant,
    ) -> bool {
        self.gc(now);
        let key = (target, tag);
        if self.seen.contains_key(&key) {
            return false;
        }
        self.seen.insert(key, now);
        true
    }

    /// Удалить записи старше TTL кеша.
    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.seen
            .retain(|_, t| now.saturating_duration_since(*t) <= ttl);
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// SIM-FIND-10: кеш идентичностей уже отрелеенных пакетов (аналог RNS
/// `Transport.packet_hashlist`). Ключ — relay-инвариантный `packet_hash`
/// (см. [`min_packet::compute_packet_hash`]: ни `hops`, ни `transport_id`
/// в него не входят, поэтому вернувшаяся по петле копия даёт ТОТ ЖЕ ключ).
///
/// **Решение принимается по `hops`, не по времени.** Это ядро фикса. Дедуп по
/// «идентичность видели в окне» здесь структурно не работает: ре-отправка
/// побайтово совпадает с оригиналом (см. [`DATA_RELAY_MEMORY_TTL`]), поэтому
/// любое окно либо пропускает петлю, либо съедает ретрансмит. Но копия,
/// вернувшаяся по петле, ВСЕГДА прошла больше хопов, чем кратчайший путь, по
/// которому мы уже видели этот пакет, — а ретрансмит от источника приходит на
/// том же расстоянии, что и оригинал. Отсюда правило:
///
/// - идентичность не видели → релеим, запоминаем `hops`;
/// - `hops` МЕНЬШЕ запомненного → нашёлся более короткий путь, релеим;
/// - `hops` РАВЕН запомненному → это либо равноудалённый сосед во вспышке
///   флуда, либо ретрансмит; различаем по зазору [`SAME_HOPS_RELAY_GAP`];
/// - `hops` БОЛЬШЕ запомненного → петля, дропаем на весь TTL.
///
/// Отличие от [`TagCache`]: ограничен по размеру (flood не растит память),
/// ключуется одним хешем и учитывает `hops`.
pub struct PacketDedup {
    /// `идентичность → (минимальный виденный hops, когда последний раз релеили)`.
    /// Ключ — relay-инвариантный хеш пакета, а не адрес: остаётся 16-байтовым.
    /// У `Data`/announce это `packet_hash`, у `LinkRequest` — `link_id`
    /// (SIM-FIND-13); оба не хешируют `hops`.
    seen: HashMap<[u8; TRUNCATED_HASH_LEN], (u8, Instant)>,
    ttl: Duration,
    cap: usize,
}

impl PacketDedup {
    pub fn new(ttl: Duration) -> Self {
        Self {
            seen: HashMap::new(),
            ttl,
            cap: REVERSE_PATH_CAP,
        }
    }

    /// `true` — пакет надо отрелеить, `false` — дубликат, дропаем.
    ///
    /// `hops` — счётчик из ПРИНЯТОГО пакета (до инкремента релеем).
    pub fn try_record(&mut self, packet_hash: [u8; 16], hops: u8, now: Instant) -> bool {
        self.gc(now);
        match self.seen.get_mut(&packet_hash) {
            None => {
                if self.seen.len() >= self.cap {
                    evict_oldest(&mut self.seen, |(_, t)| *t);
                }
                self.seen.insert(packet_hash, (hops, now));
                true
            }
            Some((min_hops, last_pass)) => {
                if hops < *min_hops {
                    *min_hops = hops;
                    *last_pass = now;
                    return true;
                }
                if hops == *min_hops
                    && now.saturating_duration_since(*last_pass) >= SAME_HOPS_RELAY_GAP
                {
                    *last_pass = now;
                    return true;
                }
                false
            }
        }
    }

    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.seen
            .retain(|_, (_, t)| now.saturating_duration_since(*t) <= ttl);
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// SIM-FIND-10: таблица обратного пути (аналог RNS `Transport.link_table` для
/// LinkProof и `Transport.reverse_table` для Proof).
///
/// Зачем вообще: LP адресован `link_id`'ом, Proof — `packet_hash`'ем, ни в том
/// ни в другом НЕТ destination_hash, поэтому по path-table их маршрутизировать
/// нельзя, и раньше они шли ФЛУДОМ. Но обратный путь известен бесплатно: когда
/// через нас проходил LR (или Data), мы видели, от какого соседа он пришёл —
/// туда и надо вернуть ответ. Один unicast вместо широковещания снимает
/// амплификацию структурно, без окна дедупа.
///
/// Запись ОДНОРАЗОВАЯ ([`Self::take`]): один прошедший LR авторизует ровно один
/// возврат LP. Потерянный LP лечится ре-LR инициатора (SIM-FIND-6, backoff
/// 1s/2s/4s) — тот заново проложит запись, поэтому одноразовость не ломает
/// восстановление, зато не даёт зациклиться на повторных копиях ответа.
pub struct ReversePathTable<A> {
    /// Ключ — `link_id` либо `packet_hash` (чем адресован ответ), не адрес.
    entries: HashMap<[u8; TRUNCATED_HASH_LEN], (A, Instant)>,
    ttl: Duration,
    cap: usize,
}

impl<A> ReversePathTable<A> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            cap: REVERSE_PATH_CAP,
        }
    }

    /// Запомнить: ответ на `key` надо отдать соседу `via`. Повторная запись
    /// обновляет и соседа, и время (свежий путь важнее старого).
    pub fn record(&mut self, key: [u8; TRUNCATED_HASH_LEN], via: A, now: Instant) {
        self.gc(now);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.cap {
            evict_oldest(&mut self.entries, |(_, t)| *t);
        }
        self.entries.insert(key, (via, now));
    }

    /// Забрать обратный путь (одноразово). `None` — пути нет либо он просрочен,
    /// тогда пакет дропается: слепой флуд как фолбэк вернул бы шторм.
    pub fn take(&mut self, key: &[u8; TRUNCATED_HASH_LEN], now: Instant) -> Option<A> {
        let (via, at) = self.entries.remove(key)?;
        if now.saturating_duration_since(at) > self.ttl {
            return None;
        }
        Some(via)
    }

    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, (_, t)| now.saturating_duration_since(*t) <= ttl);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// SIM-FIND-13 S2: с какой стороны Link'а к нам пришёл пакет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkSide {
    /// Ближе к инициатору — сторона, откуда пришёл `LinkRequest`.
    Initiator,
    /// Ближе к отвечающему — сторона, откуда вернулся `LinkProof`.
    Responder,
}

/// SIM-FIND-13 S2: путь установленного Link'а, проходящий через нас — оба
/// соседа, между которыми мы стоим.
///
/// **Зачем.** Замер плотной сцены: `Data` = 96% эфира, и **100% этого `Data`
/// адресовано `link_id`, а не адресу** (`DataTarget::Single` — ровно 0
/// передач). То есть «направленная пересылка по path-table» здесь не
/// маршрутизировала бы вообще ничего: в пакете Link'а нет `destination_hash`.
/// Зато путь известен бесплатно — его проложил handshake: LR прошёл от
/// инициатора, LP вернулся от отвечающего, и каждый транзитный узел видел, от
/// какого соседа пришло то и другое. Дальше трафик Link'а идёт по этой паре
/// как по коммутируемой метке: пришло со стороны инициатора — отдаём в сторону
/// отвечающего, и наоборот.
///
/// Отличие от [`ReversePathTable`], у которой запись ОДНОРАЗОВАЯ: там один
/// прошедший LR авторизует один возврат LP. Здесь запись обязана переживать
/// весь Link (тысячи пакетов, [`LINK_PATH_TTL`]), поэтому она обновляется, а не
/// потребляется.
///
/// **Фолбэк — широковещание, а не дроп.** Если пары нет (LP вернулся не через
/// нас, запись вытеснена cap'ом или истекла), пакет уходит флудом, как до S2.
/// Обратное решение — дропать — превратило бы неполное знание пути в потерю
/// сообщения, то есть обменяло бы эфир на доставку. Для ответов, у которых
/// повторную попытку делает кто-то другой (LP), выбор противоположный и
/// сознательный: там дроп, потому что слепой флуд возвращал шторм.
pub struct LinkPathTable<A> {
    entries: HashMap<[u8; min_packet::LINK_ID_LEN], LinkPath<A>>,
    ttl: Duration,
    cap: usize,
}

struct LinkPath<A> {
    toward_initiator: Option<A>,
    toward_responder: Option<A>,
    last_seen: Instant,
}

impl<A: PartialEq + Clone> LinkPathTable<A> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            cap: REVERSE_PATH_CAP,
        }
    }

    /// Запомнить соседа с одной из сторон Link'а. Повторная запись обновляет
    /// и соседа, и время: свежий путь важнее старого (топология меняется).
    pub fn record(
        &mut self,
        link_id: [u8; min_packet::LINK_ID_LEN],
        side: LinkSide,
        via: A,
        now: Instant,
    ) {
        self.gc(now);
        if !self.entries.contains_key(&link_id) && self.entries.len() >= self.cap {
            evict_oldest(&mut self.entries, |p: &LinkPath<A>| p.last_seen);
        }
        let path = self.entries.entry(link_id).or_insert_with(|| LinkPath {
            toward_initiator: None,
            toward_responder: None,
            last_seen: now,
        });
        match side {
            LinkSide::Initiator => path.toward_initiator = Some(via),
            LinkSide::Responder => path.toward_responder = Some(via),
        }
        path.last_seen = now;
    }

    /// Куда переслать пакет Link'а, пришедший от соседа `from`: на
    /// ПРОТИВОПОЛОЖНУЮ сторону. `None` — пути нет, звавший обязан решить сам
    /// (фолбэк — широковещание, см. доки типа).
    ///
    /// `from` не совпал ни с одной стороной ⇒ тоже `None`: это копия, пришедшая
    /// флудом в обход пути, и пересылать её означало бы плодить вторую ветку.
    pub fn next_hop(
        &mut self,
        link_id: &[u8; min_packet::LINK_ID_LEN],
        from: &A,
        now: Instant,
    ) -> Option<A> {
        let ttl = self.ttl;
        let path = self.entries.get_mut(link_id)?;
        if now.saturating_duration_since(path.last_seen) > ttl {
            return None;
        }
        let via = if path.toward_initiator.as_ref() == Some(from) {
            path.toward_responder.clone()?
        } else if path.toward_responder.as_ref() == Some(from) {
            path.toward_initiator.clone()?
        } else {
            return None;
        };
        path.last_seen = now;
        Some(via)
    }

    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, p| now.saturating_duration_since(p.last_seen) <= ttl);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Вытеснить запись с самым старым timestamp'ом. Вызывается только при
/// переполнении cap, поэтому линейный проход по ≤ cap записям приемлем.
///
/// Ключ параметризован: SIM-FIND-13 S2 добавил вторую таблицу с ключом
/// `link_id`. Он тоже 16-байтовый, и захардкоженный `[u8; TRUNCATED_HASH_LEN]`
/// продолжал бы компилироваться — то есть связка по ширине была бы молчаливой.
fn evict_oldest<K: Copy + Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    at: impl Fn(&V) -> Instant,
) {
    if let Some(oldest) = map.iter().min_by_key(|(_, v)| at(v)).map(|(k, _)| *k) {
        map.remove(&oldest);
    }
}

/// Подготовить relayed-копию announce-пакета. Возвращает `None` если hops уже
/// превышен (нужно drop).
///
/// `our_transport_id` — наш long-term identity hash (16 байт), которым мы
/// помечаем себя как промежуточный узел в HEADER_2.
pub fn prepare_relayed_announce(
    src: &AnnouncePacket,
    our_transport_id: [u8; ADDRESS_LEN],
) -> Option<AnnouncePacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    // Если уже был HEADER_2 (transport_id заполнен прошлым relay'ом), переписываем
    // только если sender = мы сами — иначе сохраняем исходный (loop detection
    // делается через hops). На практике для MVP пишем наш id всегда — это даёт
    // ясный "last hop" semantics, который RNS использует.
    relayed.transport_id = Some(our_transport_id);
    Some(relayed)
}

/// ANNOUNCE-A6: что делать с чужой визиткой — исход [`relay_announce`].
#[derive(Debug)]
pub enum AnnounceRelay {
    /// Ретранслировать эти байты. `hops` — уже увеличенный (для логов).
    Send { wire: Vec<u8>, hops: u8 },
    /// Подпись не сошлась (или адрес не сошёлся с известным PQ-ключом пира) —
    /// такое не размножаем.
    Unverified(min_packet::AnnounceVerifyError),
    /// Копию этой визитки мы уже отрелеили — петля.
    Duplicate,
    /// Счётчик хопов исчерпан.
    HopLimit,
}

/// ANNOUNCE-A6: решение о ретрансляции визитки — **два правила в одном месте**,
/// потому что оба про одно: не платить эфиром за чужой мусор.
///
/// 1. **Проверка до релея** (`SEC-ANNOUNCE-RELAY-PREVERIFY`). До A5 порядок был
///    обратным осознанно: визитка несла ML-DSA-подпись, и проверка до релея
///    сама становилась CPU-усилителем, поэтому вектор гасили лимитером (SEC-10).
///    После слима в визитке остался один Ed25519 — причина порядка уехала в
///    бандл вместе с PQ-материалом. `known_mldsa = Some` (пир проверен) даёт
///    заодно и отказ ретранслировать подделку на его адрес: она не сойдётся по
///    `DestinationMismatch` у ПЕРВОГО же узла, который этого пира знает.
/// 2. **Подавление дублей** — ровно то же, что SIM-FIND-10 сделал для `Data`:
///    решение по `hops`, а не по времени. Ключ relay-инвариантен
///    (`compute_packet_hash` не хеширует ни `hops`, ни `transport_id`), поэтому
///    вернувшаяся по петле копия узнаётся; а НОВАЯ визитка того же автора
///    всегда даёт другой ключ, потому что `random_hash` несёт случайные байты и
///    метку времени.
///
/// Порядок между ними важен: сперва проверка, потом запись в дедуп — иначе
/// подделка занимала бы слот и глушила настоящую визитку по тому же ключу.
pub fn relay_announce(
    src: &AnnouncePacket,
    our_transport_id: [u8; ADDRESS_LEN],
    known_mldsa: Option<&[u8; min_identity::ML_DSA_65_PUB_LEN]>,
    dedup: &mut PacketDedup,
    now: Instant,
) -> AnnounceRelay {
    if let Err(e) = src.verify(known_mldsa) {
        return AnnounceRelay::Unverified(e);
    }
    let Some(relayed) = prepare_relayed_announce(src, our_transport_id) else {
        return AnnounceRelay::HopLimit;
    };
    let wire = relayed.to_bytes();
    // Решение по `hops` ПРИНЯТОГО пакета: петля всегда прошла больше хопов,
    // чем кратчайший путь, по которому мы уже видели эту визитку.
    let Some(key) = min_packet::compute_packet_hash(&wire) else {
        return AnnounceRelay::Duplicate;
    };
    if !dedup.try_record(key, src.hops, now) {
        return AnnounceRelay::Duplicate;
    }
    AnnounceRelay::Send {
        wire,
        hops: relayed.hops,
    }
}

/// Подготовить relayed-копию data-пакета. Возвращает `None` если hops превышен.
pub fn prepare_relayed_data(
    src: &DataPacket,
    our_transport_id: [u8; ADDRESS_LEN],
) -> Option<DataPacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    relayed.transport_id = Some(our_transport_id);
    Some(relayed)
}

/// Подготовить relayed-копию path-request. Возвращает `None` если hops превышен.
pub fn prepare_relayed_path_request(
    src: &PathRequest,
    our_transport_id: [u8; ADDRESS_LEN],
) -> Option<PathRequest> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    relayed.transport_id = Some(our_transport_id);
    Some(relayed)
}

/// SIM-FIND-1: подготовить relayed-копию `LinkRequest`. Возвращает `None` если
/// hops превышен.
///
/// LR — HEADER_1-пакет (без `transport_id`-слота), поэтому relay только
/// инкрементит `hops` (loop-guard). `link_id` считается по masked-flags +
/// destination + ключам инициатора (`compute_link_id`), НЕ по `hops` — обе
/// стороны получают идентичный id независимо от числа хопов. Не-целевой узел
/// молча дропает LR (`handle_incoming_link_request` → `None`), поэтому флуд
/// безопасен (симметрично relay Data).
pub fn prepare_relayed_link_request(src: &LinkRequest) -> Option<LinkRequest> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

/// SIM-FIND-13: что делать с чужим `LinkRequest` — исход [`relay_link_request`].
#[derive(Debug)]
pub enum LinkRequestRelay {
    /// Ретранслировать. `link_id` отдаётся наружу, потому что вызывающий обязан
    /// проложить по нему обратный путь для будущего `LinkProof`, а считается он
    /// здесь же — второй раз хешировать незачем.
    Send {
        lr: LinkRequest,
        link_id: [u8; min_packet::LINK_ID_LEN],
    },
    /// Копию этого LR мы уже отрелеили — петля.
    Duplicate,
    /// Счётчик хопов исчерпан.
    HopLimit,
}

/// SIM-FIND-13: решение о ретрансляции `LinkRequest` — по `hops`, а не по времени.
///
/// Тот же критерий, что SIM-FIND-10 дал `Data`, а A6 — визиткам, и по той же
/// причине: **время не отличает вернувшуюся по петле копию от честного
/// ретрансмита, а `hops` отличает.** Петля всегда приходит дальше кратчайшего
/// пути, по которому мы этот LR уже видели; повтор инициатора приходит на том
/// же расстоянии и позже [`SAME_HOPS_RELAY_GAP`].
///
/// Ключ — `compute_link_id`: он хеширует адрес назначения и эфемерные ключи
/// инициатора, но НЕ `hops`, поэтому relay-инвариантен. Прежний ключ
/// `(destination_hash, link_id)` был избыточен — адрес и так внутри link_id.
/// Новая попытка поднять сессию берёт новые эфемерные ключи и потому по
/// конструкции даёт другой ключ: подавляются копии одной попытки, а не попытки.
pub fn relay_link_request(
    src: &LinkRequest,
    dedup: &mut PacketDedup,
    now: Instant,
) -> LinkRequestRelay {
    let Some(relayed) = prepare_relayed_link_request(src) else {
        return LinkRequestRelay::HopLimit;
    };
    let link_id = min_packet::compute_link_id(src);
    // Решение по `hops` ПРИНЯТОГО пакета (`src.hops`, не `relayed.hops`) —
    // симметрично арму `Data`.
    if !dedup.try_record(link_id, src.hops, now) {
        return LinkRequestRelay::Duplicate;
    }
    LinkRequestRelay::Send {
        lr: relayed,
        link_id,
    }
}

/// SIM-FIND-1: подготовить relayed-копию `LinkProof`. Возвращает `None` если
/// hops превышен. HEADER_1 — relay только инкрементит `hops`. LP адресован
/// `link_id`'ом; только инициатор с pending-link'ом его consume'ит, прочие
/// молча игнорят.
pub fn prepare_relayed_link_proof(src: &LinkProof) -> Option<LinkProof> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

/// SIM-FIND-1: подготовить relayed-копию `ProofPacket`. Возвращает `None` если
/// hops превышен. HEADER_1 — relay только инкрементит `hops`. Proof адресован
/// `packet_hash`'ом; узел без соответствующего pending-receipt игнорит.
pub fn prepare_relayed_proof(src: &ProofPacket) -> Option<ProofPacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    fn fake_announce(hops: u8) -> AnnouncePacket {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let mut p = AnnouncePacket::build(&id, &dest, [0u8; 10], b"x");
        p.hops = hops;
        p
    }

    #[test]
    fn tag_cache_first_record_succeeds() {
        let mut c = TagCache::new();
        let now = Instant::now();
        assert!(c.try_record([1; ADDRESS_LEN], [2; 16], now));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn tag_cache_duplicate_within_ttl_rejected() {
        let mut c = TagCache::new();
        let t0 = Instant::now();
        c.try_record([1; ADDRESS_LEN], [2; 16], t0);
        let same = c.try_record([1; ADDRESS_LEN], [2; 16], t0 + Duration::from_secs(10));
        assert!(!same);
    }

    #[test]
    fn tag_cache_duplicate_after_ttl_accepted() {
        let mut c = TagCache::new();
        let t0 = Instant::now();
        c.try_record([1; ADDRESS_LEN], [2; 16], t0);
        let later = c.try_record(
            [1; ADDRESS_LEN],
            [2; 16],
            t0 + TAG_CACHE_TTL + Duration::from_secs(1),
        );
        assert!(later);
    }

    // ---- SIM-FIND-10: PacketDedup ----

    /// Ядро SIM-FIND-10: петлевая копия (больше хопов) глушится СКОЛЬ УГОДНО
    /// долго, а ретрансмит источника (столько же хопов, позже зазора) проходит.
    /// Именно эта пара свойств несовместима с дедупом по одному окну времени.
    #[test]
    fn packet_dedup_kills_loop_copy_but_passes_retransmit() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(d.try_record([7; 16], 0, t0), "первая копия релеится");

        // Копия вернулась по петле: хопов больше. Окно LR (500ms) её бы
        // пропустило — ровно этот зазор и давал шторм. Правило по hops глушит
        // её и через 3s, и через 25s.
        assert!(!d.try_record([7; 16], 2, t0 + Duration::from_secs(3)));
        assert!(!d.try_record([7; 16], 5, t0 + Duration::from_secs(25)));

        // Ретрансмит источника: тот же hops, что у оригинала, спустя
        // HS_RETRANSMIT_BASE. Обязан пройти, иначе релей молча съедает
        // повторную попытку доставки.
        assert!(
            d.try_record([7; 16], 0, t0 + Duration::from_secs(1)),
            "ретрансмит на том же расстоянии обязан пройти"
        );
    }

    /// Равноудалённые соседи приносят копию в пределах одной вспышки флуда —
    /// это дубли, а не ретрансмит.
    #[test]
    fn packet_dedup_suppresses_same_hops_burst() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(d.try_record([7; 16], 1, t0));
        assert!(!d.try_record([7; 16], 1, t0 + Duration::from_millis(10)));
        assert!(!d.try_record([7; 16], 1, t0 + Duration::from_millis(499)));
        // За пределами зазора — уже ретрансмит.
        assert!(d.try_record([7; 16], 1, t0 + SAME_HOPS_RELAY_GAP));
    }

    /// Более короткий путь — новая информация о маршруте, релеим сразу.
    #[test]
    fn packet_dedup_passes_strictly_shorter_path() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(d.try_record([7; 16], 3, t0));
        assert!(d.try_record([7; 16], 1, t0 + Duration::from_millis(5)));
        // Теперь запомнен hops=1, и копия с hops=3 — петля.
        assert!(!d.try_record([7; 16], 3, t0 + Duration::from_millis(10)));
    }

    /// SIM-FIND-10: копия, пришедшая через ДРУГОГО соседа, обязана давать тот
    /// же ключ дедупа — relay вписал свой `transport_id` и инкрементил `hops`,
    /// но identity пакета от этого не меняется. Без этого свойства дедуп на
    /// релее не работал бы вовсе.
    #[test]
    fn relayed_copy_keeps_dedup_identity() {
        let original = fake_announce(0);
        let hash_of = |a: &AnnouncePacket| min_packet::compute_packet_hash(&a.to_bytes()).unwrap();
        let via_r1 = prepare_relayed_announce(&original, [0x5A; ADDRESS_LEN]).unwrap();
        let via_r2 = prepare_relayed_announce(&original, [0xA5; ADDRESS_LEN]).unwrap();
        assert_eq!(hash_of(&original), hash_of(&via_r1));
        assert_eq!(hash_of(&via_r1), hash_of(&via_r2));
    }

    // ─── ANNOUNCE-A6: relay_announce ────────────────────────────────────────

    /// Визитка конкретной личности (нужна, чтобы подделывать её адрес).
    fn announce_of(id: &PrivateIdentity, hops: u8) -> (AnnouncePacket, Destination) {
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let mut p = AnnouncePacket::build(id, &dest, [0u8; 10], b"x");
        p.hops = hops;
        (p, dest)
    }

    fn is_send(d: &AnnounceRelay) -> bool {
        matches!(d, AnnounceRelay::Send { .. })
    }

    #[test]
    fn relay_announce_passes_genuine_and_suppresses_loop() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let (a, _) = announce_of(&PrivateIdentity::generate(), 1);
        assert!(is_send(&relay_announce(
            &a,
            [1; ADDRESS_LEN],
            None,
            &mut d,
            t0
        )));
        // Та же визитка, вернувшаяся по петле на большем числе хопов.
        let mut looped = a.clone();
        looped.hops = 3;
        assert!(matches!(
            relay_announce(&looped, [1; ADDRESS_LEN], None, &mut d, t0),
            AnnounceRelay::Duplicate
        ));
    }

    /// Ключ дедупа обязан различать РАЗНЫЕ визитки одного автора, иначе
    /// подавление съело бы обновление пути и сеть молча перестала бы сходиться.
    /// Различает их `random_hash` (5 случайных байт + метка времени).
    #[test]
    fn relay_announce_does_not_suppress_a_fresh_card_of_same_author() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let first = AnnouncePacket::build(&id, &dest, [7u8; 10], b"x");
        let second = AnnouncePacket::build(&id, &dest, [9u8; 10], b"x");
        assert!(is_send(&relay_announce(
            &first,
            [1; ADDRESS_LEN],
            None,
            &mut d,
            t0
        )));
        assert!(
            is_send(&relay_announce(&second, [1; ADDRESS_LEN], None, &mut d, t0)),
            "новая визитка того же автора — не дубль"
        );
    }

    /// `SEC-ANNOUNCE-RELAY-PREVERIFY`: битую подпись не размножаем.
    #[test]
    fn relay_announce_refuses_broken_signature() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let (mut a, _) = announce_of(&PrivateIdentity::generate(), 0);
        a.signature[0] ^= 0xFF;
        assert!(matches!(
            relay_announce(&a, [1; ADDRESS_LEN], None, &mut d, Instant::now()),
            AnnounceRelay::Unverified(_)
        ));
    }

    /// Узел, который знает PQ-ключ пира, отказывается ПЕРЕНОСИТЬ подделку на
    /// его адрес — перехват пути умирает у первого же знающего, не доходя до
    /// тех, кто проверить не может.
    #[test]
    fn relay_announce_refuses_forgery_on_known_peer_address() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let (_, victim_dest) = announce_of(&victim, 0);
        // Подделка: чужие core-ключи, адрес и имя жертвы, подпись безупречна.
        let mut forged = AnnouncePacket::build(&attacker, &victim_dest, [3u8; 10], b"");
        forged.destination_hash = victim_dest.hash;
        forged.name_hash = victim_dest.name_hash;
        assert!(forged.verify(None).is_ok(), "подпись подделки валидна");

        let known = victim.mldsa_public_bytes();
        assert!(matches!(
            relay_announce(
                &forged,
                [1; ADDRESS_LEN],
                Some(&known),
                &mut d,
                Instant::now()
            ),
            AnnounceRelay::Unverified(min_packet::AnnounceVerifyError::DestinationMismatch)
        ));
    }

    /// Порядок «проверка → запись в дедуп»: отвергнутая визитка НЕ занимает
    /// слот. Иначе подделка глушила бы настоящую визитку по тому же ключу —
    /// подавление превратилось бы из защиты в оружие.
    #[test]
    fn rejected_announce_does_not_burn_a_dedup_slot() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let (genuine, _) = announce_of(&PrivateIdentity::generate(), 1);
        let mut broken = genuine.clone();
        broken.signature[0] ^= 0xFF;
        assert!(matches!(
            relay_announce(&broken, [1; ADDRESS_LEN], None, &mut d, t0),
            AnnounceRelay::Unverified(_)
        ));
        assert!(d.is_empty(), "отвергнутая визитка не попала в таблицу");
        assert!(
            is_send(&relay_announce(
                &genuine,
                [1; ADDRESS_LEN],
                None,
                &mut d,
                t0
            )),
            "настоящая визитка обязана пройти после отвергнутой"
        );
    }

    #[test]
    fn relay_announce_drops_at_hop_limit() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let (a, _) = announce_of(&PrivateIdentity::generate(), MAX_HOPS);
        assert!(matches!(
            relay_announce(&a, [1; ADDRESS_LEN], None, &mut d, Instant::now()),
            AnnounceRelay::HopLimit
        ));
    }

    #[test]
    fn packet_dedup_distinct_hashes_independent() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(d.try_record([1; 16], 0, t0));
        assert!(d.try_record([2; 16], 0, t0), "другой пакет — не дубликат");
    }

    #[test]
    fn packet_dedup_is_bounded_by_cap() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        // Больше cap уникальных хешей в пределах окна: память не растёт.
        for i in 0..(REVERSE_PATH_CAP + 64) {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            d.try_record(k, 0, t0);
        }
        assert!(d.len() <= REVERSE_PATH_CAP, "len = {}", d.len());
    }

    // ---- SIM-FIND-10: ReversePathTable ----

    #[test]
    fn reverse_path_returns_recorded_neighbour() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        t.record([9; 16], "peer-A", t0);
        assert_eq!(
            t.take(&[9; 16], t0 + Duration::from_secs(1)),
            Some("peer-A")
        );
    }

    #[test]
    fn reverse_path_entry_is_single_use() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        t.record([9; 16], "peer-A", t0);
        assert!(t.take(&[9; 16], t0).is_some());
        assert!(
            t.take(&[9; 16], t0).is_none(),
            "одна проходка LR авторизует один возврат LP"
        );
    }

    #[test]
    fn reverse_path_unknown_key_is_none_not_flood() {
        let mut t: ReversePathTable<&str> = ReversePathTable::new(REVERSE_PATH_TTL);
        assert!(t.take(&[0xEE; 16], Instant::now()).is_none());
    }

    #[test]
    fn reverse_path_expired_entry_is_none() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        t.record([9; 16], "peer-A", t0);
        assert!(t
            .take(&[9; 16], t0 + REVERSE_PATH_TTL + Duration::from_secs(1))
            .is_none());
    }

    #[test]
    fn reverse_path_record_refreshes_neighbour() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        t.record([9; 16], "peer-A", t0);
        t.record([9; 16], "peer-B", t0 + Duration::from_secs(1));
        assert_eq!(
            t.take(&[9; 16], t0 + Duration::from_secs(2)),
            Some("peer-B"),
            "свежий обратный путь важнее старого"
        );
    }

    #[test]
    fn reverse_path_is_bounded_by_cap() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        for i in 0..(REVERSE_PATH_CAP + 64) {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            t.record(k, i, t0);
        }
        assert!(t.len() <= REVERSE_PATH_CAP, "len = {}", t.len());
    }

    #[test]
    fn prepare_relayed_announce_increments_hops_and_sets_transport_id() {
        let a = fake_announce(3);
        let our_id = [0xAA; ADDRESS_LEN];
        let relayed = prepare_relayed_announce(&a, our_id).expect("under MAX_HOPS");
        assert_eq!(relayed.hops, 4);
        assert_eq!(relayed.transport_id, Some(our_id));
    }

    #[test]
    fn prepare_relayed_announce_drops_at_max_hops() {
        let a = fake_announce(MAX_HOPS);
        assert!(prepare_relayed_announce(&a, [0; ADDRESS_LEN]).is_none());
    }

    #[test]
    fn relayed_announce_wire_format_is_header2_roundtrip() {
        let a = fake_announce(0);
        let our_id = [0x77; ADDRESS_LEN];
        let relayed = prepare_relayed_announce(&a, our_id).unwrap();
        let bytes = relayed.to_bytes();
        let parsed = AnnouncePacket::from_bytes(&bytes).expect("HEADER_2 parses");
        assert_eq!(parsed.transport_id, Some(our_id));
        assert_eq!(parsed.hops, 1);
        // Подпись осталась валидной — wire-байты роутера не трогает signed fields.
        let _ = parsed
            .verify(None)
            .expect("подпись переживает релей: hops/transport_id в неё не входят");
    }

    #[test]
    fn relayed_data_wire_format_is_header2_roundtrip() {
        // Сборка минимально-валидного DataPacket-стуба.
        let token: Vec<u8> = vec![0xABu8; 96];
        let mut p = DataPacket::new([0x11; ADDRESS_LEN], token, 0x00);
        p.hops = 5;
        let our_id = [0x99; ADDRESS_LEN];
        let relayed = prepare_relayed_data(&p, our_id).unwrap();
        let bytes = relayed.to_bytes();
        let parsed = DataPacket::from_bytes(&bytes).expect("HEADER_2 parses");
        assert_eq!(parsed.transport_id, Some(our_id));
        assert_eq!(parsed.hops, 6);
    }

    fn fake_link_request(hops: u8) -> LinkRequest {
        LinkRequest {
            destination_hash: [0x11; ADDRESS_LEN],
            hops,
            initiator_x25519_pub: [0x22; 32],
            initiator_ed25519_pub: [0x33; 32],
            signalling: None,
            restore_marker: None,
            initiator_mlkem_ek: None,
        }
    }

    fn fake_link_proof(hops: u8) -> LinkProof {
        LinkProof {
            link_id: [0x44; 16],
            hops,
            signature: [0x55; 64],
            responder_x25519_pub: [0x66; 32],
            signalling: None,
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        }
    }

    #[test]
    fn prepare_relayed_link_request_increments_hops_only() {
        let lr = fake_link_request(2);
        let r = prepare_relayed_link_request(&lr).expect("under MAX_HOPS");
        assert_eq!(r.hops, 3);
        // Всё остальное неизменно — compute_link_id стабилен для обеих сторон.
        assert_eq!(r.destination_hash, lr.destination_hash);
        assert_eq!(r.initiator_x25519_pub, lr.initiator_x25519_pub);
        assert_eq!(
            min_packet::compute_link_id(&r),
            min_packet::compute_link_id(&lr),
            "link_id не должен зависеть от hops"
        );
    }

    // ---- SIM-FIND-13 S2: LinkPathTable ----

    const L1: [u8; min_packet::LINK_ID_LEN] = [0xA1; min_packet::LINK_ID_LEN];

    /// Ядро S2: пакет уходит на ПРОТИВОПОЛОЖНУЮ сторону пути, в обе стороны.
    #[test]
    fn link_path_forwards_to_the_opposite_side() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Responder, 20, t0);
        assert_eq!(t.next_hop(&L1, &10, t0), Some(20), "от инициатора — дальше");
        assert_eq!(t.next_hop(&L1, &20, t0), Some(10), "обратно — к инициатору");
    }

    /// Знаем только одну сторону (LP вернулся не через нас) ⇒ next_hop'а нет,
    /// и вызывающий обязан уйти в широковещание. Иначе неполное знание пути
    /// превратилось бы в потерю сообщения.
    #[test]
    fn link_path_with_one_known_side_yields_no_next_hop() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        assert_eq!(t.next_hop(&L1, &10, t0), None);
    }

    /// Копия, пришедшая флудом в обход пути (сосед — ни та ни другая сторона),
    /// по пути НЕ пересылается: иначе у линка появилась бы вторая ветка.
    #[test]
    fn link_path_ignores_a_neighbour_off_the_path() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Responder, 20, t0);
        assert_eq!(t.next_hop(&L1, &99, t0), None);
    }

    /// Запись живёт весь Link, а не одну передачу: трафик её обновляет.
    /// Одноразовость (как у `ReversePathTable`) убила бы второй же пакет.
    #[test]
    fn link_path_survives_traffic_and_expires_only_on_silence() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let mut at = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, at);
        t.record(L1, LinkSide::Responder, 20, at);
        // Тысяча пакетов по половине TTL — путь обязан оставаться живым.
        for _ in 0..1000 {
            at += LINK_PATH_TTL / 2;
            assert_eq!(t.next_hop(&L1, &10, at), Some(20));
        }
        // Тишина дольше TTL — запись уходит (иначе таблица вечная).
        assert_eq!(t.next_hop(&L1, &10, at + LINK_PATH_TTL * 2), None);
    }

    /// Чужой флуд LR не должен растить таблицу без предела (memory-DoS) —
    /// тот же cap, что у обратных путей.
    #[test]
    fn link_path_is_bounded_by_cap() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        for i in 0..(REVERSE_PATH_CAP + 100) {
            let mut key = [0u8; min_packet::LINK_ID_LEN];
            key[..8].copy_from_slice(&(i as u64).to_be_bytes());
            t.record(
                key,
                LinkSide::Initiator,
                1,
                t0 + Duration::from_millis(i as u64),
            );
        }
        assert!(
            t.len() <= REVERSE_PATH_CAP,
            "таблица выросла до {}",
            t.len()
        );
    }

    /// Топология меняется — повторная запись стороны обновляет соседа, а не
    /// оставляет первого навсегда.
    #[test]
    fn link_path_record_refreshes_the_side() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Responder, 20, t0);
        t.record(L1, LinkSide::Responder, 30, t0 + Duration::from_secs(1));
        assert_eq!(t.next_hop(&L1, &10, t0 + Duration::from_secs(1)), Some(30));
    }

    // ---- SIM-FIND-13: relay_link_request ----

    /// Ядро правки: копия, вернувшаяся по петле, глушится и через 3 с, и через
    /// 25 с — то есть ровно те два случая, которые прежнее окно 500 мс
    /// пропускало, и которыми набирались измеренные ×1346.
    #[test]
    fn relay_lr_kills_loop_copy_beyond_the_old_window() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(matches!(
            relay_link_request(&fake_link_request(0), &mut d, t0),
            LinkRequestRelay::Send { .. }
        ));
        for (hops, after) in [(2u8, 3u64), (5, 25)] {
            assert!(
                matches!(
                    relay_link_request(
                        &fake_link_request(hops),
                        &mut d,
                        t0 + Duration::from_secs(after)
                    ),
                    LinkRequestRelay::Duplicate
                ),
                "копия по петле (hops={hops}) через {after}s обязана глохнуть"
            );
        }
    }

    /// Обратная сторона: намеренный ретрансмит инициатора (тот же LR, то же
    /// расстояние, позже зазора) обязан пройти — иначе релей молча съедает
    /// SIM-FIND-6 и establishment теряется на дропе одного LR.
    #[test]
    fn relay_lr_passes_initiator_retransmit_at_same_hops() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let lr = fake_link_request(1);
        assert!(matches!(
            relay_link_request(&lr, &mut d, t0),
            LinkRequestRelay::Send { .. }
        ));
        // Внутри зазора — вспышка флуда от равноудалённых соседей, глушим.
        assert!(matches!(
            relay_link_request(&lr, &mut d, t0 + Duration::from_millis(100)),
            LinkRequestRelay::Duplicate
        ));
        // Через RATCHET_LR_RETRANSMIT_BASE (1s) — честный повтор, пропускаем.
        assert!(matches!(
            relay_link_request(&lr, &mut d, t0 + Duration::from_secs(1)),
            LinkRequestRelay::Send { .. }
        ));
    }

    /// Более короткий путь до нас обязан пройти: иначе первая же копия,
    /// пришедшая кружным путём, навсегда закрывает прямой.
    #[test]
    fn relay_lr_passes_shorter_path() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(matches!(
            relay_link_request(&fake_link_request(4), &mut d, t0),
            LinkRequestRelay::Send { .. }
        ));
        assert!(matches!(
            relay_link_request(
                &fake_link_request(1),
                &mut d,
                t0 + Duration::from_millis(10)
            ),
            LinkRequestRelay::Duplicate | LinkRequestRelay::Send { .. }
        ));
        match relay_link_request(
            &fake_link_request(0),
            &mut d,
            t0 + Duration::from_millis(20),
        ) {
            LinkRequestRelay::Send { lr, .. } => assert_eq!(lr.hops, 1, "релей инкрементит hops"),
            other => panic!("короткий путь обязан пройти, получено {other:?}"),
        }
    }

    /// Ключ — link_id, и он относится к ОДНОЙ попытке: следующая попытка берёт
    /// новые эфемерные ключи, и подавление её не касается. Если бы ключом был
    /// один `destination_hash`, вторая попытка к тому же адресату не уехала бы.
    #[test]
    fn relay_lr_does_not_suppress_a_new_attempt_to_same_destination() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let first = fake_link_request(0);
        assert!(matches!(
            relay_link_request(&first, &mut d, t0),
            LinkRequestRelay::Send { .. }
        ));
        let mut second = fake_link_request(0);
        second.initiator_x25519_pub = [0xAA; 32]; // новая попытка = новые эфемерные ключи
        assert_ne!(
            min_packet::compute_link_id(&first),
            min_packet::compute_link_id(&second),
            "разные эфемерные ключи обязаны давать разный link_id"
        );
        assert!(matches!(
            relay_link_request(&second, &mut d, t0 + Duration::from_millis(10)),
            LinkRequestRelay::Send { .. }
        ));
    }

    /// Отданный наружу `link_id` — тот самый, которым адресован LinkProof;
    /// иначе обратный путь прокладывается не тем ключом и LP не возвращается.
    #[test]
    fn relay_lr_returns_the_link_id_used_by_link_proof() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let lr = fake_link_request(3);
        match relay_link_request(&lr, &mut d, Instant::now()) {
            LinkRequestRelay::Send { link_id, .. } => {
                assert_eq!(link_id, min_packet::compute_link_id(&lr));
                // Relay-инвариантность: у отрелеенной копии id тот же.
                let relayed = prepare_relayed_link_request(&lr).unwrap();
                assert_eq!(link_id, min_packet::compute_link_id(&relayed));
            }
            other => panic!("ожидался Send, получено {other:?}"),
        }
    }

    #[test]
    fn relay_lr_stops_at_hop_limit() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        assert!(matches!(
            relay_link_request(&fake_link_request(MAX_HOPS), &mut d, Instant::now()),
            LinkRequestRelay::HopLimit
        ));
    }

    #[test]
    fn prepare_relayed_link_request_drops_at_max_hops() {
        assert!(prepare_relayed_link_request(&fake_link_request(MAX_HOPS)).is_none());
    }

    #[test]
    fn relayed_link_request_wire_roundtrip() {
        let r = prepare_relayed_link_request(&fake_link_request(0)).unwrap();
        let parsed = LinkRequest::from_bytes(&r.to_bytes()).expect("LR parses");
        assert_eq!(parsed.hops, 1);
        assert_eq!(parsed.destination_hash, r.destination_hash);
    }

    #[test]
    fn prepare_relayed_link_proof_increments_hops_only() {
        let lp = fake_link_proof(4);
        let r = prepare_relayed_link_proof(&lp).expect("under MAX_HOPS");
        assert_eq!(r.hops, 5);
        assert_eq!(r.link_id, lp.link_id);
        assert_eq!(r.signature, lp.signature);
    }

    #[test]
    fn prepare_relayed_link_proof_drops_at_max_hops() {
        assert!(prepare_relayed_link_proof(&fake_link_proof(MAX_HOPS)).is_none());
    }

    #[test]
    fn prepare_relayed_proof_increments_hops_only() {
        let id = PrivateIdentity::generate();
        let mut p = min_packet::ProofPacket::build([0xAB; 16], min_packet::ProofKind::Packet, &id);
        p.hops = 7;
        let r = prepare_relayed_proof(&p).expect("under MAX_HOPS");
        assert_eq!(r.hops, 8);
        assert_eq!(r.packet_hash, p.packet_hash);
        assert_eq!(r.signature, p.signature);
    }

    #[test]
    fn prepare_relayed_proof_drops_at_max_hops() {
        let id = PrivateIdentity::generate();
        let mut p = min_packet::ProofPacket::build([0xAB; 16], min_packet::ProofKind::Packet, &id);
        p.hops = MAX_HOPS;
        assert!(prepare_relayed_proof(&p).is_none());
    }
}
