// SPDX-License-Identifier: Apache-2.0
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
/// инициатором и окно ожидания delivery-proof отправителем (30s).
///
/// `PKT-F16`: окно ожидания LP перестало быть одним числом — оно растёт по
/// расстоянию до адресата, — и эта константа стала его ПОТОЛКОМ
/// (`link_budget::LINK_PROOF_WAIT_MAX`), а не величиной «с запасом». Иначе и
/// быть не может: LP, вернувшийся к релею с истёкшей записью, дропается, то
/// есть ждать его дольше здешнего TTL значит ждать пакет, которому уже некуда
/// приехать. Инвариант сторожит
/// `node::lr_retransmit_tests::reverse_path_ttl_outlives_answer_windows`.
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

/// `TAGCACHE-HAS-NO-CAP`: предел записей anti-loop кеша path-request.
///
/// Потолок тот же, что у [`REVERSE_PATH_CAP`] и `MAX_KNOWN_DESTINATIONS`, и по
/// той же причине: ключ `(target_hash, tag)` целиком выбирает отправитель
/// path-request'а, поэтому неаутентифицированный сосед мог растить карту
/// сколько угодно — TTL на потоке не спасает, он лишь задаёт, сколько
/// секунд поток успевает накопить. Из 14 таблиц узла потолка не было ровно у
/// двух, и это одна из них.
pub const TAG_CACHE_CAP: usize = REVERSE_PATH_CAP;

/// Кеш `(target_hash, tag) → first_seen` для anti-loop path-request.
pub struct TagCache {
    seen: HashMap<([u8; ADDRESS_LEN], [u8; TAG_LEN]), Instant>,
    ttl: Duration,
    cap: usize,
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
        Self::with_ttl_and_cap(ttl, TAG_CACHE_CAP)
    }

    /// Кеш с нестандартным окном и потолком — для тестов
    /// `TAGCACHE-HAS-NO-CAP` (с production-cap 4096 unit-тест непрактичен).
    pub fn with_ttl_and_cap(ttl: Duration, cap: usize) -> Self {
        Self {
            seen: HashMap::new(),
            ttl,
            cap,
        }
    }

    /// Записать `(target, tag)` как seen. Возвращает `true` если это новая запись
    /// (caller должен форвардить), `false` если дубликат в окне.
    ///
    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: истечение проверяется **у своей
    /// записи**, а не полным проходом карты на каждом пакете. Полный проход
    /// ([`Self::gc`]) остаётся, но зовётся только при упоре в потолок, то есть
    /// раз на cap записей, а не раз на пакет. Решение при этом не меняется:
    /// прежний `retain` удалял ровно те записи, которые здесь читаются как
    /// истёкшие.
    pub fn try_record(
        &mut self,
        target: [u8; ADDRESS_LEN],
        tag: [u8; TAG_LEN],
        now: Instant,
    ) -> bool {
        let key = (target, tag);
        if let Some(first_seen) = self.seen.get_mut(&key) {
            if now.saturating_duration_since(*first_seen) <= self.ttl {
                return false;
            }
            *first_seen = now;
            return true;
        }
        self.make_room(now);
        self.seen.insert(key, now);
        true
    }

    /// Освободить место под новую запись: сперва снять истёкшие, и лишь если
    /// это не помогло — вытеснить старейшую.
    fn make_room(&mut self, now: Instant) {
        if self.seen.len() < self.cap {
            return;
        }
        self.gc(now);
        if self.seen.len() >= self.cap {
            evict_oldest(&mut self.seen, |t: &Instant| *t);
        }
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
    ///
    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: TTL проверяется **у найденной
    /// записи**, а не полным `retain`'ом карты на каждом релей-пакете.
    /// Прежний порядок делал два полных прохода на пакет — безусловный
    /// `retain` и `min_by_key` при вытеснении, — и на занятой таблице доля
    /// `retain`'а росла до 0.759 при 20% на обязательный SHA-256. Решение от
    /// переноса не меняется: истёкшая запись читается здесь ровно так же, как
    /// её читало отсутствие после `retain`'а.
    pub fn try_record(&mut self, packet_hash: [u8; 16], hops: u8, now: Instant) -> bool {
        if let Some((min_hops, last_pass)) = self.seen.get_mut(&packet_hash) {
            if now.saturating_duration_since(*last_pass) > self.ttl {
                // Запись истекла — это тот же случай, что «не видели».
                *min_hops = hops;
                *last_pass = now;
                return true;
            }
            if hops < *min_hops {
                *min_hops = hops;
                *last_pass = now;
                return true;
            }
            if hops == *min_hops && now.saturating_duration_since(*last_pass) >= SAME_HOPS_RELAY_GAP
            {
                *last_pass = now;
                return true;
            }
            return false;
        }
        self.make_room(now);
        self.seen.insert(packet_hash, (hops, now));
        true
    }

    /// Освободить место под новую запись: сперва снять истёкшие, и лишь если
    /// это не помогло — вытеснить старейшую. Оба полных прохода живут здесь,
    /// то есть раз на `cap` вставок, а не раз на пакет.
    fn make_room(&mut self, now: Instant) {
        if self.seen.len() < self.cap {
            return;
        }
        self.gc(now);
        if self.seen.len() >= self.cap {
            evict_oldest(&mut self.seen, |(_, t)| *t);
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

    /// PKT-F14: посмотреть запись, НЕ потребляя её.
    ///
    /// Нужен там, где решение «пересылать ли» принимается ПОСЛЕ проверки
    /// подписи. Потребить запись до проверки — значит отдать право сжечь её
    /// первому встречному: одноразовость здесь подавляет дубли настоящего
    /// ответа, а не выдаёт мандат подделке. Тот же порядок, что A6-S1 закрепил
    /// для визиток («сперва проверка, потом запись в дедуп»).
    pub fn peek(&self, key: &[u8; TRUNCATED_HASH_LEN], now: Instant) -> Option<&A> {
        let (via, at) = self.entries.get(key)?;
        if now.saturating_duration_since(*at) > self.ttl {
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
/// **Фолбэк — ДРОП, и это замеренное решение, а не осторожность.** Если пары
/// нет (LP вернулся не через нас, запись вытеснена cap'ом или истекла), пакет
/// дропается. «Безопасный» фолбэк в широковещание выглядел разумнее и был
/// отвергнут замером: узлы вне цепочки — это ровно те, кто пути не знает, и
/// фолбэк гнал их флудить, оставляя усиление ≈ N. `ble_sparse` r=30, 5
/// seed'ов: с фолбэком 406..480 кадров/сообщение и доставка **0.000**, с
/// дропом 58..117 и **0.263**. Предохранитель против потери сообщений был тем,
/// что мешал им доходить.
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
    ///
    /// Исключение (TASK-195): сторона инициатора Link'а, уже подтверждённого
    /// LinkProof'ом, не переписывается. `hops` в LR не подписаны, и повтор LR
    /// с меньшим счётом от другого соседа проходит dedup — без этого правила
    /// он уводил трафик Link'а к повторившему. До LP повтор LR (retry
    /// инициатора) по-прежнему двигает путь.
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
            LinkSide::Initiator if path.toward_responder.is_some() => return,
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
///
/// `EVICT-OLDEST-THIRD-COPY`: `pub(crate)`, потому что второй пользователь —
/// [`crate::announce_rate`], где та же выборка минимума лежала копией.
/// Третий сайт (`min-path::PathTable::evict_oldest_if_full`) слить нельзя:
/// направление зависимости обратное — `min-node` зависит от `min-path`.
pub(crate) fn evict_oldest<K: Copy + Eq + std::hash::Hash, V>(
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
/// `our_transport_id` — наш long-term identity hash (`ADDRESS_LEN` = 24 байта,
/// см. сигнатуру), которым мы помечаем себя как промежуточный узел в HEADER_2.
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
    /// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: хеш кадра не посчитался.
    ///
    /// Прежде этот случай возвращал [`Self::Duplicate`] — **буквально тот же
    /// вариант**, что настоящий повтор, и одно значение отвечало на два разных
    /// вопроса. Замером установлено, что на боевом пути случай недостижим
    /// (корпус 65 визиток, ноль срабатываний при рабочем положительном
    /// контроле), поэтому счётчика у него нет: он есть нарушенный инвариант
    /// длины, а не событие сети.
    Unhashable,
    /// Счётчик хопов исчерпан.
    HopLimit,
    /// Это ответ на чей-то path-request (`context = 0x0B`) — адресный по
    /// смыслу, размножать его не наше дело. RNS: `Transport.py:1872`.
    PathResponse,
    /// AUDIT-4: the relayed copy (with our transport id) is `len` bytes, past
    /// [`min_packet::mtu::RELAYED_WIRE_MAX`]. The receive cap on `app_data` is
    /// wider than the wire on purpose (a node accepts what others send), so
    /// the relay checks the copy itself, as `prepare_relayed_data` does.
    Oversize { len: usize },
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
    // `PATH-RESPONSE-CONTEXT`, плечо 3. Ответ на path-request дальше не идёт —
    // и это не украшение семантики, а компенсация за плечо 2.
    //
    // До флипа подавление получалось даром: ответ из таблицы был побайтово той
    // же визиткой (`hops`/`transport_id` в хеш не входят), поэтому у соседа он
    // совпадал по ключу дедупа с уже виденной копией. Но `compute_packet_hash`
    // хеширует хвост ОТ адресного поля, то есть **вместе с контекст-байтом**, —
    // и как только ответ помечен `0x0B`, ключ расходится, дедуп молчит, и
    // ответ пошёл бы флудом. RNS ровно поэтому подавляет явно: принятый
    // PATH_RESPONSE не кладётся в announce-таблицу (`Transport.py:1872`).
    //
    // Проверка стоит ПЕРЕД `verify` намеренно: пакет, который мы в любом случае
    // не ретранслируем, не должен стоить нам Ed25519-проверки. Приём пути это
    // не задевает — путь пишет `handle_incoming_announce`, а не эта функция.
    if src.is_path_response {
        return AnnounceRelay::PathResponse;
    }
    if let Err(e) = src.verify(known_mldsa) {
        return AnnounceRelay::Unverified(e);
    }
    let Some(relayed) = prepare_relayed_announce(src, our_transport_id) else {
        return AnnounceRelay::HopLimit;
    };
    let wire = relayed.to_bytes();
    if wire.len() > min_packet::mtu::RELAYED_WIRE_MAX {
        return AnnounceRelay::Oversize { len: wire.len() };
    }
    // Решение по `hops` ПРИНЯТОГО пакета: петля всегда прошла больше хопов,
    // чем кратчайший путь, по которому мы уже видели эту визитку.
    let Some(key) = min_packet::compute_packet_hash(&wire) else {
        return AnnounceRelay::Unhashable;
    };
    if !dedup.try_record(key, src.hops, now) {
        return AnnounceRelay::Duplicate;
    }
    AnnounceRelay::Send {
        wire,
        hops: relayed.hops,
    }
}

/// Подготовить relayed-копию data-пакета. Возвращает `None` если hops превышен
/// либо копия не влезает в MTU.
///
/// `RELAY-DOES-NOT-CHECK-MTU`: `ensure_within_mtu`/`ensure_relayable`
/// существуют, но все их сайты стоят на ОТПРАВКЕ — на релейном пути не было ни
/// одного. `DataPacket::from_bytes` проверяет только нижние границы, поэтому
/// один негабаритный Data-кадр (единственная переменная по длине сущность на
/// этом пути: у визитки есть свой потолок `app_data`, у path-request и
/// link-request длина фиксирована) ретранслировался каждым узлом сегмента с
/// `transport.mode != Off`.
///
/// Меряется [`DataPacket::wire_len`], а не `to_bytes().len()`: сериализация
/// здесь была бы лишней — вызывающий соберёт байты сам, и только если пакет
/// прошёл.
/// Превышает ли уже отрелеенная копия бюджет провода — и на сколько.
///
/// Отдельной функцией, потому что решение «ронять или считать» принимает
/// вызывающий (`min-packet/src/mtu.rs:38`), а факт превышения обязан быть
/// наблюдаем сам по себе: иначе единственным свидетелем остаётся строка лога,
/// а от неё тест не краснеет.
pub fn oversize_for_relay(relayed: &DataPacket) -> Option<usize> {
    let len = relayed.wire_len();
    (len > min_packet::mtu::RELAYED_WIRE_MAX).then_some(len)
}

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
    if let Some(len) = oversize_for_relay(&relayed) {
        // `RELAY-DOES-NOT-CHECK-MTU` (R): дроп безопасен теперь, а не с самого
        // начала — и это решение по итогам замера, а не полумера. Потолок
        // здесь — RNS-овский `MTU - IFAC_MIN_SIZE` = 499 Б.
        //
        // История: до 2026-09-02 блокером была несегментированная групповая
        // мета (4040 Б одним кадром); её сняла send-половина сегментации
        // (`3f96fc1`). Оставшимся блокером был 1-1 PQXDH/MLS handshake поверх
        // Link'а (BUNDLE_REQUEST/RESPONSE_AND_KP/WELCOME, 988..2056 Б на
        // проводе — один только ML-KEM-1024-ключ 1568 Б втрое больше потолка)
        // — раскладка длины и история блокера в
        // `tests/relay_mtu_ceiling_blocker.rs`.
        //
        // Это и был последний легитимный источник негабарита на РЕЛЕЙНОМ
        // пути: негабаритные handshake-стадии больше им не идут — они уходят
        // Resource'ом по уже поднятому Link'у
        // (`node::send_ratchet_stage`/`ratchet_session::wrap_handshake_resource`),
        // тем же приёмом, что групповая мета над PKT-F12. Голому relay больше
        // нечего легитимно проносить сверх потолка, поэтому дроп теперь не
        // убивает доставку, а отсекает аномальный трафик.
        tracing::debug!(
            len,
            max = min_packet::mtu::RELAYED_WIRE_MAX,
            "RELAY-OVERSIZE: негабаритный Data дропнут на релее"
        );
        return None;
    }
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

/// PKT-F15: пауза перед ответом на чужой path-request. RNS
/// `PATH_REQUEST_GRACE = 0.4` (`Transport.py:81`) — «дать ответить тем, кто
/// ближе».
///
/// Смысл у нас тот же и ещё один сверху: в меше запрошенный путь знают ВСЕ
/// соседи разом, и без паузы они ответили бы одной вспышкой. Пауза + отмена
/// по услышанной визитке (`pending_path_answers`) оставляют в эфире, как
/// правило, один ответ.
pub const PATH_REQUEST_GRACE: Duration = Duration::from_millis(400);

/// PKT-F15: исход [`path_answer_from_table`].
#[derive(Debug)]
pub enum PathAnswer {
    /// Ответить этими байтами (визитка адресата, `hops` уже увеличен).
    Send(Vec<u8>),
    /// Пути к запрошенному адресу мы не знаем — ответить нечем.
    Unknown,
    /// Путь знаем, а визитку не сохранили (запись поднята из disk-snapshot'а).
    /// RNS в этой же ситуации пишет warning и не отвечает (`Transport.py:2939`).
    NoCachedAnnounce,
    /// Спрашивающий и есть наш следующий хоп к адресату: отвечать ему нашим же
    /// путём через него значило бы замкнуть петлю (RNS `Transport.py:2947`).
    RequestorIsNextHop,
    /// Визитка в кеше не разбирается либо исчерпала счётчик хопов.
    Unusable,
}

/// PKT-F15: ответить на чужой path-request из своей таблицы.
///
/// **Зачем.** До этого путь отдавал ТОЛЬКО сам адресат: на чужой адрес узел
/// логировал «not own — relay-only» и просто ретранслировал запрос, а
/// `path_table` в обработчике не читалась ни разу. Значит резолюция работала,
/// только пока адресат сам в эфире и отвечает; спит или вне радиуса — две
/// попытки по 15 с и `Failed{NoPath}`, хотя соседи вокруг держат и путь к
/// нему, и его identity. RNS отдаёт путь ПЕРВЫМ встречным узлом, который его
/// знает (`Transport.py:2933-2994`).
///
/// **Почему именно сохранённые байты.** Пересобрать чужую визитку мы не можем
/// — подпись авторская, а `random_hash` и `app_data` принадлежат автору.
/// Поэтому ответ — это ре-эмиссия сохранённого пакета, ровно как его
/// ретранслировал бы релей: `hops + 1` и наш `transport_id`. Запросивший
/// получает то же расстояние, что получил бы, приди визитка флудом через нас.
///
/// **`block_rebroadcasts` RNS получается у нас даром.** RNS специально метит
/// такой ответ, чтобы соседи не размножили его дальше. У нас это делает
/// [`PacketDedup`]: ключ визитки relay-инвариантен, а `hops` у ответа БОЛЬШЕ
/// уже виденного ⇒ соседи опознают её как копию по петле и не ретранслируют.
/// Принять и записать путь это им не мешает — приём дедуп не смотрит.
pub fn path_answer_from_table(
    pr: &PathRequest,
    entry: Option<&min_path::PathEntry>,
    our_transport_id: [u8; ADDRESS_LEN],
) -> PathAnswer {
    let Some(entry) = entry else {
        return PathAnswer::Unknown;
    };
    // Спрашивающий = наш next_hop к цели: наш путь к ней идёт ЧЕРЕЗ него, и
    // отвечать ему им же самим бессмысленно.
    if let (Some(req), Some(next)) = (pr.transport_id, entry.transport_id) {
        if req == next {
            return PathAnswer::RequestorIsNextHop;
        }
    }
    let Some(wire) = entry.announce_wire.as_ref() else {
        return PathAnswer::NoCachedAnnounce;
    };
    let Ok(cached) = AnnouncePacket::from_bytes(wire) else {
        return PathAnswer::Unusable;
    };
    match prepare_relayed_announce(&cached, our_transport_id) {
        Some(mut relayed) => {
            // `PATH-RESPONSE-CONTEXT`: ответ помечается контекстом `0x0B`.
            // Кешированная визитка приехала как обычный announce, поэтому флаг
            // ставится здесь, а не наследуется. RNS делает то же самое, только
            // в два шага: `block_rebroadcasts = True` в announce-таблице
            // (`Transport.py:2962`) и `announce_context = PATH_RESPONSE` на
            // ре-эмиссии (`Transport.py:582`).
            relayed.is_path_response = true;
            PathAnswer::Send(relayed.to_bytes())
        }
        None => PathAnswer::Unusable,
    }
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

/// PKT-F14: что транзитный узел запомнил о прошедшем через него `LinkRequest`.
///
/// Раньше запись была одним `via` и отвечала ровно на один вопрос — «куда
/// вернуть LinkProof». Проверить же, что LP настоящий, одним `via` нечем:
/// подпись LP делается долговременным ключом ОТВЕЧАЮЩЕГО, а его адрес есть
/// только в LR. Отсюда второе поле.
#[derive(Debug, Clone)]
pub struct LinkTransit<A> {
    /// Сосед, от которого пришёл LR ⇒ туда возвращать LinkProof.
    pub via: A,
    /// Адрес отвечающего из LR: по нему ищется ключ, которым проверяется LP.
    pub dest_hash: [u8; ADDRESS_LEN],
}

/// PKT-F14: исход [`relay_link_proof`].
#[derive(Debug)]
pub enum LinkProofRelay<A> {
    /// Переслать эту копию соседу `via` (обратный путь LR).
    Send { lp: LinkProof, via: A },
    /// Через нас этот LR не проходил — мы не на цепочке Link'а.
    NoReversePath,
    /// LR проходил, но ключей отвечающего у нас нет — проверить подпись нечем.
    UnknownResponder,
    /// Подпись не сошлась с ключом отвечающего — подделка.
    Unverified,
    /// Счётчик хопов исчерпан.
    HopLimit,
}

/// PKT-F14: решение о пересылке `LinkProof` транзитным узлом — **с проверкой
/// подписи до того, как что-либо изменится в наших таблицах**.
///
/// **Что было.** Транзит правил маршрутизацию по НЕПРОВЕРЕННОМУ LP: писал
/// сторону `Responder` в [`LinkPathTable`] безусловно и первым делом, затем
/// потреблял одноразовую запись `link_table`. Подделать LP мог любой узел в
/// радиусе: `link_id` = хеш от полей широковещательного `LinkRequest`
/// ([`min_packet::compute_link_id`]), то есть вычислим всяким, кто LR слышал, а
/// подпись не смотрелась вовсе — годилась пустая. Один такой пакет давал два
/// отказа сразу: сжигал запись обратного пути (настоящий LP уходил в ветку «без
/// пути, drop», сессия не поднималась) и разворачивал весь трафик Link'а на
/// атакующего.
///
/// **Порядок гейтов** (`RNS/Transport.py:2160-2195` держит на этом же месте
/// четыре):
/// 1. запись о прошедшем LR есть (RNS: `destination_hash in link_table`);
/// 2. подпись LP проверена ключом отвечающего (RNS: `peer_identity.validate`);
/// 3. только теперь caller потребляет запись и пишет путь.
///
/// **Двух гейтов RNS у нас нет, и это осознанно.** `packet.hops ==
/// link_entry[REM_HOPS]` и «LP пришёл с того интерфейса, куда ушёл LR»
/// опираются на то, что RNS LR **маршрутизирует** по таблице путей и знает
/// расстояние до адресата. Мы LR флудим (SIM-FIND-1: иначе multi-hop secure не
/// устанавливается вовсе), поэтому ни ожидаемого числа хопов, ни единственного
/// next-hop'а у нас в этот момент не существует. Вес несёт подпись.
///
/// **Цена честного отказа.** Не знаем ключей отвечающего — не пересылаем
/// ([`LinkProofRelay::UnknownResponder`]); RNS в этом месте ведёт себя так же
/// (`Identity.recall` вернул `None` ⇒ LP не транспортируется). Значит транзит
/// работает только для тех, чью визитку мы видели. Остаточная цена TOFU
/// сохраняется: если core-only запись о пире подделана первым announce'ом
/// (A5-S5), то и LP «того» пира мы проверим не тем ключом — этот размен уже
/// принят и лечится привязкой бандла, а не здесь.
pub fn relay_link_proof<A: Clone>(
    lp: &LinkProof,
    transit: Option<&LinkTransit<A>>,
    responder: Option<&min_identity::PublicIdentity>,
) -> LinkProofRelay<A> {
    let Some(transit) = transit else {
        return LinkProofRelay::NoReversePath;
    };
    let Some(responder) = responder else {
        return LinkProofRelay::UnknownResponder;
    };
    if !link_proof_authentic(lp, responder) {
        return LinkProofRelay::Unverified;
    }
    let Some(relayed) = prepare_relayed_link_proof(lp) else {
        return LinkProofRelay::HopLimit;
    };
    LinkProofRelay::Send {
        lp: relayed,
        via: transit.via.clone(),
    }
}

/// PKT-F14: подпись LP сходится с долговременным Ed25519 отвечающего?
///
/// Транскрипт собирается ровно как у конечных точек
/// (`link_initiator::complete_initiated_link` для classic,
/// `pq_link::finish_pq_link` для PQ), но развилка здесь ДРУГАЯ, и это
/// намеренно: конечная точка знает, какой Link она затевала, и LP «не того
/// вида» обязана отвергнуть; транзит не знает и обязан судить по самому
/// пакету — есть ML-KEM ciphertext, значит транскрипт PQ-шный.
///
/// ML-DSA-подпись (S8c-6) здесь НЕ проверяется: классического подделывателя
/// останавливает Ed25519, а квантовый forge всё равно разбивается у инициатора,
/// который сверяет ML-DSA с ключом, вшитым в адрес. Платить за неё на каждом
/// транзитном узле незачем.
fn link_proof_authentic(lp: &LinkProof, responder: &min_identity::PublicIdentity) -> bool {
    let Some(signalling) = lp.signalling else {
        return false;
    };
    let responder_ed25519 = responder.sign_pub_bytes();
    let signed = match &lp.responder_mlkem_ct {
        Some(ct) => min_packet::link::signed_data_for_proof_pq(
            &lp.link_id,
            &lp.responder_x25519_pub,
            &responder_ed25519,
            Some(&signalling),
            ct,
        ),
        None => min_packet::signed_data_for_proof(
            &lp.link_id,
            &lp.responder_x25519_pub,
            &responder_ed25519,
            Some(&signalling),
        ),
    };
    responder.verify(&signed, &lp.signature)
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

/// `PROOF-BURNS-REVERSE-PATH-UNVERIFIED`: запись [`RelayState::reverse_table`]
/// о прошедшем через нас одиночном Data.
///
/// Proof адресован `packet_hash`'ем, а подписан ключом ПОЛУЧАТЕЛЯ Data
/// (`handlers::push_delivery_proofs`, приём на propagation-ноде) — его адрес
/// есть только в самом Data. Без второго поля проверить Proof нечем.
#[derive(Debug, Clone)]
pub struct ProofTransit<A> {
    /// Сосед, от которого пришёл Data ⇒ туда возвращать Proof.
    pub via: A,
    /// Адресат Data: по нему ищется ключ, которым проверяется Proof.
    pub dest_hash: [u8; ADDRESS_LEN],
}

/// Исход [`relay_proof`].
#[derive(Debug)]
pub enum ProofRelay<A> {
    /// Переслать эту копию соседу `via` (обратный путь Data).
    Send { proof: ProofPacket, via: A },
    /// Через нас этот Data не проходил либо запись уже потреблена.
    NoReversePath,
    /// Data проходил, но ключа его адресата у нас нет — проверить нечем.
    UnknownProver,
    /// Подпись не сошлась с ключом адресата — подделка.
    Unverified,
    /// Счётчик хопов исчерпан.
    HopLimit,
}

/// Решение о пересылке `Proof` транзитным узлом — **запись обратного пути
/// потребляется только после проверки подписи**.
///
/// **Что было.** Ветка Proof цикла узла снимала одноразовую запись первой
/// строкой. `packet_hash` вычисляет любой, кто слышал Data, так что один
/// поддельный Proof сжигал обратный путь, и настоящий уходил в «без обратного
/// пути, drop»: отправитель не получал подтверждения доставки.
///
/// **Порядок** — как у [`relay_link_proof`] (PKT-F14): запись есть → счётчик
/// хопов не исчерпан → ключ адресата Data есть → подпись сошлась → только
/// теперь `take`.
///
/// **Расхождение с RNS осознанное.** `Transport.py:2245-2256` подпись Proof на
/// транзите не смотрит: его гейт — «Proof пришёл с того интерфейса, куда ушёл
/// пакет». Мы одиночный Data флудим (`broadcast_except`), единственного
/// исходящего соседа нет, и вес несёт подпись.
///
/// **Цена честного отказа** та же, что у LP: ключа адресата в RAM нет —
/// Proof не пересылаем ([`ProofRelay::UnknownProver`]), запись остаётся для
/// следующей копии.
pub fn relay_proof<A: Clone>(
    table: &mut ReversePathTable<ProofTransit<A>>,
    proof: &ProofPacket,
    prover_of: impl FnOnce(&[u8; ADDRESS_LEN]) -> Option<min_identity::PublicIdentity>,
    now: Instant,
) -> ProofRelay<A> {
    let Some(transit) = table.peek(&proof.packet_hash, now).cloned() else {
        return ProofRelay::NoReversePath;
    };
    // `hops` вне подписи: исчерпанный счётчик тоже не вправе потребить
    // запись, а подпись пакета, который всё равно не уйдёт, не проверяем.
    let Some(relayed) = prepare_relayed_proof(proof) else {
        return ProofRelay::HopLimit;
    };
    let Some(prover) = prover_of(&transit.dest_hash) else {
        return ProofRelay::UnknownProver;
    };
    if !proof.verify(&prover) {
        return ProofRelay::Unverified;
    }
    table.take(&proof.packet_hash, now);
    ProofRelay::Send {
        proof: relayed,
        via: transit.via,
    }
}

// ───────────────────────────────────────────────────────────────────────────
// `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: детектор всплеска path-request'ов.
// ───────────────────────────────────────────────────────────────────────────

/// Порог частоты входящих `PathRequest` от ОДНОГО соседа, Гц.
///
/// Reference: `RNS/Interfaces/Interface.py::IC_PR_BURST_FREQ = 8`
/// (`should_ingress_limit_pr`). Число взято у эталона целиком, а не подобрано:
/// у нас нет своего замера продовых частот path-request'а, и выдумывать порог
/// там, где есть измеренный чужой, значит поставить литерал без источника.
///
/// Что порог означает для НАШЕЙ нагрузки: узел, разрешающий один адрес, шлёт
/// не больше `PATHFINDER_R + 1 = 2` запросов за `request_timeout_secs = 15`
/// (`config::PathfinderConfig`), то есть ≈0.13 Гц. Восемь герц — это ~60
/// одновременных разрешений с одного соседа, чего штатная работа не даёт.
pub const PATH_REQUEST_BURST_FREQ_HZ: f64 = 8.0;

/// Сколько ограничение держится после того, как частота упала ниже порога.
///
/// Reference: `IC_BURST_HOLD = 15` с. Гистерезис — не украшение: без него
/// поток, идущий ровно по порогу, включал бы и выключал лимитер на каждом
/// пакете, и половина всплеска проходила бы.
pub const PATH_REQUEST_BURST_HOLD: Duration = Duration::from_secs(15);

/// Возраст, после которого отсчёт выбывает из окна частоты.
///
/// Reference: `PR_FREQ_DECAY = 1 / PR_MINFREQ_HZ = 10` с.
pub const PATH_REQUEST_FREQ_DECAY: Duration = Duration::from_secs(10);

/// Глубина окна отсчётов. Reference: `IA_FREQ_SAMPLES = 48`.
pub const PATH_REQUEST_FREQ_SAMPLES: usize = 48;

/// Меньше этого числа отсчётов в окне — частота не считается вовсе.
///
/// Reference: `IC_DEQUE_MIN_SAMPLE = 2` при условии `n > MIN_SAMPLE`, то есть
/// эталон начинает считать с трёх. Смысл — не объявлять всплеском два запроса,
/// пришедших подряд: `n / span` на двух отсчётах произвольно велико.
pub const PATH_REQUEST_FREQ_MIN_SAMPLES: usize = 3;

/// Потолок отслеживаемых соседей. Тот же, что у [`REVERSE_PATH_CAP`] и
/// [`TAG_CACHE_CAP`], и по той же причине: ключ приходит из транспорта, но на
/// `auto_iface` его младшие биты выбирает сам отправитель
/// (`ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`), поэтому карта обязана
/// иметь предел. Вытеснение — старейшего по последнему обращению.
pub const PATH_REQUEST_MAX_SOURCES: usize = REVERSE_PATH_CAP;

/// Окно частоты одного соседа плюс состояние гистерезиса.
struct PathRequestSource {
    /// Моменты приёма — не-дублирующихся `PathRequest`, см.
    /// [`PathRequestRelayLimiter::should_relay`].
    samples: std::collections::VecDeque<Instant>,
    /// Момент включения ограничения; `None` — ограничение выключено.
    burst_since: Option<Instant>,
    /// Для вытеснения при переполнении карты.
    last_seen: Instant,
}

/// `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: ограничитель ретрансляции
/// `PathRequest`, ключуемый на СОСЕДЕ, от которого запрос пришёл.
///
/// # Зачем
///
/// Уникальный `(target_hash, tag)` давал безусловный `broadcast_except` всем
/// соседям. `tag` — 16 байт, выбирает отправитель, подписи у `PathRequest`
/// нет, поэтому повтор запроса не стоит ничего, а покупает по одной
/// ретрансляции у КАЖДОГО узла меша. Замер (`min-sim`,
/// `tests/path_request_storm.rs`, линия из 8 узлов, 5 seed'ов): **8.00
/// ретрансляции на один запрос**, и величина линейна по темпу атакующего —
/// удвоение числа запросов дало ×1.99.
///
/// # Почему детектор ВСПЛЕСКА, а не квота
///
/// Соседняя строка бэклога `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`
/// описывает дефект квоты: ограничитель визиток — фиксированное окно
/// (10 за 60 с, `announce_rate::PER_ORIGINATOR_ANNOUNCE_CAPACITY`), и всё
/// сверх квоты он ДРОПАЕТ. У квоты два следствия, и оба здесь не нужны:
///
/// 1. Квоту забирает тот, кто быстрее. Поток в 10 Гц выбирает окно за
///    секунды, и медленный легитимный сосед, попавший в ту же корзину,
///    получает ноль до конца окна. Детектор всплеска не срабатывает вовсе,
///    пока частота ниже порога, поэтому штатный трафик он не трогает — не
///    «трогает мало», а не трогает.
/// 2. Дропнутая визитка невосстановима: следующей может не быть 240 с, и
///    маршрут к новому адресату стирается. Дропнутый `PathRequest` —
///    запрос, и он повторяется по построению, со СВЕЖИМ тегом
///    (`pathfinder::random_tag`, `PATHFINDER_R`), то есть повтор не упирается
///    ни в наш дедуп, ни в чужую память. Именно поэтому здесь дроп допустим,
///    а там нет.
///
/// # Что остаётся ценой, и это замерено, а не предположено
///
/// Ограничение — на СОСЕДА, поэтому поток одного соседа не запирает
/// остальных: у узла, соседнего и с атакующим, и с легитимным источником,
/// легитимные запросы проходят полностью (замер: 5 из 5 на всех seed'ах).
/// Глубже по цепочке различитель пропадает — там оба потока приходят от
/// ОДНОГО соседа-ретранслятора, и первые несколько запросов всплеска,
/// успевшие пройти до срабатывания детектора, включают его и у следующего
/// узла. Число этой цены снимается тем же тестом (`legit_far`) и стоит в его
/// шапке; лечится оно не здесь, а тем, что запрос повторяется.
///
/// # Реализация
///
/// Зеркалит `Interface.should_ingress_limit_pr` эталона: скользящее окно
/// отметок времени, частота `n / span`, включение при превышении порога,
/// выключение — только когда частота упала И прошёл [`PATH_REQUEST_BURST_HOLD`].
///
/// Отличий от эталона два, оба намеренные:
/// - эталон выбрасывает по ОДНОМУ просроченному отсчёту за вызов, здесь
///   выбрасываются все — иначе частота ещё долго считается по окну, которого
///   уже нет, и отвечает не на тот вопрос;
/// - эталон в вызове, который снимает ограничение, всё равно отвечает
///   «ограничивать»; здесь такой запрос проходит. Лишний дроп на хвосте
///   всплеска ничего не охраняет.
pub struct PathRequestRelayLimiter<A> {
    sources: HashMap<A, PathRequestSource>,
    burst_freq_hz: f64,
    hold: Duration,
    decay: Duration,
    max_samples: usize,
    min_samples: usize,
    max_sources: usize,
}

impl<A: Copy + Eq + std::hash::Hash> Default for PathRequestRelayLimiter<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Copy + Eq + std::hash::Hash> PathRequestRelayLimiter<A> {
    pub fn new() -> Self {
        Self {
            sources: HashMap::new(),
            burst_freq_hz: PATH_REQUEST_BURST_FREQ_HZ,
            hold: PATH_REQUEST_BURST_HOLD,
            decay: PATH_REQUEST_FREQ_DECAY,
            max_samples: PATH_REQUEST_FREQ_SAMPLES,
            min_samples: PATH_REQUEST_FREQ_MIN_SAMPLES,
            max_sources: PATH_REQUEST_MAX_SOURCES,
        }
    }

    /// Тестовая инъекция порогов — production-call всегда [`Self::new`].
    pub fn with_thresholds(burst_freq_hz: f64, hold: Duration, decay: Duration) -> Self {
        Self {
            burst_freq_hz,
            hold,
            decay,
            ..Self::new()
        }
    }

    /// Ретранслировать ли `PathRequest`, пришедший от `from` в момент `now`?
    ///
    /// Зовётся **после** дедупа по `(target_hash, tag)` и только для новых
    /// запросов: копия, вернувшаяся по петле, не есть новая нагрузка от
    /// соседа, и заряжать её значило бы считать степень узла темпом
    /// атакующего — в меше степени `d` каждый запрос приходит `d` раз.
    pub fn should_relay(&mut self, from: A, now: Instant) -> bool {
        let max_samples = self.max_samples;
        let decay = self.decay;
        let min_samples = self.min_samples;
        let burst_freq_hz = self.burst_freq_hz;
        let hold = self.hold;

        if !self.sources.contains_key(&from) && self.sources.len() >= self.max_sources {
            evict_oldest(&mut self.sources, |s: &PathRequestSource| s.last_seen);
        }
        let source = self
            .sources
            .entry(from)
            .or_insert_with(|| PathRequestSource {
                samples: std::collections::VecDeque::with_capacity(max_samples),
                burst_since: None,
                last_seen: now,
            });
        source.last_seen = now;
        if source.samples.len() == max_samples {
            source.samples.pop_front();
        }
        source.samples.push_back(now);
        while source
            .samples
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > decay)
        {
            source.samples.pop_front();
        }

        let freq = source.frequency_hz(now, min_samples);
        match source.burst_since {
            Some(since) => {
                if freq < burst_freq_hz && now.saturating_duration_since(since) > hold {
                    source.burst_since = None;
                    true
                } else {
                    false
                }
            }
            None => {
                if freq > burst_freq_hz {
                    source.burst_since = Some(now);
                    false
                } else {
                    true
                }
            }
        }
    }

    /// Сколько соседей отслеживается (для тестов потолка).
    pub fn tracked_sources(&self) -> usize {
        self.sources.len()
    }

    /// Ограничен ли сейчас этот сосед — только для тестов и логов; решение
    /// принимает [`Self::should_relay`].
    pub fn is_limiting(&self, from: &A) -> bool {
        self.sources
            .get(from)
            .is_some_and(|s| s.burst_since.is_some())
    }
}

impl PathRequestSource {
    /// `n / span` по окну. Меньше `min_samples` отсчётов — ноль: на двух
    /// подряд пришедших запросах отношение произвольно велико и всплеском не
    /// является.
    fn frequency_hz(&self, now: Instant, min_samples: usize) -> f64 {
        if self.samples.len() < min_samples {
            return 0.0;
        }
        let Some(oldest) = self.samples.front() else {
            return 0.0;
        };
        let span = now.saturating_duration_since(*oldest).as_secs_f64();
        if span <= 0.0 {
            return 0.0;
        }
        self.samples.len() as f64 / span
    }
}

/// Состояние, которое нужно ТОЛЬКО релею: три dedup-окна, tag-кеш, обратные
/// пути и собственный transport_id.
///
/// До этого семь отдельных локалей жили среди 63 локалей `node_loop` (50 из
/// них `mut`) и тянулись через весь arm `select!` на 3150 строк. Собранные в
/// одну структуру, они дают релей-коду ровно то, что ему нужно, вместо всего
/// окружения цикла.
pub struct RelayState<A> {
    pub tag_cache: TagCache,
    /// `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: ограничитель ретрансляции
    /// path-request'ов, ключ — сосед-источник.
    pub path_request_rl: PathRequestRelayLimiter<A>,
    /// Подавление дублей relay'а LinkRequest (`SIM-FIND-13`).
    pub lr_dedup: PacketDedup,
    /// Подавление дублей relay'а Data (`SIM-FIND-10`).
    pub data_dedup: PacketDedup,
    /// Подавление дублей relay'а визиток (`ANNOUNCE-A6`).
    pub announce_dedup: PacketDedup,
    /// Обратные пути для Link-транзита (`SIM-FIND-10`).
    pub link_table: ReversePathTable<LinkTransit<A>>,
    /// Путь Link'а под весь его трафик (`SIM-FIND-13 S2`).
    pub link_paths: LinkPathTable<A>,
    /// Обратные пути для Proof: `packet_hash` одиночного Data → сосед и
    /// адресат (`PROOF-BURNS-REVERSE-PATH-UNVERIFIED`).
    pub reverse_table: ReversePathTable<ProofTransit<A>>,
    /// Адрес этого узла — подставляется в transport_id релеенного пакета.
    pub our_transport_id: [u8; ADDRESS_LEN],
}

impl<A: Copy + Eq + std::hash::Hash> RelayState<A> {
    pub fn new(our_transport_id: [u8; ADDRESS_LEN]) -> Self {
        Self {
            tag_cache: TagCache::new(),
            path_request_rl: PathRequestRelayLimiter::new(),
            lr_dedup: PacketDedup::new(LR_RELAY_MEMORY_TTL),
            data_dedup: PacketDedup::new(DATA_RELAY_MEMORY_TTL),
            announce_dedup: PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL),
            link_table: ReversePathTable::new(REVERSE_PATH_TTL),
            link_paths: LinkPathTable::new(LINK_PATH_TTL),
            reverse_table: ReversePathTable::new(REVERSE_PATH_TTL),
            our_transport_id,
        }
    }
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

    /// `TAGCACHE-HAS-NO-CAP`: ключ `(target_hash, tag)` целиком выбирает
    /// отправитель path-request'а, поэтому без потолка карта росла ровно
    /// столько, сколько сосед успевал слать за TTL. Прибор — рост карты на
    /// заведомо большем числе уникальных ключей, чем потолок.
    #[test]
    fn tag_cache_is_capped() {
        let cap = 8;
        let mut c = TagCache::with_ttl_and_cap(TAG_CACHE_TTL, cap);
        let t0 = Instant::now();
        let mut accepted = 0usize;
        for i in 0..1000u32 {
            let mut target = [0u8; ADDRESS_LEN];
            target[..4].copy_from_slice(&i.to_be_bytes());
            if c.try_record(target, [7; TAG_LEN], t0) {
                accepted += 1;
            }
            assert!(
                c.len() <= cap,
                "карта переросла потолок на итерации {i}: {}",
                c.len()
            );
        }
        // Справка об исполнении: путь вставки пройден каждой из 1000 итераций,
        // то есть потолок держали не «ноль попыток», а тысяча.
        assert_eq!(
            accepted, 1000,
            "все ключи уникальны — каждый прошёл вставку"
        );
        assert_eq!(c.len(), cap, "карта стоит ровно на потолке");
    }

    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: истечение читается у своей записи,
    /// а не полным проходом карты. Решение при этом прежнее — запись за
    /// пределами TTL снова релеится.
    #[test]
    fn packet_dedup_expired_entry_is_relayed_again_without_gc() {
        let mut d = PacketDedup::new(Duration::from_secs(10));
        let t0 = Instant::now();
        assert!(d.try_record([1; 16], 3, t0));
        // Зазор здесь обязан быть МЕНЬШЕ `SAME_HOPS_RELAY_GAP` (500 мс): на том
        // же расстоянии и позже зазора повтор пропускается НАМЕРЕННО — это
        // ретрансмит инициатора, а не петля (инвариант при константе). Взять
        // здесь секунду значило бы мерить не дедуп, а то самое правило.
        assert!(
            !d.try_record([1; 16], 3, t0 + Duration::from_millis(100)),
            "внутри TTL и внутри зазора — дубликат"
        );
        assert!(
            d.try_record([1; 16], 3, t0 + Duration::from_secs(11)),
            "за TTL запись обязана читаться как новая, без явного gc"
        );
    }

    #[test]
    fn packet_dedup_is_capped() {
        let mut d = PacketDedup::new(Duration::from_secs(600));
        let t0 = Instant::now();
        for i in 0..(REVERSE_PATH_CAP as u32 + 500) {
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&i.to_be_bytes());
            assert!(d.try_record(key, 1, t0), "ключ {i} уникален");
            assert!(d.len() <= REVERSE_PATH_CAP);
        }
        assert_eq!(d.len(), REVERSE_PATH_CAP);
    }

    // ─── RELAY-DOES-NOT-CHECK-MTU ───────────────────────────────────────────

    fn data_with_token(len: usize) -> DataPacket {
        DataPacket::new([9; ADDRESS_LEN], vec![0xAB; len], 0x00)
    }

    /// Превышение бюджета **видно** — и ровно на границе, а не «где-то около».
    ///
    /// Обе половины обязательны. Кадр ровно по потолку обязан молчать: иначе
    /// зеленела бы функция, объявляющая негабаритным вообще всё. Кадр на байт
    /// больше обязан назвать длину: иначе зеленела бы функция, не считающая
    /// ничего.
    #[test]
    fn oversize_is_seen_exactly_at_the_budget_edge() {
        let our = [1; ADDRESS_LEN];
        let base = prepare_relayed_data(&data_with_token(0), our)
            .expect("пустой пакет обязан пройти")
            .wire_len();
        let room = min_packet::mtu::RELAYED_WIRE_MAX - base;

        let exact = prepare_relayed_data(&data_with_token(room), our)
            .expect("кадр ровно по бюджету проходит");
        assert_eq!(exact.wire_len(), min_packet::mtu::RELAYED_WIRE_MAX);
        assert_eq!(
            oversize_for_relay(&exact),
            None,
            "ровно по бюджету — не негабарит"
        );

        // На байт больше бюджета `prepare_relayed_data` теперь роняет кадр
        // (см. `oversize_data_is_dropped_now_that_the_pq_handshake_routes_via_resource`
        // ниже) — `oversize_for_relay` здесь проверяется на копии, собранной
        // вручную той же сборкой, какую `prepare_relayed_data` делает изнутри
        // до своего решения ронять.
        let mut over = data_with_token(room + 1);
        over.hops = over.hops.saturating_add(1);
        over.transport_id = Some(our);
        assert_eq!(
            oversize_for_relay(&over),
            Some(min_packet::mtu::RELAYED_WIRE_MAX + 1),
            "на байт больше бюджета — негабарит, и длина названа"
        );
        assert!(
            prepare_relayed_data(&data_with_token(room + 1), our).is_none(),
            "негабарит теперь дропается на релее"
        );
    }

    /// Негабаритный Data **дропается** на релее — блокер снят.
    ///
    /// `RELAY-DOES-NOT-CHECK-MTU` (R): последний легитимный источник
    /// негабарита на этом пути, 1-1 PQXDH/MLS handshake поверх Link'а
    /// (BUNDLE_REQUEST/RESPONSE_AND_KP/WELCOME), больше НЕ идёт сырым
    /// relayed-кадром — негабаритные стадии уходят Resource'ом по уже
    /// поднятому Link'у (`node::send_ratchet_stage`,
    /// `ratchet_session::wrap_handshake_resource`), тем же приёмом, что
    /// групповая мета сняла раньше (`3f96fc1`). Раскладка длины и история
    /// блокера — `tests/relay_mtu_ceiling_blocker.rs`.
    ///
    /// Рука краснеет, если дроп когда-нибудь уберут, не сняв замену: тогда
    /// негабаритный кадр снова начнёт ретранслироваться сырым, минуя Resource.
    #[test]
    fn oversize_data_is_dropped_now_that_the_pq_handshake_routes_via_resource() {
        let our = [1; ADDRESS_LEN];
        // 4040 Б — не круглое число: столько весила групповая мета одним
        // кадром до сегментации. Класс кадра прежний — длина как длина.
        let welcome_sized = data_with_token(4040);
        assert!(
            prepare_relayed_data(&welcome_sized, our).is_none(),
            "негабарит дропается: легитимный трафик такой длины релеем больше \
             не проносится сырым"
        );
        // 64 КиБ — за пределами любого легитимного кадра. Тоже дропается.
        assert!(prepare_relayed_data(&data_with_token(64 * 1024), our).is_none());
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

    /// AUDIT-4: a card that fits the receive cap (`MAX_APP_DATA_LEN` = 512)
    /// can still be past the wire once a relay adds its transport id. Such a
    /// copy is not sent; one that fits still is.
    #[test]
    fn relay_announce_refuses_a_copy_past_the_wire() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let fat = AnnouncePacket::build(
            &id,
            &dest,
            [3u8; 10],
            &vec![b'x'; min_packet::announce::MAX_APP_DATA_LEN],
        );
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        match relay_announce(&fat, [1; ADDRESS_LEN], None, &mut d, Instant::now()) {
            AnnounceRelay::Oversize { len } => {
                assert!(len > min_packet::mtu::RELAYED_WIRE_MAX, "{len}")
            }
            other => panic!("expected Oversize, got {other:?}"),
        }
        let (slim, _) = announce_of(&id, 0);
        assert!(is_send(&relay_announce(
            &slim,
            [1; ADDRESS_LEN],
            None,
            &mut d,
            Instant::now()
        )));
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

    /// TASK-195: hops in an LR are not signed, so a replayed LR with fewer
    /// hops from another neighbour passes the dedup. Once the verified LP has
    /// laid the responder side, the initiator side is fixed: the replay must
    /// not turn the Link's traffic toward the replayer.
    #[test]
    fn an_established_link_path_keeps_its_initiator_side() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Responder, 20, t0);
        let t1 = t0 + Duration::from_secs(1);
        t.record(L1, LinkSide::Initiator, 66, t1);
        assert_eq!(t.next_hop(&L1, &20, t1), Some(10));
        assert_eq!(
            t.next_hop(&L1, &66, t1),
            None,
            "the replayer is off the path"
        );
    }

    /// Control for TASK-195: before the LP, a repeated LR (the initiator's
    /// retry after a lost LP) still moves the initiator side.
    #[test]
    fn a_pending_link_path_follows_the_repeated_lr() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Initiator, 30, t0 + Duration::from_secs(1));
        t.record(L1, LinkSide::Responder, 20, t0 + Duration::from_secs(1));
        assert_eq!(t.next_hop(&L1, &20, t0 + Duration::from_secs(1)), Some(30));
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

    // ---- PROOF-BURNS-REVERSE-PATH-UNVERIFIED: Proof проверяется до `take` ----

    const DATA_DEST: [u8; ADDRESS_LEN] = [0x24; ADDRESS_LEN];
    const DATA_HASH: [u8; TRUNCATED_HASH_LEN] = [0xAB; TRUNCATED_HASH_LEN];

    /// Сцена транзита: одиночный Data к `DATA_DEST` прошёл через нас от
    /// соседа 7. Возвращает таблицу и получателя, который подпишет Proof.
    fn proof_transit_scene(now: Instant) -> (ReversePathTable<ProofTransit<u8>>, PrivateIdentity) {
        let mut table = ReversePathTable::new(REVERSE_PATH_TTL);
        table.record(
            DATA_HASH,
            ProofTransit {
                via: 7,
                dest_hash: DATA_DEST,
            },
            now,
        );
        (table, PrivateIdentity::generate())
    }

    fn key_of(
        recipient: &PrivateIdentity,
    ) -> impl FnOnce(&[u8; ADDRESS_LEN]) -> Option<min_identity::PublicIdentity> + '_ {
        |dest| (*dest == DATA_DEST).then(|| recipient.public())
    }

    #[test]
    fn forged_data_proof_does_not_burn_the_reverse_path() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        // `packet_hash` вычисляет любой, кто слышал Data; подписать его
        // ключом получателя — нет.
        let forger = PrivateIdentity::generate();
        let forged = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Packet, &forger);
        let genuine = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Packet, &recipient);

        let forged_out = relay_proof(&mut table, &forged, key_of(&recipient), now);
        let genuine_out = relay_proof(&mut table, &genuine, key_of(&recipient), now);

        assert!(
            matches!(forged_out, ProofRelay::Unverified),
            "подделка: {forged_out:?}"
        );
        assert!(
            matches!(genuine_out, ProofRelay::Send { via: 7, .. }),
            "настоящий Proof после подделки: {genuine_out:?}"
        );
    }

    #[test]
    fn genuine_proof_is_relayed_once() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        let genuine = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Lxmf, &recipient);

        let first = relay_proof(&mut table, &genuine, key_of(&recipient), now);
        let second = relay_proof(&mut table, &genuine, key_of(&recipient), now);

        match first {
            ProofRelay::Send { proof, via: 7 } => assert_eq!(proof.hops, genuine.hops + 1),
            other => panic!("настоящий Proof: {other:?}"),
        }
        assert!(
            matches!(second, ProofRelay::NoReversePath),
            "дубль ответа: {second:?}"
        );
    }

    #[test]
    fn proof_with_unknown_recipient_key_keeps_the_entry() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        let genuine = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Packet, &recipient);

        let blind = relay_proof(&mut table, &genuine, |_| None, now);
        let seen = relay_proof(&mut table, &genuine, key_of(&recipient), now);

        assert!(
            matches!(blind, ProofRelay::UnknownProver),
            "без ключа: {blind:?}"
        );
        assert!(
            matches!(seen, ProofRelay::Send { via: 7, .. }),
            "ключ появился: {seen:?}"
        );
    }

    #[test]
    fn exhausted_hops_do_not_burn_the_reverse_path() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        let genuine = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Packet, &recipient);
        let mut exhausted = genuine.clone();
        exhausted.hops = MAX_HOPS;

        let dropped = relay_proof(&mut table, &exhausted, key_of(&recipient), now);
        let relayed = relay_proof(&mut table, &genuine, key_of(&recipient), now);

        assert!(
            matches!(dropped, ProofRelay::HopLimit),
            "исчерпанный счётчик: {dropped:?}"
        );
        assert!(
            matches!(relayed, ProofRelay::Send { via: 7, .. }),
            "настоящий Proof после исчерпанного: {relayed:?}"
        );
    }

    #[test]
    fn proof_without_transit_has_no_reverse_path() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        let other = ProofPacket::build([0xCD; 16], min_packet::ProofKind::Packet, &recipient);
        assert!(matches!(
            relay_proof(&mut table, &other, key_of(&recipient), now),
            ProofRelay::NoReversePath
        ));
    }

    // ---- PKT-F14: транзит проверяет LinkProof до того, как правит таблицы ----

    const RESPONDER_DEST: [u8; ADDRESS_LEN] = [0x42; ADDRESS_LEN];

    /// Настоящий classic-LP отвечающего. Транскрипт строится не «как в
    /// relay.rs», а как его строит сам отвечающий (`handlers.rs`); проверка
    /// на не-цикличность — тест
    /// [`genuine_proof_is_accepted_by_both_transit_and_initiator`], где ТОТ ЖЕ
    /// LP скармливается конечной точке.
    fn genuine_classic_lp(lr: &LinkRequest, responder: &PrivateIdentity) -> LinkProof {
        let link_id = min_packet::compute_link_id(lr);
        let ephemeral = PrivateIdentity::generate();
        let responder_x25519_pub = ephemeral.public().encryption_pub_bytes();
        let responder_ed25519 = responder.public().sign_pub_bytes();
        let signalling =
            min_packet::signalling_bytes(min_packet::RNS_MTU, min_packet::SIGNALLING_MODE);
        let signed = min_packet::signed_data_for_proof(
            &link_id,
            &responder_x25519_pub,
            &responder_ed25519,
            Some(&signalling),
        );
        LinkProof {
            link_id,
            hops: 0,
            signature: responder.sign(&signed),
            responder_x25519_pub,
            signalling: Some(signalling),
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        }
    }

    /// Сцена транзита: инициатор шлёт LR к `responder`, LR прошёл через нас от
    /// соседа 7. Возвращает `(lr, responder-identity, запись link_table)`.
    fn transit_scene() -> (LinkRequest, PrivateIdentity, LinkTransit<u8>) {
        let responder = PrivateIdentity::generate();
        let built = crate::link_initiator::build_direct_link_request(
            RESPONDER_DEST,
            responder.public().to_bytes(),
        );
        let transit = LinkTransit {
            via: 7u8,
            dest_hash: RESPONDER_DEST,
        };
        (built.lr, responder, transit)
    }

    /// Ядро F14: подделать LP мог кто угодно в радиусе. `link_id` считается по
    /// полям широковещательного LR, подпись раньше не смотрелась вовсе — то
    /// есть годилась пустая. Теперь это `Unverified`.
    #[test]
    fn forged_link_proof_is_rejected() {
        let (lr, responder, transit) = transit_scene();
        let attacker_lp = LinkProof {
            // всё, что нужно атакующему, он взял из услышанного LR
            link_id: min_packet::compute_link_id(&lr),
            hops: 0,
            signature: [0u8; 64],
            responder_x25519_pub: [0xAA; 32],
            signalling: Some(min_packet::signalling_bytes(
                min_packet::RNS_MTU,
                min_packet::SIGNALLING_MODE,
            )),
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        };
        assert!(matches!(
            relay_link_proof(&attacker_lp, Some(&transit), Some(&responder.public())),
            LinkProofRelay::Unverified
        ));
    }

    /// Вторая половина цены F14: подделка не должна СЖИГАТЬ одноразовую запись
    /// обратного пути. Иначе настоящий LP уходит в «без пути, drop», и сессия
    /// не поднимается вовсе — отказ с одного пакета.
    #[test]
    fn forged_proof_does_not_burn_the_reverse_path() {
        let (lr, responder, transit) = transit_scene();
        let mut table: ReversePathTable<LinkTransit<u8>> = ReversePathTable::new(REVERSE_PATH_TTL);
        let link_id = min_packet::compute_link_id(&lr);
        let now = Instant::now();
        table.record(link_id, transit, now);

        let forged = LinkProof {
            link_id,
            hops: 0,
            signature: [0u8; 64],
            responder_x25519_pub: [0xAA; 32],
            signalling: Some(min_packet::signalling_bytes(
                min_packet::RNS_MTU,
                min_packet::SIGNALLING_MODE,
            )),
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        };
        // Порядок как в узле: peek (не потребляя) → решение → только на Send take.
        let peeked = table.peek(&link_id, now).cloned();
        assert!(matches!(
            relay_link_proof(&forged, peeked.as_ref(), Some(&responder.public())),
            LinkProofRelay::Unverified
        ));
        assert_eq!(table.len(), 1, "подделка не потребляет запись");

        let genuine = genuine_classic_lp(&lr, &responder);
        let peeked = table.peek(&link_id, now).cloned();
        assert!(matches!(
            relay_link_proof(&genuine, peeked.as_ref(), Some(&responder.public())),
            LinkProofRelay::Send { via: 7, .. }
        ));
    }

    /// Не-цикличность: ТОТ ЖЕ байт-в-байт LP обязан приниматься и транзитом, и
    /// конечной точкой. Если транскрипт транзита разъедется с транскриптом
    /// инициатора, тест упадёт на одной из половин.
    #[test]
    fn genuine_proof_is_accepted_by_both_transit_and_initiator() {
        let responder = PrivateIdentity::generate();
        let built = crate::link_initiator::build_direct_link_request(
            RESPONDER_DEST,
            responder.public().to_bytes(),
        );
        let lp = genuine_classic_lp(&built.lr, &responder);
        let transit = LinkTransit {
            via: 7u8,
            dest_hash: RESPONDER_DEST,
        };
        assert!(matches!(
            relay_link_proof(&lp, Some(&transit), Some(&responder.public())),
            LinkProofRelay::Send { .. }
        ));
        assert!(
            crate::link_initiator::complete_initiated_link(&built.pending, &lp).is_some(),
            "конечная точка обязана принять тот же LP"
        );
    }

    /// PQ-LP (S6-A4/S8c-6) несёт ML-KEM ciphertext, и подпись сделана над ДРУГИМ
    /// транскриптом. Транзит выбирает вариант по самому пакету — конечная точка
    /// по тому, какой Link она затевала.
    #[test]
    fn genuine_pq_proof_is_accepted_by_transit() {
        let responder = PrivateIdentity::generate();
        let built = crate::pq_link::build_pq_link_request(
            RESPONDER_DEST,
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let (lp, _) = crate::pq_link::respond_pq_link(&built.lr, &responder).expect("respond");
        let transit = LinkTransit {
            via: 3u8,
            dest_hash: RESPONDER_DEST,
        };
        assert!(matches!(
            relay_link_proof(&lp, Some(&transit), Some(&responder.public())),
            LinkProofRelay::Send { via: 3, .. }
        ));
    }

    /// Через нас LR не проходил — мы не на цепочке, пересылать нечего и некуда.
    #[test]
    fn link_proof_without_transit_entry_is_dropped() {
        let (lr, responder, _) = transit_scene();
        let lp = genuine_classic_lp(&lr, &responder);
        assert!(matches!(
            relay_link_proof::<u8>(&lp, None, Some(&responder.public())),
            LinkProofRelay::NoReversePath
        ));
    }

    /// Ключей отвечающего нет — проверить нечем. Честный отказ, а не «пропустим
    /// на всякий случай»: RNS в этом месте (`Identity.recall` → `None`) тоже
    /// не транспортирует LP.
    #[test]
    fn link_proof_from_unknown_responder_is_dropped() {
        let (lr, responder, transit) = transit_scene();
        let lp = genuine_classic_lp(&lr, &responder);
        assert!(matches!(
            relay_link_proof(&lp, Some(&transit), None),
            LinkProofRelay::UnknownResponder
        ));
    }

    /// Подпись сделана НЕ тем, чей адрес стоял в LR: сосед-самозванец
    /// подписывает своим настоящим ключом. Проверка идёт против ключа
    /// адресата, поэтому не проходит.
    #[test]
    fn link_proof_signed_by_another_identity_is_rejected() {
        let (lr, responder, transit) = transit_scene();
        let impostor = PrivateIdentity::generate();
        let lp = genuine_classic_lp(&lr, &impostor);
        assert!(matches!(
            relay_link_proof(&lp, Some(&transit), Some(&responder.public())),
            LinkProofRelay::Unverified
        ));
    }

    /// `peek` не потребляет, `take` потребляет — иначе проверка «до» была бы
    /// невозможна, а одноразовость записи перестала бы подавлять дубли ответа.
    #[test]
    fn peek_does_not_consume_take_does() {
        let mut table: ReversePathTable<u8> = ReversePathTable::new(REVERSE_PATH_TTL);
        let now = Instant::now();
        table.record([9; TRUNCATED_HASH_LEN], 5u8, now);
        assert_eq!(table.peek(&[9; TRUNCATED_HASH_LEN], now), Some(&5u8));
        assert_eq!(table.len(), 1);
        assert_eq!(table.take(&[9; TRUNCATED_HASH_LEN], now), Some(5u8));
        assert!(table.is_empty());
        assert_eq!(table.peek(&[9; TRUNCATED_HASH_LEN], now), None);
    }

    // ---- PKT-F15: ответ на чужой path-request из своей таблицы ----

    const US: [u8; ADDRESS_LEN] = [0xEE; ADDRESS_LEN];

    fn path_request_for(
        target: [u8; ADDRESS_LEN],
        requestor: Option<[u8; ADDRESS_LEN]>,
    ) -> PathRequest {
        PathRequest {
            target_hash: target,
            tag: [0x11; TAG_LEN],
            transport_id: requestor,
            hops: 0,
        }
    }

    /// Таблица с путём к автору визитки, заведённая штатным приёмом announce.
    fn table_with_path(announce: &AnnouncePacket) -> min_path::PathTable {
        let mut t = min_path::PathTable::new();
        let pub_id = announce.verify(None).expect("тестовая визитка валидна");
        t.record(announce, pub_id);
        t
    }

    /// Ядро F15: узел, который сам не адресат, отдаёт путь из своей таблицы.
    /// Ответ — ре-эмиссия СОХРАНЁННОЙ визитки: `hops + 1`, наш `transport_id`,
    /// авторская подпись нетронута.
    #[test]
    fn path_answer_reemits_the_cached_card() {
        let card = fake_announce(2);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, None);

        let PathAnswer::Send(wire) =
            path_answer_from_table(&pr, table.get(&card.destination_hash), US)
        else {
            panic!("путь известен ⇒ обязаны ответить");
        };
        let answer = AnnouncePacket::from_bytes(&wire).expect("ответ парсится");
        assert_eq!(answer.destination_hash, card.destination_hash);
        assert_eq!(answer.hops, 3, "ре-эмиссия = ещё один хоп");
        assert_eq!(answer.transport_id, Some(US));
        assert_eq!(answer.signature, card.signature, "подпись авторская");
    }

    /// Не-цикличность: ответ обязан оставаться ПРОВЕРЯЕМОЙ визиткой. Если бы
    /// ре-эмиссия пересобирала пакет, а не переносила авторские байты, verify
    /// у получателя развалился бы — и узнали бы мы об этом только в сети.
    #[test]
    fn path_answer_still_verifies_as_a_genuine_card() {
        let card = fake_announce(0);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, None);

        let PathAnswer::Send(wire) =
            path_answer_from_table(&pr, table.get(&card.destination_hash), US)
        else {
            panic!("путь известен ⇒ обязаны ответить");
        };
        let answer = AnnouncePacket::from_bytes(&wire).expect("ответ парсится");
        assert!(
            answer.verify(None).is_ok(),
            "ре-эмитированная визитка обязана проходить verify"
        );
    }

    /// Пути нет — отвечать нечем. Это не ошибка, а норма для узла, который
    /// адресата не знает: запрос уходит дальше флудом, как и раньше.
    #[test]
    fn path_answer_without_path_is_unknown() {
        let pr = path_request_for([0x77; ADDRESS_LEN], None);
        assert!(matches!(
            path_answer_from_table(&pr, None, US),
            PathAnswer::Unknown
        ));
    }

    /// Путь подняли из disk-snapshot'а — визитки там нет. Честный отказ:
    /// собрать её заново нельзя, подпись авторская.
    #[test]
    fn path_answer_refuses_when_card_was_not_cached() {
        let card = fake_announce(1);
        let pub_id = card.verify(None).unwrap();
        let mut table = min_path::PathTable::new();
        table.seed(
            card.destination_hash,
            min_path::PathEntry {
                public_identity: pub_id,
                hops: 1,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: Instant::now(),
                announce_wire: None,
            },
        );
        let pr = path_request_for(card.destination_hash, None);
        assert!(matches!(
            path_answer_from_table(&pr, table.get(&card.destination_hash), US),
            PathAnswer::NoCachedAnnounce
        ));
    }

    /// Спрашивает тот, ЧЕРЕЗ кого лежит наш путь к цели. Отвечать ему нашим
    /// путём — рассказывать ему про него самого (RNS `Transport.py:2947`).
    #[test]
    fn path_answer_not_returned_to_our_own_next_hop() {
        let mut card = fake_announce(1);
        card.transport_id = Some([0xAB; ADDRESS_LEN]);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, Some([0xAB; ADDRESS_LEN]));
        assert!(matches!(
            path_answer_from_table(&pr, table.get(&card.destination_hash), US),
            PathAnswer::RequestorIsNextHop
        ));
    }

    /// Сохранённая визитка на потолке хопов: ре-эмитировать нечего, иначе мы
    /// сами породили бы пакет за пределом счётчика.
    #[test]
    fn path_answer_refuses_at_hop_limit() {
        let card = fake_announce(MAX_HOPS);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, None);
        assert!(matches!(
            path_answer_from_table(&pr, table.get(&card.destination_hash), US),
            PathAnswer::Unusable
        ));
    }

    /// Соседи не размножают ответ из таблицы — но **уже не даром**, и подмена
    /// механизма здесь принципиальна.
    ///
    /// Раньше подавление было побочным эффектом: ответ был побайтово той же
    /// визиткой, и сосед узнавал его по ключу дедупа. `PATH-RESPONSE-CONTEXT`
    /// этот эффект снял — `compute_packet_hash` хеширует контекст-байт, и
    /// помеченный ответ даёт ДРУГОЙ ключ (это доказывает
    /// `marking_the_answer_breaks_the_free_dedup_suppression` ниже). Держит
    /// теперь явная проверка `is_path_response`, как в RNS.
    #[test]
    fn path_answer_is_not_rebroadcast_by_neighbours() {
        let card = fake_announce(1);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, None);
        let PathAnswer::Send(wire) =
            path_answer_from_table(&pr, table.get(&card.destination_hash), US)
        else {
            panic!("путь известен");
        };

        // Сосед уже видел эту визитку на расстоянии 1 хопа.
        let mut dedup = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let seen = prepare_relayed_announce(&card, [0x01; ADDRESS_LEN]).unwrap();
        assert!(dedup.try_record(
            min_packet::compute_packet_hash(&seen.to_bytes()).unwrap(),
            card.hops,
            t0
        ));

        let answer = AnnouncePacket::from_bytes(&wire).unwrap();
        assert!(answer.is_path_response, "ответ обязан нести контекст 0x0B");
        assert!(
            matches!(
                relay_announce(&answer, [0x02; ADDRESS_LEN], None, &mut dedup, t0),
                AnnounceRelay::PathResponse
            ),
            "ответ из таблицы соседи ретранслировать не должны — и причина \
             обязана быть названной, а не совпадением ключей дедупа"
        );
    }

    /// **Замер, из-за которого плечо подавления обязано ехать тем же коммитом.**
    /// Пометка ответа контекстом `0x0B` меняет его `packet_hash`, потому что
    /// хешируется хвост ОТ адресного поля — вместе с контекст-байтом. Значит
    /// прежнее «подавление даром» после флипа не сработало бы ни разу, и без
    /// явной проверки ответ пошёл бы флудом.
    #[test]
    fn marking_the_answer_breaks_the_free_dedup_suppression() {
        let card = fake_announce(1);
        let relayed = prepare_relayed_announce(&card, US).expect("hops в пределах");
        let plain_key = min_packet::compute_packet_hash(&relayed.to_bytes()).unwrap();

        let mut marked = relayed.clone();
        marked.is_path_response = true;
        let marked_key = min_packet::compute_packet_hash(&marked.to_bytes()).unwrap();

        assert_ne!(
            plain_key, marked_key,
            "если ключи совпали — контекст в хеш не входит, и всё рассуждение \
             про потерю бесплатного подавления неверно"
        );

        // И прямое следствие: по ключу непомеченной копии помеченный ответ
        // дедупом НЕ ловится.
        let mut dedup = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(dedup.try_record(plain_key, card.hops, t0));
        assert!(
            dedup.try_record(marked_key, card.hops, t0),
            "помеченный ответ для дедупа — НОВЫЙ пакет, то есть был бы отрелеен"
        );
    }

    /// Контрольная рука: обычная чужая визитка (контекст `NONE`) обязана
    /// ретранслироваться как и раньше. Без неё «ответы не релеятся» было бы
    /// неотличимо от «сломали релей вообще».
    #[test]
    fn a_plain_announce_is_still_relayed() {
        let card = fake_announce(1);
        let mut dedup = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        assert!(!card.is_path_response);
        assert!(is_send(&relay_announce(
            &card,
            US,
            None,
            &mut dedup,
            Instant::now()
        )));
    }

    // ─── `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: детектор всплеска ────────────

    /// Адреса-соседи для тестов лимитера. `u32` вместо `TransportAddr` —
    /// лимитер дженерик по ключу, а тесту нужна ровно различимость ключей.
    const NEIGHBOUR_A: u32 = 1;
    const NEIGHBOUR_B: u32 = 2;

    /// Подать `n` запросов от `who` с шагом `step` и вернуть, сколько из них
    /// разрешено ретранслировать. Счёт РАССМОТРЕННОГО возвращается вместе с
    /// ним: ноль допусков сам по себе не отличает «задушено» от «не звали».
    fn feed(
        limiter: &mut PathRequestRelayLimiter<u32>,
        who: u32,
        start: Instant,
        n: usize,
        step: Duration,
    ) -> (usize, usize) {
        let mut allowed = 0;
        for i in 0..n {
            if limiter.should_relay(who, start + step * i as u32) {
                allowed += 1;
            }
        }
        (allowed, n)
    }

    #[test]
    fn quiet_neighbour_is_never_limited() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        // 0.5 Гц — вчетверо ниже порога 8 Гц и вчетверо выше штатного
        // темпа разрешения одного адреса (≈0.13 Гц).
        let (allowed, considered) = feed(&mut l, NEIGHBOUR_A, t0, 40, Duration::from_secs(2));
        assert_eq!(
            (allowed, considered),
            (40, 40),
            "детектор всплеска сработал на трафике ниже порога — это квота, а не детектор"
        );
        assert!(!l.is_limiting(&NEIGHBOUR_A));
    }

    #[test]
    fn burst_above_threshold_is_limited() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        // 20 Гц — вдвое выше порога.
        let (allowed, considered) = feed(&mut l, NEIGHBOUR_A, t0, 100, Duration::from_millis(50));
        assert_eq!(considered, 100);
        assert!(
            allowed < 5,
            "всплеск 20 Гц пропустил {allowed} из {considered} запросов"
        );
        assert!(l.is_limiting(&NEIGHBOUR_A));
    }

    /// Ось соседа — то самое свойство, ради которого лимитер ключуется на
    /// `from`: поток одного соседа не запирает остальных.
    #[test]
    fn burst_from_one_neighbour_does_not_lock_another() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        let (flood_allowed, _) = feed(&mut l, NEIGHBOUR_A, t0, 100, Duration::from_millis(50));
        assert!(flood_allowed < 5, "сосед A не задушен, тест бессмыслен");

        // B шлёт редко, вперемешку по времени с потоком A.
        let (allowed, considered) = feed(&mut l, NEIGHBOUR_B, t0, 5, Duration::from_secs(1));
        assert_eq!(
            (allowed, considered),
            (5, 5),
            "легитимный сосед B потерял запросы из-за потока соседа A"
        );
    }

    /// Гистерезис: после того как поток стих, ограничение держится ещё
    /// [`PATH_REQUEST_BURST_HOLD`], и только потом снимается.
    #[test]
    fn limit_holds_after_burst_stops_then_releases() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        feed(&mut l, NEIGHBOUR_A, t0, 100, Duration::from_millis(50));
        assert!(l.is_limiting(&NEIGHBOUR_A));

        // Поток стих; внутри окна удержания запрос ещё не проходит.
        let inside_hold = t0 + PATH_REQUEST_BURST_HOLD / 2;
        assert!(!l.should_relay(NEIGHBOUR_A, inside_hold));
        assert!(l.is_limiting(&NEIGHBOUR_A));

        // За окном удержания и при упавшей частоте — снимается.
        let after_hold = t0 + PATH_REQUEST_BURST_HOLD + Duration::from_secs(1);
        assert!(l.should_relay(NEIGHBOUR_A, after_hold));
        assert!(!l.is_limiting(&NEIGHBOUR_A));
    }

    /// Два запроса подряд — не всплеск. `n / span` на паре отсчётов
    /// произвольно велико, и без нижней границы по числу отсчётов детектор
    /// срабатывал бы на любых двух пакетах, пришедших в одну миллисекунду.
    #[test]
    fn two_back_to_back_requests_are_not_a_burst() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        let (allowed, considered) = feed(&mut l, NEIGHBOUR_A, t0, 2, Duration::from_millis(1));
        assert_eq!((allowed, considered), (2, 2));
        assert!(!l.is_limiting(&NEIGHBOUR_A));
    }

    /// Карта соседей имеет потолок: ключ приходит из транспорта, но на
    /// `auto_iface` его младшие биты выбирает сам отправитель
    /// (`ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`), то есть без
    /// потолка это memory-DoS.
    #[test]
    fn source_map_is_capped() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        let over = PATH_REQUEST_MAX_SOURCES + 100;
        for i in 0..over {
            l.should_relay(i as u32, t0 + Duration::from_millis(i as u64));
        }
        assert_eq!(
            l.tracked_sources(),
            PATH_REQUEST_MAX_SOURCES,
            "рассмотрено {over} соседей, потолок {PATH_REQUEST_MAX_SOURCES}"
        );
    }
}
