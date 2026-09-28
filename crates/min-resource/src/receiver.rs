// SPDX-License-Identifier: Apache-2.0
//! Receiver state-machine Resource (sans-io). Транскрипт
//! `python-rns/RNS/Resource.py` приёмной стороны:
//! `accept` (`:166-243`) → `hashmap_update` (`:492-503`) →
//! `request_next` (`:931-979`) → `receive_part` (`:828-928`) →
//! `assemble` (`:672-723`) → `prove` (`:752-757`).
//!
//! **Sans-io** (как `min-channel`): ядро не делает I/O, не знает про
//! threading. `threading`/`Lock`/`sleep(receiving_part)` в python —
//! артефакт многопоточности, в однопоточном sans-io не нужен.
//! Driver зовёт `on_part`/`take_request`/`assemble`, шлёт пакеты,
//! гоняет `decrypt`-шов.
//!
//! **Осознанный scope R2 (честная граница, advisor-санкционирован):**
//! функциональный путь успешного приёма + window-рост. RTT/EIFR/
//! adaptive-rate-rounds/watchdog-таймауты (`:543-670,835-925`) =
//! reliability-tuning, НЕ корректность успешного transfer → carry
//! (как S2c adaptive). Wire уже залочен R1 byte-exact.

use crate::consts::retry_extra_wait;
use crate::consts::{
    clamp_part_rtx_timeout, decompress_ceiling, FAST_RATE_THRESHOLD, MAX_PARTS, MAX_RETRIES,
    MAX_TRANSFER_SIZE, PART_RTX_TIMEOUT, PROOF_ECHO_TIME_WAIT, RATE_FAST, RATE_VERY_SLOW,
    VERY_SLOW_RATE_THRESHOLD, WINDOW, WINDOW_FLEXIBILITY, WINDOW_MAX_FAST, WINDOW_MAX_VERY_SLOW,
    WINDOW_MIN,
};
use crate::hash::{expected_proof, map_hash, resource_hash};
use min_packet::resource::{
    pack_resource_proof, ResourceAdvertisement, HASHMAP_IS_EXHAUSTED, HASHMAP_IS_NOT_EXHAUSTED,
};
use min_packet::{HASHMAP_MAX_LEN, MAPHASH_LEN, RANDOM_HASH_SIZE};
use std::io::Read;
use thiserror::Error;

/// `WINDOW_MAX_SLOW` стартовый потолок окна получателя
/// (`accept` `:192`: `window_max = Resource.WINDOW_MAX_SLOW`).
use crate::consts::WINDOW_MAX_SLOW;

/// Ошибки приёма Resource.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReceiverError {
    /// Поле advertisement несовместимо (size/sdu/parts).
    #[error("invalid advertisement: {0}")]
    InvalidAdvertisement(&'static str),
    /// `assemble` до завершения приёма всех part'ов.
    #[error("assemble called before all parts received")]
    NotComplete,
    /// zstd-decompression-bomb (`Resource.py:688-692` — там bz2; S7 сменил
    /// алгоритм, механизм тот же).
    #[error("decompressed resource exceeded maximum size")]
    DecompressionBomb,
    /// Битый zstd-поток.
    #[error("zstd decompress error: {0}")]
    Decompress(String),
}

/// Исход `on_part`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartOutcome {
    /// Этот part НЕ принадлежит данному приёмнику (map_hash не совпал ни в
    /// одном слоте окна) — чистый no-op, состояние не менялось. Демукс
    /// (min-node) использует это как явный сигнал «не мой», вместо того чтобы
    /// выводить владельца из побочного роста `progress()`.
    NoMatch,
    /// Часть принята (совпала), окно ещё не исчерпано — ждать.
    InFlight,
    /// Окно исчерпано (`outstanding_parts==0`) — драйвер обязан
    /// вызвать [`ResourceReceiver::take_request`] и отправить REQ.
    NeedRequest,
    /// Все part'ы получены — драйвер вызывает [`ResourceReceiver::assemble`].
    ReadyToAssemble,
}

/// Исход `tick(now)` приёмника (driver-петля retry/timeout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RxTick {
    /// Дедлайн не истёк либо был прогресс — ничего слать не нужно.
    Idle,
    /// Part-timeout без прогресса → переслать REQ на недополученные
    /// part'ы в окне (драйвер шлёт `context=RESOURCE_REQ`).
    Request(Vec<u8>),
    /// `MAX_RETRIES` исчерпаны без прогресса → приём провален; драйвер
    /// шлёт `RESOURCE_RCL` (hash) и удаляет приёмник.
    Failed,
}

/// Успешная сборка ресурса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembled {
    /// Полезные данные (метаданные уже отделены).
    pub data: Vec<u8>,
    /// `umsgpack`-метаданные (если `has_metadata` ∧ `segment_index==1`).
    pub metadata: Option<Vec<u8>>,
    /// `RESOURCE_PRF` payload (`hash[32]+proof[32]`) — драйвер шлёт
    /// пакетом `context=RESOURCE_PRF`, `packet_type=PROOF`.
    pub proof_payload: Vec<u8>,
}

/// Исход `assemble`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssembleOutcome {
    /// Хеш сошёлся — ресурс собран, нужно отправить proof.
    Complete(Assembled),
    /// `calculated_hash != hash` (`Resource.py:715`) — CORRUPT.
    Corrupt,
}

/// `PKT-F1`: след собранного ресурса, живущий после смерти приёмника.
///
/// **Зачем.** `RESOURCE_PRF` был одноразовым: приёмник формировал proof в
/// [`ResourceReceiver::assemble`], драйвер его удалял, и потеря ЭТОГО пакета
/// обходилась отправителю в полный retry-цикл — при том, что данные у
/// получателя уже лежали. python-rns лечит клетку иначе (`Resource.py:639-658`:
/// `Transport.cache_request(proof_hash)` — попросить сеть переиграть пакет по
/// хешу), но пакетного кеша у нас нет вовсе (`PKT-F2`), и городить его ради
/// одного контрольного пакета дороже, чем пережить его потерю здесь.
///
/// **Осознанная девиация vs RNS:** там приёмник по `resource_concluded`
/// удаляется сразу (`Link.py:1281-1287`), у нас — переживает сборку на
/// [`PROOF_ECHO_TIME_WAIT`] в этом урезанном виде.
///
/// **Что храним и почему именно это.** part не несёт resource-hash, поэтому
/// «чей стук» решается только пересчётом `map_hash(part, random_hash)`. Отсюда
/// три поля вместо целого приёмника: `random_hash` (соль), `map_hash`
/// ПОСЛЕДНЕГО part'а (сторона отправителя стучит именно им) и готовый
/// `proof_payload`. Буфер part'ов (до 1 MiB) при этом уходит вместе с
/// приёмником — TIME_WAIT не должен стоить памяти.
#[derive(Debug, Clone)]
pub struct ProofEcho {
    random_hash: Vec<u8>,
    knock_map_hash: [u8; MAPHASH_LEN],
    proof_payload: Vec<u8>,
    /// Дедлайн TIME_WAIT (абсолют, с). `None` до первого [`Self::tick`] —
    /// тот же ленивый паттерн, что у `tick_deadline` приёмника: sans-io ядро
    /// узнаёт время только от драйвера.
    deadline: Option<f64>,
    /// `PKT-F1b`: сколько ответов у следа осталось (см. [`Self::matches`]).
    ///
    /// `Cell`, а не `&mut`, чтобы бюджет тратился ровно там, где принимается
    /// решение ответить — в предикате, которым драйвер выбирает след из карты
    /// по общей ссылке. Взамен `&mut`-варианта, где «выбрать» и «списать»
    /// разъезжаются на две операции и списание можно забыть.
    answers_left: std::cell::Cell<u32>,
}

impl ProofEcho {
    /// Стук ли это — и **можно ли на него ещё отвечать**. Попадание тратит
    /// один ответ из бюджета следа; исчерпав его, след молчит.
    ///
    /// Сверяем ровно ОДИН part, а не весь hashmap, намеренно: сопоставление с
    /// любым part'ом превратило бы каждый запоздавший дубль (reorder/повтор
    /// окна) в лишний `RESOURCE_PRF` — плату эфиром без причины.
    ///
    /// **`PKT-F1b`.** Одной сверки с последним part'ом мало: `map_hash`
    /// совпадает и у обычного ретрансмита того же part'а, а сверка была
    /// чистой, поэтому КАЖДОЕ его прибытие за 30 с TIME_WAIT стоило ещё
    /// одного proof'а. Замер на `ble_sparse` r=30: **372** стука против
    /// **4081** эха — примерно одиннадцатикратная переплата в сцене,
    /// ограниченной эфиром (вреда замер не показал только потому, что proof
    /// мал).
    ///
    /// Бюджет выведен, а не выбран: отправитель стучит не более
    /// [`MAX_PROOF_KNOCKS`](crate::consts::MAX_PROOF_KNOCKS) раз, после чего
    /// либо получил proof, либо уже провалился. Ответ сверх этого числа
    /// слушать НЕКОМУ по построению.
    pub fn matches(&self, part_data: &[u8]) -> bool {
        let left = self.answers_left.get();
        if left == 0 {
            return false;
        }
        if map_hash(part_data, &self.random_hash) != self.knock_map_hash {
            return false;
        }
        self.answers_left.set(left - 1);
        true
    }

    /// Сколько ответов у следа осталось (замер/интроспекция).
    pub fn answers_left(&self) -> u32 {
        self.answers_left.get()
    }

    /// `RESOURCE_PRF` payload для повторной отправки.
    pub fn proof_payload(&self) -> &[u8] {
        &self.proof_payload
    }

    /// Тик TIME_WAIT: `true` ⇒ след истёк, драйвер обязан его удалить.
    ///
    /// `PKT-F1b`: исчерпанный бюджет ответов — тоже истечение. Держать след,
    /// который по построению больше никому не ответит, значит платить за него
    /// памятью и сверкой хеша на каждом входящем part'е до конца TIME_WAIT.
    pub fn tick(&mut self, now: f64) -> bool {
        if self.answers_left.get() == 0 {
            return true;
        }
        match self.deadline {
            None => {
                self.deadline = Some(now + PROOF_ECHO_TIME_WAIT);
                false
            }
            Some(d) => now >= d,
        }
    }
}

/// Sans-io приёмник одного Resource-сегмента.
#[derive(Debug, Clone)]
pub struct ResourceReceiver {
    encrypted: bool,
    compressed: bool,
    has_metadata: bool,
    segment_index: u64,
    /// `resource.hash` (adv.h) — ожидаемый full_hash.
    hash: Vec<u8>,
    /// `resource.random_hash` (adv.r, 4B).
    random_hash: Vec<u8>,
    total_parts: usize,
    /// `RES-INCOMING-UNCAPPED`: `adv.t` как он приехал. Хранится ради бюджета
    /// Link'а: потолок «сколько объявленных байт принимаем одновременно»
    /// считается обходом живых приёмников, а не полем-счётчиком, — у поля
    /// было бы четыре сайта обновления на четыре места удаления, и оно
    /// разошлось бы с картой молча.
    declared_size: usize,
    /// `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: `adv.d` — объявленный
    /// размер РАСПАКОВАННЫХ данных. Единственный потребитель —
    /// [`crate::consts::decompress_ceiling`]: потолок распаковки обязан
    /// считаться от того, что объявил отправитель, а не от отправительской
    /// константы, которая про `d` ничего не знает.
    declared_data_size: usize,
    received_count: usize,
    /// python `int` (может уйти в минус при дубле) → i64.
    outstanding_parts: i64,
    parts: Vec<Option<Vec<u8>>>,
    hashmap: Vec<Option<[u8; MAPHASH_LEN]>>,
    hashmap_height: usize,
    consecutive_completed_height: i64,
    window: usize,
    window_max: usize,
    window_min: usize,
    waiting_for_hmu: bool,
    failed: bool,
    /// Дедлайн следующего `tick`-чека (с, абсолют `now`). `None` до
    /// первого `tick` (драйвер задаёт точку отсчёта при первом вызове).
    tick_deadline: Option<f64>,
    /// Счётчик последовательных retry-окон без прогресса (cap
    /// `MAX_RETRIES`). Сбрасывается при любом продвижении.
    tick_retries: u32,
    /// Снимок `progress_marker` на момент установки `tick_deadline`.
    /// Прогресс = маркер вырос ⇒ retry-счётчик сбросить.
    tick_marker: u64,
    /// Монотонный маркер прогресса: +1 на каждый сохранённый part и на
    /// каждый новый hashmap-хеш (HMU). Растёт ⇒ передача жива.
    progress_marker: u64,
    /// RNS-C2-S3b: part-rtx-таймаут (с). Default [`PART_RTX_TIMEOUT`];
    /// драйвер переопределяет из измеренного link-RTT через
    /// [`ResourceReceiver::set_part_rtx_timeout`].
    part_rtx_timeout: f64,
    /// `req_sent` (`:971`) — когда драйвер забрал последний REQ, с. `None`
    /// пока часы не поданы (см. [`ResourceReceiver::take_request_at`]).
    req_sent: Option<f64>,
    /// `rtt_rxd_bytes` (`:871`) — сколько байт part'ов принято всего.
    rtt_rxd_bytes: usize,
    /// `rtt_rxd_bytes_at_part_req` (`:973`) — снимок на момент REQ; разница
    /// с текущим = объём, доставленный за раунд окна.
    rtt_rxd_bytes_at_part_req: usize,
    /// `fast_rate_rounds` (`:914-918`) — раунды окна со скоростью выше
    /// [`RATE_FAST`]; на [`FAST_RATE_THRESHOLD`] потолок → [`WINDOW_MAX_FAST`].
    fast_rate_rounds: usize,
    /// `very_slow_rate_rounds` (`:920-924`) — раунды ниже [`RATE_VERY_SLOW`];
    /// на [`VERY_SLOW_RATE_THRESHOLD`] потолок → [`WINDOW_MAX_VERY_SLOW`].
    very_slow_rate_rounds: usize,
}

impl ResourceReceiver {
    /// `Resource.accept` (`:166-243`): инициализация из advertisement
    /// плюс первичный `hashmap_update(0, adv.m)`. `sdu` = `link.mdu`
    /// ([`crate::consts::SDU`] для Min↔Min; значение не дублируем — оно
    /// производно от `min_packet::mtu::LINK_MDU`, а копия в комментарии
    /// пересчитываться не будет: эта уже разошлась, обещая RNS-овский 431
    /// при фактических 414).
    pub fn accept(adv: &ResourceAdvertisement, sdu: usize) -> Result<Self, ReceiverError> {
        if sdu == 0 {
            return Err(ReceiverError::InvalidAdvertisement("sdu==0"));
        }
        let (e, c, _s, _u, _p, x) = adv.flags();
        // total_parts = ceil(size / sdu); size = adv.t (transfer size).
        let size = adv.t as usize;
        // `RES-INCOMING-UNCAPPED`: первичный потолок — на ОБЪЯВЛЕННЫЙ размер, и
        // стоит он раньше любой арифметики. Честный отправитель больше
        // `MAX_TRANSFER_SIZE` не производит (сегментация), а нечестный обязан
        // получить отказ до того, как мы что-либо выделим.
        if size > MAX_TRANSFER_SIZE {
            return Err(ReceiverError::InvalidAdvertisement(
                "transfer size exceeds maximum",
            ));
        }
        let total_parts = size.div_ceil(sdu);
        // Вторичный потолок, и он про ДРУГОЕ. `t` уже ограничен, но нарезка
        // считается от `sdu` вызывающего: при крошечном `sdu` ограниченный `t`
        // всё равно даёт необъятный `vec![None; total_parts]`. Противник сюда
        // не дотягивается (`sdu` — локальный Link MDU), а неправильное
        // употребление sans-io API — дотягивается.
        if total_parts > MAX_PARTS {
            return Err(ReceiverError::InvalidAdvertisement(
                "total_parts exceeds maximum",
            ));
        }
        let mut r = ResourceReceiver {
            encrypted: e,
            compressed: c,
            has_metadata: x,
            segment_index: adv.i,
            hash: adv.h.clone(),
            random_hash: adv.r.clone(),
            total_parts,
            declared_size: size,
            declared_data_size: adv.d as usize,
            received_count: 0,
            outstanding_parts: 0,
            parts: vec![None; total_parts],
            hashmap: vec![None; total_parts],
            hashmap_height: 0,
            consecutive_completed_height: -1,
            window: WINDOW,
            window_max: WINDOW_MAX_SLOW,
            window_min: WINDOW_MIN,
            waiting_for_hmu: false,
            failed: false,
            tick_deadline: None,
            tick_retries: 0,
            tick_marker: 0,
            progress_marker: 0,
            part_rtx_timeout: PART_RTX_TIMEOUT,
            req_sent: None,
            rtt_rxd_bytes: 0,
            rtt_rxd_bytes_at_part_req: 0,
            fast_rate_rounds: 0,
            very_slow_rate_rounds: 0,
        };
        // accept → resource.hashmap_update(0, resource.hashmap_raw)
        r.absorb_hashmap(0, &adv.m);
        Ok(r)
    }

    /// `RES-INCOMING-UNCAPPED`: объявленный размер этого Resource'а (`adv.t`).
    pub fn declared_size(&self) -> usize {
        self.declared_size
    }

    /// RNS-C2-S3b: переопределить part-rtx-таймаут (с) из измеренного link-RTT
    /// (драйвер зовёт сразу после `accept`, см. [`crate::consts::
    /// part_rtx_timeout_for_rtt`]). Без вызова — консервативный default.
    ///
    /// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: зажимается ЗДЕСЬ, а не
    /// только в выводе из RTT. Раньше это было голое присваивание, поэтому
    /// весь зажим обходился одним вызовом сеттера — а величина приезжает от
    /// пира (`LRRTT`).
    pub fn set_part_rtx_timeout(&mut self, timeout: f64) {
        self.part_rtx_timeout = clamp_part_rtx_timeout(timeout);
    }

    /// `hashmap_update(segment, hashmap)` (`:492-503`) — без
    /// `request_next` (его инициирует драйвер через `take_request`).
    /// HMU-пакет: драйвер декодит `unpack_resource_hmu`, зовёт это.
    pub fn on_hashmap_update(&mut self, segment: u64, hashmap: &[u8]) {
        if self.failed {
            return;
        }
        self.absorb_hashmap(segment as usize, hashmap);
        self.waiting_for_hmu = false;
    }

    fn absorb_hashmap(&mut self, segment: usize, hashmap: &[u8]) {
        // P0: reject a hashmap blob larger than the (capped) part count allows.
        // The per-iteration `break` below already prevents OOB writes; this is
        // an explicit early-out so bogus oversized input cannot waste work.
        if hashmap.len() > self.hashmap.len().saturating_mul(MAPHASH_LEN) {
            return;
        }
        let seg_len = HASHMAP_MAX_LEN;
        // `RES-SEGMENT-OFFSET-UNCHECKED`: `segment` приезжает С ПРОВОДА
        // (`unpack_resource_hmu` отдаёт `u64` без потолка) и умножается на
        // `seg_len` — в debug-сборке это паника переполнения от ОДНОГО
        // HMU-пакета. База считается один раз и checked; непредставимое
        // смещение читается ровно как «сегмент за пределами карты», то есть
        // тем же исходом, что и `idx >= len` ниже.
        let Some(base) = segment.checked_mul(seg_len) else {
            return;
        };
        if base >= self.hashmap.len() {
            return;
        }
        let hashes = hashmap.len() / MAPHASH_LEN;
        for i in 0..hashes {
            // `base < self.hashmap.len()` и `i < hashes <= len` ⇒ сумма
            // представима без проверки.
            let idx = i + base;
            if idx >= self.hashmap.len() {
                break;
            }
            if self.hashmap[idx].is_none() {
                self.hashmap_height += 1;
                self.progress_marker += 1;
            }
            let mut mh = [0u8; MAPHASH_LEN];
            mh.copy_from_slice(&hashmap[i * MAPHASH_LEN..(i + 1) * MAPHASH_LEN]);
            self.hashmap[idx] = Some(mh);
        }
    }

    /// `request_next` (`:931-979`) — payload для `context=RESOURCE_REQ`
    /// (`[exhausted](+last_map_hash[4])+hash[32]+requested_hashes`).
    /// `None` если failed либо `waiting_for_hmu` (нечего просить).
    ///
    /// Без часов: скорость раунда не меряется, потолок окна остаётся
    /// стартовым. Часы подаёт [`Self::take_request_at`].
    pub fn take_request(&mut self) -> Option<Vec<u8>> {
        self.request_inner(None)
    }

    /// `RES-WARM-WINDOW`: стартовать не с холодного [`WINDOW`], а с окна,
    /// которым закончился предыдущий Resource этого же Link'а
    /// (`Resource.py:216-219` ← `Link.last_resource_window`).
    ///
    /// Без этого каждый ресурс заново платит рампу «+1 за раунд» от 4, и
    /// многочастная передача первого контакта упирается в число REQ-раундов, а
    /// не в потолок окна. Состояние живёт на Link'е, поэтому подаёт его
    /// драйвер — ядро своего Link'а не знает.
    ///
    /// Зажимается в `[window_min, window_max]`: перенесённое окно не имеет
    /// права оказаться выше потолка, с которым приёмник только что создан, —
    /// иначе «тёплый старт» молча отменял бы тиринг вниз.
    pub fn set_start_window(&mut self, window: usize) {
        self.window = window.clamp(self.window_min, self.window_max);
    }

    /// `request_next` с часами драйвера (`:971-973`: `req_sent`,
    /// `rtt_rxd_bytes_at_part_req`) — открывает раунд окна, скорость
    /// которого замерит [`Self::on_part_at`]. `now` — абсолютное время, с.
    pub fn take_request_at(&mut self, now: f64) -> Option<Vec<u8>> {
        self.request_inner(Some(now))
    }

    fn request_inner(&mut self, now: Option<f64>) -> Option<Vec<u8>> {
        if self.failed || self.waiting_for_hmu {
            return None;
        }
        // :971-973 — точка отсчёта раунда окна.
        self.req_sent = now;
        self.rtt_rxd_bytes_at_part_req = self.rtt_rxd_bytes;
        self.outstanding_parts = 0;
        let mut exhausted = HASHMAP_IS_NOT_EXHAUSTED;
        let mut requested_hashes: Vec<u8> = Vec::new();

        let mut i = 0usize;
        let mut pn = (self.consecutive_completed_height + 1) as usize;
        let search_start = pn;
        let search_size = self.window;
        let end = (search_start + search_size).min(self.parts.len());
        while pn < end {
            if self.parts[pn].is_none() {
                match self.hashmap[pn] {
                    Some(ph) => {
                        requested_hashes.extend_from_slice(&ph);
                        self.outstanding_parts += 1;
                        i += 1;
                    }
                    None => exhausted = HASHMAP_IS_EXHAUSTED,
                }
            }
            pn += 1;
            if i >= self.window || exhausted == HASHMAP_IS_EXHAUSTED {
                break;
            }
        }

        let mut payload = Vec::with_capacity(1 + MAPHASH_LEN + self.hash.len());
        // last_map_hash = self.hashmap[self.hashmap_height-1]
        let last = if exhausted == HASHMAP_IS_EXHAUSTED {
            self.hashmap
                .get(self.hashmap_height.wrapping_sub(1))
                .and_then(|o| o.as_ref())
                .copied()
        } else {
            None
        };
        // `RES-EMPTY-HASHMAP-REQ-UNPARSEABLE`: флаг EXHAUSTED ОБЯЗЫВАЕТ парный
        // декодер прочитать `last_map_hash` (`unpack_resource_req`:
        // `pad = 1 + MAPHASH_LEN`). При пустой карте (`hashmap_height == 0`,
        // достижимо от враждебного пира с `m = b""` и `t > 0`) якоря нет — и
        // REQ уезжал с флагом, но БЕЗ якоря, то есть неразбираемым. Флаг
        // ставится только вместе с якорем: без якоря просить продолжение
        // нечем, и передача честно умирает по part-таймауту, а не бьёт wire.
        match last {
            Some(lmh) => {
                payload.push(HASHMAP_IS_EXHAUSTED);
                payload.extend_from_slice(&lmh);
                self.waiting_for_hmu = true;
            }
            None => payload.push(HASHMAP_IS_NOT_EXHAUSTED),
        }
        payload.extend_from_slice(&self.hash);
        payload.extend_from_slice(&requested_hashes);
        Some(payload)
    }

    /// `receive_part(packet)` (`:828-928`, функциональное ядро):
    /// dedup в `parts[]`, продвижение `consecutive_completed_height`,
    /// рост окна при `outstanding_parts==0`.
    ///
    /// Без часов: раунд окна не тарифицируется, потолок остаётся стартовым
    /// (в точности прежнее поведение). Часы подаёт [`Self::on_part_at`].
    pub fn on_part(&mut self, part_data: &[u8]) -> PartOutcome {
        self.part_inner(part_data, None)
    }

    /// `receive_part` с часами драйвера — включает тарификацию раунда окна
    /// (`:905-924`) и, с ней, подъём/опускание ПОТОЛКА окна. `now` —
    /// абсолютное время, с.
    ///
    /// **Почему часы отдельным входом.** Скорость раунда у RNS —
    /// байты/секунду (`req_transferred/rtt`), то есть время здесь настоящий
    /// вход операции, а не окружение. Sans-io ядро своих часов не имеет, а
    /// брать их из `tick` (период драйвера — 1 с) нельзя: раунд окна на
    /// быстром линке короче тика, и такой замер округлял бы скорость до
    /// мусора. Поэтому не «неявный clock в состоянии», а явный аргумент —
    /// и старая пара методов остаётся ровно с прежним поведением.
    pub fn on_part_at(&mut self, part_data: &[u8], now: f64) -> PartOutcome {
        self.part_inner(part_data, Some(now))
    }

    fn part_inner(&mut self, part_data: &[u8], now: Option<f64>) -> PartOutcome {
        if self.failed {
            // Failed-приёмник part'ы не принимает ⇒ для демукса это «не мой»
            // (иначе outcome-based владелец ложно указал бы на него).
            return PartOutcome::NoMatch;
        }
        let part_hash = map_hash(part_data, &self.random_hash);

        let ci = self.consecutive_completed_height.max(0) as usize;
        let scan_end = (ci + self.window).min(self.hashmap.len());
        let mut idx = ci;
        // C6: исход считаем ТОЛЬКО если этот part реально совпал в этом
        // вызове. Демультиплексор (min-node) примеряет part на каждом
        // приёмнике: у чужого нет совпадения ⇒ `matched=false` ⇒ настоящий
        // no-op (InFlight). Иначе хвост ниже пересчитывал бы окно по
        // текущему `outstanding_parts==0` (напр. `waiting_for_hmu`) и молча
        // раздувал flow-control `window`/`window_min` без роста `progress`.
        //
        // `RES-PART-FANOUT-ONE-PACKET-FILLS-WINDOW`: петля выходит на ПЕРВОМ
        // совпадении. Без выхода один пакет ложился во ВСЕ слоты окна, чьи
        // `map_hash` совпали, — а карта с повторяющимися хэшами приходит от
        // пира: замер бэклога 2533 слота на 634 пакетах, усиление 4.0×
        // (контрфакт без дублей — 1.00×). Девиация от python-rns
        // (`Resource.py:865-890` выхода не имеет) осознанная и безопасная:
        // отправитель гарантирует уникальность `map_hash` в полосе
        // `COLLISION_GUARD_SIZE` = 224, а окно приёмника не больше
        // `WINDOW_MAX` = 75 ⇒ двух законных совпадений в одном окне быть
        // не может.
        let mut matched = false;
        while idx < scan_end {
            if self.hashmap[idx] == Some(part_hash) && self.parts[idx].is_none() {
                matched = true;
                self.parts[idx] = Some(part_data.to_vec());
                self.rtt_rxd_bytes += part_data.len(); // :871
                self.received_count += 1;
                self.progress_marker += 1;
                self.outstanding_parts -= 1;
                if idx as i64 == self.consecutive_completed_height + 1 {
                    self.consecutive_completed_height = idx as i64;
                }
                let mut cp = (self.consecutive_completed_height + 1) as usize;
                while cp < self.parts.len() && self.parts[cp].is_some() {
                    self.consecutive_completed_height = cp as i64;
                    cp += 1;
                }
                break;
            }
            idx += 1;
        }

        if !matched {
            return PartOutcome::NoMatch;
        }

        if self.received_count == self.total_parts {
            PartOutcome::ReadyToAssemble
        } else if self.outstanding_parts == 0 {
            // window adapt (`:900-904`)
            if self.window < self.window_max {
                self.window += 1;
                if (self.window - self.window_min) > (WINDOW_FLEXIBILITY - 1) {
                    self.window_min += 1;
                }
            }
            self.rate_adapt_window_max(now); // :905-924
            PartOutcome::NeedRequest
        } else {
            PartOutcome::InFlight
        }
    }

    /// Тарификация закрытого раунда окна и тиринг ПОТОЛКА окна
    /// (`Resource.py:905-924`). Зовётся ровно там же, где у RNS — сразу
    /// после шага `window += 1`, когда `outstanding_parts` дошёл до нуля.
    ///
    /// `PKT-F3`. До этого `window_max` ставился в [`Self::accept`] равным
    /// [`WINDOW_MAX_SLOW`] и не менялся НИКОГДА — ни вверх, ни вниз, — из-за
    /// чего [`WINDOW_MAX_FAST`], [`WINDOW_MAX_VERY_SLOW`],
    /// [`FAST_RATE_THRESHOLD`], [`VERY_SLOW_RATE_THRESHOLD`], [`RATE_FAST`] и
    /// [`RATE_VERY_SLOW`] лежали в `consts.rs` неиспользованными.
    ///
    /// Обе ветки RNS сохранены дословно, включая условие `fast_rate_rounds
    /// == 0` у медленной: линк, хоть раз показавший быструю скорость, вниз
    /// уже не тирится. Это и есть предохранитель — окно опускается только на
    /// линке, который БЫЛ медленным всё время.
    fn rate_adapt_window_max(&mut self, now: Option<f64>) {
        // :905 `if self.req_sent != 0` — часов нет ⇒ раунд не тарифицируем.
        let (Some(now), Some(req_sent)) = (now, self.req_sent) else {
            return;
        };
        let elapsed = now - req_sent;
        if elapsed <= 0.0 {
            return; // :909 `if rtt != 0` (отрицательное время — не время).
        }
        let transferred = self.rtt_rxd_bytes - self.rtt_rxd_bytes_at_part_req;
        let rate = transferred as f64 / elapsed; // :910
        self.rtt_rxd_bytes_at_part_req = self.rtt_rxd_bytes; // :912

        if rate > RATE_FAST && self.fast_rate_rounds < FAST_RATE_THRESHOLD {
            self.fast_rate_rounds += 1; // :915
            if self.fast_rate_rounds == FAST_RATE_THRESHOLD {
                self.window_max = WINDOW_MAX_FAST; // :918
            }
        }
        if self.fast_rate_rounds == 0
            && rate < RATE_VERY_SLOW
            && self.very_slow_rate_rounds < VERY_SLOW_RATE_THRESHOLD
        {
            self.very_slow_rate_rounds += 1; // :921
            if self.very_slow_rate_rounds == VERY_SLOW_RATE_THRESHOLD {
                self.window_max = WINDOW_MAX_VERY_SLOW; // :924
                                                        // Окно уже могло уйти выше нового потолка — подтянуть, иначе
                                                        // «опускание» осталось бы записью в поле без последствий.
                self.window = self.window.min(self.window_max);
                self.window_min = self.window_min.min(self.window_max);
            }
        }
    }

    /// Сжатие окна по потере (`Resource.py:613-620`), watchdog-ветка
    /// `retries_left > 0`.
    ///
    /// `PKT-F17` G5. Окно умело только расти: `on_part` поднимал его на
    /// закрытом раунде, а retry-путь не трогал ни `window`, ни `window_max`.
    /// Пока потолок был намертво прибит к 10, цена была ограничена; после
    /// `PKT-F3`, где потолок доходит до 75, отсутствие этой ветки означало
    /// бы, что линк, начавший терять пакеты, продолжает запрашивать по 75
    /// part'ов на раунд — то есть подъём потолка был бы снятием
    /// предохранителя, а не адаптацией.
    ///
    /// Двойной шаг потолка у RNS не опечатка: первый возвращает потолок к
    /// окну, второй дополнительно поджимает «люфт», если тот шире
    /// [`WINDOW_FLEXIBILITY`]. Так потолок догоняет упавшее окно за разумное
    /// число потерь, а не за 65.
    fn shrink_window_on_loss(&mut self) {
        if self.window <= self.window_min {
            return;
        }
        self.window -= 1;
        if self.window_max > self.window_min {
            self.window_max -= 1;
            if self.window_max.saturating_sub(self.window) > (WINDOW_FLEXIBILITY - 1) {
                self.window_max -= 1;
            }
        }
    }

    /// Текущее окно и его потолок — для замера и драйверной телеметрии.
    /// Число, а не доля: раунды складываются, доли нет.
    pub fn window(&self) -> (usize, usize) {
        (self.window, self.window_max)
    }

    /// `(fast_rate_rounds, very_slow_rate_rounds)` — сколько раундов окна
    /// **тарифицировано** каждым тиром.
    ///
    /// `RES-TICK-UNPRICED-ROUND`: [`Self::window`] отвечает на вопрос «где
    /// потолок сейчас», но на теряющем линке потолок дёргает ещё и
    /// [`Self::shrink_window_on_loss`], и по одному его значению нельзя
    /// сказать, был раунд оплачен или пропущен. Различитель — вот эти два
    /// счётчика: их двигает ровно [`Self::rate_adapt_window_max`] и ничто
    /// больше. Без них замер «раунд теперь тарифицируется» читал бы тень.
    ///
    /// Оба насыщаются на своём пороге ([`FAST_RATE_THRESHOLD`],
    /// [`VERY_SLOW_RATE_THRESHOLD`]) — дословно как у RNS (`:914`, `:920`).
    pub fn rate_rounds(&self) -> (usize, usize) {
        (self.fast_rate_rounds, self.very_slow_rate_rounds)
    }

    /// `assemble` (`:672-723`) + `prove` (`:752-757`). `decrypt` —
    /// шов link-decrypt (sans-io: XChaCha20 keystream в драйвере; `None`⇒ошибка
    /// дешифровки ⇒ CORRUPT, как python-исключение).
    pub fn assemble<F>(&mut self, decrypt: F) -> Result<AssembleOutcome, ReceiverError>
    where
        F: FnOnce(&[u8]) -> Option<Vec<u8>>,
    {
        if self.received_count != self.total_parts {
            return Err(ReceiverError::NotComplete);
        }
        // stream = b"".join(self.parts)
        // with_capacity: без него сборка 1 МиБ ресурса давала ~20 реаллокаций
        // с копированием всего накопленного на каждой.
        let mut stream = Vec::with_capacity(self.parts.iter().flatten().map(Vec::len).sum());
        for p in &self.parts {
            match p {
                Some(b) => stream.extend_from_slice(b),
                None => return Err(ReceiverError::NotComplete),
            }
        }

        let decrypted = if self.encrypted {
            match decrypt(&stream) {
                Some(d) => d,
                None => {
                    self.failed = true;
                    return Ok(AssembleOutcome::Corrupt);
                }
            }
        } else {
            stream
        };

        // strip random hash prefix (`:682`: data = data[RANDOM_HASH_SIZE:])
        if decrypted.len() < RANDOM_HASH_SIZE {
            return Ok(AssembleOutcome::Corrupt);
        }
        let body = &decrypted[RANDOM_HASH_SIZE..];

        let self_data = if !self.compressed {
            body.to_vec()
        } else {
            // `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: потолок от
            // ОБЪЯВЛЕННОГО размера этого ресурса, а не от отправительской
            // константы `AUTO_COMPRESS_MAX_SIZE` (та в 64 раза шире
            // собственного инварианта отправителя и не смотрит на `adv.d`
            // вовсе).
            match decompress_bombguarded(body, decompress_ceiling(self.declared_data_size)) {
                Ok(d) => d,
                Err(ReceiverError::DecompressionBomb) => {
                    self.failed = true;
                    return Ok(AssembleOutcome::Corrupt);
                }
                Err(e) => return Err(e),
            }
        };

        // calculated_hash = full_hash(self.data + self.random_hash)
        let calculated = resource_hash(&self_data, &self.random_hash);
        if calculated.as_slice() != self.hash.as_slice() {
            return Ok(AssembleOutcome::Corrupt);
        }

        // prove: proof = full_hash(self.data + self.hash).
        // Считается ДО разбора metadata, чтобы `self_data` можно было отдать
        // движением ниже: иначе else-ветка клонировала весь payload целиком.
        // Три ранних `return Corrupt` внутри разбора proof не используют —
        // цена ошибки: один лишний SHA-256 на редком corrupt-пути.
        let proof = expected_proof(&self_data, &self.hash);

        // metadata extract (`:696-706`): только seg 1 ∧ has_metadata.
        let (metadata, data) = if self.has_metadata && self.segment_index == 1 {
            if self_data.len() < 3 {
                return Ok(AssembleOutcome::Corrupt);
            }
            let msize = (self_data[0] as usize) << 16
                | (self_data[1] as usize) << 8
                | (self_data[2] as usize);
            if 3 + msize > self_data.len() {
                return Ok(AssembleOutcome::Corrupt);
            }
            (
                Some(self_data[3..3 + msize].to_vec()),
                self_data[3 + msize..].to_vec(),
            )
        } else {
            (None, self_data)
        };

        let proof_payload = pack_resource_proof(&self.hash, &proof);

        Ok(AssembleOutcome::Complete(Assembled {
            data,
            metadata,
            proof_payload,
        }))
    }

    /// Получено `RESOURCE_RCL`/ошибка → пометить failed (`cancel`).
    pub fn cancel(&mut self) {
        self.failed = true;
    }

    /// `PKT-F1`: превратить собранный приёмник в [`ProofEcho`] (TIME_WAIT).
    ///
    /// Потребляет приёмник — драйвер всё равно удаляет его сразу после
    /// [`Self::assemble`], и потребление делает невозможным состояние «жив и
    /// эхо одновременно» (двойной ответ на один part).
    ///
    /// `None` — сборки не было (ресурс без part'ов либо неизвестный
    /// `map_hash` последнего): стучать тогда не по чему, и след бесполезен.
    pub fn into_proof_echo(self, proof_payload: Vec<u8>) -> Option<ProofEcho> {
        let knock_map_hash = (*self.hashmap.last()?)?;
        Some(ProofEcho {
            random_hash: self.random_hash,
            knock_map_hash,
            proof_payload,
            deadline: None,
            answers_left: std::cell::Cell::new(crate::consts::MAX_PROOF_KNOCKS),
        })
    }

    /// Driver-петля retry/timeout (faithful-bounded port watchdog
    /// `Resource.py:835-925`). Драйвер зовёт периодически (узловой
    /// `watchdog_tick`, 1 с). `now` — абсолютное время, с.
    ///
    /// Логика: при первом вызове ставим дедлайн `PART_RTX_TIMEOUT`.
    /// На истечении — если был прогресс (`progress_marker` вырос),
    /// продлеваем и сбрасываем retry-счётчик. Иначе тишина peer'а:
    /// retry++, и пока `≤ MAX_RETRIES` — пере-запрос недополученных
    /// part'ов окна ([`Self::take_request_at`]); сверх лимита — `Failed`.
    ///
    /// `RES-TICK-UNPRICED-ROUND`: пере-запрос берётся С ЧАСАМИ, потому что
    /// `now` уже здесь, а у RNS `request_next` один на оба пути — и
    /// нормальный (`:926`), и watchdog-овский (`:626`) — и он всегда ставит
    /// `req_sent` (`:971`). Бесчасовой вариант оставлял `req_sent = None`,
    /// из-за чего раунд, закрывшийся ПОСЛЕ таймаута, не тарифицировался
    /// ([`Self::rate_adapt_window_max`] выходит по let-else). На линке,
    /// который теряет part'ы, штатный путь `on_part → NeedRequest` вообще не
    /// срабатывает — раунд закрывает только этот пере-запрос, — так что
    /// тиринг потолка терял не «один раунд из многих», а ровно те раунды,
    /// которые на лоссовом линке единственные и есть.
    ///
    /// **Что при этом сознательно принимается.** Пере-запрос везёт обычно
    /// одну недостающую часть, а меряется она полным RTT, поэтому такой
    /// раунд читается МЕДЛЕННЫМ и толкает потолок вниз (двух хватает:
    /// [`VERY_SLOW_RATE_THRESHOLD`] = 2). Это не побочный эффект, а
    /// осознанный выбор: линк, который раз за разом уходит в part-таймаут,
    /// и правда отдаёт мало байт в секунду, и прижать ему окно — верная
    /// реакция, а не наказание. Решение обратимо (`fast_rate_rounds`
    /// поднимет потолок обратно, как только линк поедет) и дословно
    /// RNS-овское: у референса `request_next` один на оба пути. Цена
    /// замерена — `tests/window_scaling.rs`,
    /// `a_lossy_slow_link_pays_for_the_fuse_in_rounds`: +11 раундов из 19 на
    /// медленном линке с потерей каждой девятой передачи.
    ///
    /// Закрывает hang: потеря part'а оставляет `outstanding_parts>0`
    /// навсегда (нормальный путь `on_part` не даёт `NeedRequest`), а
    /// этот tick принудительно пере-запрашивает дыру.
    pub fn tick(&mut self, now: f64) -> RxTick {
        if self.failed || self.received_count == self.total_parts {
            return RxTick::Idle;
        }
        let Some(deadline) = self.tick_deadline else {
            // первый tick — задать точку отсчёта и снимок прогресса.
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            self.tick_marker = self.progress_marker;
            return RxTick::Idle;
        };
        if now < deadline {
            return RxTick::Idle;
        }
        if self.progress_marker > self.tick_marker {
            // прогресс с прошлого дедлайна — передача жива.
            self.tick_marker = self.progress_marker;
            self.tick_retries = 0;
            self.tick_deadline = Some(now + self.part_rtx_timeout);
            return RxTick::Idle;
        }
        // тишина в окно part-timeout.
        self.tick_retries += 1;
        if self.tick_retries > MAX_RETRIES {
            self.failed = true;
            return RxTick::Failed;
        }
        // `RES-RETRY-NO-BACKOFF`: окно каждой следующей безответной попытки
        // длиннее предыдущей на `PER_RETRY_DELAY` (`Resource.py:596-597`,
        // `:604`). До правки окна были константны, и лёгший линк получал
        // `MAX_RETRIES` пере-запросов ровным темпом.
        self.tick_deadline =
            Some(now + self.part_rtx_timeout + retry_extra_wait(self.tick_retries));
        self.tick_marker = self.progress_marker;
        self.shrink_window_on_loss(); // :613-620
                                      // карта могла быть исчерпана с потерянным HMU — снять флаг,
                                      // чтобы re-request заново попросил continuation/недостающее.
        self.waiting_for_hmu = false;
        // `:626` — тот же `request_next`, что и на штатном пути, значит с
        // часами: раунд, который закроется этим пере-запросом, обязан быть
        // тарифицирован (`RES-TICK-UNPRICED-ROUND`).
        match self.take_request_at(now) {
            Some(req) => RxTick::Request(req),
            None => RxTick::Idle,
        }
    }

    /// Прогресс приёма `[0.0,1.0]` (`get_segment_progress` `:1183-1192`).
    pub fn progress(&self) -> f64 {
        if self.total_parts == 0 {
            return 1.0;
        }
        (self.received_count as f64 / self.total_parts as f64).min(1.0)
    }

    /// `(принято, всего)` part'ов — сырые числа, не доля.
    ///
    /// [`Self::progress`] отвечает на вопрос UI («сколько нарисовать»), а этот
    /// метод — на вопрос замера: сколько part'ов уже собрано в брошенной
    /// передаче. Доля там не годится: суммировать доли разных передач нельзя,
    /// а суммировать part'ы — можно.
    pub fn parts(&self) -> (usize, usize) {
        (self.received_count, self.total_parts)
    }
}

/// zstd-распаковка с decompression-bomb guard (WIRE-CRYPTO-2 S7;
/// сменён bz2→zstd симметрично [`crate::compress::auto_compress`]).
/// Стриминговый декодер + лимит `AUTO_COMPRESS_MAX_SIZE` (64 MiB) на
/// выходной размер — bomb-guard НЕ полагается на доверие к заголовку.
fn decompress_bombguarded(data: &[u8], limit: usize) -> Result<Vec<u8>, ReceiverError> {
    let mut dec = match zstd::stream::read::Decoder::new(data) {
        Ok(d) => d,
        Err(e) => return Err(ReceiverError::Decompress(e.to_string())),
    };
    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > limit {
                    return Err(ReceiverError::DecompressionBomb);
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) => return Err(ReceiverError::Decompress(e.to_string())),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::AUTO_COMPRESS_MAX_SIZE;
    use min_packet::resource::compose_adv_flags;

    /// Построить adv + part'ы для plaintext (identity-«шифрование»),
    /// без сжатия. `sdu` мал → несколько part'ов.
    fn make_plain(payload: &[u8], sdu: usize) -> (ResourceAdvertisement, Vec<Vec<u8>>) {
        let random_hash = vec![0x01, 0x02, 0x03, 0x04];
        // sender: data = random_hash[:4] + payload (no compress, no enc)
        let mut stream = random_hash.clone();
        stream.extend_from_slice(payload);
        // resource.hash = full_hash(payload + random_hash)  (data перед
        // random-префиксом/шифрованием = исходный payload; см. R3).
        let rhash = resource_hash(payload, &random_hash);
        let total_parts = stream.len().div_ceil(sdu);
        let mut parts = Vec::new();
        let mut hashmap = Vec::new();
        for i in 0..total_parts {
            let chunk = stream[i * sdu..((i + 1) * sdu).min(stream.len())].to_vec();
            hashmap.extend_from_slice(&map_hash(&chunk, &random_hash));
            parts.push(chunk);
        }
        let adv = ResourceAdvertisement {
            t: stream.len() as u64,
            d: payload.len() as u64,
            n: total_parts as u64,
            h: rhash.to_vec(),
            r: random_hash,
            o: rhash.to_vec(),
            i: 1,
            l: 1,
            q: None,
            f: compose_adv_flags(false, false, false, false, false, false),
            m: hashmap,
        };
        (adv, parts)
    }

    #[test]
    fn receiver_full_path_no_enc_no_compress() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();

        // hashmap влез в одно adv (n < HASHMAP_MAX_LEN) — REQ готов.
        let req = rx.take_request().expect("first request");
        assert_eq!(req[0], HASHMAP_IS_NOT_EXHAUSTED);

        // Фидим part'ы (в порядке), пока не ReadyToAssemble.
        let mut outcome = PartOutcome::InFlight;
        for p in &parts {
            outcome = rx.on_part(p);
        }
        assert_eq!(outcome, PartOutcome::ReadyToAssemble);
        assert_eq!(rx.progress(), 1.0);

        match rx.assemble(|s| Some(s.to_vec())).unwrap() {
            AssembleOutcome::Complete(a) => {
                assert_eq!(a.data, payload, "round-trip payload");
                assert_eq!(a.metadata, None);
                assert_eq!(a.proof_payload.len(), 64);
                assert_eq!(&a.proof_payload[..32], adv.h.as_slice());
            }
            AssembleOutcome::Corrupt => panic!("должно собраться"),
        }
    }

    #[test]
    fn receiver_corrupt_on_wrong_hash() {
        let payload = b"corrupt me".to_vec();
        let sdu = 64;
        let (mut adv, parts) = make_plain(&payload, sdu);
        adv.h = vec![0xFF; 32]; // подделанный hash
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        assert_eq!(
            rx.assemble(|s| Some(s.to_vec())).unwrap(),
            AssembleOutcome::Corrupt
        );
    }

    #[test]
    fn receiver_compressed_path_roundtrip() {
        let payload: Vec<u8> = (0..3000u32).map(|x| (x % 17) as u8).collect();
        let random_hash = vec![0x09, 0x08, 0x07, 0x06];
        // sender: stream = random_hash[:4] + zstd(payload) (S7 cutover)
        let compressed = zstd::encode_all(&payload[..], 19).unwrap();
        let mut stream = random_hash.clone();
        stream.extend_from_slice(&compressed);
        let rhash = resource_hash(&payload, &random_hash);

        let sdu = 200;
        let total = stream.len().div_ceil(sdu);
        let mut parts = Vec::new();
        let mut hm = Vec::new();
        for i in 0..total {
            let ch = stream[i * sdu..((i + 1) * sdu).min(stream.len())].to_vec();
            hm.extend_from_slice(&map_hash(&ch, &random_hash));
            parts.push(ch);
        }
        let adv = ResourceAdvertisement {
            t: stream.len() as u64,
            d: payload.len() as u64,
            n: total as u64,
            h: rhash.to_vec(),
            r: random_hash,
            o: rhash.to_vec(),
            i: 1,
            l: 1,
            q: None,
            f: compose_adv_flags(false, true, false, false, false, false), // compressed
            m: hm,
        };
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        match rx.assemble(|s| Some(s.to_vec())).unwrap() {
            AssembleOutcome::Complete(a) => assert_eq!(a.data, payload),
            AssembleOutcome::Corrupt => panic!("compressed round-trip должен собраться"),
        }
    }

    /// S7: sender-side `auto_compress` и receiver-side `decompress_bombguarded`
    /// симметричны (один алгоритм zstd) — отправитель сжал, приёмник восстановил.
    #[test]
    fn sender_compress_then_receiver_decompress_symmetric() {
        let payload: Vec<u8> = (0..5000u32).map(|x| (x % 13) as u8).collect();
        let (stream, compressed) = crate::compress::auto_compress(&payload);
        assert!(compressed, "повторяющийся payload zstd сожмёт");
        let restored = decompress_bombguarded(&stream, AUTO_COMPRESS_MAX_SIZE).unwrap();
        assert_eq!(restored, payload, "round-trip auto_compress→decompress");
    }

    /// Собрать сцену «сжатый ресурс с ЛЖИВЫМ `adv.d`»: поток честно
    /// распаковывается в `plain`, а объявлено `declared_d`.
    fn make_compressed_with_declared_d(
        plain: &[u8],
        declared_d: u64,
        sdu: usize,
    ) -> (ResourceAdvertisement, Vec<Vec<u8>>) {
        let random_hash = vec![0x11, 0x22, 0x33, 0x44];
        let compressed = zstd::encode_all(plain, 19).unwrap();
        let mut stream = random_hash.clone();
        stream.extend_from_slice(&compressed);
        let rhash = resource_hash(plain, &random_hash);
        let total = stream.len().div_ceil(sdu);
        let mut parts = Vec::new();
        let mut hm = Vec::new();
        for i in 0..total {
            let ch = stream[i * sdu..((i + 1) * sdu).min(stream.len())].to_vec();
            hm.extend_from_slice(&map_hash(&ch, &random_hash));
            parts.push(ch);
        }
        let adv = ResourceAdvertisement {
            t: stream.len() as u64,
            d: declared_d,
            n: total as u64,
            h: rhash.to_vec(),
            r: random_hash,
            o: rhash.to_vec(),
            i: 1,
            l: 1,
            q: None,
            f: compose_adv_flags(false, true, false, false, false, false), // compressed
            m: hm,
        };
        (adv, parts)
    }

    /// `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: потолок распаковки
    /// считается от ОБЪЯВЛЕННОГО размера, а не от отправительской константы.
    ///
    /// Сцена обязана различать два потолка, иначе тест не сторожит ничего:
    /// контрольная рука гоняет тот же поток на прежнем
    /// [`AUTO_COMPRESS_MAX_SIZE`] и требует, чтобы он развернулся ЦЕЛИКОМ.
    #[test]
    fn the_declared_size_bounds_the_decompression_ceiling() {
        // Величина из замера бэклога: объявлено 8 213 Б.
        const DECLARED: usize = 8_213;
        const BOMB_PLAIN: usize = 4 * 1024 * 1024;
        let bomb = zstd::encode_all(&vec![0u8; BOMB_PLAIN][..], 19).unwrap();
        assert!(
            bomb.len() <= DECLARED,
            "бомба обязана влезать в объявленные {DECLARED} Б, иначе сцена другая"
        );

        // С фиксом: потолок = min(d, MAX_EFFICIENT_SIZE) + slack ⇒ страж бьёт.
        assert_eq!(
            decompress_bombguarded(&bomb, decompress_ceiling(DECLARED)),
            Err(ReceiverError::DecompressionBomb),
            "потолок от объявленного размера обязан отвергнуть бомбу"
        );

        // Контрольная рука — прежний потолок (отправительская константа).
        let unguarded = decompress_bombguarded(&bomb, AUTO_COMPRESS_MAX_SIZE)
            .expect("прежний потолок пропускал");
        assert_eq!(unguarded.len(), BOMB_PLAIN);
        assert!(
            unguarded.len() / DECLARED > 500,
            "усиление прежнего потолка: {} из объявленных {DECLARED}",
            unguarded.len()
        );

        // Второе плечо потолка: `d` тоже от противника, и без зажима
        // «потолок от объявленного» снова был бы безразмерным.
        assert_eq!(
            decompress_ceiling(usize::MAX),
            crate::consts::MAX_EFFICIENT_SIZE + crate::consts::DECOMPRESS_CEILING_SLACK
        );
    }

    /// Тот же потолок, но через боевой путь `accept → on_part → assemble`:
    /// доказывает, что он ВКЛЮЧЁН в сборку, а не только объявлен в `consts`.
    #[test]
    fn a_bomb_declared_small_is_refused_by_assemble() {
        const DECLARED: u64 = 8_213;
        let plain = vec![0u8; 4 * 1024 * 1024];
        let sdu = 200;

        let (adv, parts) = make_compressed_with_declared_d(&plain, DECLARED, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        let mut fed = 0usize;
        for p in &parts {
            rx.on_part(p);
            fed += 1;
        }
        assert_eq!(
            fed,
            parts.len(),
            "справка об исполнении: скормлены все part'ы"
        );
        assert_eq!(rx.progress(), 1.0, "приём обязан дойти до сборки");
        assert_eq!(
            rx.assemble(|s| Some(s.to_vec())).unwrap(),
            AssembleOutcome::Corrupt,
            "лживое объявление обязано умереть на страже бомбы"
        );

        // Контрольная рука: сжатый ресурс с ЧЕСТНЫМ `d` собирается.
        // Без неё «Corrupt» был бы верен при любом потолке. Размер здесь
        // другой намеренно: 4 МиБ одним сегментом честный отправитель не
        // производит вовсе (`SenderError::NeedsSegmentation`), значит и
        // контрольная рука обязана лежать под `MAX_EFFICIENT_SIZE`.
        let plain = vec![0u8; 512 * 1024];
        let (adv_ok, parts_ok) = make_compressed_with_declared_d(&plain, plain.len() as u64, sdu);
        let mut rx_ok = ResourceReceiver::accept(&adv_ok, sdu).unwrap();
        for p in &parts_ok {
            rx_ok.on_part(p);
        }
        match rx_ok.assemble(|s| Some(s.to_vec())).unwrap() {
            AssembleOutcome::Complete(a) => assert_eq!(a.data.len(), plain.len()),
            AssembleOutcome::Corrupt => panic!("честное объявление обязано собраться"),
        }
    }

    #[test]
    fn receiver_dedup_idempotent_parts() {
        let payload = b"dedupe".to_vec();
        let sdu = 4;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        // Шлём каждую part дважды — received_count не должен переполнить.
        for p in &parts {
            rx.on_part(p);
            rx.on_part(p);
        }
        assert_eq!(rx.received_count, parts.len());
        match rx.assemble(|s| Some(s.to_vec())).unwrap() {
            AssembleOutcome::Complete(a) => assert_eq!(a.data, payload),
            AssembleOutcome::Corrupt => panic!(),
        }
    }

    /// `RES-EMPTY-HASHMAP-REQ-UNPARSEABLE`: REQ, который парный декодер не
    /// разбирает, не имеет права уехать на провод.
    ///
    /// Пустая карта (`m = b""`, `t > 0`) достижима только от враждебного
    /// пира, но исход был молчаливо-битый wire: флаг EXHAUSTED обязывает
    /// `unpack_resource_req` прочитать `last_map_hash`, которого в пакете
    /// нет, и разбор съезжал на 4 байта.
    #[test]
    fn an_empty_hashmap_never_emits_an_unparseable_request() {
        use min_packet::resource::unpack_resource_req;

        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (mut adv, _parts) = make_plain(&payload, sdu);
        adv.m.clear(); // враждебная визитка: карты нет вовсе

        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        assert_eq!(rx.hashmap_height, 0, "сцена: карта обязана быть пустой");
        let req = rx.take_request().expect("REQ обязан быть сформирован");
        let decoded = unpack_resource_req(&req).expect("REQ обязан разбираться");
        assert!(
            !decoded.wants_more_hashmap,
            "без якоря флаг EXHAUSTED ставить нечем"
        );
        assert_eq!(decoded.hash, adv.h, "hash обязан лечь на своё место");
        assert!(decoded.requested_hashes.is_empty());

        // ── Контрольная рука: с НЕПУСТОЙ картой флаг по-прежнему ставится
        // вместе с якорем, то есть механизм HMU не выключен заодно. ──
        let big: Vec<u8> = (0..12_000u32).map(|x| (x % 251) as u8).collect();
        let (mut adv2, parts2) = make_plain(&big, sdu);
        assert!(
            adv2.n as usize > HASHMAP_MAX_LEN,
            "сцена: part'ов {} обязано быть больше одного сегмента карты",
            adv2.n
        );
        adv2.m.truncate(HASHMAP_MAX_LEN * MAPHASH_LEN); // как `pack(0)`
        let mut rx2 = ResourceReceiver::accept(&adv2, sdu).unwrap();
        rx2.take_request();
        let mut fed = 0usize;
        let mut exhausted_req = None;
        for p in parts2.iter().take(HASHMAP_MAX_LEN) {
            fed += 1;
            if rx2.on_part(p) != PartOutcome::NeedRequest {
                continue;
            }
            let Some(bytes) = rx2.take_request() else {
                break;
            };
            let d = unpack_resource_req(&bytes).expect("REQ обязан разбираться");
            if d.wants_more_hashmap {
                exhausted_req = Some(d);
                break;
            }
        }
        assert!(fed > 0, "справка об исполнении: part'ов скормлено {fed}");
        let decoded2 = exhausted_req.expect("приёмник обязан дойти до края карты");
        assert!(
            decoded2.last_map_hash.is_some(),
            "флаг EXHAUSTED обязан ехать с якорем"
        );
        assert_eq!(decoded2.hash, adv2.h, "hash обязан лечь на своё место");
    }

    /// `RES-SEGMENT-OFFSET-UNCHECKED`: `segment` приезжает с провода `u64`'ом
    /// без потолка, а `i + segment * seg_len` в debug-сборке паникует на
    /// переполнении — то есть ОДИН HMU-пакет ронял любую debug-сборку.
    #[test]
    fn one_hmu_packet_cannot_overflow_the_segment_offset() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, _parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        let before = rx.hashmap_height;

        // Смещения, при которых `segment * HASHMAP_MAX_LEN` непредставимо.
        let mut applied = 0usize;
        for segment in [
            u64::MAX,
            u64::MAX / 2,
            (usize::MAX / HASHMAP_MAX_LEN) as u64 + 1,
        ] {
            rx.on_hashmap_update(segment, &[0xAA; MAPHASH_LEN]);
            applied += 1;
        }
        assert_eq!(applied, 3, "справка об исполнении: путь пройден трижды");
        assert_eq!(
            rx.hashmap_height, before,
            "сегмент вне карты не имеет права её менять"
        );

        // Контрольная рука: законный сегмент 0 карту МЕНЯЕТ — иначе тест
        // проходил бы и при «`absorb_hashmap` не делает ничего никогда».
        let mut rx2 = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx2.hashmap[0] = None;
        rx2.hashmap_height = 0;
        rx2.on_hashmap_update(0, &[0xAA; MAPHASH_LEN]);
        assert_eq!(rx2.hashmap_height, 1, "сегмент 0 обязан примениться");
    }

    /// `RES-PART-FANOUT-ONE-PACKET-FILLS-WINDOW`: один пакет кладётся в ОДИН
    /// слот, даже если карта пира повторяет один и тот же `map_hash`.
    ///
    /// Замер бэклога: 2533 слота на 634 пакетах = 4.0×; контрфакт (карта без
    /// дублей) — 1.00×. Здесь та же пара, только в масштабе окна.
    #[test]
    fn one_packet_fills_one_slot_not_the_whole_window() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (mut adv, parts) = make_plain(&payload, sdu);

        // Враждебная карта: ВСЕ слоты несут `map_hash` первого part'а.
        let dup = map_hash(&parts[0], &adv.r);
        for slot in adv.m.chunks_exact_mut(MAPHASH_LEN) {
            slot.copy_from_slice(&dup);
        }

        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
        let (filled, total) = rx.parts();
        assert_eq!(
            filled, 1,
            "один пакет обязан занять один слот из {total}, занял {filled}"
        );

        // Различитель сцены: окно БОЛЬШЕ одного слота, иначе «1» вышла бы
        // сама собой и ничего не значила.
        assert!(
            rx.window > 1,
            "сцена обязана иметь окно > 1, иначе фанаут негде наблюдать"
        );

        // Контрольная рука: честная карта — тот же пакет по-прежнему принят.
        let (adv_ok, parts_ok) = make_plain(&payload, sdu);
        let mut rx_ok = ResourceReceiver::accept(&adv_ok, sdu).unwrap();
        rx_ok.take_request();
        assert_eq!(rx_ok.on_part(&parts_ok[0]), PartOutcome::InFlight);
        assert_eq!(rx_ok.parts().0, 1, "честный приём не пострадал");
    }

    /// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: таймаут приезжает ОТ ПИРА
    /// и раньше присваивался голым, без верхнего зажима — сколь угодно
    /// большое значение клинило Resource-передачу по этому Link'у навсегда.
    #[test]
    fn a_peer_supplied_part_timeout_is_clamped_above() {
        use crate::consts::{
            clamp_part_rtx_timeout, part_rtx_timeout_for_rtt, LINK_STALE_HORIZON, MAX_EXTRA_WAIT,
            MAX_PART_RTX_TIMEOUT, MIN_PART_RTX_TIMEOUT, WATCHDOG_MAX_SLEEP,
        };

        // Арифметические плечи зажима.
        assert_eq!(clamp_part_rtx_timeout(f64::MAX), MAX_PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(1e300), MAX_PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(0.0), MIN_PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(-1.0), MIN_PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(f64::NAN), PART_RTX_TIMEOUT);
        assert_eq!(clamp_part_rtx_timeout(f64::INFINITY), PART_RTX_TIMEOUT);
        assert_eq!(part_rtx_timeout_for_rtt(Some(1e300)), MAX_PART_RTX_TIMEOUT);
        // Деривация потолка: цикл `MAX_RETRIES` укладывается в жизнь Link'а
        // ВМЕСТЕ с откатом (`RES-RETRY-NO-BACKOFF`) — у RNS `max_extra_wait`
        // тоже слагаемое `max_wait` (`Resource.py:631-632`), а не бесплатная
        // добавка поверх бюджета.
        assert!(
            (MAX_RETRIES as f64 + 1.0) * MAX_PART_RTX_TIMEOUT + MAX_EXTRA_WAIT
                <= LINK_STALE_HORIZON,
            "потолок обязан быть выведен из горизонта Link'а с учётом отката"
        );

        // Боевой путь: приёмник, которому пир назначил «жди вечно», обязан
        // ДОЙТИ до Failed. Без зажима дедлайн уезжал за 1e308 с и `tick`
        // возвращал Idle до конца времён.
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.set_part_rtx_timeout(f64::MAX);
        rx.take_request();
        rx.on_part(&parts[0]);

        // Часы двигает НАСТОЯЩИЙ период драйвера (`Resource.py:137` = 1 с), а
        // не «ровно на окно»: с откатом окна разной длины, и крупный шаг
        // мерил бы не бюджет, а собственную грубость (`PKT-F7`).
        let step = WATCHDOG_MAX_SLEEP;
        let mut now = 0.0f64;
        let mut ticks = 0usize;
        let mut failed_at = None;
        while now < LINK_STALE_HORIZON * 2.0 {
            if rx.tick(now) == RxTick::Failed {
                failed_at = Some(now);
                break;
            }
            ticks += 1;
            now += step;
        }
        let failed_at = failed_at.expect("зажатый таймаут обязан довести до Failed");
        assert!(
            ticks >= MAX_RETRIES as usize,
            "справка об исполнении: тиков пройдено {ticks}"
        );
        // Верхняя граница = сам бюджет плюс округление драйвера, по одному
        // периоду на каждое из `MAX_RETRIES + 1` окон.
        let driver_rounding = (MAX_RETRIES as f64 + 1.0) * step;
        assert!(
            failed_at <= LINK_STALE_HORIZON + driver_rounding,
            "отказ обязан наступить в пределах жизни Link'а, а не на {failed_at} с"
        );
        // И нижняя: бюджет обязан быть ИЗРАСХОДОВАН, иначе зажим ловил бы
        // «сколь угодно большой таймаут» превращением его в мгновенный отказ.
        assert!(
            failed_at >= LINK_STALE_HORIZON * 0.9,
            "зажатый цикл обязан выбрать почти весь горизонт, а не {failed_at} с"
        );
    }

    /// RESOURCE-RETRY: потеря part'а оставляет `outstanding>0` и
    /// нормальный путь застревает; `tick` после part-timeout без
    /// прогресса обязан пере-запросить (RxTick::Request).
    #[test]
    fn tick_rerequests_on_part_timeout() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        // Доставляем только первый part — остальное «потеряно».
        assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
        assert!(rx.progress() < 1.0);

        // Первый tick — ставит дедлайн (Idle).
        assert_eq!(rx.tick(0.0), RxTick::Idle);
        // Был прогресс ДО первого tick'а (part[0]) — снимок уже учёл его,
        // поэтому следующее окно тишины ⇒ re-request.
        match rx.tick(crate::consts::PART_RTX_TIMEOUT + 0.5) {
            RxTick::Request(req) => assert!(!req.is_empty(), "re-request непустой"),
            other => panic!("ожидался Request, получено {other:?}"),
        }
    }

    /// PKT-F7: цена грубого драйвера.
    ///
    /// Тесты вокруг двигают часы РОВНО на таймаут и поэтому видят идеальный
    /// watchdog. Настоящий драйвер (`min_node::node_loop`) зовёт `tick` с
    /// фиксированным периодом, и период РЕЖЕ таймаута не «немного
    /// запаздывает» — он округляет окно ВВЕРХ до кратного себе. Именно на
    /// этом 5-секундный `Link.WATCHDOG_MAX_SLEEP` прожил под 6-секундным
    /// [`PART_RTX_TIMEOUT`], хотя `Resource.py:137` требует 1 с.
    #[test]
    fn driver_period_coarser_than_timeout_inflates_the_retry_window() {
        /// `Link.py::WATCHDOG_MAX_SLEEP = 5` — период, на котором узловой цикл
        /// тикал ВСЁ до PKT-F7. Литералом: `min-resource` не может зависеть от
        /// `min-node`, где живёт оригинал константы.
        const LINK_WATCHDOG_MAX_SLEEP: f64 = 5.0;
        /// Потолок обхода: окна заведомо больше, чем нужно обоим периодам.
        const MAX_DRIVER_STEPS: usize = 64;

        /// Секунда, на которой приёмник впервые пере-запросит потерянный part,
        /// если драйвер зовёт `tick` каждые `period` секунд.
        fn first_rerequest_at(period: f64) -> f64 {
            let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
            let sdu = 128;
            let (adv, parts) = make_plain(&payload, sdu);
            let mut rx = ResourceReceiver::accept(&adv, sdu).expect("accept");
            rx.take_request();
            // Первый part дошёл, остальные «потеряны» — дальше тишина.
            assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);
            for step in 0..MAX_DRIVER_STEPS {
                let now = step as f64 * period;
                if let RxTick::Request(_) = rx.tick(now) {
                    return now;
                }
            }
            panic!("пере-запрос не случился за {MAX_DRIVER_STEPS} тиков по {period} с");
        }

        // Тик из `Resource.py` разрешает окно точь-в-точь: цена нулевая.
        assert_eq!(
            first_rerequest_at(crate::consts::WATCHDOG_MAX_SLEEP),
            PART_RTX_TIMEOUT,
            "тик 1 с обязан пере-запросить ровно на PART_RTX_TIMEOUT"
        );
        // Тик из `Link.py` округляет то же окно вверх до 10 с.
        let coarse = first_rerequest_at(LINK_WATCHDOG_MAX_SLEEP);
        assert!(
            coarse > PART_RTX_TIMEOUT,
            "5-секундный тик обязан раздуть 6-секундное окно, получено {coarse}"
        );
        assert_eq!(
            coarse,
            (PART_RTX_TIMEOUT / LINK_WATCHDOG_MAX_SLEEP).ceil() * LINK_WATCHDOG_MAX_SLEEP,
            "раздутие = округление вверх до кратного периоду драйвера"
        );
    }

    /// `PKT-F17` G3: измеренный RTT обязан держаться и на retry-пути.
    ///
    /// Дефект, который тест закрывает: продление дедлайна ПОСЛЕ тишины брало
    /// константу [`PART_RTX_TIMEOUT`] (6 с), тогда как первичная установка и
    /// продление-по-прогрессу брали адаптивный `self.part_rtx_timeout`. То
    /// есть RTT-адаптация (`RNS-C2-S3b`) жила ровно одно окно и молча
    /// испарялась там, где она нужнее всего — в ARQ по потере.
    ///
    /// Меряем интервалы между пере-запросами, а не «Request пришёл»: наличие
    /// пере-запроса дефект не различает (он был и до фикса), различает его
    /// только ПЕРИОД.
    #[test]
    fn measured_rtt_survives_the_retry_path() {
        /// Заведомо не равен [`PART_RTX_TIMEOUT`] и делится на шаг часов.
        const FAST_RTX: f64 = 1.0;
        /// Мелкий шаг драйвера, чтобы дедлайн не округлялся вверх (`PKT-F7`).
        const STEP: f64 = 0.05;

        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.set_part_rtx_timeout(FAST_RTX);
        rx.take_request();
        // Один part дошёл, дальше тишина — дыру пере-просят по таймауту.
        assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);

        // Собираем моменты первых трёх пере-запросов.
        let mut at: Vec<f64> = Vec::new();
        let mut now = 0.0f64;
        while at.len() < 3 && now < 100.0 {
            if let RxTick::Request(_) = rx.tick(now) {
                at.push(now);
            }
            now += STEP;
        }
        assert_eq!(at.len(), 3, "ожидались три пере-запроса, получено {at:?}");

        // Первый — от адаптивного окна (эта половина работала и до фикса).
        assert!(
            (at[0] - FAST_RTX).abs() < STEP * 1.5,
            "первый пере-запрос обязан прийти по измеренному RTT, а не по {PART_RTX_TIMEOUT}: {at:?}"
        );
        // Второй и третий — тот самый retry-путь. ДО фикса интервал здесь
        // прыгал на константные 6 с. База по-прежнему измеренная, но к ней
        // добавляется откат `RES-RETRY-NO-BACKOFF`: окно n-й безответной
        // попытки = `FAST_RTX + n * PER_RETRY_DELAY`.
        for (n, w) in at.windows(2).enumerate() {
            let gap = w[1] - w[0];
            let expected = FAST_RTX + crate::consts::retry_extra_wait(n as u32 + 1);
            assert!(
                (gap - expected).abs() < STEP * 1.5,
                "интервал retry {gap} обязан быть {expected} (измеренный \
                 {FAST_RTX} + откат), а не константа {PART_RTX_TIMEOUT}: {at:?}"
            );
        }
    }

    /// `RES-RETRY-NO-BACKOFF`: окно каждой следующей безответной попытки
    /// длиннее предыдущей на `PER_RETRY_DELAY` (`Resource.py:596-597`).
    ///
    /// Меряем НЕ «пере-запрос пришёл» — он приходил и до правки, — а сами
    /// интервалы и суммарный бюджет тишины до `Failed`. Контрфакт считается
    /// на той же сцене из констант: без отката все `MAX_RETRIES + 1` окон
    /// одинаковы, и разница обязана быть ровно [`MAX_EXTRA_WAIT`].
    #[test]
    fn retry_windows_grow_by_per_retry_delay() {
        use crate::consts::{MAX_EXTRA_WAIT, PER_RETRY_DELAY};
        /// Делит нацело и `PART_RTX_TIMEOUT` (6 с), и `PER_RETRY_DELAY`
        /// (0.5 с) — момент срабатывания попадает в сетку часов точно.
        const STEP: f64 = 0.25;
        /// Потолок прогона: заведомо больше бюджета обеих рук.
        const HORIZON: f64 = 600.0;

        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        // Один part дошёл, дальше пир молчит навсегда.
        assert_eq!(rx.on_part(&parts[0]), PartOutcome::InFlight);

        let (mut at, mut ticks, mut failed_at) = (Vec::new(), 0usize, None);
        let mut now = 0.0f64;
        while now <= HORIZON {
            ticks += 1;
            match rx.tick(now) {
                RxTick::Request(_) => at.push(now),
                RxTick::Failed => {
                    failed_at = Some(now);
                    break;
                }
                RxTick::Idle => {}
            }
            now += STEP;
        }
        let failed_at = failed_at.expect("молчащий пир обязан довести до Failed");
        // Справка об исполнении: путь пройден, а не «не упал».
        assert_eq!(
            at.len(),
            MAX_RETRIES as usize,
            "пере-запросов обязано быть MAX_RETRIES, получено {at:?}"
        );
        assert!(ticks > 600, "тиков прогнано: {ticks}");

        // Каждое окно длиннее предыдущего ровно на PER_RETRY_DELAY.
        for (k, w) in at.windows(2).enumerate() {
            let gap = w[1] - w[0];
            let expected = PART_RTX_TIMEOUT + (k as f64 + 1.0) * PER_RETRY_DELAY;
            assert!(
                (gap - expected).abs() < STEP,
                "окно #{k} обязано быть {expected} с, получено {gap} с: {at:?}"
            );
        }

        // ЗАМЕР против контрфакта: сколько всего тишины оплачено до отказа.
        let without_backoff = (MAX_RETRIES as f64 + 1.0) * PART_RTX_TIMEOUT;
        assert!(
            (without_backoff - 102.0).abs() < f64::EPSILON,
            "ДО: {without_backoff} с ровным темпом"
        );
        assert!(
            (failed_at - 170.0).abs() < STEP,
            "ПОСЛЕ: {failed_at} с с нарастающим окном"
        );
        assert!(
            (failed_at - without_backoff - MAX_EXTRA_WAIT).abs() < STEP,
            "разница обязана быть ровно MAX_EXTRA_WAIT = {MAX_EXTRA_WAIT} с, \
             получено {}",
            failed_at - without_backoff
        );
    }

    /// RESOURCE-RETRY: при полной тишине peer'а `tick` исчерпывает
    /// `MAX_RETRIES` и помечает приём проваленным (`RxTick::Failed`) —
    /// UI не виснет вечно.
    #[test]
    fn tick_fails_after_max_retries() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, _parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        rx.take_request();
        // Никогда не доставляем part'ы; тикаем, продвигая часы. Шаг обязан
        // покрывать САМОЕ длинное окно: после `RES-RETRY-NO-BACKOFF` окна
        // растут, и шага в один `PART_RTX_TIMEOUT` уже не хватает.
        let step = PART_RTX_TIMEOUT + crate::consts::retry_extra_wait(MAX_RETRIES) + 0.5;
        let mut now = 0.0;
        let mut failed = false;
        for _ in 0..(MAX_RETRIES as usize + 3) {
            if rx.tick(now) == RxTick::Failed {
                failed = true;
                break;
            }
            now += step;
        }
        assert!(failed, "приёмник обязан провалиться после MAX_RETRIES");
    }

    /// `PKT-F1`: TIME_WAIT-след отвечает на СТУК и только на него.
    ///
    /// Три свойства, на которых стоит механизм: (1) стук — последний part —
    /// узнаётся; (2) любой другой part, включая свой же первый, следом НЕ
    /// считается (иначе каждый запоздавший дубль оплачивался бы лишним
    /// `RESOURCE_PRF`); (3) след ограничен по времени, то есть память узла не
    /// растёт с числом принятых Resource'ов.
    #[test]
    fn proof_echo_answers_only_the_knock_and_expires() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        assert!(parts.len() > 1, "нужен многочастевой ресурс");
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        let AssembleOutcome::Complete(a) = rx.assemble(|s| Some(s.to_vec())).unwrap() else {
            panic!("ресурс обязан собраться");
        };

        let mut echo = rx.into_proof_echo(a.proof_payload.clone()).expect("след");
        assert_eq!(echo.proof_payload(), a.proof_payload.as_slice());
        assert!(
            echo.matches(parts.last().expect("last")),
            "стук последним part'ом обязан быть узнан"
        );
        assert!(
            !echo.matches(&parts[0]),
            "не-последний part стуком не считается"
        );
        assert!(!echo.matches(b"chunk from another resource entirely"));

        // TIME_WAIT: первый tick задаёт точку отсчёта (как у приёмника).
        assert!(!echo.tick(100.0), "первый tick только ставит дедлайн");
        assert!(!echo.tick(100.0 + PROOF_ECHO_TIME_WAIT - 0.1), "ещё живой");
        assert!(
            echo.tick(100.0 + PROOF_ECHO_TIME_WAIT),
            "след обязан истечь"
        );
    }

    /// `PKT-F1b` ЗАМЕР: сколько эх стоит один собранный ресурс.
    ///
    /// Посылка бэклога («эхо отвечает на ЛЮБОЙ совпавший part») была НЕВЕРНА —
    /// сверка всегда шла только с последним part'ом. Неверным был и
    /// предложенный рецепт «различать стук и обычный ретрансмит по тому, что
    /// у стука это последний part при собранном ресурсе»: ровно это и было
    /// реализовано. Настоящий дефект — сверка была ЧИСТОЙ, то есть
    /// неограниченной по числу срабатываний: обычный ретрансмит последнего
    /// part'а неотличим от стука ПО СОДЕРЖИМОМУ, и каждое его прибытие за
    /// 30 с TIME_WAIT оплачивалось лишним proof'ом.
    ///
    /// Меряем на одной сцене: 20 прибытий последнего part'а.
    #[test]
    fn echo_budget_bounds_the_answers_to_the_knock_schedule() {
        /// Прибытий последнего part'а в сцене (стуков среди них — не более
        /// [`MAX_PROOF_KNOCKS`](crate::consts::MAX_PROOF_KNOCKS), остальное —
        /// обычные ретрансмиты и mesh-дубли).
        const ARRIVALS: usize = 20;

        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        let AssembleOutcome::Complete(a) = rx.assemble(|s| Some(s.to_vec())).unwrap() else {
            panic!("ресурс обязан собраться");
        };
        let echo = rx.into_proof_echo(a.proof_payload).expect("след");

        let last = parts.last().expect("last");
        let echoes = (0..ARRIVALS).filter(|_| echo.matches(last)).count();

        assert_eq!(
            echoes,
            crate::consts::MAX_PROOF_KNOCKS as usize,
            "эхо обязано быть ограничено бюджетом стуков, а не числом прибытий"
        );
        // Контрфакт «до»: сверка была чистой ⇒ отвечала бы на все 20.
        assert!(
            echoes < ARRIVALS,
            "до правки эх было ровно столько же, сколько прибытий ({ARRIVALS})"
        );
        assert_eq!(echo.answers_left(), 0, "бюджет израсходован");
    }

    /// `PKT-F1b`: исчерпанный след обязан немедленно истечь — иначе он
    /// дожил бы до конца TIME_WAIT, платя памятью и сверкой хеша на каждом
    /// входящем part'е, и при этом заведомо никому не отвечая.
    #[test]
    fn a_spent_echo_expires_without_waiting_out_time_wait() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();
        for p in &parts {
            rx.on_part(p);
        }
        let AssembleOutcome::Complete(a) = rx.assemble(|s| Some(s.to_vec())).unwrap() else {
            panic!("ресурс обязан собраться");
        };
        let mut echo = rx.into_proof_echo(a.proof_payload).expect("след");

        assert!(!echo.tick(0.0), "свежий след живёт");
        let last = parts.last().expect("last");
        for _ in 0..crate::consts::MAX_PROOF_KNOCKS {
            assert!(echo.matches(last));
        }
        assert!(
            echo.tick(0.0),
            "истратив бюджет, след обязан истечь сразу, а не через TIME_WAIT"
        );
    }

    /// `PKT-F1`: TIME_WAIT обязан перекрывать расписание стуков — иначе
    /// приёмник умирает раньше последнего стука, и механизм чинит только
    /// первые потери. Деривация в `consts.rs`, тест держит её от дрейфа.
    #[test]
    fn time_wait_outlives_the_knock_schedule() {
        let last_knock_at =
            crate::consts::MAX_PROOF_KNOCKS as f64 * crate::consts::PART_RTX_TIMEOUT;
        assert!(
            PROOF_ECHO_TIME_WAIT > last_knock_at,
            "TIME_WAIT {PROOF_ECHO_TIME_WAIT} не покрывает последний стук на {last_knock_at}"
        );
    }

    /// C6: демультиплексор (min-node) примеряет каждый входящий part на
    /// всех приёмниках Link'а. Чужой part НЕ должен раздувать flow-control
    /// приёмника-невладельца. Регрессия: при `outstanding_parts==0` хвост
    /// `on_part` инкрементил `window`/`window_min` по несовпавшему part'у.
    #[test]
    fn on_part_no_match_at_zero_outstanding_is_pure_noop() {
        let payload: Vec<u8> = (0..1000u32).map(|x| (x % 251) as u8).collect();
        let sdu = 128;
        let (adv, _parts) = make_plain(&payload, sdu);
        let mut rx = ResourceReceiver::accept(&adv, sdu).unwrap();

        // Свежий приёмник: outstanding_parts==0, прогресса нет.
        assert_eq!(rx.outstanding_parts, 0);
        let window_before = rx.window;
        let window_min_before = rx.window_min;
        let progress_before = rx.progress_marker;

        // Чужой part (не из этого ресурса) — совпадений в hashmap нет ⇒
        // явный NoMatch (демукс использует его как «не мой»).
        let foreign = b"this chunk belongs to another resource entirely";
        assert_eq!(rx.on_part(foreign), PartOutcome::NoMatch);

        // Настоящий no-op: окно и прогресс не сдвинулись.
        assert_eq!(
            rx.window, window_before,
            "чужой part не должен растить window"
        );
        assert_eq!(
            rx.window_min, window_min_before,
            "чужой part не должен растить window_min"
        );
        assert_eq!(rx.progress_marker, progress_before);
        assert_eq!(rx.received_count, 0);
    }

    // ─────────────── RES-INCOMING-UNCAPPED: потолок на adv.t ───────────────

    /// Отправитель ровно на границе сегментации. Возвращает его
    /// advertisement — тот самый, который приём обязан принять.
    ///
    /// Built with the real `min_crypto::xor_resource_stream`, not a stub: the
    /// boundary is about how much the stream adds on top of the payload, and
    /// a stub would answer that for the cipher. The cipher also whitens the
    /// repeated `0xA5` chunks, which would otherwise collide on `map_hash`.
    fn advertisement_at_the_segmentation_boundary() -> ResourceAdvertisement {
        let payload = vec![0xA5u8; crate::consts::MAX_EFFICIENT_SIZE];
        let stream_nonce = crate::hash::resource_hash(&payload, &[5, 6, 7, 8]);
        let (_tx, adv) = crate::sender::ResourceSender::new(
            &payload,
            &payload,
            false,
            &[1, 2, 3, 4],
            &[5, 6, 7, 8],
            crate::consts::SDU,
            None,
            |p| {
                let mut stream = p.to_vec();
                min_crypto::xor_resource_stream(&[0x11u8; 64], &stream_nonce, &mut stream);
                stream
            },
        )
        .expect("на самой границе отправитель обязан собраться");
        adv
    }

    /// Страж потолка, и сторожит он ПАРУ величин, а не одну.
    ///
    /// Наивное `adv.t <= MAX_EFFICIENT_SIZE` выглядит очевидно правильным и
    /// отвергает наш собственный честный максимум: сегментация смотрит
    /// `original.len()`, а в advertisement едет `t = stream.len()` — уже
    /// зашифрованный поток. Разошлись бы они молча, а симптом был бы «крупные
    /// вложения не доходят», и искали бы его в шифровании.
    ///
    /// Поэтому здесь два утверждения сразу: что граница ПРОХОДИТ и что она
    /// проходит НЕ с запасом (`t` действительно больше `MAX_EFFICIENT_SIZE`).
    /// Второе обязательно: без него юнит остался бы зелёным и в том случае,
    /// если бы расширение потока однажды стало нулевым, — то есть перестал бы
    /// сторожить ровно то, ради чего заведён.
    #[test]
    fn the_largest_honest_transfer_is_still_accepted() {
        let adv = advertisement_at_the_segmentation_boundary();
        let t = adv.t as usize;
        assert!(
            t > crate::consts::MAX_EFFICIENT_SIZE,
            "поток не набрал ничего поверх нагрузки ({t} <= {}) — значит эта \
             рука больше не сторожит расхождение двух величин, ради которого \
             написана",
            crate::consts::MAX_EFFICIENT_SIZE
        );
        assert!(
            t <= crate::consts::MAX_TRANSFER_SIZE,
            "честный максимум {t} перерос собственный потолок {} — the stream \
             grew, STREAM_OVERHEAD_MAX is out of date",
            crate::consts::MAX_TRANSFER_SIZE
        );
        ResourceReceiver::accept(&adv, crate::consts::SDU)
            .expect("честный максимум обязан приниматься");
    }

    /// Один байт сверх потолка — отказ. Пара к руке выше: она держит нижнюю
    /// границу окна допуска, эта — верхнюю, и порознь ни одна из них не
    /// отличила бы «потолок на месте» от «потолка нет вовсе».
    #[test]
    fn a_transfer_one_byte_over_the_cap_is_refused() {
        let mut adv = advertisement_at_the_segmentation_boundary();
        adv.t = (crate::consts::MAX_TRANSFER_SIZE + 1) as u64;
        let err = ResourceReceiver::accept(&adv, crate::consts::SDU)
            .expect_err("размер сверх потолка обязан быть отвергнут");
        assert!(
            matches!(err, ReceiverError::InvalidAdvertisement(w) if w.contains("transfer size")),
            "отказ обязан назвать ПРИЧИНУ: {err}"
        );
    }

    /// Цена одного принятого приёмника ДО первого байта — числом, а не на
    /// словах.
    ///
    /// Считается по размерам типов, а не замером RSS: аллокатор округляет, и
    /// замер отвечал бы про него. Смысл руки — зафиксировать, что потолок на
    /// `t` действительно СНИЖАЕТ цену, и назвать во сколько раз: пока это
    /// число не названо, «кап завышен вшестеро» остаётся мнением.
    #[test]
    fn the_cap_names_the_price_of_one_receiver_before_the_first_byte() {
        let per_part =
            std::mem::size_of::<Option<Vec<u8>>>() + std::mem::size_of::<Option<[u8; 4]>>();

        let honest_parts = crate::consts::MAX_TRANSFER_SIZE.div_ceil(crate::consts::SDU);
        let honest = honest_parts * per_part;
        let widest = crate::consts::MAX_PARTS * per_part;

        assert_eq!(honest_parts, 2533, "честный максимум частей при SDU = 414");
        assert!(
            widest / honest >= 6,
            "вторичный потолок перестал быть шире первичного ({widest} против \
             {honest}) — значит роли стражей смешались"
        );
        assert!(
            honest < 128 * 1024,
            "приёмник до первого байта стоит {honest} Б — потолок на `t` \
             больше не держит цену"
        );
    }
}
