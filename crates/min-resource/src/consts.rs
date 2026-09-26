// SPDX-License-Identifier: Apache-2.0
//! Запиненные якоря и state-machine-константы `Resource`.
//!
//! Все значения выведены из `python-rns/RNS/Resource.py` (1.2.5)
//! **константно, НЕ из runtime** — урок `MAX_DATA_LEN` (Buffer S4b):
//! нарезка part'ов и hashmap зависят от `sdu`; runtime-вывод дал бы
//! недетерминизм golden. Деривация записана здесь один раз и
//! ревьюится один раз (анти-дрейф).
//!
//! Wire-codec-константы (`MAPHASH_LEN`, `RANDOM_HASH_SIZE`,
//! `ADV_OVERHEAD`, `HASHMAP_MAX_LEN`, `COLLISION_GUARD_SIZE`,
//! flag-биты) живут слоем ниже — `min_packet::resource` (зеркало
//! `channel`↔`min-channel`); здесь — только state-machine.
//!
//! `RES-DEAD-CONSTS-UNMARKED`. Часть якоря транскрибирована ЦЕЛИКОМ, и часть
//! этого целого потребителей не имеет. Без пометки такая константа читается
//! как «недоделка, кто-то потерял механизм» — и её открывают заново каждым
//! новым проходом. Поэтому у каждой такой константы стоит однострочный
//! маркер `⚠️ МЁРТВАЯ`, а список маркированных имён сторожит
//! `every_transcribed_dead_const_carries_its_marker` вместе с их числом.
//!
//! Замер 2026-09-01, `grep -rn '\bИМЯ\b' --include='*.rs' crates/` минус
//! собственный файл: рассмотрено 49 `pub const`/`pub fn`, ноль потребителей
//! во всём дереве у 13 из них (плюс `STATUS_NONE`, чей единственный
//! потребитель — мёртвый же `STATUS_REJECTED`).

// ───────────────────────── Деривация SDU ──────────────────────────
// python-rns константы (зафиксированы greps 2026-05-18):
//   Reticulum.MTU              = 500
//   Reticulum.TRUNCATED_HASHLENGTH = 128  → //8 = 16 байт
//   Reticulum.HEADER_MINSIZE   = 2+1+16*1 = 19
//   Reticulum.HEADER_MAXSIZE   = 2+1+16*2 = 35
//   Reticulum.IFAC_MIN_SIZE    = 1
//   Reticulum.MDU              = 500-35-1 = 464
//   Identity.HASHLENGTH        = 256      → //8 = 32 байта (SHA-256)
//   Identity.TOKEN_OVERHEAD    = 48  (iv16 + hmac32)
//   Identity.AES128_BLOCKSIZE  = 16
//   Packet.MDU                 = Reticulum.MDU = 464  (= Resource.SDU дефолт)
//   Link.MDU = floor((500-1-19-48)/16)*16 - 1
//            = floor(432/16)*16 - 1 = 27*16 - 1 = 431
//            (сверено с Buffer S4b: «Link.MDU 431»)
//
// `Resource.SDU = RNS.Packet.MDU = 464` — класс-дефолт.
// Инстанс: `self.sdu = link.mtu-HEADER_MAXSIZE-IFAC_MIN_SIZE` если
// `link.mtu`, иначе `link.mdu or Resource.SDU`. Для Min↔Min Link
// `link.mtu=None`, `link.mdu=431` ⇒ **sdu = 431**.

/// Класс-дефолт `Resource.SDU = RNS.Packet.MDU` (когда нет Link).
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const SDU_DEFAULT: usize = 464;

/// Делитель, от которого считается [`MAX_PARTS`].
///
/// `RES-INCOMING-UNCAPPED`: раньше doc-комментарий здесь обещал «Enforced
/// before buffer allocation to bound `total_parts`» — и это было неправдой.
/// В `ResourceReceiver::accept` проверяется только `sdu == 0`; `SDU_MIN`
/// живёт исключительно как делитель в [`MAX_PARTS`], а enforcement'а нет
/// нигде.
///
/// Вводить его и не надо, и это не откладывание: `sdu` приходит от
/// вызывающего (Link MDU), а не из advertisement, то есть противником не
/// управляется, а sans-io API законно употребляется с маленьким `sdu`
/// (юнит на `sdu = 4`). Сторожить здесь нечего — сторожить надо `adv.t`,
/// см. [`MAX_TRANSFER_SIZE`].
pub const SDU_MIN: usize = 64;

/// Hard cap on `total_parts` derived from advertisement fields.
/// `MAX_TRANSFER_SIZE / SDU_MIN` = upper bound when both caps are applied.
/// Allocating beyond this before any byte arrives enables OOM on constrained
/// devices (Android); advertisements exceeding this cap are rejected.
///
/// `RES-INCOMING-UNCAPPED`: это **вторичный** страж, и он остался широким
/// намеренно. Первичный — [`MAX_TRANSFER_SIZE`] на `adv.t`, и он тугой:
/// при рабочем [`SDU`] = 414 честный максимум — 2533 части, а здесь их
/// 16 385. Разница в 6.5 раза не дефект, а разделение ролей: `sdu` приходит
/// НЕ из advertisement, а от вызывающего (Link MDU), то есть противником не
/// управляется. `MAX_PARTS` сторожит не противника, а неправильное
/// употребление sans-io API — вызов с крошечным `sdu`, при котором
/// ограниченный `t` всё равно даёт необъятную нарезку.
pub const MAX_PARTS: usize = MAX_TRANSFER_SIZE / SDU_MIN;

/// `RES-INCOMING-UNCAPPED`: потолок `adv.t` — объявленного размера ОДНОГО
/// входящего Resource'а.
///
/// Ставить его равным [`MAX_EFFICIENT_SIZE`] — ошибка, и дорогая: сегментация
/// у отправителя смотрит `original.len()` (`sender.rs`), а в advertisement
/// едет `t = stream.len()`, то есть УЖЕ зашифрованный поток. Величины разные,
/// и наш собственный честный максимум оказался бы отвергнут ровно на границе
/// — с симптомом «крупные вложения не доходят» и без единого повода
/// заподозрить кап.
///
/// Поэтому потолок = полезная нагрузка плюс всё, что поток набирает поверх
/// неё: [`STREAM_OVERHEAD_MAX`].
pub const MAX_TRANSFER_SIZE: usize = MAX_EFFICIENT_SIZE + STREAM_OVERHEAD_MAX;

/// Максимум, который поток Resource'а набирает поверх полезной нагрузки:
/// 4 Б `prefix_random` + шифрование Link-Token'ом (IV 16 + паддинг PKCS#7
/// ≤ 16 + HMAC 32).
///
/// Сложение здесь, а не в [`MAX_TRANSFER_SIZE`], чтобы слагаемые были видны
/// поимённо, — и оно НЕ доказательство: доказательство в
/// `the_largest_honest_transfer_is_still_accepted`, который строит отправителя
/// ровно на границе настоящим `Token`'ом и требует, чтобы приём его принял.
/// Сменится сюита — покраснеет юнит, а не проект.
pub const STREAM_OVERHEAD_MAX: usize = min_packet::resource::RANDOM_HASH_SIZE + 16 + 16 + 32;

/// Рабочий `sdu` для Min↔Min Link. Якорь нарезки part'ов:
/// `data[i*SDU..(i+1)*SDU]`, `total_parts = ceil(size/SDU)`.
///
/// `PKT-F12b`: **431 — это RNS-овское число, а не наше**, и держать его было
/// прямой ошибкой. Деривация выше исходит из 16-байтового адреса и
/// выравнивания под AES-CBC; у нас адрес 24 байта и XChaCha20-Poly1305 без
/// выравнивания, то есть наш собственный бюджет — `min_packet::mtu::LINK_MDU`
/// = 414. Своим (HEADER_1) part на 431 ещё влезал, с запасом 8 байт, а
/// **отрелеенный давал 516 > MTU 500**: транзитный узел дописывает
/// `transport_id`, и на первом же релее part выходил за кадр.
///
/// Что НЕ производно от этого числа, вопреки записи в бэклоге:
/// `min_packet::resource::HASHMAP_MAX_LEN` (74) и `min_channel` `MAX_DATA_LEN`
/// (423) — литералы, запиненные против python-rns. Расцеплять было нечего,
/// деривация от 431 жила только в их doc-комментариях; они поправлены, чтобы
/// следующий читатель не «починил» расхождение обратно.
pub const SDU: usize = min_packet::mtu::LINK_MDU;

// ───────────────────── Window (Resource.py:57-99) ─────────────────
/// `WINDOW` — стартовый размер окна.
pub const WINDOW: usize = 4;
/// `WINDOW_MIN` — абсолютный минимум окна.
pub const WINDOW_MIN: usize = 2;
/// `WINDOW_MAX_SLOW` — максимум для медленных линков.
pub const WINDOW_MAX_SLOW: usize = 10;
/// `WINDOW_MAX_VERY_SLOW` — максимум для очень медленных линков.
pub const WINDOW_MAX_VERY_SLOW: usize = 4;
/// `WINDOW_MAX_FAST` — максимум для быстрых линков.
pub const WINDOW_MAX_FAST: usize = 75;
/// `WINDOW_MAX = WINDOW_MAX_FAST` — глобальный максимум (для карт/guard).
pub const WINDOW_MAX: usize = WINDOW_MAX_FAST;
/// `FAST_RATE_THRESHOLD = WINDOW_MAX_SLOW - WINDOW - 2` = `10-4-2 = 4`.
pub const FAST_RATE_THRESHOLD: usize = WINDOW_MAX_SLOW - WINDOW - 2;
/// `VERY_SLOW_RATE_THRESHOLD`.
pub const VERY_SLOW_RATE_THRESHOLD: usize = 2;
/// `WINDOW_FLEXIBILITY` — минимальная гибкость окна.
pub const WINDOW_FLEXIBILITY: usize = 4;

/// `RATE_FAST = (50*1000)/8` байт/с (50 Kbps).
pub const RATE_FAST: f64 = (50.0 * 1000.0) / 8.0;
/// `RATE_VERY_SLOW = (2*1000)/8` байт/с (2 Kbps).
pub const RATE_VERY_SLOW: f64 = (2.0 * 1000.0) / 8.0;

// ──────────────── Размеры/таймауты (Resource.py:116-137) ──────────
/// `MAX_EFFICIENT_SIZE = 1*1024*1024 - 1` — порог сегментации
/// (cap 0xFFFFFF на сегмент в advertisement).
pub const MAX_EFFICIENT_SIZE: usize = 1024 * 1024 - 1;
/// `METADATA_MAX_SIZE = 16*1024*1024 - 1`.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const METADATA_MAX_SIZE: usize = 16 * 1024 * 1024 - 1;
/// `AUTO_COMPRESS_MAX_SIZE = 64*1024*1024`.
///
/// `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: это **отправительский**
/// гейт (жать или не жать, [`crate::compress::auto_compress`]), и потолком
/// распаковки он быть не может — приёмной стороне он в 64 раза шире
/// собственного инварианта отправителя [`MAX_EFFICIENT_SIZE`]. Потолок
/// приёма считает [`decompress_ceiling`].
pub const AUTO_COMPRESS_MAX_SIZE: usize = 64 * 1024 * 1024;

/// `RES-DECOMPRESS-CEILING-IGNORES-DECLARED-SIZE`: сколько байт распакованный
/// поток законно набирает ПОВЕРХ объявленного `adv.d`.
///
/// `d` — размер данных плюс метаданных (`Resource.py:283`
/// `total_size = data_size + metadata_size`), но НЕ 3-байтового префикса
/// длины метаданных, который приёмник срезает в `assemble` перед разбором.
/// Три байта — вся разница, и она названа здесь, а не спрятана в `+ 3`.
pub const DECOMPRESS_CEILING_SLACK: usize = 3;

/// Потолок распаковки одного входящего сегмента, `RES-DECOMPRESS-CEILING-
/// IGNORES-DECLARED-SIZE`.
///
/// Считается от **объявленного** размера (`adv.d`), а не от отправительской
/// константы: честный поток разворачивается ровно в `d` байт (плюс
/// [`DECOMPRESS_CEILING_SLACK`]), и всё сверх — бомба. Второе плечо —
/// зажим [`MAX_EFFICIENT_SIZE`]: `d` тоже приходит от противника, и без
/// зажима «потолок от объявленного» снова стал бы безразмерным.
///
/// Замер до правки (запись бэклога): объявлено 8 213 Б, RSS +74 МБ, ≈9 200×.
pub fn decompress_ceiling(declared_data_size: usize) -> usize {
    declared_data_size
        .min(MAX_EFFICIENT_SIZE)
        .saturating_add(DECOMPRESS_CEILING_SLACK)
}
/// `RESPONSE_MAX_GRACE_TIME`, с.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const RESPONSE_MAX_GRACE_TIME: f64 = 10.0;

/// `PART_TIMEOUT_FACTOR`.
pub const PART_TIMEOUT_FACTOR: f64 = 4.0;
/// `PART_TIMEOUT_FACTOR_AFTER_RTT`.
pub const PART_TIMEOUT_FACTOR_AFTER_RTT: f64 = 2.0;
/// `PROOF_TIMEOUT_FACTOR`.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const PROOF_TIMEOUT_FACTOR: f64 = 3.0;
/// `HMU_WAIT_FACTOR`.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const HMU_WAIT_FACTOR: f64 = 3.5;
/// `MAX_RETRIES`.
pub const MAX_RETRIES: u32 = 16;
/// `MAX_ADV_RETRIES`.
pub const MAX_ADV_RETRIES: u32 = 4;

/// `RESOURCE-RESERVE-UNBOUNDED`: how many times the sender serves ONE part
/// again after its first send, i.e. at most `1 + MAX_PART_RESENDS` serves of a
/// part over the life of a `ResourceSender`. A REQ asking past the cap gets
/// nothing for that part; the rest of the REQ is served as before.
///
/// Derived, not chosen. An honest receiver asks again for a missing part only
/// from its `tick`, once per silence window, and gives up after
/// [`MAX_RETRIES`] silent windows in a row. Within one streak it therefore asks
/// for a part at most `1 + MAX_RETRIES` times, and a part lost on every one of
/// those serves has already spent a whole receiver fuse. A lower cap would cut
/// inside that streak (a part delivered on the last retry would be refused); a
/// higher one only buys a replaying peer more egress.
///
/// Why a count and not the time fuse: the sender's [`MAX_RETRIES`] counts
/// silence WINDOWS, so a Link key holder replaying one REQ inside a window was
/// served on every replay — measured before the cap: 1 080 full serves of a
/// 17-part REQ, 7.6 MB for 7 KB asked, before the fuse fired. The count bounds
/// part egress to `1 + MAX_PART_RESENDS` times the resource, whatever the time.
pub const MAX_PART_RESENDS: u32 = MAX_RETRIES;

/// `RESOURCE-HMU-RESERVE-UNBOUNDED`: how many times the sender serves the HMU
/// of ONE hashmap segment again after its first serve, i.e. at most
/// `1 + MAX_HMU_RESENDS` HMUs of a segment over the life of a
/// `ResourceSender`. A REQ asking past the cap gets no HMU; its parts are
/// served as before.
///
/// Derived like [`MAX_PART_RESENDS`], from the honest receiver: it asks for
/// the continuation of a segment once from `request_next`, which then blocks
/// every further REQ on `waiting_for_hmu`, and again only from its `tick`,
/// once per silence window, giving up after [`MAX_RETRIES`] silent windows in
/// a row — at most `1 + MAX_RETRIES` asks within one streak. python-rns asks
/// the same way (`Resource.py:936`, `:625`); its sender has no count at all.
///
/// Why a count and not the time fuse: the fuse counts silence WINDOWS, so
/// the replay rate alone set the HMU count within its horizon. Measured
/// before the cap (`tests/hmu_resend_cap.rs`, tree `f4e0349c`): 60 REQs per
/// window alternating two `last_map_hash` values drew 6 000 HMUs, 1 998 000 B.
pub const MAX_HMU_RESENDS: u32 = MAX_RETRIES;

/// `PKT-F1`: сколько раз отправитель в `AWAITING_PROOF` «стучит» повтором
/// последнего part'а, если proof не пришёл.
///
/// Столько же, сколько повторов объявления (`MAX_ADV_RETRIES`), и по той же
/// причине: это цена ОДНОГО потерянного контрольного пакета, а не ARQ данных.
/// Больше — это уже не починка одноразового proof'а, а платный шум в сцене,
/// ограниченной эфиром (урок `SIM-FIND-13-S3`).
pub const MAX_PROOF_KNOCKS: u32 = MAX_ADV_RETRIES;

/// `PKT-F1`: сколько приёмник живёт ПОСЛЕ сборки, чтобы ответить повторным
/// proof'ом на «стук» отправителя (TIME_WAIT), с.
///
/// Выведено из стука, а не выбрано: последний стук приходит на
/// `MAX_PROOF_KNOCKS`-м окне тишины, то есть не позже
/// `MAX_PROOF_KNOCKS * PART_RTX_TIMEOUT`; плюс одно окно запаса на грубость
/// драйверного тика (`PKT-F7`: период тика округляет дедлайн ВВЕРХ).
pub const PROOF_ECHO_TIME_WAIT: f64 = PART_RTX_TIMEOUT * (MAX_PROOF_KNOCKS as f64 + 1.0);
/// `SENDER_GRACE_TIME`, с.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const SENDER_GRACE_TIME: f64 = 10.0;
/// `PROCESSING_GRACE`, с.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const PROCESSING_GRACE: f64 = 1.0;
/// `RETRY_GRACE_TIME`, с.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const RETRY_GRACE_TIME: f64 = 0.25;
/// `PER_RETRY_DELAY`, с — шаг линейного отката retry-окна
/// (`RES-RETRY-NO-BACKOFF`). См. [`retry_extra_wait`].
pub const PER_RETRY_DELAY: f64 = 0.5;
/// `WATCHDOG_MAX_SLEEP`, с.
pub const WATCHDOG_MAX_SLEEP: f64 = 1.0;

/// Замена RTT для sans-io `tick(now)` (bounded-port).
///
/// python-rns деривит таймауты part/proof из измеренного `link.rtt`
/// (`Resource.py:583`). RTT-адаптация = осознанный carry (R2/R3,
/// `receiver.rs`/`sender.rs` doc-header) — здесь RTT не трекается.
/// Берём консервативный фикс-RTT и применяем ИМЕННО те же python-факторы
/// (`PART_TIMEOUT_FACTOR`/`PROOF_TIMEOUT_FACTOR`), чтобы окна retry были
/// производными от референса, а не выдуманными. 1.5 с — выше типичного
/// mesh-RTT (LoRa/BLE), ниже Link STALE (720 с) ⇒ `MAX_RETRIES`-цикл
/// (≈`PART_TIMEOUT_FACTOR*ASSUMED_RTT*MAX_RETRIES` = 96 с) укладывается
/// до teardown.
pub const ASSUMED_RTT: f64 = 1.5;

/// Таймаут ожидания part'ов до re-request (receiver) и тишины peer'а
/// до fail (sender): `PART_TIMEOUT_FACTOR * ASSUMED_RTT` = 6.0 с.
pub const PART_RTX_TIMEOUT: f64 = PART_TIMEOUT_FACTOR * ASSUMED_RTT;

/// RNS-C2-S3b: нижний порог part-таймаута при известном RTT. На быстром
/// линке `PART_TIMEOUT_FACTOR_AFTER_RTT * rtt` может дать слишком агрессивный
/// re-request (флуд) — клампим снизу. 1 с >> typical mesh-RTT, << default 6 с.
pub const MIN_PART_RTX_TIMEOUT: f64 = 1.0;

/// Горизонт, за которым Link умирает сам: `Link.py::STALE_FACTOR *
/// KEEPALIVE_MAX` = `2 * 360` = 720 с молчания.
///
/// Транскрибировано из того же референса, что и всё остальное в этом файле
/// (у узлового слоя своя транскрипция — `min-node/src/link_state.rs`
/// `STALE_TIME`; зависеть от узлового крейта sans-io ядру нельзя, а второй
/// владелец у числа не заводится: владелец — python-rns).
pub const LINK_STALE_HORIZON: f64 = 720.0;

/// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: верхний зажим part-rtx-
/// таймаута.
///
/// Выведен, а не выбран: весь цикл `MAX_RETRIES` обязан уложиться до смерти
/// Link'а, иначе приёмник ждёт ретрансмиссию по каналу, которого уже нет.
/// `720 / (16+1)` ≈ 42.35 с — на порядок выше любого мыслимого mesh-RTT и
/// при этом конечное число.
///
/// Зачем вообще: `rtt` приезжает ОТ ПИРА (`LRRTT`, `handlers.rs`), гейт там —
/// «любой конечный неотрицательный `f64`», а [`MIN_PART_RTX_TIMEOUT`] зажимал
/// только снизу. Пир задавал сколь угодно большой таймаут ⇒ клин
/// Resource-передачи по этому Link'у.
pub const MAX_PART_RTX_TIMEOUT: f64 =
    (LINK_STALE_HORIZON - MAX_EXTRA_WAIT) / (MAX_RETRIES as f64 + 1.0);

/// `RES-RETRY-NO-BACKOFF`: суммарный откат за весь цикл `MAX_RETRIES`.
///
/// Дословно `Resource.py:631`: `sum([(r+1) * PER_RETRY_DELAY for r in
/// range(MAX_RETRIES)])` = `PER_RETRY_DELAY * n(n+1)/2` = 68 с. У RNS это
/// слагаемое `max_wait` (`:632`) — то есть откат там оплачен из бюджета
/// ЯВНО, а не молча съедает горизонт Link'а. [`MAX_PART_RTX_TIMEOUT`]
/// выводится с вычетом этой суммы ровно поэтому.
pub const MAX_EXTRA_WAIT: f64 =
    PER_RETRY_DELAY * (MAX_RETRIES as f64) * (MAX_RETRIES as f64 + 1.0) / 2.0;

/// `RES-RETRY-NO-BACKOFF`: добавка к retry-окну после `retries` подряд
/// безответных окон — `Resource.py:596-597` (`extra_wait = retries_used *
/// PER_RETRY_DELAY`).
///
/// **Почему слагаемое переносимо в одиночку.** Запись бэклога откладывала
/// откат доводом «у RNS это часть sleep-формулы на EIFR/expected-ToF/
/// HMU-wait, которую мы не портировали». Довод снимается самим референсом:
/// `extra_wait` считается ОТДЕЛЬНОЙ строкой из одного `retries_used`
/// (`:596-597`) и лишь ПРИБАВЛЯЕТСЯ к базе на `:604`/`:606`. База у Min
/// своя — `part_rtx_timeout`, выведенный из измеренного RTT
/// ([`part_rtx_timeout_for_rtt`]), — и откат складывается с любой базой.
/// Вторая половина порта (учёт [`MAX_EXTRA_WAIT`] в бюджете) сделана там же,
/// где RNS делает свою: в потолке окна.
///
/// Зачем вообще: без отката молчащий пир получает `MAX_RETRIES`
/// пере-запросов ровным темпом. На линке, который лёг, это `MAX_RETRIES`
/// бессмысленных RESOURCE_REQ подряд с постоянной частотой — ровно то, от
/// чего откат и защищает в ARQ.
pub fn retry_extra_wait(retries: u32) -> f64 {
    PER_RETRY_DELAY * f64::from(retries.min(MAX_RETRIES))
}

/// `RESOURCE-PART-RTX-TIMEOUT-UNBOUNDED-ABOVE`: зажать part-rtx-таймаут в
/// `[MIN_PART_RTX_TIMEOUT, MAX_PART_RTX_TIMEOUT]`.
///
/// Единственная дверь к `part_rtx_timeout` обеих state-machine'ов: и
/// `ResourceSender::set_part_rtx_timeout`, и `ResourceReceiver::
/// set_part_rtx_timeout` были **голым присваиванием**, поэтому зажим,
/// живущий только в [`part_rtx_timeout_for_rtt`], обходился одним вызовом
/// сеттера.
///
/// Не-число и бесконечность отправляются в консервативный дефолт: `f64::
/// clamp` пропускает NaN насквозь, а не к границе.
pub fn clamp_part_rtx_timeout(timeout: f64) -> f64 {
    if timeout.is_finite() {
        timeout.clamp(MIN_PART_RTX_TIMEOUT, MAX_PART_RTX_TIMEOUT)
    } else {
        PART_RTX_TIMEOUT
    }
}

/// RNS-C2-S3b: вывести part-rtx-таймаут из измеренного link-RTT (`Link.py`
/// `Resource.py:583` деривация). Известен RTT → `PART_TIMEOUT_FACTOR_AFTER_RTT
/// * rtt` (RNS снижает фактор 4→2 после измерения), зажатый
/// [`clamp_part_rtx_timeout`]; неизвестен/невалиден → консервативный
/// [`PART_RTX_TIMEOUT`] (= prior поведение, нулевая регрессия).
pub fn part_rtx_timeout_for_rtt(rtt: Option<f64>) -> f64 {
    match rtt {
        Some(r) if r.is_finite() && r > 0.0 => {
            clamp_part_rtx_timeout(PART_TIMEOUT_FACTOR_AFTER_RTT * r)
        }
        _ => PART_RTX_TIMEOUT,
    }
}

// ─────────────── HMU-сентинел (Resource.py:139-140) ───────────────
// Канонически живут в `min_packet::resource` (wire-байт
// `request_data[0]` в RESOURCE_REQ) — слой-разделение; здесь
// re-export для SM-кода (единый источник, DRY).
pub use min_packet::{HASHMAP_IS_EXHAUSTED, HASHMAP_IS_NOT_EXHAUSTED};

// ─────────────── Статус-коды (Resource.py:142-152) ────────────────
// Транскрибированы как `u8` (НЕ enum): `REJECTED == NONE == 0x00`
// (псевдоним), а порядок важен для `status < ASSEMBLING` / `< COMPLETE`
// в watchdog/cancel — числовая монотонность сохранена дословно.
/// `NONE`.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const STATUS_NONE: u8 = 0x00;
/// `QUEUED`.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const STATUS_QUEUED: u8 = 0x01;
/// `ADVERTISED`.
pub const STATUS_ADVERTISED: u8 = 0x02;
/// `TRANSFERRING`.
pub const STATUS_TRANSFERRING: u8 = 0x03;
/// `AWAITING_PROOF`.
pub const STATUS_AWAITING_PROOF: u8 = 0x04;
/// `ASSEMBLING`.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const STATUS_ASSEMBLING: u8 = 0x05;
/// `COMPLETE`.
pub const STATUS_COMPLETE: u8 = 0x06;
/// `FAILED`.
pub const STATUS_FAILED: u8 = 0x07;
/// `CORRUPT`.
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const STATUS_CORRUPT: u8 = 0x08;
/// `REJECTED` — псевдоним `NONE` (`Resource.py:152`).
/// ⚠️ МЁРТВАЯ (`RES-DEAD-CONSTS-UNMARKED`): потребителей в дереве 0.
/// Транскрипция ради полноты якоря `Resource.py`, а не потеря.
pub const STATUS_REJECTED: u8 = STATUS_NONE;

#[cfg(test)]
mod tests {
    use min_packet::mtu;

    /// Маркер мёртвой константы (`RES-DEAD-CONSTS-UNMARKED`). Одной строкой,
    /// чтобы его можно было пересчитать грепом снаружи теста.
    const DEAD_MARKER: &str = "МЁРТВАЯ";

    /// Транскрибированные константы БЕЗ потребителей — карта, а не мнение.
    /// Появился потребитель ⇒ маркер снять и имя убрать отсюда; появилась
    /// новая мёртвая ⇒ внести. Расхождение ловит тест ниже.
    const DEAD_TRANSCRIBED: &[&str] = &[
        "SDU_DEFAULT",
        "METADATA_MAX_SIZE",
        "RESPONSE_MAX_GRACE_TIME",
        "PROOF_TIMEOUT_FACTOR",
        "HMU_WAIT_FACTOR",
        "SENDER_GRACE_TIME",
        "PROCESSING_GRACE",
        "RETRY_GRACE_TIME",
        "STATUS_NONE",
        "STATUS_QUEUED",
        "STATUS_ASSEMBLING",
        "STATUS_CORRUPT",
        "STATUS_REJECTED",
    ];

    /// `RES-DEAD-CONSTS-UNMARKED`: у каждой мёртвой константы стоит маркер,
    /// и маркеров в файле ровно столько же, сколько имён в списке.
    ///
    /// Второе условие — не украшение: без него маркер можно поставить, имя не
    /// внести (или наоборот), и список перестанет быть картой, отчитавшись
    /// зелёным. Мощность сверяется с независимым счётом — маркерами в
    /// тексте файла, а не с тем же списком.
    #[test]
    fn every_transcribed_dead_const_carries_its_marker() {
        let src = include_str!("consts.rs");
        let lines: Vec<&str> = src.lines().collect();

        let mut checked = 0usize;
        for name in DEAD_TRANSCRIBED {
            let needle = format!("pub const {name}: ");
            let at = lines
                .iter()
                .position(|l| l.starts_with(&needle))
                .unwrap_or_else(|| {
                    panic!("константа {name} не найдена: список разошёлся с файлом")
                });
            // Идём вверх по её doc-блоку.
            let mut i = at;
            let mut marked = false;
            while i > 0 {
                i -= 1;
                if !lines[i].trim_start().starts_with("///") {
                    break;
                }
                if lines[i].contains(DEAD_MARKER) {
                    marked = true;
                    break;
                }
            }
            assert!(marked, "у {name} нет маркера мёртвой константы");
            checked += 1;
        }
        assert_eq!(
            checked,
            DEAD_TRANSCRIBED.len(),
            "справка об исполнении: проверено имён"
        );

        let markers = lines
            .iter()
            .filter(|l| l.trim_start().starts_with("///") && l.contains(DEAD_MARKER))
            .count();
        assert_eq!(
            markers,
            DEAD_TRANSCRIBED.len(),
            "маркеров в файле {markers}, имён в списке {}: карта разошлась с деревом",
            DEAD_TRANSCRIBED.len()
        );
    }

    /// `PKT-F12b` — **ЗАКРЫТ**. Деривация [`super::SDU`] выше RNS-овская:
    /// 16-байтовый адрес (`HEADER_MINSIZE = 19`), `TOKEN_OVERHEAD = 48`
    /// (AES-CBC iv+hmac) и выравнивание по блоку AES-128. Ни одно из трёх у нас
    /// не действует: адрес 24 байта, XChaCha20-Poly1305 без выравнивания.
    ///
    /// Тест сторожит не значение, а **свойство**: part обязан пережить релей.
    /// Пинить `SDU == 414` значило бы пинить сегодняшнюю арифметику; пинится
    /// то, ради чего число выбрано.
    #[test]
    fn a_part_survives_being_relayed() {
        // Якорь нарезки = НАШ бюджет Link'а, а не RNS-овский.
        assert_eq!(super::SDU, mtu::LINK_MDU);

        // Свой (HEADER_1) part влезает.
        let own = mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD + super::SDU;
        assert!(own <= mtu::MTU - mtu::IFAC_MIN_SIZE);

        // И — вот ради чего правка — переживает транзитный узел, который
        // дописывает `transport_id`. На `SDU = 431` здесь было 516 > 500,
        // то есть part выходил за кадр на ПЕРВОМ ЖЕ релее.
        let relayed = own + mtu::RELAY_GROWTH;
        assert!(
            relayed <= mtu::MTU,
            "отрелеенный part {relayed} Б не влезает в MTU {}",
            mtu::MTU
        );

        // Контрольная рука: RNS-овские 431 на этой же сцене НЕ проходят —
        // иначе «влезает» было бы верно при любом значении и ничего не значило.
        let rns_relayed =
            mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD + 431 + mtu::RELAY_GROWTH;
        assert!(
            rns_relayed > mtu::MTU,
            "сцена обязана различать 431 и {}: иначе тест не сторожит ничего",
            super::SDU
        );

        // Бюджет выбран впритык, без непотраченного запаса.
        assert_eq!(
            mtu::LINK_MDU + mtu::HEADER_MAXSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD,
            mtu::MTU - mtu::IFAC_MIN_SIZE
        );
    }

    /// `RES-DEAD-CONSTS-UNMARKED`, вторая половина: карта мёртвых констант
    /// **пересчитывается по дереву**, а не правится на ±1.
    ///
    /// Тест выше сверяет список сам с собой: маркер стоит ⇔ имя в списке.
    /// Обе половины ставит один и тот же человек одной правкой, поэтому
    /// расхождение списка С ДЕРЕВОМ он не видит по построению — и не увидел:
    /// `PER_RETRY_DELAY` пролежал в карте мёртвых, уже получив потребителя
    /// (`RES-RETRY-NO-BACKOFF`). Барьер 4 в общем виде: число (здесь —
    /// множество) снимается заново названным различителем.
    ///
    /// Различитель — исполняемый код ВСЕГО дерева крейтов, а не только
    /// своего: потребитель константы `min-resource` живёт и в `min-node`.
    /// Живой считается константа, у которой есть хит в коде вне собственного
    /// определения, **либо** её использует определение другой живой
    /// константы (`SDU_MIN` жив только через `MAX_PARTS`, `PART_TIMEOUT_
    /// FACTOR` — только через `PART_RTX_TIMEOUT`; без транзитивного шага
    /// карта получила бы три ложных имени).
    #[test]
    fn the_dead_const_map_is_recomputed_from_the_tree() {
        use std::collections::{HashMap, HashSet};
        use std::path::{Path, PathBuf};

        /// Пол числа просмотренных файлов. Ноль от сломанного обхода —
        /// правдоподобный ноль, и он совпал бы с «все константы мертвы».
        const FILES_FLOOR: usize = 100;

        /// Идентификаторы одной строки кода: комментарии и строковые
        /// литералы выброшены (в этом же файле имена лежат списком строк,
        /// и без этого список оживлял бы сам себя).
        fn identifiers(line: &str) -> Vec<String> {
            if line.trim_start().starts_with("//") {
                return Vec::new();
            }
            let (mut out, mut cur, mut in_str) = (Vec::new(), String::new(), false);
            for ch in line.chars() {
                if ch == '"' {
                    in_str = !in_str;
                    continue;
                }
                if in_str {
                    continue;
                }
                if ch.is_alphanumeric() || ch == '_' {
                    cur.push(ch);
                } else if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            if !cur.is_empty() {
                out.push(cur);
            }
            out
        }

        /// `pub const NAME` / `pub fn name` в начале строки → имя.
        fn pub_item(line: &str) -> Option<String> {
            let rest = line
                .strip_prefix("pub const ")
                .or_else(|| line.strip_prefix("pub fn "))?;
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        }

        fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    collect_rs(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }

        let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("у крейта обязан быть родитель")
            .to_path_buf();
        assert!(
            crates_dir.join("min-resource/src/consts.rs").is_file(),
            "прибор не нашёл дерева крейтов в {crates_dir:?} — это отказ, \
             а не пустой результат"
        );
        let mut files = Vec::new();
        collect_rs(&crates_dir, &mut files);
        assert!(
            files.len() >= FILES_FLOOR,
            "справка об исполнении: файлов .rs просмотрено {}",
            files.len()
        );

        // Вселенная имён — только БОЕВАЯ часть файла (до `#[cfg(test)]`).
        let src = include_str!("consts.rs");
        let prod_end = src
            .find("#[cfg(test)]")
            .expect("тестовый блок обязан существовать");
        let prod: Vec<&str> = src[..prod_end].lines().collect();
        let universe: HashSet<String> = prod.iter().filter_map(|l| pub_item(l)).collect();
        assert!(
            universe.len() > 40,
            "справка об исполнении: публичных имён разобрано {}",
            universe.len()
        );

        // 1. Хиты в коде всего дерева, кроме собственного файла.
        let own = crates_dir.join("min-resource/src/consts.rs");
        let mut alive: HashSet<String> = HashSet::new();
        let mut scanned_lines = 0usize;
        for f in &files {
            if *f == own {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(f) else {
                panic!("прибор не смог прочитать {f:?}");
            };
            for line in text.lines() {
                scanned_lines += 1;
                for id in identifiers(line) {
                    if universe.contains(&id) {
                        alive.insert(id);
                    }
                }
            }
        }
        assert!(
            scanned_lines > 10_000 && !alive.is_empty(),
            "справка об исполнении: строк {scanned_lines}, живых найдено {}",
            alive.len()
        );

        // 2. Транзитивное оживление внутри собственного файла: строка
        //    принадлежит ближайшему предшествующему `pub`-элементу.
        let mut owner_of: Vec<Option<&String>> = Vec::with_capacity(prod.len());
        let mut current: Option<&String> = None;
        let owners: HashMap<String, String> =
            universe.iter().map(|n| (n.clone(), n.clone())).collect();
        for line in &prod {
            if let Some(n) = pub_item(line) {
                current = owners.get(&n);
            }
            owner_of.push(current);
        }
        loop {
            let mut changed = false;
            for (i, line) in prod.iter().enumerate() {
                let Some(owner) = owner_of[i] else { continue };
                if !alive.contains(owner) {
                    continue;
                }
                for id in identifiers(line) {
                    if &id != owner && universe.contains(&id) && alive.insert(id) {
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // 3. Сверка: измеренное множество против карты.
        let mut measured: Vec<&str> = universe
            .iter()
            .filter(|n| !alive.contains(*n))
            .map(|s| s.as_str())
            .collect();
        measured.sort_unstable();
        let mut listed: Vec<&str> = DEAD_TRANSCRIBED.to_vec();
        listed.sort_unstable();
        assert_eq!(
            measured,
            listed,
            "карту мёртвых констант надо ПЕРЕСЧИТАТЬ: в дереве мёртвых {}, \
             в списке {}",
            measured.len(),
            listed.len()
        );
    }
}
