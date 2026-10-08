// SPDX-License-Identifier: Apache-2.0
//! Счётчики узла и их снимок.
//!
//! Вынесены из `node.rs` без изменений — блок не имел приватных элементов,
//! которые смотрят наружу: все поля `Metrics`, все поля `MetricsSnapshot` и
//! оба `impl` уже были `pub`.
//!
//! **Числа полей здесь намеренно нет.** Оно жило бы там, где его не обновят
//! вместе с содержимым: прежняя редакция говорила «73» при 78 на `3cea073` и
//! 79 на `007361a`. Вместо числа — различитель, которым оно снимается заново:
//!
//! ```text
//! awk '/^pub struct Metrics \{/,/^\}/'         src/node/metrics.rs | grep -c '^    pub '
//! awk '/^pub struct MetricsSnapshot \{/,/^\}/' src/node/metrics.rs | grep -c '^    pub '
//! ```
//!
//! Три счёта — поля `Metrics`, поля `MetricsSnapshot` и присваивания в
//! [`Metrics::snapshot`] — обязаны сойтись между собой. Соответствие держится
//! вручную: компилятор молчит, если новое поле забыть в `snapshot()`.

use super::*;

/// Two lanes for `NodeEvent` (PROD-FFI-DROP-PATHS #2). `events` is bounded
/// (`EVENTS_BUFFER`) and drops on overflow (a slow consumer gets a warn and a
/// drop; the loop never blocks). `receipts` is the unbounded reliable lane
/// for the events whose loss changes behaviour or strands a status — the
/// list and the reason for each is `event_band`. Its `send` never blocks the
/// loop and never drops, so its size is bounded by what feeds it: our own
/// sends for receipts, and for the events a remote node triggers, the bound
/// of their own path (TASK-209: roster invites by
/// `crate::roster_prompts`). `receipts == None` (tests/CLI) sends reliable
/// events to the `events` lane best-effort (one observable channel).
/// PROD-OBS-CRASH Part 2: lifetime-счётчики наблюдаемости узла (atomics,
/// инкремент из `node_loop` без блокировок). Считаются в едином choke-point
/// [`emit`] по варианту [`NodeEvent`] ⇒ без каскада сигнатур по send/receive-
/// путям. Назначение — диагностировать канал тихой потери (`FT-net4-2/7`:
/// DEK-lock spool/drop) на устройстве через FFI-snapshot.
#[derive(Debug, Default)]
pub struct Metrics {
    /// Доставленные приложению входящие LXMF (live + drain из spool).
    pub rx: AtomicU64,
    /// Исходящие broadcast'ы на wire (`SendStatus::Sending`, 1 на отправку).
    pub tx: AtomicU64,
    /// UI-события, потерянные при переполнении bounded events-полосы.
    pub dropped: AtomicU64,
    /// Входящие, отложенные в sealed-spool из-за заблокированного DEK.
    pub spooled: AtomicU64,
    /// SIM-1 S1b: Resource-пакеты, переотправленные watchdog-tick'ом
    /// (`RESOURCE-RETRY` re-REQ / re-send по part-timeout). Невидимы ни в
    /// событиях, ни на trace-уровне sim'а как «повтор» — единственная точка
    /// счёта здесь. Потребитель — `min-sim` RunReport (retransmit-метрика).
    pub resource_retransmits: AtomicU64,
    /// `PKT-F1`: стуки по молчащему `RESOURCE_PRF` (сторона отправителя).
    /// Растёт ровно там, где proof потерялся, — то есть это и есть частота
    /// клетки «одноразовый контрольный пакет» на данной сцене.
    pub resource_proof_knocks: AtomicU64,
    /// `PKT-F1`: повторные `RESOURCE_PRF`, отданные из TIME_WAIT-следа
    /// (сторона получателя). Пара к [`Self::resource_proof_knocks`]: стуки без
    /// эха = стучали в пустоту (приёмник уже истёк либо его и не было).
    pub resource_proof_echoes: AtomicU64,
    /// P0-ёмкость: announce, принятые с wire (до rate-лимитера и до
    /// Ed25519-verify). Базис для доли служебного трафика.
    pub announce_rx: AtomicU64,
    /// P0-ёмкость: ЧУЖИЕ announce, погашенные SEC-10 per-source лимитером до
    /// verify. Высокая доля = сеть плотнее, чем лимитер рассчитан пропускать.
    ///
    /// `ANNOUNCE-CAP-HIT-NOT-COUNTED`: поле звалось `announce_suppressed` —
    /// имя обещало «подавленные announce» вообще, а считало ровно ВХОДЯЩИЕ и
    /// ровно одним лимитером из двух. Второй (`AnnounceRateLimiter`, полоса)
    /// гасит НАШИ СОБСТВЕННЫЕ визитки, и в замере это выглядело так: 621
    /// срабатывание полосового капа при `announce_suppressed = 0`, а в
    /// контрфакте зеркально — 0 срабатываний при 586. Прибор был, но отвечал
    /// про другой механизм. Пара к нему — [`Self::announce_tx_capped`].
    pub announce_rx_rate_limited: AtomicU64,
    /// P0-ёмкость: НАШИ announce, не ушедшие в эфир из-за полосового капа
    /// (`AnnounceRateLimiter::can_send` вернул `false`).
    ///
    /// Главный механизм `ANNOUNCE-CAP-BANDWIDTH`, и до этого счётчика он был
    /// виден только в `warn!`/`debug!`. Растёт на ВСЕХ пяти сайтах, где мы
    /// спрашиваем разрешения: self-tick, propagation-tick, ответ на чужой
    /// path-request, ответ на path-request о себе и self-announce при
    /// добавлении контакта.
    ///
    /// Читать вместе с доставкой, а не отдельно: подавленный announce — это не
    /// сэкономленный эфир, а НЕ НАЙДЕННЫЙ путь, и цена этого в доставке пока
    /// не измерена ни одной сценой.
    pub announce_tx_capped: AtomicU64,
    /// P0-ёмкость: announce, ретранслированные дальше (флуд). Растёт как
    /// O(N·degree) — главный источник служебной нагрузки на среду.
    pub announce_relayed: AtomicU64,
    /// P0-ёмкость: суммарное число получателей ретрансляций
    /// (`broadcast_except` вернул n). Это и есть цена флуда в передачах.
    pub announce_relay_fanout: AtomicU64,
    /// P0-ёмкость: вытеснения из `PathTable` по cap'у
    /// `MAX_KNOWN_DESTINATIONS`. `> 0` ⇒ узел не помещает сеть в память.
    pub path_evictions: AtomicU64,
    /// `SIM-FIND-13-S3`: начатые подтяжки PQ-бандла (одна = один Link + 6.9 КБ).
    /// Базис для всех остальных исходов ниже.
    pub pq_bundle_pull_started: AtomicU64,
    /// `SIM-FIND-13-S3`: подтяжки, у которых Link поднялся и запрос бандла ушёл.
    /// Разница со [`Self::pq_bundle_pull_started`] — цена handshake'а.
    pub pq_bundle_pull_requested: AtomicU64,
    /// `SIM-FIND-13-S3`: ЧУЖИЕ запросы бандла, дошедшие до нас (до проверки
    /// адреса и до подавления дублей). Вместе с
    /// [`Self::pq_bundle_request_served`] отделяет «запрос не дошёл» от
    /// «дошёл, но мы не ответили» — лечения у этих двух разные.
    pub pq_bundle_request_rx: AtomicU64,
    /// `SIM-FIND-13-S3`: ЧУЖИЕ запросы, на которые мы ответили Resource'ом
    /// (сторона отвечающего). Пара к [`Self::pq_bundle_pull_requested`]: если
    /// ответов заметно меньше, чем запросов, теряется запрос, а не ответ, — и
    /// это разные лечения.
    pub pq_bundle_request_served: AtomicU64,
    /// `SIM-FIND-13-S3`: подтяжки, доехавшие до проверенной привязки ключей.
    pub pq_bundle_pull_bound: AtomicU64,
    /// `SIM-FIND-13-S3`: подтяжки, умершие по `PQ_BUNDLE_PULL_TTL` ДО подъёма
    /// Link'а (LR или LP не дошли). Резюмировать тут нечего — ни одного байта
    /// бандла ещё не заказывали.
    pub pq_bundle_pull_timeout_handshake: AtomicU64,
    /// `SIM-FIND-13-S3`: подтяжки, умершие по TTL УЖЕ на передаче бандла.
    /// Только эта половина и может выигрывать от резюма.
    pub pq_bundle_pull_timeout_transfer: AtomicU64,
    /// `SIM-FIND-13-S3`: part'ы, собранные к моменту смерти передачи и
    /// выброшенные вместе с ней. Сырые part'ы, не доли: доли разных передач
    /// суммировать нельзя.
    pub pq_bundle_parts_discarded: AtomicU64,
    /// `SIM-FIND-13-S3`: сколько part'ов эти же передачи должны были собрать.
    /// Пара к [`Self::pq_bundle_parts_discarded`]: их отношение и есть ответ на
    /// «почти собранные 7 КБ» — 0.9 подтвердил бы посылку, 0.05 опроверг бы.
    pub pq_bundle_parts_expected: AtomicU64,
    /// `PKT-F16`: окна ожидания `LinkProof`, истёкшие впустую (все три карты
    /// инициированных Link'ов — ratchet, Resource-заливка, доставка с ноды).
    ///
    /// Счётчик отвечает на вопрос «сработал ли механизм», отдельно от вопроса
    /// «помогло ли это доставке» — тот же приём, что `resource_retransmits` у
    /// `PKT-F7` и `pq_*` у `SIM-FIND-13`. Без него масштабирование окна по
    /// хопам нечем ни подтвердить, ни опровергнуть: наружу истёкшее окно
    /// выглядит как «сообщение не дошло», ровно как потеря.
    pub link_proof_timeout: AtomicU64,
    /// `PKT-F20`: `RESOURCE_REQ`, отправленные ПО ТАЙМАУТУ приёма — окно
    /// `part_rtx_timeout` истекло без единой новой части.
    ///
    /// Зачем отдельно от [`Self::resource_rx_window_requests`]. На проводе оба
    /// — один и тот же контекст 0x03, и классификатор `PktCtx` в min-sim их
    /// складывает. Разделение отвечает на вопрос, который иначе не задать:
    /// крупная передача дорога потому, что много ретрансмитов (тогда растёт
    /// оконный счётчик), или потому, что она простаивает целыми окнами (тогда
    /// растёт этот). Лечения у двух случаев разные.
    pub resource_rx_timeout_requests: AtomicU64,
    /// `PKT-F20`: `RESOURCE_REQ` по ХОДУ приёма — окно закрылось или пришёл
    /// HMU-continuation. Это «здоровый» REQ: передача движется.
    pub resource_rx_window_requests: AtomicU64,
    /// `PKT-F20`: входящие Resource'ы, сдавшиеся по `MAX_RETRIES` (мы послали
    /// `RESOURCE_RCL` и выбросили все принятые части). Сторона получателя.
    pub resource_rx_gave_up: AtomicU64,
    /// `PKT-F20`: сколько РАЗ мы начинали исходящий Resource под строку
    /// очереди (`start_send_tracked`). Вместе с
    /// [`Self::resource_tx_readvertised`] точно раскладывает `resource_adv` на
    /// проводе: `adv = started + readvertised`. Без этого разложения ADV = 10
    /// на одно сообщение читается двояко — то ли объявление повторяли, то ли
    /// тело десять раз отправляли заново, а это разные дефекты.
    pub resource_tx_started: AtomicU64,
    /// `PKT-F20`: повторы ADV из `TxTick::Readvertise` (объявление не дошло,
    /// передача ещё не начиналась). Вторая половина разложения выше.
    pub resource_tx_readvertised: AtomicU64,
    /// `PKT-F20`: НАШИ исходящие Resource'ы, убитые пришедшим `RESOURCE_RCL`.
    /// Сторона отправителя, зеркало [`Self::resource_rx_gave_up`].
    ///
    /// Это и есть счётчик перезапусков: resume не существует, поэтому каждый
    /// такой отказ означает, что тело поедет заново — новый `resource_random`,
    /// новый resource-hash, новая карта map-хешей, все части с нуля.
    /// Расхождение с парным счётчиком = RCL потерялся по дороге (он
    /// «выстрелил и забыл», ретраев у него нет).
    pub resource_tx_rejected: AtomicU64,
    /// `RES-INCOMING-UNCAPPED`: входящие Resource'ы, которые мы ОТКАЗАЛИСЬ
    /// принимать, разложенные по причине отказа. Причин три, и они не
    /// синонимы: `oversize` — объявленный размер больше того, что вообще
    /// способен произвести честный отправитель; `sessions` — на Link'е уже
    /// `MAX_INCOMING_RESOURCES` живых приёмников; `bytes` — исчерпан бюджет
    /// `MAX_INCOMING_BYTES` объявленных байт.
    ///
    /// Складывать их в один счётчик значило бы получить число, не отвечающее
    /// ни на один вопрос: у «нас заливают крошечными объявлениями» и «нам
    /// объявили десяток по мегабайту» разные лечения, и один потолок ловит не
    /// то, что другой.
    pub resource_rx_refused_oversize: AtomicU64,
    pub resource_rx_refused_sessions: AtomicU64,
    pub resource_rx_refused_bytes: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: входящие Resource'ы, ДОШЕДШИЕ до `accept`.
    ///
    /// Пара к трём `refused_*` выше, и без неё они неполны: ноль отказов
    /// значит «потолок не сработал» и «до потолка никто не дошёл»
    /// одновременно. Приёмной пары у `resource_tx_started` до этой правки не
    /// существовало вовсе.
    pub resource_rx_accepted: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: **пик** байт РАЗМЕТКИ, занятых входящими
    /// Resource'ами по всем Link'ам разом.
    ///
    /// Не счётчик, а пиковый датчик (`fetch_max` по образцу
    /// [`Self::prop_delivery_links_inflight_max`]): снимок в конце прогона
    /// показал бы последнее значение — обычно ноль, потому что сессии
    /// разошлись, — то есть отвечал бы не на тот вопрос.
    ///
    /// Разметка — то, что выделено под ещё НЕ пришедшие части
    /// (`resource_session::markup_bytes_for`). Держать её рядом с пиком тел
    /// обязательно: имея только байты тел, следующий читатель померит бюджет
    /// по телам и не заметит, что разметка съедена на два порядка раньше
    /// (замер: 154.9 МиБ разметки против 2 ГиБ тел на тех же 256 Link'ах).
    pub resource_rx_markup_bytes_max: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: **пик** ОБЪЯВЛЕННЫХ байт тел по всем Link'ам.
    /// Второе из двух «толстых» чисел; см. [`Self::resource_rx_markup_bytes_max`].
    pub resource_rx_declared_bytes_max: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: входящие Resource'ы, отклонённые ГЛОБАЛЬНЫМ
    /// бюджетом узла (`GlobalRxBudget`). Отдельно от `resource_rx_refused_bytes`
    /// (per-Link): «бюджет узла исчерпан» означает нагрузку или нападение и
    /// лечится иначе, чем «бюджет одного Link'а исчерпан».
    pub resource_rx_refused_global: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: сколько раз инкрементальный `level` бюджета
    /// разошёлся с фактической суммой по карте (страж честности поля). Не
    /// счётчик событий, а **последнее** значение `GlobalRxBudget::drift` —
    /// `store`, а не `fetch_add`: важно текущее число расхождений, а не сумма.
    /// Его ноль на всех руках замера и есть доказательство, что поле не соврало.
    pub resource_rx_budget_drift: AtomicU64,
    /// `BUNDLE-B-LAZY-PULL`: попытки собрать офлайн-конверт, отклонённые
    /// ИМЕННО отсутствием пре-ключа адресата (`OfflineDecline::NoPrekey`), а не
    /// отсутствием ноды или пути к ней.
    ///
    /// Это прибор к цене слайса. Без него «офлайн-плечо не сработало»
    /// неотличимо от «ноды нет», и ноль в отчёте читался бы как «такого не
    /// бывает», а не как «различить нечем».
    pub offline_seal_no_prekey: AtomicU64,
    /// `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: остальные четыре причины
    /// отказа офлайн-плеча, каждая своим числом.
    ///
    /// Считал их до этого никто. Врал при этом счётчик выше: его ноль читается
    /// как «плечо не отказывало», хотя отказать оно умеет пятью способами, и на
    /// свежей установке стоит вовсе не пре-ключ, а [`Self::offline_seal_no_node`].
    ///
    /// **Считается ПЕРВАЯ блокирующая причина, а не все отсутствующие
    /// пререквизиты.** `offline_target` — линейная цепочка `?`: один вход
    /// уходит ровно в один вариант (сумма пяти равна числу отказов без
    /// остатка), но ранний пререквизит МАСКИРУЕТ поздние. На руке без ноды
    /// `offline_seal_no_prekey == 0` даже когда пре-ключа тоже нет, и читать
    /// этот ноль как «с пре-ключами порядок» нельзя.
    ///
    /// С [`Self::offline_wait_surfaced`] сумма пяти сходиться НЕ обязана, и
    /// расхождение — не дефект: наружу «письмо ждёт адресата» выдаёт только
    /// delivery-тик, а отказ на истечении establish-TTL считается здесь и
    /// молчит снаружи. Сумма пяти ≥ того числа.
    pub offline_seal_no_node: AtomicU64,
    /// См. [`Self::offline_seal_no_node`].
    pub offline_seal_node_unreachable: AtomicU64,
    /// См. [`Self::offline_seal_no_node`].
    pub offline_seal_node_declines: AtomicU64,
    /// См. [`Self::offline_seal_no_node`].
    pub offline_seal_recipient_unknown: AtomicU64,
    /// `PREKEY-NO-USER-SURFACE`: сколько раз наружу ушло «письмо ждёт
    /// адресата» (`SendStatus::WaitingForPeer`).
    ///
    /// Отдельно от [`Self::offline_seal_no_prekey`] и шире его: тот именной и
    /// отвечает за ОДНУ из пяти причин отказа офлайн-плеча, а на свежей
    /// установке стоит другая (`NoNode` — ноды в конфиге нет). Замер единицы 7:
    /// обе руки снаружи давали одно и то же, но именной счётчик у руки без
    /// ноды — ноль, и в отчёте кампании это читалось как «писем не ждало».
    /// Здесь считаются все пять причин одним числом.
    pub offline_wait_surfaced: AtomicU64,
    /// `QUEUE-1`: оппортунистическая отправка выброшена, потому что очередь
    /// придержанных к этому пиру уже полна (`MAX_BLOCKED_SENDS_PER_PEER`).
    ///
    /// Различитель, а не кап. Кап осознан, а вот девятая отправка исчезала
    /// неотличимо от восьмой: обе логировались одним `debug!` с одинаковым
    /// `held`, обе возвращали `false`. Теряются ровно те потоки, у которых
    /// повтора нет вообще — `kp_req`, Welcome, первое app-сообщение группы.
    pub opportunistic_dropped_overflow: AtomicU64,
    /// `QUEUE-1`: the one cap a hold still drops by — the depth of the queue
    /// to one peer (`MAX_BLOCKED_SENDS_PER_PEER`). The peer-count cap
    /// (`QUEUE-3`) drops nothing since TASK-256: past it a send waits for its
    /// bundle, so its counter left; this sum stays comparable with older runs.
    pub opportunistic_dropped_queue_full: AtomicU64,
    /// `GROUP-SIZE-CEILING-IS-SILENT`: групповые управляющие сообщения
    /// (Welcome, Commit, залп добавления), которые отправитель НЕ выписал,
    /// потому что группа переросла поле-носитель.
    ///
    /// До 2026-09-21 этого исхода не было видно ни счётчиком, ни ошибкой:
    /// `encode_payload` вырезал поле и отдавал валидный пустой meta-LXMF, и
    /// «пригласили» от «не пригласили» отличалось только тем, что новичок не
    /// появлялся. Счётчик отвечает на вопрос «упёрлись ли мы в потолок» до
    /// того, как его задаст пользователь.
    pub group_meta_refused_over_cap: AtomicU64,
    /// TASK-170 §5: a live group message did not open, by the reason MLS
    /// gave (`min_ratchet::DecryptFailure`): the sender's generation behind
    /// the window. Counted on live receipt and on the flush after a Commit.
    pub group_decrypt_failed_past: AtomicU64,
    /// See [`Self::group_decrypt_failed_past`]: generation past the forward
    /// window.
    pub group_decrypt_failed_future: AtomicU64,
    /// See [`Self::group_decrypt_failed_past`]: another epoch than ours.
    pub group_decrypt_failed_epoch: AtomicU64,
    /// See [`Self::group_decrypt_failed_past`]: any other refusal.
    pub group_decrypt_failed_other: AtomicU64,
    /// TASK-170 §5: MLS generations this node spent on group messages, one
    /// per `session.encrypt` of a group session. Catch-up delivery does not
    /// move it; re-encrypting deferred messages in MLS would.
    pub group_mls_encrypted: AtomicU64,
    /// TASK-170 §9: a live group message for a group this node does not
    /// hold (it came before the Welcome was read), dropped.
    pub group_msg_unknown_group: AtomicU64,
    /// TASK-245: a member's copy of a group message dropped at the sender,
    /// no path resolving the member's signature key.
    pub group_fanout_no_path: AtomicU64,
    /// TASK-245: copies of group messages handed to a storage node for a
    /// member who showed no life.
    pub group_parked_on_node: AtomicU64,
    /// TASK-245: copies to park that did not go: no fit prekey to seal to,
    /// or no storage node took them.
    pub group_park_lost: AtomicU64,
    /// TASK-256: a new cut of group meta refused, every reassembly
    /// buffer taken by unfinished cuts younger than their TTL.
    pub group_frag_refused_full: AtomicU64,
    /// TASK-170 §5: the in-memory dedup set pushed out an entry younger than
    /// `GROUP_CATCHUP_MAX_AGE_MS`; a late copy of it would pass that layer.
    pub group_dedup_mem_evicted_young: AtomicU64,
    /// TASK-170 §5 step 1: a catch-up signed for another dest, dropped.
    pub group_catchup_wrong_dest: AtomicU64,
    /// TASK-170 §5 step 2: a catch-up message older than
    /// `GROUP_CATCHUP_MAX_AGE_MS`, dropped (the rest of its batch is not).
    pub group_catchup_stale: AtomicU64,
    /// TASK-245 step 4: a catch-up message a node kept, taken older than
    /// `GROUP_CATCHUP_MAX_AGE_MS`. The dedup set may have let its first copy
    /// go, so on a locked store it can show twice.
    pub group_catchup_past_dedup: AtomicU64,
    /// TASK-170 §5 step 3, §9: a catch-up for a group this node does not
    /// hold (it came before the Welcome was read), dropped.
    pub group_catchup_unheld: AtomicU64,
    /// TASK-170 §5: a held catch-up of a stranger pushed out by a bound (§5).
    pub group_catchup_held_evicted_stranger: AtomicU64,
    /// TASK-170 §5: a held catch-up of a known sender pushed out by another sender's hold, its sender holding the largest share.
    pub group_catchup_held_evicted_share: AtomicU64,
    /// TASK-170 §5: a held catch-up pushed out by a newer one of its own sender.
    pub group_catchup_held_evicted_age: AtomicU64,
    /// TASK-170 §5: a held catch-up whose sender did not become a leaf within `GROUP_CATCHUP_HOLD_TTL_MS`.
    pub group_catchup_held_expired_ttl: AtomicU64,
    /// TASK-170 §5: a held catch-up dropped because this node left its group.
    pub group_catchup_held_expired_left: AtomicU64,
    /// TASK-170 §3.2 step 4: a pair transfer whose `bind_sig` fails; the message still goes on.
    pub pair_bind_rejected: AtomicU64,
    /// TASK-170 §3.2 step 5: a pair transfer established before the window.
    pub pair_refused_too_old: AtomicU64,
    /// TASK-170 §3.2 step 5: a pair transfer established past the clock skew.
    pub pair_refused_in_future: AtomicU64,
    /// TASK-170 §3.2 step 6: a pair transfer from a blocked sender.
    pub pair_refused_blocked: AtomicU64,
    /// TASK-170 §3.3: a pair id already held under another seed; no ack.
    pub pair_id_collision: AtomicU64,
    /// TASK-170 §6: a pair transfer older than the sender's held pairs.
    pub pair_refused_older: AtomicU64,
    /// TASK-170 §6: a pair transfer with no room its sender's trust may take.
    pub inbound_pair_refused_full: AtomicU64,
    /// TASK-170 §6: a stranger's held pair pushed out by a new one.
    pub inbound_pair_evicted_stranger: AtomicU64,
    /// TASK-170 §6: a co-member's held pair pushed out by a new one.
    pub inbound_pair_evicted_co_member: AtomicU64,
    /// TASK-170 §6: a contact's held pair pushed out by a new one.
    pub inbound_pair_evicted_contact: AtomicU64,
    /// TASK-170 §3.2 step 1: a pair body opened by the legacy epoch 0 key.
    pub pair_refused_legacy_epoch: AtomicU64,
    /// TASK-170 §3.2 step 3: a pair whose message is unverified or waits for its sender's bundle.
    pub pair_refused_unverified: AtomicU64,
    /// TASK-170 §3.2 step 3: a pair held with a message that waits for its sender's bundle.
    pub pair_held: AtomicU64,
    /// TASK-170 §3.3: an ack sent over the Link the transfer came by.
    pub pair_ack_sent_link: AtomicU64,
    /// TASK-170 §3.3: an ack sent as a single Data packet to the sender's LXMF address.
    pub pair_ack_sent_single: AtomicU64,
    /// TASK-170 §3.3: a re-ack withheld, the peer acked under `PAIR_REACK_MIN_MS` ago.
    pub pair_ack_throttled: AtomicU64,
    /// TASK-236: a receipt that the SPK lives, for a pair opened but not taken.
    pub pair_alive_sent: AtomicU64,
    /// TASK-236: a receipt withheld, the sender had one under `PAIR_REACK_MIN_MS` ago.
    pub pair_alive_throttled: AtomicU64,
    /// TASK-170 §7.3: the acks of a sender's live pairs repeated over a Link it raised.
    pub pair_reack_sent_link: AtomicU64,
    /// TASK-170 §3.1 at A: a classic Link raised to carry an envelope.
    pub pair_carry_link_raised: AtomicU64,
    /// TASK-170 §3.1 at A: an envelope sent on a Link raised to carry it.
    pub pair_carry_sent_direct: AtomicU64,
    /// TASK-170 §3.1 at A: an envelope sent on the storage node's Link after
    /// the direct one got no proof.
    pub pair_carry_sent_node: AtomicU64,
    /// TASK-170 §3.1 at A: an envelope a leg lost (cap, no proof and no node, bad proof).
    pub pair_carry_lost: AtomicU64,
    /// TASK-256 at A: an envelope that waits for a slot to raise its Link.
    pub pair_carry_waiting: AtomicU64,
    /// TASK-170 §3.0 at A: the storage node asked about a waiting peer.
    pub bundle_cached_asked: AtomicU64,
    /// TASK-170 §3.0 at A: a cache answer bound.
    pub bundle_cached_bound: AtomicU64,
    /// TASK-170 §3.0: part B refused past the future ceiling, any source.
    pub bundle_part_b_future: AtomicU64,
    /// TASK-170 §3.0: part B refused as older than the held one, any source.
    pub bundle_part_b_rollback: AtomicU64,
    /// TASK-170 §3.0 at the storage node: a client's push refused, the table full of recent clients.
    pub bundle_cache_refused_full: AtomicU64,
    /// TASK-170 §3.0: a bundle request within the right but past its share, answered `0xCA`.
    pub bundle_busy_sent: AtomicU64,
    /// TASK-170 §3.0 at A: a `0xCA` taken on a Link of this node's pull or question.
    pub bundle_busy_heard: AtomicU64,
    /// TASK-170 §3.0 order item 3: a member of a shared group asked about a waiting peer.
    pub bundle_member_asked: AtomicU64,
    /// TASK-209: a roster invite pushed again while its question is open.
    pub roster_invite_repeat: AtomicU64,
    /// TASK-209: a roster invite refused, its owner or all owners at their open questions.
    pub roster_invite_refused: AtomicU64,
    /// TASK-170 §7.1 at A: a send put to wait for its peer's bundle.
    pub needs_bundle_queued: AtomicU64,
    /// TASK-170 §7.1 at A: a waiting send released once its peer sealed.
    pub needs_bundle_released: AtomicU64,
    /// TASK-170 §7.1 at A: a waiting send dropped past its term.
    pub needs_bundle_dropped_ttl: AtomicU64,
    /// TASK-170 §7.1 at A: a send refused by the peer's or the byte ceiling.
    pub needs_bundle_dropped_cap: AtomicU64,
    /// TASK-170 §5 step 5 at A: a waiting group message whose group was gone at release.
    pub needs_bundle_dropped_group: AtomicU64,
    /// TASK-170 §5 step 5 at A: a waiting group message to a peer no longer a member.
    pub needs_bundle_dropped_member: AtomicU64,
    /// TASK-170 §5 step 5 at A: a catch-up the builder refused as too large.
    pub group_catchup_too_large: AtomicU64,
    /// TASK-170 §7.3 at A: an unproven message pushed out by its peer's cap.
    pub pair_unproven_evicted: AtomicU64,
    /// TASK-170 §7.3 at A: an unproven message pushed out by the byte ceiling.
    pub pair_unproven_evicted_bytes: AtomicU64,
    /// TASK-170 §7.3 at A: a message not recorded, the registry full of peers.
    pub pair_unproven_overflow: AtomicU64,
    /// TASK-170 §7.3 at A, gauge: unique resend bytes the registry holds.
    pub pair_unproven_bytes: AtomicU64,
    /// TASK-170 §3.0, gauge: the epoch of this node's own prekey slot that
    /// part B carries now — a reissue or a rotation moves it.
    pub own_prekey_epoch: AtomicU64,
    /// TASK-170 §7.3 at A: a pair found dead — unproven past the wait while
    /// its peer showed life — and dropped.
    pub pair_dead: AtomicU64,
    /// TASK-170 §7.3 at A: a message sent again after its pair died.
    pub pair_resent: AtomicU64,
    /// TASK-170 §7.3 at A: an SPK found stale — transfers on it unacked
    /// while its peer showed life — so part B is pulled from the peer.
    pub pair_spk_stale: AtomicU64,
    /// TASK-170 §7.3 at A: a group message not resent, its group gone.
    pub pair_resend_dropped_group: AtomicU64,
    /// TASK-170 §7.3 at A: a group message not resent, its peer no member.
    pub pair_resend_dropped_member: AtomicU64,
    /// TASK-220 at B: group messages it can never open, named back to
    /// their carriers in a `min:group_nack` that left.
    pub group_nack_named: AtomicU64,
    /// TASK-220 at B: such messages left unnamed — the NACK queue was full,
    /// the carrier had no path, or the send was dropped.
    pub group_nack_unnamed: AtomicU64,
    /// TASK-220 at A: group messages resent as a catch-up on a NACK.
    pub group_nack_resent: AtomicU64,
    /// TASK-220 at A: named messages not resent — not kept, not sent to
    /// that member, resent to it already, or the member or group gone.
    pub group_nack_refused: AtomicU64,
    /// TASK-170 §3.3 at A: an ack that confirmed an outbound pair.
    pub pair_ack_confirmed: AtomicU64,
    /// TASK-170 §3.3 at A: an ack naming no outbound pair, or with a wrong tag.
    pub pair_ack_unmatched: AtomicU64,
    /// TASK-236 at A: a receipt that took transfers off their SPK's misses.
    pub pair_alive_taken: AtomicU64,
    /// TASK-170 §5: a one-packet envelope opened under a live inbound pair.
    pub pair_envelope_opened: AtomicU64,
    /// TASK-170 §5: a packet neither classic nor under a live pair (until
    /// step 6 also garbage that only looked like an envelope).
    pub pair_envelope_unknown_pair: AtomicU64,
    /// TASK-170 §5: an envelope whose LXMF source is not its pair's sender.
    pub pair_envelope_source_mismatch: AtomicU64,
    /// `QUEUE-1`: очередь придержанных к пиру уничтожена целиком, потому что
    /// путь к нему пропал (`PqReadiness::Unknown`).
    ///
    /// Второй сайт того же класса, этажом выше: `drive_blocked_sends` делал
    /// `remove` молча. Считается ЧИСЛО ВЫБРОШЕННЫХ ОТПРАВОК, а не число
    /// пиров — иначе «потеряли одну» и «потеряли восемь» снова слились бы.
    pub opportunistic_dropped_no_path: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: очередь придержанных отправок выброшена
    /// по сроку годности — пир известен, но бандла так и не дал.
    ///
    /// Отдельно от [`Self::opportunistic_dropped_no_path`] намеренно: «путь
    /// пропал» лечится маршрутом, «пир не отдаёт бандл» — самим пиром, и одним
    /// счётчиком они неразличимы.
    pub opportunistic_dropped_expired: AtomicU64,
    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: сколько придержанных отправок
    /// РЕАЛЬНО выпущено после привязки пира.
    ///
    /// Заведён потому, что у выпуска инструмента не было ни одного, а у
    /// потери — четыре. Молчание всех четырёх читалось как «ничего не
    /// терялось», хотя оно же означает «очередь исчезла вместе с процессом»:
    /// рестарт уносит `blocked_sends` из ОЗУ, не пройдя ни через один
    /// `dropped`-сайт. Без этого счётчика замер «пережила ли очередь
    /// рестарт» неотличим от «сцена не сложилась».
    ///
    /// Считаются ОТПРАВКИ, а не пиры — по той же причине, что у
    /// [`Self::opportunistic_dropped_no_path`].
    pub opportunistic_released: AtomicU64,
    /// TASK-234: newcomers' Welcomes this node forwarded as a named
    /// forwarder (`node.rs` arm (4b)).
    pub welcome_relay_forwarded: AtomicU64,
    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: сколько придержанных отправок
    /// НЕ выпущено на событии привязки, потому что bound-identity не
    /// собралась, — очередь при этом цела и ждёт двигателя.
    ///
    /// Отдельно от `released` и отдельно от всех `dropped_*`: это не выпуск и
    /// не потеря, а отложенный выпуск, и слить его с любым из соседей значило
    /// бы получить число, не отвечающее ни на один вопрос. Достижимость ветки
    /// не доказана — счётчик и заведён, чтобы ответить на это замером.
    pub opportunistic_release_deferred: AtomicU64,
    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: сколько придержанных ОТКАЗАНО
    /// потолком НА ПОДЪЁМЕ — по каждой очереди своё число.
    ///
    /// Счётчики, а не только строка в логе: ветка исполняется один раз за
    /// жизнь процесса, и лог её видит лишь у того, кто в этот лог смотрит.
    /// Ненулевой отказ при неизменном зеркале — единственный признак, по
    /// которому расхождение ОЗУ и диска на подъёме вообще заметно замером.
    pub opportunistic_restore_refused: AtomicU64,
    pub held_inbound_restore_refused: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: входящее НЕ придержано, потому что у
    /// этого отправителя уже полная очередь (`MAX_HELD_PER_SENDER`).
    pub held_inbound_refused_depth: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: входящее НЕ придержано, потому что карта
    /// держит уже `MAX_HELD_SENDERS` отправителей, а этот — новый.
    ///
    /// Причины разделены с [`Self::held_inbound_refused_depth`] по той же
    /// причине, по которой они разделены у отправки: одна значит «этот
    /// собеседник шумит», другая — «приём захлебнулся незнакомцами».
    pub held_inbound_refused_senders: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: входящее НЕ придержано по размеру —
    /// либо само оно больше `MAX_HELD_WIRE` (вложение от непроверяемого
    /// отправителя), либо исчерпан бюджет карты `MAX_HELD_BYTES`.
    pub held_inbound_refused_size: AtomicU64,
    /// TASK-196: входящее НЕ придержано, потому что его подпись не сходится с
    /// ключом из визитки заявленного отправителя — подделка под известный
    /// адрес.
    pub held_inbound_refused_forged: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: придержанные входящие, выброшенные по
    /// сроку годности (`HELD_INBOUND_TTL`) — визитка отправителя так и не
    /// приехала. Считаются СООБЩЕНИЯ, не отправители.
    pub held_inbound_expired: AtomicU64,
    /// `QUEUE-2`: зеркало [`Transport::dropped_frames`] — кадры, отброшенные
    /// транспортами на переполненных очередях, суммарно за жизнь узла.
    ///
    /// Счётчик существовал в `min-transport` с `df5c3c2`, но **не имел ни
    /// одного потребителя за пределами крейта**: `node_loop` его не
    /// спрашивал, наружу он не выходил, в sim-отчёты не попадал. Прибор,
    /// показания которого никто не снимает, покрытия не даёт.
    pub transport_dropped_frames: AtomicU64,
    /// `QUEUE-3`: сообщения, вытесненные из быстрой RAM-очереди 1-1 по капу.
    ///
    /// Не потеря: durable-строка outbox'а пишется раньше постановки в RAM, и
    /// вытесненное уезжает медленным путём. Но это ИЗМЕРИМАЯ цена — задержка
    /// с миллисекунд до периода `outbox_tick`, — и без счётчика «кап никогда
    /// не срабатывал» было бы неотличимо от «кап срабатывает постоянно».
    pub pending_secure_send_evicted: AtomicU64,
    /// `COLD-START-STALL-UNDER-LOSS`: handshake'и, снятые по исчерпанию
    /// ретрансмитов стадии, а не по 30-секундному TTL.
    ///
    /// Различитель рук замера: с выключенным fail-fast счётчик остаётся нулём,
    /// и «сессия не поднялась» в обеих руках выглядело бы одинаково.
    pub ratchet_hs_exhausted: AtomicU64,
    /// TASK-177: 1-1 sessions dropped because the peer sealed a new message
    /// under a spent generation (its state was rolled back).
    pub ratchet_stale_sender: AtomicU64,
    /// `LINK-COUNT-UNCAPPED`: непрошеные (responder) Link-сессии, вытесненные
    /// по капу [`crate::link_state::MAX_RESPONDER_LINKS`].
    ///
    /// Ненулевое значение — это либо флуд `LinkRequest`, либо честно
    /// исчерпанный потолок на большой сцене, и различает их только величина.
    /// Без счётчика оба выглядели бы как «у пира почему-то отвалился Link».
    pub responder_links_evicted: AtomicU64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: **максимум** конвертов, которые нода
    /// вела одновременно, — обе фазы (Link ждёт `LinkProof` + начатый по нему
    /// Resource). Это и есть величина, которую держит
    /// `propagation.max_concurrent_deliveries`.
    ///
    /// Отдельно от [`Self::prop_delivery_links_inflight_max`] намеренно:
    /// фаза-1 пустеет раньше, чем доезжает фаза-2, и слитые в одно число они
    /// не отвечают ни на «сколько ушло разом», ни на «сколько узел ведёт».
    pub prop_delivery_inflight_max: AtomicU64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: самый глубокий остаток, который
    /// потолок придержал за один проход.
    ///
    /// Пик, а не сумма, и это выбор замера, а не вкус: добор остатка идёт
    /// тиком в 500 мс, поэтому накопительный счётчик считал бы ТИКИ, а не
    /// конверты, и рос бы от одного лишь того, что очередь глубокая. Пик
    /// отвечает на оба вопроса сразу — сработал ли потолок (`> 0`) и насколько
    /// очередь была глубже него.
    pub prop_delivery_deferred_max: AtomicU64,
    /// `PROP-FANOUT-CAP-FLAKE` (TASK-189): the most envelopes one delivery
    /// pass found queued and not yet in flight — what the pass had to start.
    /// An envelope that reaches the node after a pass rides the next one, so
    /// a fan-out is checked against this, not against the number of sends.
    pub prop_delivery_pass_eligible_max: AtomicU64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: **максимум** одновременно ожидающих
    /// `LinkProof` Link'ов доставки с propagation-ноды за жизнь узла.
    ///
    /// Не счётчик, а пиковый датчик (`fetch_max`): вопрос строки — «сколько
    /// LinkRequest'ов уходит в эфир РАЗОМ», и сумма на него не отвечает, потому
    /// что не отличает N последовательных от N одновременных. Снимается в
    /// [`deliver_propagation_queue`] сразу после вставки, то есть по числу
    /// ждущих апгрейда `ClientLeg::Deliver` (до §16.4 — карта
    /// `pending_delivery_links`) — единственному месту, где «отправлен и ещё
    /// не подтверждён» существует явно.
    pub prop_delivery_links_inflight_max: AtomicU64,
    /// `PROP-PEER-SYNC-INSTRUMENT`: конверт лёг в очередь ноды — исход
    /// `IngestOutcome::Stored` на ЛЮБОМ из трёх входов приёма (Resource по
    /// Link'у, одиночный пакет, link-пакет). Все три зовут один
    /// [`EventSink::note_propagation_ingest`], поэтому разложение ниже одно на
    /// все входы, а не по копии на каждый.
    ///
    /// Прибор слоя 3 (`PROP-PEER-SYNC-ABSENT`): по решению F9 (2026-09-19) пир
    /// заливает соседу тем же плечом, что клиент, поэтому «B принял тело от A»
    /// видно здесь, а отдельного пирового счётчика приёма нет. До этой правки
    /// исход приёма уходил только в `tracing`.
    ///
    /// ⚠️ Четыре поля этой группы НЕ исчерпывают исходы: `QueueFull`,
    /// `InvalidData`, `Throttled` и `NodeFault` не считаются. Сумма группы —
    /// нижняя граница числа приёмов, а не их счёт.
    pub prop_ingest_stored: AtomicU64,
    /// См. [`Self::prop_ingest_stored`]: исход `Duplicate` — конверт уже лежал
    /// в очереди. Для заливающего исход тот же, что `Stored`; для прибора —
    /// нет: пир, повторно заливший уже принятое, виден только здесь.
    pub prop_ingest_duplicate: AtomicU64,
    /// F2 (решение 2026-09-19): отказ `InvalidStamp` — конверт не оплачен по
    /// цене ЭТОЙ ноды. Тело пира проверяется по цене приёмника, как у клиента,
    /// поэтому почта, оплаченная по цене соседа, здесь может не пройти.
    ///
    /// Пировым отказ делает сцена, а не счётчик: нода не знает, что загружающий
    /// — её пир. В сценах `prop_peer_*` у B единственный загружающий — A.
    pub prop_ingest_refused_stamp: AtomicU64,
    /// F2: отказ `NotAdmitted` — приватная нода (`AllowList`) не пускает
    /// загружающего. Отдельно от [`Self::prop_ingest_refused_stamp`]: «не
    /// заплатил» лечится ценой, «не пущен» — списком оператора.
    pub prop_ingest_refused_admission: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: раунд синка с пиром начат — у пира, которому
    /// пора, есть что забрать, и сеанс запрошен. Раз на раунд, а не раз на
    /// тик: ноль здесь значит «A ни разу не пошёл», и различается это от
    /// «пошёл и не дошёл» полями ниже.
    pub prop_peer_sync_started: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER` (**решение F1(б)**): пиру есть что отдать, а
    /// ключа его нам не приносила ни одна визитка. Запроса маршрута узел не
    /// шлёт — путь к пиру берётся только из его визитки, — поэтому
    /// недостижимый пир виден ТОЛЬКО здесь. Ноль при ненулевом
    /// [`Self::prop_peer_sync_started`] значит «визитки доходят».
    pub prop_peer_no_path: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: сеанс с пиром кончился, ничего не отвезя, —
    /// отказ апгрейда либо списание по дедлайну раунда.
    pub prop_peer_link_failed: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: тело отдано в сеанс с пиром. Вместе с
    /// [`Self::prop_peer_bodies_accepted`] и [`Self::prop_peer_bodies_refused`]
    /// раскладывает раунд: отправленное, но не отвеченное — это разница.
    pub prop_peer_bodies_sent: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: пир ответил `Accepted` (положил либо уже
    /// имел — для отправляющего это один исход).
    pub prop_peer_bodies_accepted: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER` (**решение F2(a)**): пир отверг тело названной
    /// причиной — он проверяет конверт по СВОЕЙ цене, как у клиента, поэтому
    /// почта, оплаченная по цене соседа, тут может не пройти. Строка у
    /// отправителя всё равно разрешается: иначе курсор встал бы на ней навсегда.
    pub prop_peer_bodies_refused: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: пир ответил `Throttled` — раунд прекращён, и
    /// строка НЕ разрешена. Отдельно от [`Self::prop_peer_bodies_refused`]:
    /// «слишком частишь» про момент, а не про конверт, и лечится паузой.
    pub prop_peer_throttled: AtomicU64,
    /// `PROP-OFFER-WIRE`: сторона A положила на провод REQUEST `/offer`.
    /// Раз на раунд. Это и есть цена самой фазы в пакетах — величина, которую
    /// замер `docs/measure_prop_peer_push_cost_2026-09-21.txt` оставил
    /// `UNCONFIRMED`, потому что мерить было нечего.
    pub prop_peer_offers_sent: AtomicU64,
    /// `PROP-OFFER-WIRE`: сколько `transient_id` уехало в этих офферах
    /// (прибавляется, а не инкрементится). Делённое на
    /// [`Self::prop_peer_offers_sent`] — средняя страница раунда.
    pub prop_peer_offer_ids: AtomicU64,
    /// `PROP-OFFER-WIRE`: сколько бит маска вернула поднятыми. Разность с
    /// [`Self::prop_peer_offer_ids`] — тела, которые фаза НЕ повезла, то есть
    /// весь её выигрыш одним числом.
    pub prop_peer_offer_wanted: AtomicU64,
    /// `PROP-OFFER-WIRE`: раунд, чья маска вернулась пустой, — Link, апгрейд
    /// и пакет оплачены, а везти нечего. Отдельным именем, потому что это
    /// ровно тот раунд, который фаза оплачивает впустую, и спорить о его
    /// доле без числа нельзя.
    pub prop_peer_offer_empty: AtomicU64,
    /// `PROP-OFFER-WIRE`: пир ответил статусом не `Ok` либо маской, которую
    /// эта нода не читает (бит за пределами страницы, чужая версия). Раунд
    /// кончается, вслепую не шлём.
    pub prop_peer_offer_refused: AtomicU64,
    /// `PROP-OFFER-WIRE` (риск R8): ответа не было весь дедлайн. Нода без
    /// `/offer` роняет незнакомый путь молча, поэтому отказа нет вовсе —
    /// только этот счётчик отличает «старый пир» от «пира нет».
    pub prop_peer_offer_timeout: AtomicU64,
    /// `PROP-OFFER-WIRE`, сторона B: оффер пира обслужен маской.
    pub prop_peer_offers_served: AtomicU64,
    /// `PROP-OFFER-WIRE`, сторона B: оффер отвергнут гейтом «только пиры из
    /// списка» — риск R3 в виде числа. Ноль здесь читается как «никто не
    /// пробовал» только там, где рука утверждает, что спрашивал не пир.
    pub prop_peer_offers_denied: AtomicU64,
    /// `DELIVERY-REDRIVE-POLICY`: строки очереди, снятые с backoff'а announce'ом
    /// пира и УЖЕ провалившие хотя бы один дедлайн ACK'а (`attempts > 1`).
    /// Их подтягивают обе руки политики — это цена, общая для любой из них.
    pub delivery_redrive_backoff: AtomicU64,
    /// `DELIVERY-REDRIVE-POLICY`: строки, снятые announce'ом с backoff'а, у
    /// которых окно ожидания ACK'а ещё ОТКРЫТО (`attempts <= 1`).
    ///
    /// Вместе с [`Self::delivery_redrive_backoff`] раскладывает re-drive без
    /// остатка, и различает руки политики ровно этот счётчик: узкая рука
    /// (`RedriveOnAnnounce::Retried`) эти строки не трогает. Ноль здесь на
    /// всей сцене означает, что руки на ней неотличимы, — а не что широкая
    /// рука безвредна.
    pub delivery_redrive_ack_window: AtomicU64,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: data-пакет погашен адресным
    /// гейтом приёмника — он адресован НЕ нашему delivery- и не нашему
    /// propagation-destination'у ([`crate::handlers::handle_incoming_data`]).
    ///
    /// Гейт молчал целиком: ни счётчика, ни строки лога, поэтому «пакет погас
    /// здесь» было неотличимо от «пакета не было». `DataDropCounts` в
    /// `min-transport` до этой ветки не достаёт по построению — она выше по
    /// стеку и считает только то, что не разобралось.
    pub data_dropped_not_our_dest: AtomicU64,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: Link-адресованный data-пакет
    /// погашен потому, что живой сессии с таким `link_id` у нас нет (чужой
    /// либо истёкший Link).
    ///
    /// Строка лога тут была (`debug!`), числа не было: отличить «сосед шлёт в
    /// мёртвый Link» от «трафика нет» можно было только грепом лога.
    pub link_data_dropped_no_session: AtomicU64,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: pre-Link PQ-фрагмент отвергнут
    /// DoS-guard'ом (per-source cap / TTL / dedup).
    ///
    /// Считается ровно ветка ОТКАЗА, а не всякий незавершённый handshake:
    /// нормальное «ждём ещё фрагментов» через этот счётчик не проходит.
    pub preauth_fragment_dropped_guard: AtomicU64,
    /// `LP-FORGED-DROPS-PENDING-HANDSHAKE`: `LinkProof` погашен — подпись не
    /// сошлась с pending-записью, которую он назвал своим `link_id`.
    ///
    /// Гейт молчит наружу намеренно: `link_id` считает любой, кто слышал
    /// broadcast'нутый LR, поэтому реакция на невалидный LP не имеет права
    /// ни снимать запись, ни печатать пользователю ошибку от имени пира.
    /// Без числа «подделку погасили» было бы неотличимо от «LP не приходил».
    pub link_proof_verify_rejected: AtomicU64,
    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: собранный pre-auth
    /// PQ-`LinkRequest` к нашему destination'у НЕ получил ответа — исчерпан
    /// бюджет окна (`pq_link::PQ_RESPOND_BUDGET_PER_WINDOW`).
    ///
    /// Отдельно от [`Self::preauth_fragment_dropped_guard`]: тот считает отказ
    /// DoS-guard'а реассембли, этот — отказ отвечать на уже собранный LR.
    /// Ненулевое значение читается как «нас грузят pre-auth PQ-работой», и
    /// перепутать его с обычным дропом фрагмента нельзя.
    pub pq_respond_budget_exhausted: AtomicU64,
    /// `RELAY-HOP-GATES-OBSERVED-THREE-WAYS`: кадр не ретранслирован — исчерпан
    /// счётчик хопов. **Шесть полей, по одному на релеируемый тип**, и это
    /// решение, а не вкус: «шторм визиток» и «шторм данных» — разные диагнозы,
    /// а один общий счётчик не отличил бы их (тот же довод, что у
    /// `PKT-F20`: значение, отвечающее на два вопроса, не отвечает ни на один).
    ///
    /// Гейт стоит шесть раз (`relay.rs:505/604/618/721/783/918`), все шесть —
    /// чистые функции без лога; наблюдение живёт у единственного вызывающего
    /// [`relay_packet`] и у всех шести теперь ОДНО.
    pub relay_hop_limit_announce: AtomicU64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_data: AtomicU64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_path_request: AtomicU64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_link_request: AtomicU64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_link_proof: AtomicU64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_proof: AtomicU64,
    /// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: кадр не ретранслирован, потому
    /// что это ПОВТОР в окне дедупа. Четыре поля — по одному на тип, у которого
    /// дедуп вообще есть; у `Proof`/`LinkProof` его нет, они идут unicast'ом по
    /// обратному пути.
    ///
    /// До этой правки у повтора не было числа вовсе, только `trace!`, а у Data
    /// и визитки в ту же ветку сливался ВТОРОЙ случай — «хеш не посчитался».
    /// Слитое значение не отвечало ни на «сколько петель», ни на «сколько битых
    /// кадров» (тот же довод, что у `PKT-F20`).
    pub relay_duplicate_announce: AtomicU64,
    /// См. [`Self::relay_duplicate_announce`].
    pub relay_duplicate_data: AtomicU64,
    /// См. [`Self::relay_duplicate_announce`].
    pub relay_duplicate_path_request: AtomicU64,
    /// См. [`Self::relay_duplicate_announce`].
    pub relay_duplicate_link_request: AtomicU64,
    /// `LINK-PQ-UPGRADE`: one reason per
    /// counter, each named after its reason. The mapping from outcomes lives
    /// in one place, `crate::link_pq::LinkPqCounter`.
    pub link_pq_upgrade_started: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_upgrade_ok: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_announce_not_admitted: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_announce_resent: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_announce_unacked: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_ack_mismatch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_timeout: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_resource_rx: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_codec: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_no_common_version: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_claim_mismatch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_bad_responder_sig: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_responder_addr_mismatch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_bad_initiator_sig: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_aead: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_degenerate_x25519: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_anon: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_peer: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_known: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_anon_global: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_known_global: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_link_closed: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_responder_key_inline: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_peer_unknown: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_claim_unverifiable: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_ticket_unknown: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_ticket_known: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_claim_bad: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_quarantine_drops: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_unopened_after_switch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_classic_ratchet_drop: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_restore_peer_mismatch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_identify_peer_core_classic: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_stale_duplicate: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_m1_len_conflict: AtomicU64,
    /// `LINK-PQ-UPGRADE` §10: a pre-auth PQ `LinkRequest` to one of our
    /// destinations was reassembled and not answered — the responder side of
    /// the pre-auth handshake is disabled.
    pub pq_link_responder_disabled: AtomicU64,
}

impl Metrics {
    /// Снимок текущих значений (`Relaxed` — счётчики независимы, точная
    /// межсчётчиковая согласованность не требуется для диагностики).
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            rx: self.rx.load(Ordering::Relaxed),
            tx: self.tx.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            spooled: self.spooled.load(Ordering::Relaxed),
            resource_retransmits: self.resource_retransmits.load(Ordering::Relaxed),
            resource_proof_knocks: self.resource_proof_knocks.load(Ordering::Relaxed),
            resource_proof_echoes: self.resource_proof_echoes.load(Ordering::Relaxed),
            announce_rx: self.announce_rx.load(Ordering::Relaxed),
            announce_rx_rate_limited: self.announce_rx_rate_limited.load(Ordering::Relaxed),
            announce_tx_capped: self.announce_tx_capped.load(Ordering::Relaxed),
            announce_relayed: self.announce_relayed.load(Ordering::Relaxed),
            announce_relay_fanout: self.announce_relay_fanout.load(Ordering::Relaxed),
            path_evictions: self.path_evictions.load(Ordering::Relaxed),
            pq_bundle_pull_started: self.pq_bundle_pull_started.load(Ordering::Relaxed),
            pq_bundle_pull_requested: self.pq_bundle_pull_requested.load(Ordering::Relaxed),
            pq_bundle_request_rx: self.pq_bundle_request_rx.load(Ordering::Relaxed),
            pq_bundle_request_served: self.pq_bundle_request_served.load(Ordering::Relaxed),
            pq_bundle_pull_bound: self.pq_bundle_pull_bound.load(Ordering::Relaxed),
            pq_bundle_pull_timeout_handshake: self
                .pq_bundle_pull_timeout_handshake
                .load(Ordering::Relaxed),
            pq_bundle_pull_timeout_transfer: self
                .pq_bundle_pull_timeout_transfer
                .load(Ordering::Relaxed),
            pq_bundle_parts_discarded: self.pq_bundle_parts_discarded.load(Ordering::Relaxed),
            pq_bundle_parts_expected: self.pq_bundle_parts_expected.load(Ordering::Relaxed),
            link_proof_timeout: self.link_proof_timeout.load(Ordering::Relaxed),
            resource_rx_timeout_requests: self.resource_rx_timeout_requests.load(Ordering::Relaxed),
            resource_rx_window_requests: self.resource_rx_window_requests.load(Ordering::Relaxed),
            resource_rx_gave_up: self.resource_rx_gave_up.load(Ordering::Relaxed),
            resource_tx_rejected: self.resource_tx_rejected.load(Ordering::Relaxed),
            resource_rx_refused_oversize: self.resource_rx_refused_oversize.load(Ordering::Relaxed),
            resource_rx_refused_sessions: self.resource_rx_refused_sessions.load(Ordering::Relaxed),
            resource_rx_refused_bytes: self.resource_rx_refused_bytes.load(Ordering::Relaxed),
            resource_rx_accepted: self.resource_rx_accepted.load(Ordering::Relaxed),
            resource_rx_markup_bytes_max: self.resource_rx_markup_bytes_max.load(Ordering::Relaxed),
            resource_rx_declared_bytes_max: self
                .resource_rx_declared_bytes_max
                .load(Ordering::Relaxed),
            resource_rx_refused_global: self.resource_rx_refused_global.load(Ordering::Relaxed),
            resource_rx_budget_drift: self.resource_rx_budget_drift.load(Ordering::Relaxed),
            resource_tx_started: self.resource_tx_started.load(Ordering::Relaxed),
            resource_tx_readvertised: self.resource_tx_readvertised.load(Ordering::Relaxed),
            offline_seal_no_prekey: self.offline_seal_no_prekey.load(Ordering::Relaxed),
            offline_seal_no_node: self.offline_seal_no_node.load(Ordering::Relaxed),
            offline_seal_node_unreachable: self
                .offline_seal_node_unreachable
                .load(Ordering::Relaxed),
            offline_seal_node_declines: self.offline_seal_node_declines.load(Ordering::Relaxed),
            offline_seal_recipient_unknown: self
                .offline_seal_recipient_unknown
                .load(Ordering::Relaxed),
            offline_wait_surfaced: self.offline_wait_surfaced.load(Ordering::Relaxed),
            opportunistic_dropped_overflow: self
                .opportunistic_dropped_overflow
                .load(Ordering::Relaxed),
            opportunistic_dropped_queue_full: self
                .opportunistic_dropped_queue_full
                .load(Ordering::Relaxed),
            group_meta_refused_over_cap: self.group_meta_refused_over_cap.load(Ordering::Relaxed),
            group_decrypt_failed_past: self.group_decrypt_failed_past.load(Ordering::Relaxed),
            group_decrypt_failed_future: self.group_decrypt_failed_future.load(Ordering::Relaxed),
            group_decrypt_failed_epoch: self.group_decrypt_failed_epoch.load(Ordering::Relaxed),
            group_decrypt_failed_other: self.group_decrypt_failed_other.load(Ordering::Relaxed),
            group_mls_encrypted: self.group_mls_encrypted.load(Ordering::Relaxed),
            group_msg_unknown_group: self.group_msg_unknown_group.load(Ordering::Relaxed),
            group_fanout_no_path: self.group_fanout_no_path.load(Ordering::Relaxed),
            group_parked_on_node: self.group_parked_on_node.load(Ordering::Relaxed),
            group_park_lost: self.group_park_lost.load(Ordering::Relaxed),
            group_frag_refused_full: self.group_frag_refused_full.load(Ordering::Relaxed),
            group_dedup_mem_evicted_young: self
                .group_dedup_mem_evicted_young
                .load(Ordering::Relaxed),
            group_catchup_wrong_dest: self.group_catchup_wrong_dest.load(Ordering::Relaxed),
            group_catchup_stale: self.group_catchup_stale.load(Ordering::Relaxed),
            group_catchup_past_dedup: self.group_catchup_past_dedup.load(Ordering::Relaxed),
            group_catchup_unheld: self.group_catchup_unheld.load(Ordering::Relaxed),
            group_catchup_held_evicted_stranger: self
                .group_catchup_held_evicted_stranger
                .load(Ordering::Relaxed),
            group_catchup_held_evicted_share: self
                .group_catchup_held_evicted_share
                .load(Ordering::Relaxed),
            group_catchup_held_evicted_age: self
                .group_catchup_held_evicted_age
                .load(Ordering::Relaxed),
            group_catchup_held_expired_ttl: self
                .group_catchup_held_expired_ttl
                .load(Ordering::Relaxed),
            group_catchup_held_expired_left: self
                .group_catchup_held_expired_left
                .load(Ordering::Relaxed),
            pair_bind_rejected: self.pair_bind_rejected.load(Ordering::Relaxed),
            pair_refused_too_old: self.pair_refused_too_old.load(Ordering::Relaxed),
            pair_refused_in_future: self.pair_refused_in_future.load(Ordering::Relaxed),
            pair_refused_blocked: self.pair_refused_blocked.load(Ordering::Relaxed),
            pair_id_collision: self.pair_id_collision.load(Ordering::Relaxed),
            pair_refused_older: self.pair_refused_older.load(Ordering::Relaxed),
            inbound_pair_refused_full: self.inbound_pair_refused_full.load(Ordering::Relaxed),
            inbound_pair_evicted_stranger: self
                .inbound_pair_evicted_stranger
                .load(Ordering::Relaxed),
            inbound_pair_evicted_co_member: self
                .inbound_pair_evicted_co_member
                .load(Ordering::Relaxed),
            inbound_pair_evicted_contact: self.inbound_pair_evicted_contact.load(Ordering::Relaxed),
            pair_refused_legacy_epoch: self.pair_refused_legacy_epoch.load(Ordering::Relaxed),
            pair_refused_unverified: self.pair_refused_unverified.load(Ordering::Relaxed),
            pair_held: self.pair_held.load(Ordering::Relaxed),
            pair_ack_sent_link: self.pair_ack_sent_link.load(Ordering::Relaxed),
            pair_ack_sent_single: self.pair_ack_sent_single.load(Ordering::Relaxed),
            pair_ack_throttled: self.pair_ack_throttled.load(Ordering::Relaxed),
            pair_alive_sent: self.pair_alive_sent.load(Ordering::Relaxed),
            pair_alive_throttled: self.pair_alive_throttled.load(Ordering::Relaxed),
            pair_reack_sent_link: self.pair_reack_sent_link.load(Ordering::Relaxed),
            pair_carry_link_raised: self.pair_carry_link_raised.load(Ordering::Relaxed),
            pair_carry_sent_direct: self.pair_carry_sent_direct.load(Ordering::Relaxed),
            pair_carry_sent_node: self.pair_carry_sent_node.load(Ordering::Relaxed),
            pair_carry_lost: self.pair_carry_lost.load(Ordering::Relaxed),
            pair_carry_waiting: self.pair_carry_waiting.load(Ordering::Relaxed),
            bundle_cached_asked: self.bundle_cached_asked.load(Ordering::Relaxed),
            bundle_cached_bound: self.bundle_cached_bound.load(Ordering::Relaxed),
            bundle_part_b_future: self.bundle_part_b_future.load(Ordering::Relaxed),
            bundle_part_b_rollback: self.bundle_part_b_rollback.load(Ordering::Relaxed),
            bundle_cache_refused_full: self.bundle_cache_refused_full.load(Ordering::Relaxed),
            bundle_busy_sent: self.bundle_busy_sent.load(Ordering::Relaxed),
            bundle_busy_heard: self.bundle_busy_heard.load(Ordering::Relaxed),
            bundle_member_asked: self.bundle_member_asked.load(Ordering::Relaxed),
            roster_invite_repeat: self.roster_invite_repeat.load(Ordering::Relaxed),
            roster_invite_refused: self.roster_invite_refused.load(Ordering::Relaxed),
            needs_bundle_queued: self.needs_bundle_queued.load(Ordering::Relaxed),
            needs_bundle_released: self.needs_bundle_released.load(Ordering::Relaxed),
            needs_bundle_dropped_ttl: self.needs_bundle_dropped_ttl.load(Ordering::Relaxed),
            needs_bundle_dropped_cap: self.needs_bundle_dropped_cap.load(Ordering::Relaxed),
            needs_bundle_dropped_group: self.needs_bundle_dropped_group.load(Ordering::Relaxed),
            needs_bundle_dropped_member: self.needs_bundle_dropped_member.load(Ordering::Relaxed),
            group_catchup_too_large: self.group_catchup_too_large.load(Ordering::Relaxed),
            pair_unproven_evicted: self.pair_unproven_evicted.load(Ordering::Relaxed),
            pair_unproven_evicted_bytes: self.pair_unproven_evicted_bytes.load(Ordering::Relaxed),
            pair_unproven_overflow: self.pair_unproven_overflow.load(Ordering::Relaxed),
            pair_unproven_bytes: self.pair_unproven_bytes.load(Ordering::Relaxed),
            own_prekey_epoch: self.own_prekey_epoch.load(Ordering::Relaxed),
            pair_dead: self.pair_dead.load(Ordering::Relaxed),
            pair_resent: self.pair_resent.load(Ordering::Relaxed),
            pair_spk_stale: self.pair_spk_stale.load(Ordering::Relaxed),
            pair_resend_dropped_group: self.pair_resend_dropped_group.load(Ordering::Relaxed),
            pair_resend_dropped_member: self.pair_resend_dropped_member.load(Ordering::Relaxed),
            group_nack_named: self.group_nack_named.load(Ordering::Relaxed),
            group_nack_unnamed: self.group_nack_unnamed.load(Ordering::Relaxed),
            group_nack_resent: self.group_nack_resent.load(Ordering::Relaxed),
            group_nack_refused: self.group_nack_refused.load(Ordering::Relaxed),
            pair_ack_confirmed: self.pair_ack_confirmed.load(Ordering::Relaxed),
            pair_ack_unmatched: self.pair_ack_unmatched.load(Ordering::Relaxed),
            pair_alive_taken: self.pair_alive_taken.load(Ordering::Relaxed),
            pair_envelope_opened: self.pair_envelope_opened.load(Ordering::Relaxed),
            pair_envelope_unknown_pair: self.pair_envelope_unknown_pair.load(Ordering::Relaxed),
            pair_envelope_source_mismatch: self
                .pair_envelope_source_mismatch
                .load(Ordering::Relaxed),
            opportunistic_dropped_no_path: self
                .opportunistic_dropped_no_path
                .load(Ordering::Relaxed),
            opportunistic_dropped_expired: self
                .opportunistic_dropped_expired
                .load(Ordering::Relaxed),
            opportunistic_released: self.opportunistic_released.load(Ordering::Relaxed),
            welcome_relay_forwarded: self.welcome_relay_forwarded.load(Ordering::Relaxed),
            opportunistic_release_deferred: self
                .opportunistic_release_deferred
                .load(Ordering::Relaxed),
            opportunistic_restore_refused: self
                .opportunistic_restore_refused
                .load(Ordering::Relaxed),
            held_inbound_restore_refused: self.held_inbound_restore_refused.load(Ordering::Relaxed),
            held_inbound_refused_depth: self.held_inbound_refused_depth.load(Ordering::Relaxed),
            held_inbound_refused_senders: self.held_inbound_refused_senders.load(Ordering::Relaxed),
            held_inbound_refused_size: self.held_inbound_refused_size.load(Ordering::Relaxed),
            held_inbound_refused_forged: self.held_inbound_refused_forged.load(Ordering::Relaxed),
            held_inbound_expired: self.held_inbound_expired.load(Ordering::Relaxed),
            transport_dropped_frames: self.transport_dropped_frames.load(Ordering::Relaxed),
            pending_secure_send_evicted: self.pending_secure_send_evicted.load(Ordering::Relaxed),
            responder_links_evicted: self.responder_links_evicted.load(Ordering::Relaxed),
            prop_delivery_links_inflight_max: self
                .prop_delivery_links_inflight_max
                .load(Ordering::Relaxed),
            prop_delivery_inflight_max: self.prop_delivery_inflight_max.load(Ordering::Relaxed),
            prop_delivery_deferred_max: self.prop_delivery_deferred_max.load(Ordering::Relaxed),
            prop_delivery_pass_eligible_max: self
                .prop_delivery_pass_eligible_max
                .load(Ordering::Relaxed),
            prop_ingest_stored: self.prop_ingest_stored.load(Ordering::Relaxed),
            prop_ingest_duplicate: self.prop_ingest_duplicate.load(Ordering::Relaxed),
            prop_ingest_refused_stamp: self.prop_ingest_refused_stamp.load(Ordering::Relaxed),
            prop_ingest_refused_admission: self
                .prop_ingest_refused_admission
                .load(Ordering::Relaxed),
            ratchet_hs_exhausted: self.ratchet_hs_exhausted.load(Ordering::Relaxed),
            ratchet_stale_sender: self.ratchet_stale_sender.load(Ordering::Relaxed),
            prop_peer_sync_started: self.prop_peer_sync_started.load(Ordering::Relaxed),
            prop_peer_no_path: self.prop_peer_no_path.load(Ordering::Relaxed),
            prop_peer_link_failed: self.prop_peer_link_failed.load(Ordering::Relaxed),
            prop_peer_bodies_sent: self.prop_peer_bodies_sent.load(Ordering::Relaxed),
            prop_peer_bodies_accepted: self.prop_peer_bodies_accepted.load(Ordering::Relaxed),
            prop_peer_bodies_refused: self.prop_peer_bodies_refused.load(Ordering::Relaxed),
            prop_peer_throttled: self.prop_peer_throttled.load(Ordering::Relaxed),
            prop_peer_offers_sent: self.prop_peer_offers_sent.load(Ordering::Relaxed),
            prop_peer_offer_ids: self.prop_peer_offer_ids.load(Ordering::Relaxed),
            prop_peer_offer_wanted: self.prop_peer_offer_wanted.load(Ordering::Relaxed),
            prop_peer_offer_empty: self.prop_peer_offer_empty.load(Ordering::Relaxed),
            prop_peer_offer_refused: self.prop_peer_offer_refused.load(Ordering::Relaxed),
            prop_peer_offer_timeout: self.prop_peer_offer_timeout.load(Ordering::Relaxed),
            prop_peer_offers_served: self.prop_peer_offers_served.load(Ordering::Relaxed),
            prop_peer_offers_denied: self.prop_peer_offers_denied.load(Ordering::Relaxed),
            delivery_redrive_backoff: self.delivery_redrive_backoff.load(Ordering::Relaxed),
            delivery_redrive_ack_window: self.delivery_redrive_ack_window.load(Ordering::Relaxed),
            data_dropped_not_our_dest: self.data_dropped_not_our_dest.load(Ordering::Relaxed),
            link_data_dropped_no_session: self.link_data_dropped_no_session.load(Ordering::Relaxed),
            preauth_fragment_dropped_guard: self
                .preauth_fragment_dropped_guard
                .load(Ordering::Relaxed),
            link_proof_verify_rejected: self.link_proof_verify_rejected.load(Ordering::Relaxed),
            pq_respond_budget_exhausted: self.pq_respond_budget_exhausted.load(Ordering::Relaxed),
            relay_hop_limit_announce: self.relay_hop_limit_announce.load(Ordering::Relaxed),
            relay_hop_limit_data: self.relay_hop_limit_data.load(Ordering::Relaxed),
            relay_hop_limit_path_request: self.relay_hop_limit_path_request.load(Ordering::Relaxed),
            relay_hop_limit_link_request: self.relay_hop_limit_link_request.load(Ordering::Relaxed),
            relay_hop_limit_link_proof: self.relay_hop_limit_link_proof.load(Ordering::Relaxed),
            relay_hop_limit_proof: self.relay_hop_limit_proof.load(Ordering::Relaxed),
            relay_duplicate_announce: self.relay_duplicate_announce.load(Ordering::Relaxed),
            relay_duplicate_data: self.relay_duplicate_data.load(Ordering::Relaxed),
            relay_duplicate_path_request: self.relay_duplicate_path_request.load(Ordering::Relaxed),
            relay_duplicate_link_request: self.relay_duplicate_link_request.load(Ordering::Relaxed),
            link_pq_upgrade_started: self.link_pq_upgrade_started.load(Ordering::Relaxed),
            link_pq_upgrade_ok: self.link_pq_upgrade_ok.load(Ordering::Relaxed),
            link_pq_announce_not_admitted: self
                .link_pq_announce_not_admitted
                .load(Ordering::Relaxed),
            link_pq_announce_resent: self.link_pq_announce_resent.load(Ordering::Relaxed),
            link_pq_failed_announce_unacked: self
                .link_pq_failed_announce_unacked
                .load(Ordering::Relaxed),
            link_pq_failed_ack_mismatch: self.link_pq_failed_ack_mismatch.load(Ordering::Relaxed),
            link_pq_failed_timeout: self.link_pq_failed_timeout.load(Ordering::Relaxed),
            link_pq_failed_resource_rx: self.link_pq_failed_resource_rx.load(Ordering::Relaxed),
            link_pq_failed_codec: self.link_pq_failed_codec.load(Ordering::Relaxed),
            link_pq_failed_no_common_version: self
                .link_pq_failed_no_common_version
                .load(Ordering::Relaxed),
            link_pq_failed_claim_mismatch: self
                .link_pq_failed_claim_mismatch
                .load(Ordering::Relaxed),
            link_pq_failed_bad_responder_sig: self
                .link_pq_failed_bad_responder_sig
                .load(Ordering::Relaxed),
            link_pq_failed_responder_addr_mismatch: self
                .link_pq_failed_responder_addr_mismatch
                .load(Ordering::Relaxed),
            link_pq_failed_bad_initiator_sig: self
                .link_pq_failed_bad_initiator_sig
                .load(Ordering::Relaxed),
            link_pq_failed_aead: self.link_pq_failed_aead.load(Ordering::Relaxed),
            link_pq_failed_degenerate_x25519: self
                .link_pq_failed_degenerate_x25519
                .load(Ordering::Relaxed),
            link_pq_failed_budget_anon: self.link_pq_failed_budget_anon.load(Ordering::Relaxed),
            link_pq_failed_budget_peer: self.link_pq_failed_budget_peer.load(Ordering::Relaxed),
            link_pq_failed_budget_known: self.link_pq_failed_budget_known.load(Ordering::Relaxed),
            link_pq_failed_budget_anon_global: self
                .link_pq_failed_budget_anon_global
                .load(Ordering::Relaxed),
            link_pq_failed_budget_known_global: self
                .link_pq_failed_budget_known_global
                .load(Ordering::Relaxed),
            link_pq_failed_link_closed: self.link_pq_failed_link_closed.load(Ordering::Relaxed),
            link_pq_responder_key_inline: self.link_pq_responder_key_inline.load(Ordering::Relaxed),
            link_pq_peer_unknown: self.link_pq_peer_unknown.load(Ordering::Relaxed),
            link_pq_claim_unverifiable: self.link_pq_claim_unverifiable.load(Ordering::Relaxed),
            link_pq_ticket_unknown: self.link_pq_ticket_unknown.load(Ordering::Relaxed),
            link_pq_ticket_known: self.link_pq_ticket_known.load(Ordering::Relaxed),
            link_pq_claim_bad: self.link_pq_claim_bad.load(Ordering::Relaxed),
            link_pq_quarantine_drops: self.link_pq_quarantine_drops.load(Ordering::Relaxed),
            link_pq_unopened_after_switch: self
                .link_pq_unopened_after_switch
                .load(Ordering::Relaxed),
            link_pq_classic_ratchet_drop: self.link_pq_classic_ratchet_drop.load(Ordering::Relaxed),
            link_pq_restore_peer_mismatch: self
                .link_pq_restore_peer_mismatch
                .load(Ordering::Relaxed),
            link_identify_peer_core_classic: self
                .link_identify_peer_core_classic
                .load(Ordering::Relaxed),
            link_pq_stale_duplicate: self.link_pq_stale_duplicate.load(Ordering::Relaxed),
            link_pq_m1_len_conflict: self.link_pq_m1_len_conflict.load(Ordering::Relaxed),
            pq_link_responder_disabled: self.pq_link_responder_disabled.load(Ordering::Relaxed),
        }
    }
}

/// Plain-снимок [`Metrics`] для передачи через FFI-границу.
///
/// `Serialize` — для артефактов `min-sim` (`summary.json`); на FFI-путь
/// не влияет.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct MetricsSnapshot {
    pub rx: u64,
    pub tx: u64,
    pub dropped: u64,
    pub spooled: u64,
    pub resource_retransmits: u64,
    /// `PKT-F1` (см. одноимённые поля [`Metrics`]).
    pub resource_proof_knocks: u64,
    pub resource_proof_echoes: u64,
    /// P0-ёмкость (см. одноимённые поля [`Metrics`]).
    pub announce_rx: u64,
    pub announce_rx_rate_limited: u64,
    pub announce_tx_capped: u64,
    pub announce_relayed: u64,
    pub announce_relay_fanout: u64,
    pub path_evictions: u64,
    /// `SIM-FIND-13-S3` исходы подтяжки бандла (см. одноимённые поля [`Metrics`]).
    pub pq_bundle_pull_started: u64,
    pub pq_bundle_pull_requested: u64,
    pub pq_bundle_request_rx: u64,
    pub pq_bundle_request_served: u64,
    pub pq_bundle_pull_bound: u64,
    pub pq_bundle_pull_timeout_handshake: u64,
    pub pq_bundle_pull_timeout_transfer: u64,
    pub pq_bundle_parts_discarded: u64,
    pub pq_bundle_parts_expected: u64,
    /// `PKT-F16` (см. одноимённое поле [`Metrics`]).
    pub link_proof_timeout: u64,
    /// `PKT-F20` разложение Resource-REQ и перезапусков (см. одноимённые поля
    /// [`Metrics`]).
    pub resource_rx_timeout_requests: u64,
    pub resource_rx_window_requests: u64,
    pub resource_rx_gave_up: u64,
    pub resource_tx_rejected: u64,
    pub resource_rx_refused_oversize: u64,
    pub resource_rx_refused_sessions: u64,
    pub resource_rx_refused_bytes: u64,
    /// `LINK-BUDGET-PRODUCT` (см. одноимённые поля [`Metrics`]).
    pub resource_rx_accepted: u64,
    pub resource_rx_markup_bytes_max: u64,
    pub resource_rx_declared_bytes_max: u64,
    pub resource_rx_refused_global: u64,
    pub resource_rx_budget_drift: u64,
    pub resource_tx_started: u64,
    pub resource_tx_readvertised: u64,
    /// `BUNDLE-B-LAZY-PULL` (см. одноимённое поле [`Metrics`]).
    pub offline_seal_no_prekey: u64,
    /// `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY` (см. одноимённые поля
    /// [`Metrics`]). Инвариант: сумма пяти равна числу отказов плеча, и на
    /// одном отказе ненулевой ровно один — причина считается ПЕРВАЯ
    /// блокирующая.
    pub offline_seal_no_node: u64,
    /// См. [`Self::offline_seal_no_node`].
    pub offline_seal_node_unreachable: u64,
    /// См. [`Self::offline_seal_no_node`].
    pub offline_seal_node_declines: u64,
    /// См. [`Self::offline_seal_no_node`].
    pub offline_seal_recipient_unknown: u64,
    pub offline_wait_surfaced: u64,
    /// `QUEUE-1` (см. одноимённое поле [`Metrics`]).
    pub opportunistic_dropped_overflow: u64,
    /// `QUEUE-1` (see the field of the same name in [`Metrics`]).
    /// Invariant: `queue_full == overflow`.
    pub opportunistic_dropped_queue_full: u64,
    /// `GROUP-SIZE-CEILING-IS-SILENT` (см. одноимённое поле [`Metrics`]).
    pub group_meta_refused_over_cap: u64,
    /// TASK-170 §5 (see the fields of the same name in [`Metrics`]).
    pub group_decrypt_failed_past: u64,
    pub group_decrypt_failed_future: u64,
    pub group_decrypt_failed_epoch: u64,
    pub group_decrypt_failed_other: u64,
    pub group_mls_encrypted: u64,
    pub group_msg_unknown_group: u64,
    pub group_fanout_no_path: u64,
    pub group_parked_on_node: u64,
    pub group_park_lost: u64,
    pub group_frag_refused_full: u64,
    pub group_dedup_mem_evicted_young: u64,
    pub group_catchup_wrong_dest: u64,
    pub group_catchup_stale: u64,
    pub group_catchup_past_dedup: u64,
    pub group_catchup_unheld: u64,
    pub group_catchup_held_evicted_stranger: u64,
    pub group_catchup_held_evicted_share: u64,
    pub group_catchup_held_evicted_age: u64,
    pub group_catchup_held_expired_ttl: u64,
    pub group_catchup_held_expired_left: u64,
    pub pair_bind_rejected: u64,
    pub pair_refused_too_old: u64,
    pub pair_refused_in_future: u64,
    pub pair_refused_blocked: u64,
    pub pair_id_collision: u64,
    pub pair_refused_older: u64,
    pub inbound_pair_refused_full: u64,
    pub inbound_pair_evicted_stranger: u64,
    pub inbound_pair_evicted_co_member: u64,
    pub inbound_pair_evicted_contact: u64,
    pub pair_refused_legacy_epoch: u64,
    pub pair_refused_unverified: u64,
    pub pair_held: u64,
    pub pair_ack_sent_link: u64,
    pub pair_ack_sent_single: u64,
    pub pair_ack_throttled: u64,
    pub pair_alive_sent: u64,
    pub pair_alive_throttled: u64,
    pub pair_reack_sent_link: u64,
    pub pair_carry_link_raised: u64,
    pub pair_carry_sent_direct: u64,
    pub pair_carry_sent_node: u64,
    pub pair_carry_lost: u64,
    pub pair_carry_waiting: u64,
    pub bundle_cached_asked: u64,
    pub bundle_cached_bound: u64,
    pub bundle_part_b_future: u64,
    pub bundle_part_b_rollback: u64,
    pub bundle_cache_refused_full: u64,
    pub bundle_busy_sent: u64,
    pub bundle_busy_heard: u64,
    pub bundle_member_asked: u64,
    pub roster_invite_repeat: u64,
    pub roster_invite_refused: u64,
    pub needs_bundle_queued: u64,
    pub needs_bundle_released: u64,
    pub needs_bundle_dropped_ttl: u64,
    pub needs_bundle_dropped_cap: u64,
    pub needs_bundle_dropped_group: u64,
    pub needs_bundle_dropped_member: u64,
    pub group_catchup_too_large: u64,
    pub pair_unproven_evicted: u64,
    pub pair_unproven_evicted_bytes: u64,
    pub pair_unproven_overflow: u64,
    pub pair_unproven_bytes: u64,
    pub own_prekey_epoch: u64,
    pub pair_dead: u64,
    pub pair_resent: u64,
    pub pair_spk_stale: u64,
    pub pair_resend_dropped_group: u64,
    pub pair_resend_dropped_member: u64,
    pub group_nack_named: u64,
    pub group_nack_unnamed: u64,
    pub group_nack_resent: u64,
    pub group_nack_refused: u64,
    pub pair_ack_confirmed: u64,
    pub pair_ack_unmatched: u64,
    pub pair_alive_taken: u64,
    pub pair_envelope_opened: u64,
    pub pair_envelope_unknown_pair: u64,
    pub pair_envelope_source_mismatch: u64,
    /// `QUEUE-1` (см. одноимённое поле [`Metrics`]).
    pub opportunistic_dropped_no_path: u64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS` (см. одноимённые поля [`Metrics`]).
    pub opportunistic_dropped_expired: u64,
    pub opportunistic_released: u64,
    /// TASK-234 (see the field of the same name on [`Metrics`]).
    pub welcome_relay_forwarded: u64,
    pub opportunistic_release_deferred: u64,
    pub opportunistic_restore_refused: u64,
    pub held_inbound_restore_refused: u64,
    pub held_inbound_refused_depth: u64,
    pub held_inbound_refused_senders: u64,
    pub held_inbound_refused_size: u64,
    pub held_inbound_refused_forged: u64,
    pub held_inbound_expired: u64,
    /// `QUEUE-2` (см. одноимённое поле [`Metrics`]).
    pub transport_dropped_frames: u64,
    /// `QUEUE-3` (см. одноимённое поле [`Metrics`]).
    pub pending_secure_send_evicted: u64,
    /// `LINK-COUNT-UNCAPPED` (см. одноимённое поле [`Metrics`]).
    pub responder_links_evicted: u64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED` (см. одноимённое поле [`Metrics`]).
    pub prop_delivery_links_inflight_max: u64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED` (см. одноимённые поля [`Metrics`]).
    pub prop_delivery_inflight_max: u64,
    /// См. [`Self::prop_delivery_inflight_max`].
    pub prop_delivery_deferred_max: u64,
    /// `PROP-FANOUT-CAP-FLAKE` (см. одноимённое поле [`Metrics`]).
    pub prop_delivery_pass_eligible_max: u64,
    /// `PROP-PEER-SYNC-INSTRUMENT` — исходы приёма конверта на ноде (см.
    /// одноимённые поля [`Metrics`]; разложение не исчерпывающее).
    pub prop_ingest_stored: u64,
    /// См. [`Self::prop_ingest_stored`].
    pub prop_ingest_duplicate: u64,
    /// См. [`Self::prop_ingest_stored`].
    pub prop_ingest_refused_stamp: u64,
    /// См. [`Self::prop_ingest_stored`].
    pub prop_ingest_refused_admission: u64,
    /// `COLD-START-STALL-UNDER-LOSS` (см. одноимённое поле [`Metrics`]).
    pub ratchet_hs_exhausted: u64,
    pub ratchet_stale_sender: u64,
    /// `PROP-PEER-SYNC-DRIVER` — раунды, сеансы и тела синка с пирами (см.
    /// одноимённые поля [`Metrics`]). Ноль на любом из них читается как
    /// «механизма не было» только там, где рука утверждает, что путь
    /// исполнялся.
    pub prop_peer_sync_started: u64,
    /// См. [`Self::prop_peer_sync_started`].
    pub prop_peer_no_path: u64,
    /// См. [`Self::prop_peer_sync_started`].
    pub prop_peer_link_failed: u64,
    /// См. [`Self::prop_peer_sync_started`].
    pub prop_peer_bodies_sent: u64,
    /// См. [`Self::prop_peer_sync_started`].
    pub prop_peer_bodies_accepted: u64,
    /// См. [`Self::prop_peer_sync_started`].
    pub prop_peer_bodies_refused: u64,
    /// См. [`Self::prop_peer_sync_started`].
    pub prop_peer_throttled: u64,
    /// `PROP-OFFER-WIRE` — фаза оффера: пакеты, id, поднятые биты и раунды,
    /// оплаченные впустую (см. одноимённые поля [`Metrics`]). Это те числа,
    /// которыми закрывается цена самой фазы.
    pub prop_peer_offers_sent: u64,
    /// См. [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_ids: u64,
    /// См. [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_wanted: u64,
    /// См. [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_empty: u64,
    /// См. [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_refused: u64,
    /// См. [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_timeout: u64,
    /// См. [`Self::prop_peer_offers_sent`].
    pub prop_peer_offers_served: u64,
    /// `PROP-OFFER-WIRE`, риск R3: офферы, отвергнутые гейтом (см. одноимённое
    /// поле [`Metrics`]).
    pub prop_peer_offers_denied: u64,
    /// `DELIVERY-REDRIVE-POLICY` (см. одноимённые поля [`Metrics`]).
    pub delivery_redrive_backoff: u64,
    pub delivery_redrive_ack_window: u64,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED` — четыре молчавших гейта
    /// (см. одноимённые поля [`Metrics`]). Ноль на любом из них читается как
    /// «через гейт ничего не проходило» только там, где рука УТВЕРЖДАЕТ, что
    /// исполнила путь; иначе это «не видно».
    pub data_dropped_not_our_dest: u64,
    /// См. [`Self::data_dropped_not_our_dest`].
    pub link_data_dropped_no_session: u64,
    /// См. [`Self::data_dropped_not_our_dest`].
    pub preauth_fragment_dropped_guard: u64,
    /// `LP-FORGED-DROPS-PENDING-HANDSHAKE` (см. одноимённое поле [`Metrics`]).
    pub link_proof_verify_rejected: u64,
    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE` (см. одноимённое
    /// поле [`Metrics`]).
    pub pq_respond_budget_exhausted: u64,
    /// `RELAY-HOP-GATES-OBSERVED-THREE-WAYS` — шесть релеируемых типов, шесть
    /// счётчиков одного гейта (см. одноимённые поля [`Metrics`]).
    pub relay_hop_limit_announce: u64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_data: u64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_path_request: u64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_link_request: u64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_link_proof: u64,
    /// См. [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_proof: u64,
    /// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES` — повтор в окне дедупа, по одному
    /// счётчику на тип (см. одноимённые поля [`Metrics`]).
    pub relay_duplicate_announce: u64,
    /// См. [`Self::relay_duplicate_announce`].
    pub relay_duplicate_data: u64,
    /// См. [`Self::relay_duplicate_announce`].
    pub relay_duplicate_path_request: u64,
    /// См. [`Self::relay_duplicate_announce`].
    pub relay_duplicate_link_request: u64,
    /// `LINK-PQ-UPGRADE` (see the fields of the same name in [`Metrics`]).
    pub link_pq_upgrade_started: u64,
    pub link_pq_upgrade_ok: u64,
    pub link_pq_announce_not_admitted: u64,
    pub link_pq_announce_resent: u64,
    pub link_pq_failed_announce_unacked: u64,
    pub link_pq_failed_ack_mismatch: u64,
    pub link_pq_failed_timeout: u64,
    pub link_pq_failed_resource_rx: u64,
    pub link_pq_failed_codec: u64,
    pub link_pq_failed_no_common_version: u64,
    pub link_pq_failed_claim_mismatch: u64,
    pub link_pq_failed_bad_responder_sig: u64,
    pub link_pq_failed_responder_addr_mismatch: u64,
    pub link_pq_failed_bad_initiator_sig: u64,
    pub link_pq_failed_aead: u64,
    pub link_pq_failed_degenerate_x25519: u64,
    pub link_pq_failed_budget_anon: u64,
    pub link_pq_failed_budget_peer: u64,
    pub link_pq_failed_budget_known: u64,
    pub link_pq_failed_budget_anon_global: u64,
    pub link_pq_failed_budget_known_global: u64,
    pub link_pq_failed_link_closed: u64,
    pub link_pq_responder_key_inline: u64,
    pub link_pq_peer_unknown: u64,
    pub link_pq_claim_unverifiable: u64,
    pub link_pq_ticket_unknown: u64,
    pub link_pq_ticket_known: u64,
    pub link_pq_claim_bad: u64,
    pub link_pq_quarantine_drops: u64,
    pub link_pq_unopened_after_switch: u64,
    pub link_pq_classic_ratchet_drop: u64,
    pub link_pq_restore_peer_mismatch: u64,
    pub link_identify_peer_core_classic: u64,
    pub link_pq_stale_duplicate: u64,
    pub link_pq_m1_len_conflict: u64,
    /// `LINK-PQ-UPGRADE` §10 (see [`Metrics`]).
    pub pq_link_responder_disabled: u64,
}

/// `METRICS-MIRROR-HAS-NO-GATE`: компилятор держит ОДНУ сторону зеркала.
///
/// Литерал `MetricsSnapshot { … }` в [`Metrics::snapshot`] идёт без
/// `..Default`, поэтому поле, добавленное только в `MetricsSnapshot`, не
/// собирается. Обратное направление сторожа не имело: поле, добавленное
/// только в [`Metrics`], собиралось молча и наружу не выходило — прибор
/// слеп без единой красной руки.
///
/// Оба типа состоят исключительно из восьмибайтовых полей одинакового
/// выравнивания (`AtomicU64` и `u64`), то есть размер каждого — ровно
/// `8 × число полей`, и равенство размеров равносильно равенству счётов.
/// Совпадение ИМЁН этим не проверяется — за него отвечает рука
/// `metrics_mirror_gate`, читающая текст этого файла.
const _: () = assert!(
    std::mem::size_of::<Metrics>() == std::mem::size_of::<MetricsSnapshot>(),
    "METRICS-MIRROR-HAS-NO-GATE: у Metrics и MetricsSnapshot разное число полей"
);
