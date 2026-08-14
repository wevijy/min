//! Единый event-loop `node_loop<T: Transport>` для всех транспортов.
//!
//! Заменяет дублированные `run_server` (TCP) и `run_auto` (AutoInterface multicast)
//! в `min-cli`. Новые транспорты (BLE в Шаге 6) добавляют только impl `Transport`.

use min_identity::ADDRESS_LEN;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_packet::{DataPacket, PathRequest};
use min_path::PathTable;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use rand::Rng;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::announce_rate::{AnnounceRateLimiter, IncomingPerSourceLimiter};
use crate::clock::Clock;
use crate::config::{Config, PathfinderConfig, TransportMode, PATH_GC_INTERVAL_SECS};
use crate::events::{NodeCommand, NodeEvent, SendStatus};
use crate::handlers::{
    build_path_response_announce, build_self_announce, handle_incoming_announce,
    handle_incoming_data, handle_incoming_link_data, handle_incoming_link_request,
    handle_incoming_proof, warm_up_path_table,
};
use crate::link_state::{self, LinkRegistry, WATCHDOG_MAX_SLEEP};
use crate::pathfinder::random_tag;
use crate::pq_bundle_session::{
    bind_verified_part_a, bind_verified_part_b, build_own_part_a, build_own_part_b,
    is_pq_bundle_part_a_payload, is_pq_bundle_part_b_payload, pq_readiness, seal_split_request,
    BundleBindError, BundlePull, BundlePullPhase, PqReadiness, PullIntent,
};
use crate::ratchet_session::{
    is_ratchet_context, wrap_for_ratchet, RatchetAction, RatchetRegistry,
};
use crate::relay::{
    prepare_relayed_data, prepare_relayed_path_request, prepare_relayed_proof, relay_announce,
    relay_link_proof, relay_link_request, AnnounceRelay, LinkPathTable, LinkProofRelay,
    LinkRequestRelay, LinkSide, LinkTransit, PacketDedup, ReversePathTable, TagCache,
    ANNOUNCE_RELAY_MEMORY_TTL, DATA_RELAY_MEMORY_TTL, LINK_PATH_TTL, LR_RELAY_MEMORY_TTL,
    REVERSE_PATH_TTL,
};
use crate::resource_session::{is_resource_context, ResourceLinkContext};
use crate::sender::build_lxmf_datapacket;
use min_packet::ProofKind;
use min_ratchet::pq_bundle::PqBundleWant;

/// Один waiter за path-разрешением: исходящий LXMF ждёт, пока разрешится
/// общий destination. Plaintext title/content держим in-memory, payload
/// в outbox пустой до resume через `AnnounceReceived` (Phase 3b plan, Risk #2).
struct PathWaiter {
    send_id: String,
    outbox_id: i64,
    title: Vec<u8>,
    content: Vec<u8>,
    /// MSGR-EPHEMERAL E2: per-message TTL — едет в LXMF wire при resume
    /// (MISS-путь) так же, как в HIT. `None` = не исчезающее.
    ttl_secs: Option<u32>,
    /// MSGR-REPLY R2: цитата-сниппет — едет в wire при resume (MISS)
    /// идентично HIT. `None` = обычное сообщение.
    reply_quote: Option<String>,
    /// R4b-integ-MISS: вложения переживают MISS → resume. Малое едет
    /// opportunistic single-packet; большое (> opportunistic MDU) →
    /// direct-Link initiator + Resource-over-Link (зеркало HIT-пути).
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
}

/// PQ-BODY-1 P1b: 1-1 LXMF-сообщение, ждущее Established secure-MLS сессии
/// (флип дефолта: тело 1-1 идёт через secure, НЕ opportunistic). Держим
/// plaintext-параметры in-memory — MLS-ct нельзя персистить для replay
/// (ratchet advance per encrypt). `outbox_id` = строка с ПУСТЫМ payload,
/// promoted в `in_flight` (durability + UI-история); на рестарт startup-
/// replay видит empty payload → `mark_dead` (fail-closed: НИКОГДА не
/// уходит opportunistic). Флашится в [`SECURE_FLUSH_TICK_MS`]-тике когда
/// `is_established`; establish-timeout ([`SECURE_SEND_ESTABLISH_TTL`]) →
/// `Failed` + outbox `mark_dead`.
struct PendingSecureSend {
    send_id: String,
    outbox_id: i64,
    title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
    enqueued_at: tokio::time::Instant,
    /// MSGR-DELIVERY: LXMF wire-timestamp, зафиксированный при постановке в
    /// очередь. Тот же самый используется при КАЖДОЙ попытке отправки —
    /// иначе повтор строил бы другой wire, с другим хэшем, и ACK на прежний
    /// уже не нашёл бы строку. Он же ложится в `lxmf_timestamp_f64`
    /// (cursor отметок о прочтении).
    wire_ts: f64,
}

/// Pending path-разрешение для одного destination. Phase 3d: несколько
/// конкурентных `send_lxmf` на ОДИН неизвестный dest разделяют одну
/// path-резолюцию — единый in-flight PathRequest и общий retry-clock.
/// Присоединение нового waiter'а НЕ ре-broadcast'ит PR и НЕ сбрасывает
/// `attempt`/`phase` (иначе второй send затирал бы первого — баг до 3d).
struct PendingResolve {
    waiters: Vec<PathWaiter>,
    /// Номер текущей попытки (0-индекс). На retry инкрементируется до отправки.
    attempt: u32,
    phase: PathPhase,
}

/// Фаза `PendingResolve`. Каждая фаза несёт момент следующего действия таймера —
/// state-machine не нуждается в отдельных полях `last_sent_at`.
enum PathPhase {
    /// PathRequest отправлен, ждём AnnounceReceived до `deadline`.
    AwaitingResponse { deadline: tokio::time::Instant },
    /// Предыдущий PR истёк, ждём `retry_at` перед следующей попыткой.
    Grace { retry_at: tokio::time::Instant },
}

/// R4b-integ: исходящий direct-Link инициирован под крупное вложение,
/// ждём `LinkProof` с нашим `expected_link_id`. По LP →
/// `complete_initiated_link` → `start_send` Resource. TTL
/// [`RESOURCE_LINK_TTL_BASE`] и дальше по хопам: LP не пришёл → honest
/// `Failed` (НЕ висим).
struct PendingResourceLink {
    pending: crate::link_initiator::PendingLink,
    /// Raw signed-LXMF (`build_with_attachments`) — тело Resource.
    lxmf_wire: Vec<u8>,
    send_id: String,
    outbox_id: i64,
    created_at: tokio::time::Instant,
    /// `PKT-F16`: сколько ждём LP именно этому адресату —
    /// [`crate::link_budget::link_proof_wait`] от его расстояния в хопах.
    /// Поле, а не константа: у соседа и у пира через десять ретрансляторов
    /// бюджеты разные, а карта одна.
    lp_wait: Duration,
    /// `PKT-F10b`: назваться по `LINKIDENTIFY`, как только Link поднимется.
    /// Ставится ТОЛЬКО для заливки на propagation-ноду при
    /// `propagation.upload_auth = "identify"` — то есть когда мы сознательно
    /// меняем анонимность на право не платить PoW. На доставке вложений
    /// получателю флаг всегда `false`: там имя ничего не покупает, а
    /// метаданные стоили бы столько же.
    identify_on_up: bool,
    /// `PKT-F10b-UPLOAD-REJECT-SILENT`: Link идёт к **propagation-ноде**, а не
    /// к самому адресату.
    ///
    /// Различитель обязателен: та же карта `pending_links` обслуживает и прямую
    /// 1-1 отправку крупного вложения (`handle_send_lxmf`, `resume_pending_send`),
    /// а гейта по `target_kind` на стороне инициатора не существует — initiator-
    /// сессия всегда заводится как `Delivery` (см. арм `LinkProof`). Без флага
    /// пир, приславший на delivery-Link пакет с нашим reject-контекстом, хоронил
    /// бы доставленное вложение и показывал пользователю чужой отказ ноды.
    to_propagation_node: bool,
}

/// PQ-BODY-1 **P2-A.2**: propagation-нода инициировала direct-Link к получателю
/// (его announce → он онлайн) для доставки хранимого офлайн-конверта через
/// Resource. По `LinkProof` → `complete_initiated_link` → `start_send_delivery`.
/// **Delete-on-proof:** запись из propagation-store удаляется ТОЛЬКО по
/// Resource-proof получателя (не оптимистично при broadcast, как было раньше).
/// Отдельная map от [`PendingResourceLink`]: та несёт sender-side `outbox_id`
/// (семантика `outbox_mark_dead`/`Delivered`); здесь — `transient_id` store-
/// записи, а на timeout/LP-fail конверт ОСТАЁТСЯ (ретрай на следующем announce).
struct PendingDeliveryLink {
    pending: crate::link_initiator::PendingLink,
    /// Opaque офлайн-конверт (`0xC0…`) — тело Resource; нода прочитать НЕ может.
    envelope: Vec<u8>,
    /// Propagation-store `transient_id` — удаляем по proof получателя.
    transient_id: Vec<u8>,
    dest_hash: [u8; ADDRESS_LEN],
    created_at: tokio::time::Instant,
    /// `PKT-F16`: см. [`PendingResourceLink::lp_wait`].
    lp_wait: Duration,
}

/// `PKT-F10d` **G1**: Link к propagation-ноде, поднятый КЛИЕНТОМ ради
/// «забери мою почту».
///
/// Третья карта ожидания LP рядом с [`PendingResourceLink`] (заливка) и
/// [`PendingDeliveryLink`] (пуш ноды получателю) — потому что исход у неё
/// третий: ни outbox-строки, ни хранимого конверта, а незакрытый REQUEST.
/// Провал такого Link'а ничего не хоронит: почта осталась на ноде, синк
/// повторят.
struct PendingSyncLink {
    pending: crate::link_initiator::PendingLink,
    /// Чью почту забираем — наш собственный delivery-адрес. Нода обязана
    /// проверить, что он наш (`authorize_sync_dest`).
    my_dest: [u8; ADDRESS_LEN],
    created_at: tokio::time::Instant,
    /// `PKT-F16`: окно ожидания LP по расстоянию до ноды.
    lp_wait: Duration,
}

/// `PKT-F10d` **G1**: незакрытый запрос на живом sync-Link'е (минимальный
/// `outstanding_requests`, теперь и с таймаутом — см. `response_wait`).
///
/// Один слот, а не карта: синк строго последователен — список, потом тела.
/// Ответ с чужим `request_id` отбрасывается, иначе поздний ответ на прошлый
/// запрос перезапустил бы фазу.
struct SyncLinkState {
    my_dest: [u8; ADDRESS_LEN],
    /// `request_id` запроса, ответ на который ждём.
    awaiting: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    /// `PKT-F10d-G1-SYNC-NO-TIMEOUT`: когда [`Self::awaiting`] ушёл в эфир.
    /// Обновляется на каждой фазе (список → тела): синк последователен, и
    /// ждём мы всегда ровно один незакрытый запрос.
    awaiting_since: tokio::time::Instant,
    /// `PKT-F10d-G1-SYNC-NO-TIMEOUT`: сколько ждать ответ, прежде чем сказать
    /// `Failed`.
    ///
    /// Величина — та же, что ждали `LinkProof` от этой же ноды
    /// ([`PendingSyncLink::lp_wait`]): расстояние то же, а ответ на REQUEST —
    /// тот же round-trip, только по уже поднятому Link'у. Новой константы
    /// здесь заводить не из чего — измерять её нечем, а выдуманное число
    /// разошлось бы с окном LP при первом же изменении `PKT-F16`.
    response_wait: Duration,
    /// `PKT-F10d-G1-SYNC-CAP`: `transient_id`, уже запрошенные в этом синке.
    ///
    /// Страницу сдвигает нода (она исключает то, что уже летит по Link'у), но
    /// полагаться на это одного клиента нельзя: СТАРАЯ нода фильтра не знает и
    /// на повторный `List` вернёт ту же страницу. Без этого множества клиент
    /// запрашивал бы одни и те же тела по кругу; с ним раунд, не принёсший ни
    /// одного нового id, честно завершает синк.
    requested: HashSet<[u8; crate::propagation_sync::TRANSIENT_ID_LEN]>,
    /// Сколько страниц-ПРОДОЛЖЕНИЙ уже запрошено — против
    /// [`crate::propagation_sync::MAX_SYNC_ROUNDS`]. Считается там, где
    /// продолжение отправляется, а не там, где разбирается список: плечо
    /// выбирается по `op` из ответа ноды, и счётчик, живущий в чужом плече,
    /// нода могла бы не двигать вовсе.
    list_rounds: u32,
    /// Последняя страница пришла ПОЛНОЙ (`= MAX_SYNC_IDS`) ⇒ у ноды может быть
    /// продолжение, и после тел стоит спросить ещё раз. Неполная страница —
    /// «очередь кончилась», и лишний round-trip не нужен.
    more_expected: bool,
}

/// R4b-integ: **пол** окна ожидания `LinkProof` для инициированного Resource-
/// Link. Урок G1/G2 live_links — без GC `pending_links` копился бы
/// при недостижимом пире. Config-вынос = YAGNI (advisor).
///
/// `PKT-F16`: это больше не весь бюджет, а его нижняя граница. Фактическое
/// окно считает [`crate::link_budget::link_proof_wait`] по расстоянию до
/// адресата и кладёт в `PendingResourceLink::lp_wait`.
const RESOURCE_LINK_TTL_BASE: Duration = Duration::from_secs(10);

/// A-S4c2: исходящий direct-Link инициирован под PQXDH→MLS handshake
/// (отдельная map от `pending_links`, потому что post-LP-action разный —
/// Resource start_send vs RatchetRegistry::on_link_established_as_initiator).
struct PendingRatchetLink {
    pending: crate::link_initiator::PendingLink,
    peer_dest_hash: [u8; ADDRESS_LEN],
    created_at: tokio::time::Instant,
    /// A-S1 S3c: `Some` ⇒ restore-mode (initiator держит persisted session,
    /// LP→`restore_established` без BUNDLE). `None` ⇒ vanilla (BUNDLE handshake).
    /// На RATCHET_LINK_TTL-expiry restore-pending fallback'ится на свежий
    /// vanilla-init (responder не дал match → silent-drop → нет LP).
    restore: Option<RatchetRestorePending>,
    /// SIM-FIND-9: wire-байты отправленного LR — для немедленного ре-send'а
    /// по announce вернувшегося peer'а (иначе ждали RATCHET_LINK_TTL ≈ 9.3s
    /// лага). Дубль LR безопасен: responder идемпотентен (SIM-FIND-4).
    lr_wire: Vec<u8>,
    /// Когда LR уходил в эфир последний раз (init / announce-ре-send /
    /// backoff-ретрансмит).
    last_lr_sent: tokio::time::Instant,
    /// SIM-FIND-6: сколько backoff-ретрансмитов уже сделано (см.
    /// [`lr_retransmit_due`]). Announce-ре-send (SIM-FIND-9) НЕ инкрементит.
    attempts: u32,
    /// `PKT-F16`: см. [`PendingResourceLink::lp_wait`].
    lp_wait: Duration,
}

/// A-S1 S3c: snapshot+version persisted-сессии, захваченные на send-side при
/// инициации restore-LR; используются при приходе LP для `restore_established`
/// (resume без BUNDLE). `version` = `MlsStateRow::version` на момент send'а —
/// дальнейшие persist'ы инкрементятся от неё (CAS ловит rollback).
struct RatchetRestorePending {
    blob: Vec<u8>,
    version: u64,
}

/// A-S4c2: **пол** окна ожидания LP для ratchet-Link. Симметрично
/// [`RESOURCE_LINK_TTL_BASE`], и по той же причине пол, а не весь бюджет
/// (`PKT-F16`): фактическое окно — [`crate::link_budget::link_proof_wait`].
const RATCHET_LINK_TTL_BASE: Duration = Duration::from_secs(10);

/// SIM-FIND-9: минимальный зазор между announce-триггерными ре-send'ами
/// одного in-flight LR (одна волна announce прилетает копиями через
/// нескольких соседей — не спамим). ИНВАРИАНТ: строго БОЛЬШЕ
/// `relay::SAME_HOPS_RELAY_GAP` (500ms), иначе relay-dedup съест ре-send
/// (сторожит `same_hops_gap_is_under_shortest_retransmit`).
const LR_ANNOUNCE_RESEND_MIN_GAP: Duration = Duration::from_millis(600);

/// ANNOUNCE-A5: сколько отправителей одновременно могут ждать своего бандла.
/// Каждая запись — один расшифрованный LXMF (единицы КБ).
///
/// `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: прежде здесь стояло «попасть в неё
/// может только тот, чей адрес мы уже знаем из визитки». Это больше не так —
/// ждать привязки стал и отправитель, не известный вовсе, иначе его сообщение
/// уничтожалось молча. Заполнить карту теперь можно без предварительной
/// визитки, поэтому потолок — единственная граница: 64 записи, вставка при
/// заполнении ОТКАЗЫВАЕТ (не вытесняет), так что уже принятые в ожидание
/// сообщения поток незнакомцев не уничтожает, а под потоком поведение
/// вырождается ровно в прежнее — «не приняли».
const MAX_AWAITING_SENDER_BUNDLE: usize = 64;

/// ANNOUNCE-A5: сколько оппортунистических отправок держим на одного адресата,
/// пока тянется его бандл. Первый контакт — это единицы сообщений (kp_req,
/// Welcome, первое app-сообщение группы); потолок нужен, чтобы очередь не
/// росла, если бандл так и не приедет.
const MAX_BLOCKED_SENDS_PER_PEER: usize = 8;

/// `QUEUE-3`: скольких АДРЕСАТОВ одновременно держим в очереди придержанных.
///
/// Глубина на пира была ограничена с самого начала (`MAX_BLOCKED_SENDS_PER_PEER`),
/// а число пиров — нет, то есть реальная граница карты была
/// `8 × |адресатов| × размер кадра`. Тот же дефект, что `QUEUE-1`, этажом выше.
/// Сюда попадают адресаты нашего собственного fan-out'а (roster, группа),
/// поэтому 64 — это «две крупные группы разом», с запасом над замеренным
/// потолком Welcome'а (~32 члена, `GROUP-WIRE-RESOURCE-CUT`).
const MAX_BLOCKED_SEND_PEERS: usize = 64;

/// `QUEUE-3`: сколько адресатов держим в быстрой RAM-очереди 1-1, ждущей
/// Established-сессии.
///
/// Единственная карта узла, держащая **plaintext-тела** (`title`/`content`/
/// вложения — до шифрования). Риск был назван в doc-комментарии
/// `SECURE_SEND_ESTABLISH_TTL` и ни разу не заведён строкой.
///
/// Потолок безопасен, и это ЗАМЕРЕНО, а не предположено: durable-строка
/// outbox'а пишется РАНЬШЕ постановки в RAM (вместе с `msg_hash`), поэтому
/// вытеснение стоит латентности — сообщение уедет медленным путём через
/// `outbox_tick`, — но не самого сообщения. Ровно то же делает уже
/// существующий `SECURE_SEND_ESTABLISH_TTL`-эвикт.
const MAX_PENDING_SECURE_SEND_PEERS: usize = 64;

/// `QUEUE-3`: глубина быстрой очереди на ОДНОГО адресата. Держит plaintext,
/// поэтому уже, чем число адресатов: переписка с одним собеседником, пока
/// поднимается сессия, — это единицы сообщений, а не сотня.
const MAX_PENDING_SECURE_SEND_PER_PEER: usize = 16;

/// ANNOUNCE-A5: как часто повторять `kp_req` по незакрытому приглашению.
///
/// Пять секунд — не «на всякий случай», а мерка первого контакта: он теперь
/// начинается с подтяжки PQ-бандла (Link + ~6.9 КБ Resource'ом), и до её
/// конца адресат не может проверить нашу подпись. Меньше — повтор уйдёт
/// внутрь ещё идущей подтяжки; больше — создание группы будет выглядеть
/// зависшим. Верхняя граница попыток — `PENDING_INVITE_TTL_MS` (1 ч), после
/// чего `GroupMemberInviteFailed`.
const KP_REQ_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// `A5-PULL-STARTS-ON-A-TIMER`: пол между двумя соседними стартами подтяжки
/// по очереди придержанных отправок.
///
/// **Это не период опроса.** Арм включается только когда в `blocked_sends`
/// есть адресат, по которому подтяжка ещё НЕ идёт
/// ([`blocked_send_needs_pull`]), и гаснет сразу, как подтяжка стартовала: в
/// покое очередь пуста, таймер не опрашивается и узел не просыпается вовсе.
/// Величина работает нижней границей между стартами, а не частотой
/// пробуждений.
///
/// **Почему отдельный двигатель, а не урезание [`KP_REQ_RETRY_INTERVAL`].**
/// Цена урезания измерена и записана на самой константе (`SIM-FIND-13-S3`:
/// повтор ушёл бы внутрь ещё идущей подтяжки). Замер `docs/e2e-convergence.md`
/// §5 разложил рычаг: контрфакты CFPULL и CFTICK дали ОДИН результат, хотя
/// различались частотой ретрансмита `kp_req`, — значит выигрыш целиком от
/// раннего старта подтяжки, а частота повторов ни при чём. Поэтому она здесь
/// не трогается.
const BLOCKED_SEND_PULL_KICK: Duration = Duration::from_millis(100);

/// SIM-FIND-6: база backoff'а LR-ретрансмита (1s/2s/4s, сумма 7s <
/// [`RATCHET_LINK_TTL_BASE`]=10s — все попытки внутри LP-окна). Establishment-
/// цепочка без ретрансмита теряла сессию на 10-30s от одного дропа LR/LP
/// (LP лечится тем же ре-LR: responder идемпотентен, SIM-FIND-4). ИНВАРИАНТ:
/// строго БОЛЬШЕ `relay::SAME_HOPS_RELAY_GAP` (500ms) — см. там же.
///
/// `PKT-F16`: расписание НЕ масштабируется по хопам, только окно. У RNS
/// ретрансмита LR нет вовсе, взять величину неоткуда, а лишние пакеты на
/// забитой сцене — измеренный вред (`SIM-FIND-13-S3`: «умереть рано и дёшево»
/// против «умереть поздно и дорого»). Дальний пир получает больше ВРЕМЕНИ, а
/// не больше передач. Инвариант «backoff помещается в окно при любом
/// расстоянии» сторожит
/// `link_budget::tests::lr_retransmit_budget_fits_any_distance`.
pub(crate) const RATCHET_LR_RETRANSMIT_BASE: Duration = Duration::from_secs(1);
/// SIM-FIND-6: максимум LR-ретрансмитов на один pending-Link.
const RATCHET_LR_MAX_ATTEMPTS: u32 = 3;

/// SIM-FIND-6: пора ли ретранслировать LR. Экспоненциальный backoff:
/// попытка N (0-based) уходит через `BASE << N` после предыдущего send'а.
fn lr_retransmit_due(
    now: tokio::time::Instant,
    last_sent: tokio::time::Instant,
    attempts: u32,
) -> bool {
    attempts < RATCHET_LR_MAX_ATTEMPTS
        && now.saturating_duration_since(last_sent)
            >= RATCHET_LR_RETRANSMIT_BASE * (1u32 << attempts)
}

/// `PKT-F6b`: RTT handshake'а инициатора = сколько прошло с ухода нашего LR.
///
/// Ось — `tokio::time::Instant`, та же, на которой стоят метки
/// `last_lr_sent` / `created_at` у pending-записей (под симулятором это
/// виртуальные часы paused-runtime'а, в проде — системные монотонные).
/// Смешивать её с `clock.now()` нельзя: под `Clock::Virtual` значения
/// совпадают, но под `Real` это разные вызовы одних и тех же часов, и
/// вычитать одно из другого — приглашение к ошибке при следующей правке.
fn handshake_rtt_secs(lr_sent: tokio::time::Instant) -> f64 {
    tokio::time::Instant::now()
        .saturating_duration_since(lr_sent)
        .as_secs_f64()
}

/// `PKT-F6b`: закрыть establish инициатора — записать измеренный RTT в сессию
/// и отдать его пиру пакетом LRRTT (`Link.py:440`).
///
/// **Почему функция, а не четыре инлайна:** до этой правки LRRTT существовал
/// ровно в одном месте — на ветке PQ-Link'а (`PqDispatch::FinishAndEstablish`),
/// у которой нет production-входа (`PKT-F4`). То есть механизм был написан,
/// покрыт доками и НЕ РАБОТАЛ: `lrrtt` = 0 передач во всех 27 сценах
/// симулятора (`SIM-COVERAGE-MATRIX`), а RTT линка оставался неизвестен
/// ВСЕГДА, из-за чего Resource-ARQ всюду брал консервативную
/// `ASSUMED_RTT`-константу вместо `2·RTT`. Инициаторских сайтов establish'а
/// пять; четвёртая копия инлайна разошлась бы с остальными молча.
///
/// Responder сюда не заходит намеренно: он получает RTT из входящего LRRTT
/// (`handlers.rs`, арм `LRRTT_CONTEXT`), измерить его сам он не может.
async fn note_and_send_link_rtt<T: Transport>(
    link_registry: &mut link_state::LinkRegistry,
    transport: &T,
    link_id: [u8; 16],
    rtt_secs: f64,
) {
    if !link_registry.note_rtt(&link_id, rtt_secs) {
        return;
    }
    let Some(dk) = link_registry.derived_key(&link_id) else {
        return;
    };
    let pkt = link_state::build_lrrtt_packet(link_id, &dk, rtt_secs);
    let _ = transport.broadcast(pkt.to_bytes()).await;
    tracing::debug!(
        link_id = %hex::encode(link_id),
        rtt_s = rtt_secs,
        "LRRTT sent (initiator → responder)"
    );
}

/// MSGR-DELIVERY (SIM-FIND-8): политика надёжной доставки 1-1, собранная один
/// раз из `[outbox]`-секции конфига и протянутая по send-пути. Отдельный тип
/// вместо двух `i64`-параметров в и без того длинных сигнатурах — и чтобы
/// арифметика дедлайнов жила в одном месте, а не размазывалась по call-сайтам.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeliveryPolicy {
    /// Сколько ждём delivery-ACK, прежде чем считать отправку потерянной.
    unacked_deadline_ms: i64,
    /// Сколько сообщение живёт в очереди до честного «не доставлено».
    queue_ttl_ms: i64,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: после скольких безответных
    /// повторов сообщение дополнительно уезжает на propagation-ноду.
    offline_handoff_after_attempts: u32,
    /// `DELIVERY-REDRIVE-POLICY`: что announce пира делает с его очередью.
    redrive_on_announce: crate::config::RedriveOnAnnounce,
}

impl DeliveryPolicy {
    pub(crate) fn from_config(c: &crate::config::OutboxConfig) -> Self {
        Self {
            unacked_deadline_ms: (c.unacked_deadline_secs as i64).saturating_mul(1000),
            queue_ttl_ms: (c.queue_ttl_secs as i64).saturating_mul(1000),
            offline_handoff_after_attempts: c.offline_handoff_after_attempts,
            redrive_on_announce: c.redrive_on_announce,
        }
    }

    /// Момент, после которого молчание считается потерей отправки.
    fn ack_deadline_at(&self, now_ms: i64) -> i64 {
        now_ms.saturating_add(self.unacked_deadline_ms)
    }

    /// Исчерпан ли TTL очереди для строки, поставленной в `created_at_ms`.
    fn queue_expired(&self, created_at_ms: i64, now_ms: i64) -> bool {
        now_ms.saturating_sub(created_at_ms) >= self.queue_ttl_ms
    }
}

/// A-S4c2-miss-resume: TTL ожидания path-resolution для отложенного
/// `EstablishSecureSession` (MISS). Path не резолвится за окно →
/// `SecureSessionFailed`. Зеркало pathfinder PATH_REQUEST-семантики.
const RATCHET_ESTABLISH_PATH_TTL: Duration = Duration::from_secs(15);

/// PQ-BODY-1 P1b: период flush-тика очереди `pending_secure_send`. Короткий
/// (250ms) ⇒ flush практически мгновенный после Established, но не грузит CPU
/// холостыми wakeup'ами. Тик ищет dest'ы, ставшие `is_established`, дренит их
/// очередь через secure-send; параллельно эвиктит записи старше
/// [`SECURE_SEND_ESTABLISH_TTL`] в `Failed` (establish не случился).
const SECURE_FLUSH_TICK_MS: u64 = 250;

/// PQ-BODY-1 P1b: сколько ждём Established, прежде чем снять запись из RAM.
/// Покрывает оба пути авто-establish (HIT direct-Link + MISS
/// path-resolve→Link); > суммы [`RATCHET_ESTABLISH_PATH_TTL`] (path) и
/// [`RATCHET_LINK_TTL_BASE`] (LP), чтобы не отсечь легитимный медленный
/// handshake.
///
/// ⚠️ `PKT-F16`: **для дальнего пира эта арифметика больше не сходится, и это
/// осознанно.** Окно ожидания LP теперь растёт по хопам (до
/// [`crate::link_budget::LINK_PROOF_WAIT_MAX`] = 30 с), поэтому
/// 15 с (path) + 30 с (LP) > 30 с (это окно) — у пира дальше четырёх хопов,
/// путь к которому пришлось резолвить, запись снимется раньше, чем истечёт
/// его собственное окно LP. Потерей это не является по той же причине, что
/// и абзацем ниже: строка остаётся в долговременной очереди `MSGR-DELIVERY` и
/// уходит следующим тиком. Поднимать порог здесь НЕЛЬЗЯ без нового замера —
/// плоский подъём до 60 с уже мерили и отвергли (см. там же), а плата за него
/// — plaintext-тела в НЕограниченной RAM-карте.
///
/// ⚠️ `SIM-FIND-13-S3`: **эта арифметика НЕ покрывает первый контакт.** С A4/A5
/// перед handshake встала подтяжка бандла (до
/// [`crate::pq_bundle_session::PQ_BUNDLE_PULL_TTL`] тишины + LP), поэтому у
/// нового собеседника окно истекает раньше, чем сессия успевает подняться.
/// Потерей это НЕ является (MSGR-DELIVERY: строка остаётся в долговременной
/// очереди, дошлёт delivery-тик) — но это и есть та бимодальность p50, которую
/// видно в замере: 34 мс, если бандл успел, либо ~30 с, если поехало со второй
/// попытки. Подъём до 60 с ИЗМЕРЕН и ОТВЕРГНУТ: на 5 seed'ах эффект внутри
/// разброса (`ble_sparse` r=30 доставка 0.080 → 0.090 при перекрывающихся
/// диапазонах; в 1-1 сцене двинулся только худший seed, p50 15 с → 1.8 с), а
/// цена — plaintext-тела в НЕограниченной RAM-карте вдвое дольше. Настоящее
/// лечение лежит в размере бандла (решение 5, `plans/announce-redesign.md` §10),
/// а не в этом пороге.
const SECURE_SEND_ESTABLISH_TTL: Duration = Duration::from_secs(30);

/// `PKT-F12-mtu-policy`: единственная формулировка отказа «тело не влезет и в
/// Resource». Одна константа на два сайта (ранний гейт `SendLxmf`-роутинга и
/// backstop в `handle_send_secure`) — иначе один и тот же отказ приходил бы к
/// пользователю двумя разными текстами в зависимости от того, какой путь его
/// поймал первым.
const SECURE_BODY_OVER_RESOURCE_CAP: &str = "body exceeds Resource MAX_EFFICIENT_SIZE (1 MiB-1)";

/// Период wakeup-тика для проверки `pending_path` deadline'ов. Точные
/// deadlines хранятся в `PathPhase` — тик лишь периодически просыпается
/// и зачищает expired-записи. 500ms — компромисс между latency реакции
/// и CPU-overhead'ом холостых wakeup'ов.
const PATH_RETRY_TICK_MS: u64 = 500;

/// PKT-F7: период watchdog'а Resource'а — `Resource.WATCHDOG_MAX_SLEEP = 1`
/// (`Resource.py:137`), а НЕ `Link.WATCHDOG_MAX_SLEEP = 5` (`Link.py:108`).
///
/// В RNS это два РАЗНЫХ таймера, и разница не косметическая: watchdog не
/// «слегка запаздывает», если тикает реже таймаута, — он округляет каждое окно
/// ВВЕРХ до кратного своему периоду. Под 5-секундным тиком 6-секундный
/// [`min_resource::consts::PART_RTX_TIMEOUT`] превращается в 10 с, а
/// адаптивный (нижний клэмп [`min_resource::consts::MIN_PART_RTX_TIMEOUT`] = 1 с
/// при известном RTT) — в 5 с, то есть ARQ едет впятеро медленнее собственных
/// констант. Инвариант, который держит эту цену нулевой, закреплён
/// `resource_watchdog_period_resolves_the_shortest_part_timeout` ниже.
const RESOURCE_WATCHDOG_PERIOD: Duration =
    Duration::from_millis((min_resource::consts::WATCHDOG_MAX_SLEEP * 1_000.0) as u64);

/// PKT-F15: сколько чужих path-request'ов держим в очереди на ответ.
///
/// Ограничитель, а не рабочий размер: в норме их единицы. Потолок нужен от
/// заваливания запросами про РАЗНЫЕ известные нам адреса — иначе одна серия
/// запросов превращается в 4096 запланированных визиток. Эфир и без того
/// стережёт `announce_limiter`, но платить памятью за чужой флуд незачем.
const PATH_ANSWER_MAX_PENDING: usize = 64;

/// MSGR-EPHEMERAL (E1b-node): период sweep'а истёкших сообщений
/// (`Store::purge_expired`). 60s — как `proof_gc` (disappearing —
/// не real-time-критично; сообщение исчезает в пределах минуты после
/// дедлайна). Config-вынос = carry (YAGNI).
const EPHEMERAL_SWEEP_SECS: u64 = 60;

/// PROD-STORE-RETENTION: верхний предел строк на таблицу сообщений (inbox /
/// outbox / group_inbox) — periodic-GC (на `proof_gc_tick`) удаляет старейшие
/// сверх него. Защита от неограниченного роста БД / OOM (флуд); cap намеренно
/// высок (UI-окно ~500 на диалог) ⇒ при нормальном использовании ничего не
/// удаляет, срабатывает лишь на патологическом росте. Глобально per-table
/// (не per-peer/per-group — простой growth-cap, см. `inbox_gc`).
const MESSAGE_RETENTION_KEEP_LAST: i64 = 50_000;

/// `PREKEY-WANTED-NEVER-EXPIRES`: срок годности отметки «мне понадобится
/// офлайн пре-ключ этого пира» (`prekey_wanted`).
///
/// Отметку ставит осознанное действие — отправка, приглашение в группу,
/// добавление в контакты ([`note_prekey_intent`]), — и каждое следующее такое
/// действие её обновляет. То есть TTL меряет не «когда я его добавил», а
/// «сколько прошло с последнего раза, когда я к этому человеку обращался».
///
/// **Почему 90 дней.** Промах в большую сторону стоит 4963 Б части Б на каждую
/// новую привязку бандла пира, которому мы больше не пишем. Промах в меньшую
/// ничего не ломает и не теряет: отметка возвращается на первой же отправке, а
/// недостающую часть Б догоняет [`plan_prekey_top_up`], пока сессия с
/// адресатом поднята. Раз ошибка односторонне дёшева, порог взят заметно выше
/// самого долгого срока хранения в проекте (LXMF `MESSAGE_EXPIRY` = 30 дней):
/// переписка любой правдоподобной периодичности внутри трёх месяцев отметку не
/// теряет, а «написал однажды три года назад» — теряет.
///
/// **Когда пересматривать.** `PREKEY-ROTATION`: сегодня часть Б тянется один
/// раз на привязку, после ротации перетяжка станет регулярной — и цена
/// длинного хвоста вырастет пропорционально числу спящих отметок. Тогда 90
/// дней придётся укорачивать, а не удлинять.
pub const PREKEY_WANTED_TTL_MS: i64 = 90 * 24 * 60 * 60 * 1000;

/// MSGR-EPHEMERAL: абсолютный дедлайн из относительного TTL. `None` =
/// не истекает; `Some(s)` = `now_ms + s*1000`. E1b-node-2 = from-send
/// (своя outbox-копия, `now`=created_at). E2 reuse = from-received
/// (inbox-копия получателя, `now`=received_at; mesh-задержка не должна
/// истечь до доставки — research advisor #4). Pure для unit-теста.
pub(crate) fn ttl_deadline(now_ms: i64, ttl_secs: Option<u32>) -> Option<i64> {
    ttl_secs.map(|s| now_ms + (s as i64) * 1000)
}

/// Параметры для одного запуска `node_loop`.
pub struct NodeContext {
    pub identity_name: String,
    pub me: PrivateIdentity,
    pub my_lxmf_dest: Destination,
    /// Propagation-node destination (`lxmf.propagation`), если узел работает
    /// как propagation-нода (`config.propagation.enabled`). `None` = обычный
    /// узел. Шаг 4.5 Phase 2b.
    pub my_propagation_dest: Option<Destination>,
    pub store: min_store::Store,
    /// Деадлайн в секундах (`0` = вечно).
    pub seconds: u64,
    /// Уже загруженный config (caller резолвит путь до конфига).
    pub config: Config,
    /// Опциональный sink для `NodeEvent` (нужно FFI/UI). При переполнении —
    /// `try_send` + warn, без блокировки loop'а.
    pub events_tx: Option<EventSink>,
    /// Опциональный shutdown-сигнал (для FFI `stop()`). CLI обычно полагается
    /// на `seconds`-deadline или Ctrl+C на уровне main.
    pub shutdown: Option<CancellationToken>,
    /// Опциональный канал входящих команд от caller'а (FFI `send_lxmf` и т.п.).
    /// CLI-режим оставляет `None` — арм-ветка в `select!` тогда parking'уется
    /// `std::future::pending`.
    pub commands: Option<mpsc::Receiver<NodeCommand>>,
    /// SIM-1 S1b: источник времени узла. Прод/CLI/FFI = `Clock::real()`
    /// (= `Default`); min-sim инжектирует `Clock::virtual_paused` — тогда
    /// mono/wall-время узла детерминированно едет по paused tokio-clock.
    /// Инвариант: код узла не зовёт `Instant::now()`/`SystemTime::now()`
    /// напрямую (кроме энтропийных сидов, где время — не часы).
    pub clock: Clock,
}

/// MSGR-READ + MSGR-REACT: один из трёх путей входящего LXMF (regular /
/// resource / secure-session) — общий dispatcher. Meta-сообщения
/// (empty content+title + Some(read_to) ИЛИ Some(reaction)) применяются
/// к store'у И эмитят свой event-вариант; обычное сообщение — обычный
/// `LxmfReceived`. Используется чтобы три call-сайта в `node_loop` не
/// дублировали логику. Mutual-exclusive: read_to проверяется первым,
/// reaction вторым (build_*-хелперы не смешивают meta-типы).
/// GROUP-FS F4: dispatcher для incoming MLS-related meta-LXMF
/// (`min:kp_req`/`min:kp_resp`/`min:mls_welcome`). Вызывается **перед**
/// [`emit_lxmf_or_apply_receipt`]. Если хотя бы одно из трёх полей
/// установлено — поглощает событие (возвращает `true`); иначе `false`
/// (callsite продолжает обычным dispatcher'ом).
///
/// **SEC-5 invariant:** `from_parsed` уже обнулил три поля при
/// `verified=false`, так что сюда доходят только signed-by-peer meta-msg.
/// Forge-protection дополнительно через pending-invite match (только тот
/// peer, кого мы ждали, инициирует add_member).
///
/// Side-effects: mls_groups CAS-save (`save-before-emit` mirror A-S1) +
/// opportunistic HIT-only send kp_resp/welcome через `transport`.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_group_meta<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    transport: &T,
    path_table: &PathTable,
    group_registry: &mut crate::group_session::GroupRegistry,
    lxmf: &crate::events::LxmfOutcome,
    // ANNOUNCE-A5: очередь отправок, придержанных до подтяжки бандла.
    blocked_sends: &mut std::collections::HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
) -> bool {
    // Только meta-msg (content/title пустые) обрабатываем как group-meta.
    let is_meta = lxmf.content.is_empty() && lxmf.title.is_empty();
    if !is_meta {
        return false;
    }
    let now_f64 = clock.unix_secs_f64();

    // source_hash теперь = delivery-dest отправителя (не identity-hash) и
    // PathTable键ован dest-hash → прямой lookup; ключ == сам source_hash.
    let source_resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = path_table
        .get(&lxmf.source_hash)
        .map(|entry| (lxmf.source_hash, entry.public_identity.clone()));

    // (1) Incoming kp_req: ответить свежим KeyPackage.
    if lxmf.kp_request {
        // GROUP-FS F10 S2: anti-spam guard. Если sender ∈ blocked хотя бы в
        // одной из наших активных групп — silent drop (не даём наш KP).
        // Семантика: «я не хочу с тобой взаимодействовать вообще» вне
        // зависимости от того, в какой именно группе ты заблокирован.
        // Path-resolved dest_hash хеша берётся из source_resolved (lookup
        // identity → LXMF dest_hash через path_table). Если path неизвестен
        // — drop (мы всё равно не смогли бы ответить).
        let Some((sender_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F4: kp_req incoming но no path для sender — silent drop",
            );
            return true;
        };
        if group_registry.is_blocked_anywhere(sender_dest) {
            tracing::info!(
                source = %hex::encode(lxmf.source_hash),
                sender_dest = %hex::encode(sender_dest),
                "GROUP-FS F10 S2: kp_req silent-drop — sender blocked",
            );
            return true;
        }
        // Ключ памяти о выдаче — delivery-dest запрашивавшего (тот же, что
        // адресует ответ), а не `lxmf.source_hash`: он уже резолвлен выше и
        // именно по нему приедет Welcome.
        match group_registry.handle_kp_request(me, *sender_dest, clock.unix_ms_i64()) {
            Ok(kp_bytes) => {
                // `F4-PREJOIN`: в pre-join identity только что осел приватный
                // init-key выданного KeyPackage'а. Write-through ДО отправки:
                // рестарт между выдачей и приходом Welcome'а иначе хоронит
                // приглашение молча (приглашающий уже провернёт epoch).
                // Fail-soft — запертый DEK не имеет права отменить выдачу.
                group_registry.persist_prejoin(me, store);
                if let Some((recipient_dest, recipient_pub)) = source_resolved.as_ref() {
                    let signed_lxmf =
                        min_lxmf::build_kp_response(me, *recipient_dest, now_f64, &kp_bytes);
                    send_opportunistic(
                        transport,
                        *recipient_dest,
                        recipient_pub,
                        &signed_lxmf,
                        blocked_sends,
                        tx,
                    )
                    .await;
                    tracing::debug!(
                        peer = %hex::encode(recipient_dest),
                        "GROUP-FS F4: kp_resp sent opportunistic",
                    );
                } else {
                    tracing::debug!(
                        source = %hex::encode(lxmf.source_hash),
                        "GROUP-FS F4: kp_req incoming но no path для sender — silent drop",
                    );
                }
            }
            Err(e) => warn!(error = ?e, "handle_kp_request failed"),
        }
        return true;
    }

    // (2) Incoming kp_resp: lookup pending → add_member → send Welcome.
    // pending_invites регистрируются в CreateGroup по destination_hash
    // (initial_members в NodeCommand — это lxmf-destination-хеши); поэтому
    // lookup_key = recipient_dest, не source_hash (которая identity-hash).
    if let Some(kp_bytes) = lxmf.kp_response.as_deref() {
        let Some((sender_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F4: kp_resp incoming но no path для sender — silent drop"
            );
            return true;
        };
        match group_registry.handle_kp_response(*sender_dest, kp_bytes, store) {
            Ok(Some(out)) => {
                let new_member_dest = sender_dest;
                // GROUP-WIRE-NO-SIZE-GATE: Welcome/Commit крупнее cap'а поля
                // `encode_payload` вырезает МОЛЧА — новичок получил бы пустой
                // meta-LXMF, а existing-члены остались бы на старом epoch'е
                // навсегда. Замерено: Welcome 847 Б у 2-членной группы, +~230 Б
                // на члена ⇒ cap 8 КиБ достигается примерно на 32 членах
                // (Commit 743 Б, +~85 Б на члена ⇒ ~88 членов). Отправить
                // нечего — сообщаем, а не делаем вид, что пригласили.
                //
                // Commit-fan-out при этом НЕ отменяем: add_member уже провёл
                // epoch, и не разослать Commit значило бы увести owner'а от
                // всех остальных, а не только от новичка.
                let welcome_fits = (out.welcome_bytes.len() as u64) <= min_lxmf::MAX_WELCOME_BYTES;
                if !welcome_fits {
                    warn!(
                        group = %hex::encode(&out.group_id),
                        welcome_len = out.welcome_bytes.len(),
                        cap = min_lxmf::MAX_WELCOME_BYTES,
                        "GROUP-WIRE-NO-SIZE-GATE: Welcome за cap'ом min:mls_welcome — \
                         поле было бы вырезано молча, invite отменён"
                    );
                    emit(
                        tx,
                        NodeEvent::GroupMemberInviteFailed {
                            group_id: out.group_id.clone(),
                            member_source_hash: *new_member_dest,
                            reason: format!(
                                "welcome too large: {} B > {} B cap",
                                out.welcome_bytes.len(),
                                min_lxmf::MAX_WELCOME_BYTES
                            ),
                        },
                    );
                }
                if (out.commit_bytes.len() as u64) > min_lxmf::MAX_COMMIT_BYTES {
                    warn!(
                        group = %hex::encode(&out.group_id),
                        commit_len = out.commit_bytes.len(),
                        cap = min_lxmf::MAX_COMMIT_BYTES,
                        "GROUP-WIRE-NO-SIZE-GATE: Commit за cap'ом min:mls_commit — \
                         поле было бы вырезано молча, existing-члены застряли бы \
                         на старом epoch'е"
                    );
                }
                // SEC-1-P1b: получатель теперь fail-closed отбрасывает Welcome
                // без owner-anchor'а, поэтому прямой путь owner→новичок несёт
                // его тоже (раньше anchor был только на relay-пути, а прямой
                // шёл голым `build_mls_welcome`). Мы здесь = owner: add_member
                // отработал только что.
                //
                // S8c: anchor несёт hybrid owner-pubkey (2016B) ⇒ получатель
                // деривует BINDING owner-dest. Подпись над welcome-хешем (не
                // покрывает pubkey) ⇒ ширина не влияет.
                let owner_pubkey = me.public_hybrid_bytes();
                let owner_sig = me.sign(&welcome_owner_anchor_msg(&out.welcome_bytes));
                if !welcome_fits {
                    // Уже отчитались GroupMemberInviteFailed выше — слать
                    // заведомо пустой meta-LXMF нечего.
                } else if let Some((recipient_dest, recipient_pub)) = source_resolved.as_ref() {
                    let signed_lxmf = min_lxmf::build_mls_welcome_anchored(
                        me,
                        *recipient_dest,
                        now_f64,
                        &out.welcome_bytes,
                        &owner_pubkey,
                        &owner_sig,
                    );
                    send_opportunistic(
                        transport,
                        *recipient_dest,
                        recipient_pub,
                        &signed_lxmf,
                        blocked_sends,
                        tx,
                    )
                    .await;
                    tracing::debug!(
                        peer = %hex::encode(recipient_dest),
                        group = %hex::encode(&out.group_id),
                        "GROUP-FS F4/F6: mls_welcome sent opportunistic to new member",
                    );
                } else {
                    tracing::debug!(
                        source = %hex::encode(lxmf.source_hash),
                        "GROUP-FS F4: kp_resp processed но no path для welcome — drop",
                    );
                }
                // GROUP-FS F6 S2: Commit fan-out HIT-only к существующим
                // членам (snapshot ДО add_member — исключает self и нового).
                // Path-miss для конкретного члена ⇒ silent drop (он застрянет
                // на старой epoch'е и не decrypt'нет следующий app-msg — S3
                // retry лечит). Mirror F5 SendGroupMessage resolution.
                for cred in &out.existing_members_credentials {
                    let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                        path_table.destinations().find_map(|(d, entry)| {
                            (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                                .then(|| (*d, entry.public_identity.clone()))
                        });
                    let Some((dest_hash, member_pub)) = resolved else {
                        tracing::debug!(
                            cred = %hex::encode(cred),
                            group = %hex::encode(&out.group_id),
                            "F6 commit fan-out: no path для existing-member — silent drop (S3 retry)",
                        );
                        continue;
                    };
                    let signed_lxmf =
                        min_lxmf::build_mls_commit(me, dest_hash, now_f64, &out.commit_bytes);
                    send_opportunistic(
                        transport,
                        dest_hash,
                        &member_pub,
                        &signed_lxmf,
                        blocked_sends,
                        tx,
                    )
                    .await;
                    tracing::debug!(
                        peer = %hex::encode(dest_hash),
                        group = %hex::encode(&out.group_id),
                        new_epoch = out.new_epoch,
                        "F6 commit fan-out: sent opportunistic",
                    );
                }
                // GROUP-FS F6 S3: записать outstanding fan-out'ы
                // (1× Welcome к новому члену + N× Commit к existing).
                // Tick 60s повторяет неack'нутые; ack rule — successful
                // decrypt от target_epoch.
                let now_ms = clock.unix_ms_i64();
                group_registry.record_outstanding(
                    out.group_id.clone(),
                    out.new_member_credential.clone(),
                    crate::group_session::FanoutKind::Welcome(out.welcome_bytes.clone()),
                    out.new_epoch,
                    now_ms,
                );
                for cred in &out.existing_members_credentials {
                    group_registry.record_outstanding(
                        out.group_id.clone(),
                        cred.clone(),
                        crate::group_session::FanoutKind::Commit(out.commit_bytes.clone()),
                        out.new_epoch,
                        now_ms,
                    );
                }
                // `F4-PREJOIN`: kp_resp потратил pending-invite и завёл очередь
                // повторов. Оба предмета переживают рестарт только отсюда.
                group_registry.persist_prejoin(me, store);

                // GROUP-FS F6 S4: member-relay fan-out — шлём
                // mls_welcome_relay каждому existing-члену, чтобы они
                // могли форварднуть Welcome к Carol'е (mesh-realistic
                // fallback когда owner не знает Carol'ин path, но
                // существующий член знает). HIT-only через path_table.
                //
                // GROUP-ROLES S5: owner подписывает self-certifying anchor над
                // welcome'ом ОДИН раз; relayer'ы перешлют его неизменным к
                // новичку (закрывает `owner-sig-welcome-relay` — relayer без
                // owner-ключа не подделает). Мы здесь = owner (только что
                // отработал add_member).
                for cred in out
                    .existing_members_credentials
                    .iter()
                    .filter(|_| welcome_fits)
                {
                    let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                        path_table.destinations().find_map(|(d, entry)| {
                            (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                                .then(|| (*d, entry.public_identity.clone()))
                        });
                    let Some((dest_hash, member_pub)) = resolved else {
                        continue; // path-miss = silent drop (S3 retry лечит)
                    };
                    let signed_lxmf = min_lxmf::build_mls_welcome_relay_anchored(
                        me,
                        dest_hash,
                        now_f64,
                        new_member_dest,
                        &out.welcome_bytes,
                        &out.group_id,
                        &owner_pubkey,
                        &owner_sig,
                    );
                    send_opportunistic(
                        transport,
                        dest_hash,
                        &member_pub,
                        &signed_lxmf,
                        blocked_sends,
                        tx,
                    )
                    .await;
                    tracing::debug!(
                        relayer = %hex::encode(dest_hash),
                        target = %hex::encode(new_member_dest),
                        group = %hex::encode(&out.group_id),
                        "F6 S4: welcome_relay sent opportunistic to existing member",
                    );
                }
                emit(
                    tx,
                    NodeEvent::GroupMemberAdded {
                        group_id: out.group_id,
                        member_dest_hash: *new_member_dest,
                        new_epoch: out.new_epoch,
                    },
                );
            }
            Ok(None) => {
                // Нет pending-invite → silent drop (forge-protection).
                tracing::debug!(
                    peer = %hex::encode(lxmf.source_hash),
                    "GROUP-FS F4: kp_resp without pending-invite — silent drop",
                );
            }
            Err(e) => warn!(error = ?e, "handle_kp_response failed"),
        }
        return true;
    }

    // (3) Incoming mls_welcome: join + emit GroupCreated.
    if let Some(welcome_bytes) = lxmf.mls_welcome.as_deref() {
        // GROUP-FS F6 S4: dedup — на mesh-релее тот же Welcome может
        // прийти 3-5 раз (direct от owner'а + relay-копии от member'ов).
        // Без дедупа join_from_welcome будет вторично провален с epoch-
        // mismatch + лишняя нагрузка. С дедупом — drop в первой же check.
        let now_ms = clock.unix_ms_i64();
        if group_registry.is_welcome_duplicate(welcome_bytes, now_ms) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F6 S4: Welcome dedup — already saw recently, silent drop",
            );
            return true;
        }
        // `owner_dest_hash` этой записи — пин авторизации
        // (`apply_commit_for_group`): кто в нём, тот и распоряжается составом
        // группы. Задаётся он входящим Welcome'ом, поэтому здесь fail-closed.
        //
        // SEC-1-P1b, две дыры одного места:
        //  - **снятый якорь**: ветка `None ⇒ lxmf.source_hash` писала
        //    отправителя. Член группы слал новичку обычный `min:mls_welcome`
        //    от себя — и становился owner'ом. Теперь Welcome без anchor'а
        //    отбрасывается целиком (совместимость с unsigned-узлами держать
        //    не нужно — pre-launch).
        //  - **переподписанный якорь**: anchor подписывает
        //    `DOMAIN ‖ sha256(welcome_bytes)`, а welcome_bytes лежат у любого
        //    relayer'а. Подписать их СВОИМ ключом может кто угодно, подпись
        //    будет валидна, и «требовать anchor» этот вход не закрывает.
        //    Поэтому pubkey из anchor'а дальше сверяется с создателем группы
        //    (leaf 0) уже внутри MLS-состояния — `handle_welcome_from_creator`.
        //
        // S8c: anchor.owner_pubkey = 2016B hybrid ⇒ from_hybrid_bytes даёт
        // BOUND owner ⇒ lxmf_dest_hash_of = binding owner-dest.
        let Some(anchor) = lxmf.welcome_owner_sig.as_ref() else {
            warn!(
                source = %hex::encode(lxmf.source_hash),
                "SEC-1-P1b: Welcome без owner-anchor — fail-closed drop \
                 (снятый якорь записал бы отправителя владельцем группы)",
            );
            return true;
        };
        let verified_owner = min_identity::PublicIdentity::from_hybrid_bytes(&anchor.owner_pubkey)
            .ok()
            .filter(|owner_pub| {
                owner_pub.verify(&welcome_owner_anchor_msg(welcome_bytes), &anchor.owner_sig)
            });
        let Some(owner_pub) = verified_owner else {
            warn!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-ROLES S5: welcome owner-anchor подпись невалидна — \
                 fail-closed drop (возможна подмена owner'а relayer'ом)",
            );
            return true;
        };
        let owner_for_entry = lxmf_dest_hash_of(&owner_pub);
        // GROUP-ROLES S6b: TOFU-pin против member-self-substitution. Если мы
        // присоединяемся по отсканированному QR (есть активное ожидание), то
        // owner Welcome'а ОБЯЗАН быть тем inviter'ом, которому мы доверяем
        // out-of-band. Член-relayer, подменивший anchor своим ключом (или
        // приславший unsigned-relay от себя), даст owner_for_entry ≠ ожидаемого
        // ⇒ fail-closed drop. Без активных ожиданий (не-QR join) — allow
        // (fallback на SEC-5 source-verify / S5 baseline).
        if !group_registry.welcome_owner_allowed(&owner_for_entry) {
            warn!(
                source = %hex::encode(lxmf.source_hash),
                claimed_owner = %hex::encode(owner_for_entry),
                "GROUP-ROLES S6b: welcome owner не совпал с TOFU-pinned inviter'ом — \
                 fail-closed drop (возможна member-self-substitution подмена owner'а)",
            );
            return true;
        }
        match group_registry.handle_welcome_from_creator(
            me,
            welcome_bytes,
            &owner_pub,
            owner_for_entry,
            store,
        ) {
            Ok(out) => {
                // GROUP-ROLES S6b: join состоялся — consume TOFU-ожидание
                // (one-shot, mirror pending_invites). No-op если не QR-join.
                group_registry.consume_expected_welcome_owner(&owner_for_entry);
                // `F4-PREJOIN`: join потратил init-key и снял TOFU-пин. Не
                // записав это, рестарт вернул бы к жизни отработавший пин.
                group_registry.persist_prejoin(me, store);
                // `GROUP-ROSTER-NEVER-REACHES-JOINERS`: состав группы вступивший
                // до этого не узнавал НИКОГДА — `GroupMemberAdded` эмитится
                // только owner-side, а MLS-дерево знает членов ключами, не
                // адресами. Резолвим их announce-проверенным `path_table` и
                // кладём пары в карту: тем же действием чинится и удаление
                // (`GROUP-ADMIN-REMOVE-NO-CRED-MAP`, остаток «б»).
                let creds = group_registry.other_members_credentials(&out.group_id);
                let pairs = resolve_members_via_path_table(path_table, &creds);
                let learned =
                    match group_registry.learn_member_credentials(&out.group_id, &pairs, store) {
                        Ok(l) => l,
                        Err(e) => {
                            warn!(error = ?e, "learn_member_credentials failed");
                            Vec::new()
                        }
                    };
                if learned.len() < creds.len() {
                    // Не «всё хорошо»: часть членов останется невидимой, пока
                    // они не анонсируются. Молчать об этом — ровно тот случай,
                    // из-за которого строка и завелась.
                    tracing::info!(
                        group = %hex::encode(&out.group_id),
                        in_tree = creds.len(),
                        resolved = learned.len(),
                        "часть состава группы не резолвится по path_table — \
                         эти члены в UI пока не появятся",
                    );
                }
                let mut members = vec![lxmf.source_hash, my_lxmf_dest_hash(me)];
                for dest in learned {
                    if !members.contains(&dest) {
                        members.push(dest);
                    }
                }
                emit(
                    tx,
                    NodeEvent::GroupCreated {
                        group_id: out.group_id.clone(),
                        members,
                        previous_membership: out.previous_membership,
                    },
                );
                tracing::debug!(
                    inviter = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&out.group_id),
                    "GROUP-FS F4: joined group via Welcome",
                );
            }
            Err(e) => warn!(error = ?e, "handle_welcome failed"),
        }
        return true;
    }

    // (4) GROUP-FS F6 S2: incoming mls_commit. Pre-parse group_id из
    // commit-bytes (без provider state) внутри `apply_commit_for_group`
    // → lookup сессии → apply_commit → save_cas. Unknown group ⇒ silent
    // drop (либо stale, либо commit для группы где нас нет).
    // SEC-5 strip уже отбросил unverified-commit на уровне `from_parsed`.
    if let Some(commit_bytes) = lxmf.mls_commit.as_deref() {
        // HUNT-C2: actor = LXMF-отправитель commit'а. `owner_dest_hash` пишется
        // из `source_hash` welcome'а ⇒ owner-commit'ы напрямую пройдут owner-pin.
        match group_registry.apply_commit_for_group(
            commit_bytes,
            &lxmf.source_hash,
            &lxmf.source_hash,
            store,
        ) {
            Ok(Some(out)) => {
                emit(
                    tx,
                    NodeEvent::GroupCommitApplied {
                        group_id: out.group_id.clone(),
                        new_epoch: out.new_epoch,
                    },
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&out.group_id),
                    new_epoch = out.new_epoch,
                    "GROUP-FS F6: commit applied + event emitted",
                );
                // GROUP-FS F6 S3: flush буферизованных app-msg'ей —
                // повтор decrypt'а после продвинутого epoch'а. Это
                // закрывает app-msg-before-commit ordering на mesh-релее.
                let buffered = group_registry.flush_buffered_for_group(&out.group_id);
                if !buffered.is_empty() {
                    if let Some(session) = group_registry.session_mut(&out.group_id) {
                        let mut redelivered = 0;
                        for b in buffered {
                            if let Ok(plaintext) = session.decrypt(&b.ciphertext) {
                                // F5-group-history-ffi: persist на тот же ts что emit
                                // (lxmf.received_at_ms у нас нет в buffered — используем
                                // текущий тик; buffered-redeliver ≠ оригинальный приём
                                // по семантике, UI отсортирует по ts_ms).
                                if let Err(e) = store.group_inbox_insert(
                                    &out.group_id,
                                    b.sender_hint,
                                    false,
                                    &plaintext,
                                    clock.unix_ms_i64(),
                                ) {
                                    tracing::warn!(error = %e,
                                        "F5 group_inbox_insert (redeliver) failed");
                                }
                                emit(
                                    tx,
                                    NodeEvent::GroupMessageReceived {
                                        group_id: out.group_id.clone(),
                                        sender: b.sender_hint,
                                        plaintext,
                                    },
                                );
                                redelivered += 1;
                            }
                        }
                        tracing::debug!(
                            group = %hex::encode(&out.group_id),
                            redelivered,
                            "GROUP-FS F6 S3: buffered app-msg'и пере-decrypt'нуты",
                        );
                    } else {
                        tracing::warn!(
                            group = %hex::encode(&out.group_id),
                            "GROUP-FS F6: session gone after apply_commit; skipping redeliver"
                        );
                    }
                }
            }
            Ok(None) => {
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    "GROUP-FS F6: commit для неизвестной группы / malformed — silent drop",
                );
            }
            Err(e) => warn!(error = ?e, "apply_commit_for_group failed"),
        }
        return true;
    }

    // (4b) GROUP-FS F6 S4: incoming mls_welcome_relay. Forge-protection
    // 2-й уровень: peek group_id из welcome_bytes → check membership;
    // only current member может форварднуть. Forward = строим plain
    // `min:mls_welcome` к target_dest_hash (HIT-only). Failure'ы
    // (peek malformed / not member / no path к target) — silent drop.
    //
    // SEC-1 P1 owner-proxy v1 (closes `[SEC-1-P1-welcome-relay-records-
    // relayer]`): relayer rewrap'ит welcome через
    // `build_mls_welcome_with_owner_override(... owner=<owner_dest_hash>)`,
    // вытащив owner'а из своей собственной GroupEntry. Receiver
    // (`handle_welcome` в (3)) предпочтёт override перед relayer'ом —
    // final recipient записывает реального owner'а группы.
    //
    // Legacy fallback: если getter возвращает `None` (V1/V2 entry без
    // owner_dest_hash), шлём без override'а — receiver откатится на
    // `source_hash` (= relayer), это **прежнее** поведение carry, не хуже
    // baseline'а.
    //
    // TODO P1: подпись owner'а над `(group_id || welcome_bytes_hash)` —
    // full SEC-1 closure. v1 = proxy без подписи: compromised-relayer
    // может подменить owner'а, но это та же доверительная модель что и
    // pre-fix (relayer уже был trusted-neighbor через am_member_of).
    if let Some(ref relay) = lxmf.welcome_relay {
        let target = relay.target_dest_hash;
        // group_id явно в wire (Welcome не peek'аем — он шифрует
        // group_info). Forge-protection — am_member_of(group_id_из_wire).
        let group_id = &relay.group_id;
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F6 S4: welcome_relay для НЕ-нашей группы — drop \
                 (forge-protection)",
            );
            return true;
        }
        // HIT-only forward: lookup target в path_table. Если нет — drop
        // (другой member может зарелейнуть, либо S3 retry дотолкает позже).
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = path_table
            .destinations()
            .find_map(|(d, entry)| (*d == target).then(|| (*d, entry.public_identity.clone())));
        let Some((dest_hash, target_pub)) = resolved else {
            tracing::debug!(
                target = %hex::encode(target),
                group = %hex::encode(group_id),
                "GROUP-FS F6 S4: welcome_relay forward — no path к target",
            );
            return true;
        };
        let owner_override = group_registry.group_owner_dest_hash(group_id);
        // GROUP-ROLES S5: если owner вложил self-certifying anchor в relay —
        // форвардим его НЕИЗМЕННЫМ (relayer = тупая труба, не подписывает).
        //
        // SEC-1-P1b: anchor'а нет — форвардить нечего. Собрать его самим
        // значило бы ровно ту подмену, от которой anchor и защищает (наш
        // ключ ⇒ мы становимся «owner'ом» у новичка), а unsigned-варианты
        // получатель теперь отбрасывает. Молча дропаем — точнее, говорим.
        let Some(anchor) = lxmf.welcome_owner_sig.as_ref() else {
            warn!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "SEC-1-P1b: welcome_relay без owner-anchor — не форвардим \
                 (подписать его своим ключом = подменить owner'а)",
            );
            return true;
        };
        let signed_lxmf = match owner_override {
            Some(owner) => min_lxmf::build_mls_welcome_owner_proxy_anchored(
                me,
                dest_hash,
                now_f64,
                &relay.welcome_bytes,
                &owner,
                &anchor.owner_pubkey,
                &anchor.owner_sig,
            ),
            // V1/V2-entry без owner_dest_hash: unsigned hint не из чего
            // построить, но anchor'а это не касается — он едет как есть.
            None => min_lxmf::build_mls_welcome_anchored(
                me,
                dest_hash,
                now_f64,
                &relay.welcome_bytes,
                &anchor.owner_pubkey,
                &anchor.owner_sig,
            ),
        };
        send_opportunistic(
            transport,
            dest_hash,
            &target_pub,
            &signed_lxmf,
            blocked_sends,
            tx,
        )
        .await;
        tracing::debug!(
            target = %hex::encode(dest_hash),
            group = %hex::encode(group_id),
            owner_proxied = owner_override.is_some(),
            "GROUP-FS F6 S4: welcome_relay forwarded as mls_welcome (anchored)",
        );
        return true;
    }

    // (4c) GROUP-FS F8 S2: incoming min:mls_left — UI hint «sender ушёл
    // из группы». НЕ MLS-Commit; receiver НЕ продвигает epoch автоматом
    // (`GROUP-SELF-REMOVE-NO-PROPOSAL`). Forge-protection — двойная
    // проверка: (1) мы current member соответствующей группы
    // (am_member_of); (2) SEC-1 F8 hardening — sender тоже текущий член
    // (is_member по path-resolved LXMF dest_hash). SEC-5 strip уже отбросил
    // unverified на уровне `from_parsed`. Без (2) валидный LXMF-узел
    // вне группы мог forge'нуть mls_left и спровоцировать у нас фантомный
    // GroupMemberLeft hint.
    if let Some(ref group_id) = lxmf.mls_left {
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F8 S2: mls_left для не-нашей группы — drop",
            );
            return true;
        }
        // SEC-1 F8: path-resolved sender LXMF dest_hash для membership-check
        // (roster keyed by LXMF dest_hash, не identity_hash). Если path
        // неизвестен — sender не attributable → drop (mirror kp_req arm).
        let Some((sender_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "SEC-1 F8: mls_left без path для sender — drop (cannot attribute)",
            );
            return true;
        };
        if !group_registry.is_member(group_id, sender_dest, &lxmf.source_hash) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                sender_dest = %hex::encode(sender_dest),
                group = %hex::encode(group_id),
                "SEC-1 F8: mls_left от не-члена группы — drop (sender-membership)",
            );
            return true;
        }
        emit(
            tx,
            NodeEvent::GroupMemberLeft {
                group_id: group_id.clone(),
                member_identity_hash: lxmf.source_hash,
            },
        );
        tracing::debug!(
            source = %hex::encode(lxmf.source_hash),
            group = %hex::encode(group_id),
            "GROUP-FS F8 S2: GroupMemberLeft hint emitted",
        );
        return true;
    }

    // (4d) GROUP-FS F9 S3: incoming min:mls_kicked — owner notif «вас
    // удалили из группы». Forge-protection: must be current member
    // соответствующей группы (am_member_of); SEC-5 strip уже отбросил
    // unverified. SEC-1 P1: + sender == owner_dest_hash. Fail-closed: legacy
    // entry'и без зафиксированного owner (owner_dest_hash=None из
    // V1/V2-blob'а) дропают mls_kicked, чтобы не открыть дыру на
    // обратной совместимости.
    //
    // Effect: tombstone-leave (мirror NodeCommand::LeaveGroup но без
    // fan-out) → previous_membership=true sticky + drop in-memory entry.
    if let Some(ref group_id) = lxmf.mls_kicked {
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F9 S3: mls_kicked для не-нашей группы — drop",
            );
            return true;
        }
        // SEC-1 P1: sender-is-owner check (fail-closed).
        match group_registry.group_owner_dest_hash(group_id) {
            Some(owner) if owner == lxmf.source_hash => { /* authentic kick */ }
            Some(owner) => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    owner = %hex::encode(owner),
                    group = %hex::encode(group_id),
                    "SEC-1 P1: mls_kicked sender != owner — drop (forge attempt)",
                );
                return true;
            }
            None => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    "SEC-1 P1: mls_kicked для legacy entry без owner — drop (fail-closed)",
                );
                return true;
            }
        }
        match group_registry.leave_group(group_id, store) {
            Ok(_) => {
                emit(
                    tx,
                    NodeEvent::GroupKicked {
                        group_id: group_id.clone(),
                    },
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    "GROUP-FS F9 S3: GroupKicked tombstoned",
                );
            }
            Err(e) => {
                tracing::warn!(
                    error = ?e,
                    group = %hex::encode(group_id),
                    "GROUP-FS F9 S3: leave_group on kicked failed",
                );
            }
        }
        return true;
    }

    // (4d-bis) GROUP-ROLES S3: incoming min:role_change — verified signed
    // admin-действие смены роли участника. Forge/authz-protection:
    // (1) мы member группы (am_member_of); (2) sender path-attributable
    // (source_resolved даёт LXMF dest для actor-role lookup); (3) сам
    // can()+иерархия enforced внутри apply_role_change против локальной
    // RoleTable (actor дефолт Member ⇒ непривилегированный/форж «я админ»
    // дропается; reserved role-байт fail-closed). SEC-5 strip уже отбросил
    // unverified на уровне from_parsed (role_change=None для !verified).
    if let Some(ref rc) = lxmf.role_change {
        let group_id = &rc.group_id;
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-ROLES S3: role_change для не-нашей группы — drop",
            );
            return true;
        }
        let Some((actor_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-ROLES S3: role_change без path для sender — drop (cannot attribute)",
            );
            return true;
        };
        match group_registry.apply_role_change(
            group_id,
            actor_dest,
            &lxmf.source_hash,
            &rc.target_dest_hash,
            rc.new_role,
            // S6a: подписанный LXMF-timestamp = LWW-токен (под Ed25519-подписью
            // ⇒ relayer/replayer не подделает; convergence + replay-drop).
            lxmf.timestamp,
            store,
        ) {
            Ok(Some(applied)) => {
                emit(
                    tx,
                    NodeEvent::GroupRoleChanged {
                        group_id: group_id.clone(),
                        target_dest_hash: rc.target_dest_hash,
                        new_role: applied.to_u8(),
                    },
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    target = %hex::encode(rc.target_dest_hash),
                    new_role = applied.to_u8(),
                    "GROUP-ROLES S3: role_change applied",
                );
            }
            Ok(None) => {
                tracing::debug!(
                    group = %hex::encode(group_id),
                    target = %hex::encode(rc.target_dest_hash),
                    "GROUP-ROLES S3/S6a: role_change no-op (та же роль / stale-ts / replay — не доминирует)",
                );
            }
            Err(reason) => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    target = %hex::encode(rc.target_dest_hash),
                    new_role = rc.new_role,
                    reason = ?reason,
                    "GROUP-ROLES S3: role_change rejected — drop (fail-closed)",
                );
            }
        }
        return true;
    }

    // (4d-ter) GROUP-ROLES S6c: incoming min:member_block — verified signed
    // admin-block/unblock участника. Forge/authz-
    // protection mirror role_change: (1) мы member группы; (2) sender path-
    // attributable; (3) can(actor, Kick, target)+иерархия enforced внутри
    // apply_member_block (actor дефолт Member ⇒ форж дропается); LWW по
    // подписанному ts (replay-drop). SEC-5 strip уже отбросил unverified
    // (member_block=None для !verified).
    if let Some(ref mb) = lxmf.member_block {
        let group_id = &mb.group_id;
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-ROLES S6c: member_block для не-нашей группы — drop",
            );
            return true;
        }
        let Some((actor_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-ROLES S6c: member_block без path для sender — drop (cannot attribute)",
            );
            return true;
        };
        match group_registry.apply_member_block(
            group_id,
            actor_dest,
            &lxmf.source_hash,
            &mb.target_dest_hash,
            mb.blocked,
            // подписанный LXMF-timestamp = LWW-токен (под Ed25519 ⇒ relayer/
            // replayer не подделает; convergence + replay-drop).
            lxmf.timestamp,
            store,
        ) {
            Ok(Some(applied_blocked)) => {
                emit(
                    tx,
                    if applied_blocked {
                        NodeEvent::GroupMemberBlocked {
                            group_id: group_id.clone(),
                            member_dest_hash: mb.target_dest_hash,
                            inserted: true,
                        }
                    } else {
                        NodeEvent::GroupMemberUnblocked {
                            group_id: group_id.clone(),
                            member_dest_hash: mb.target_dest_hash,
                            removed: true,
                        }
                    },
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    target = %hex::encode(mb.target_dest_hash),
                    blocked = applied_blocked,
                    "GROUP-ROLES S6c: member_block applied",
                );
            }
            Ok(None) => {
                tracing::debug!(
                    group = %hex::encode(group_id),
                    target = %hex::encode(mb.target_dest_hash),
                    "GROUP-ROLES S6c: member_block no-op (то же состояние / stale-ts / replay)",
                );
            }
            Err(reason) => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    target = %hex::encode(mb.target_dest_hash),
                    blocked = mb.blocked,
                    reason = ?reason,
                    "GROUP-ROLES S6c: member_block rejected — drop (fail-closed)",
                );
            }
        }
        return true;
    }

    // (4e) GROUP-FS F10 S4: incoming `min:qr_invite` от scanner'а. Owner-side
    // консьюм token'а: если valid + not expired + scanner НЕ в admin-block —
    // запускаем стандартный AddGroupMember flow (register_pending_invite +
    // kp_req fan-out). Token уже строго 32-байт благодаря parse_qr_invite_slice;
    // SEC-5 strip отбросил unverified.
    //
    // `lxmf.source_hash` это identity_hash sender'а; resolve через path_table
    // в LXMF dest_hash (mirror kp_req handler pattern).
    if let Some(ref token_bytes) = lxmf.qr_invite_token {
        let Some((scanner_dest, recipient_pub)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F10 S4: qr_invite incoming но no path для sender — drop",
            );
            return true;
        };
        let scanner_dest = *scanner_dest;
        let recipient_pub = recipient_pub.clone();
        let now_ms = clock.unix_ms_i64();
        let Some(group_id) = group_registry.consume_invite_token(token_bytes, now_ms) else {
            tracing::debug!(
                source = %hex::encode(scanner_dest),
                "GROUP-FS F10 S4: qr_invite token unknown/expired — drop",
            );
            return true;
        };
        // Admin-block: если scanner был заблокирован — silent drop без AddGroupMember.
        if group_registry.is_blocked(&group_id, &scanner_dest) {
            tracing::info!(
                source = %hex::encode(scanner_dest),
                group = %hex::encode(&group_id),
                "GROUP-FS F10 S4: qr_invite scanner blocked — drop",
            );
            return true;
        }
        emit(
            tx,
            NodeEvent::QrInviteAccepted {
                group_id: group_id.clone(),
                scanner_dest_hash: scanner_dest,
            },
        );
        // Standard AddGroupMember flow: register pending-invite + kp_req к scanner.
        // Право Invite спрашивается внутри: токен выпускали мы сами, поэтому
        // на штатном пути актор — owner/admin, и гейт проходит.
        if let Err(e) = group_registry.register_pending_invite(me, &group_id, scanner_dest, now_ms)
        {
            tracing::warn!(
                error = ?e,
                group = %hex::encode(&group_id),
                "GROUP-FS F10 S4: register_pending_invite failed after qr_invite consume",
            );
            return true;
        }
        let signed = min_lxmf::build_kp_request(me, scanner_dest, now_f64);
        send_opportunistic(
            transport,
            scanner_dest,
            &recipient_pub,
            &signed,
            blocked_sends,
            tx,
        )
        .await;
        tracing::debug!(
            source = %hex::encode(scanner_dest),
            group = %hex::encode(&group_id),
            "GROUP-FS F10 S4: qr_invite consumed → kp_req sent",
        );
        return true;
    }

    // (5) GROUP-FS F5: incoming application-сообщение группы. Лукап
    // сессии по group_id; Session::decrypt самоверифицирует MLS-уровень.
    if let Some(ref app) = lxmf.group_msg {
        let Some(session) = group_registry.session_mut(&app.group_id) else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(&app.group_id),
                "GROUP-FS F5: app_msg для неизвестной группы — silent drop",
            );
            return true;
        };
        match session.decrypt(&app.ciphertext) {
            Ok(plaintext) => {
                // GROUP-FS F6 S3: ack — successful decrypt подтверждает,
                // что хотя бы один член группы дошёл до текущего epoch'а.
                // Снимаем outstandings с target_epoch <= current.
                let observed_epoch = session.current_epoch();
                let acked = group_registry.ack_outstanding_for_group(&app.group_id, observed_epoch);
                if acked > 0 {
                    tracing::debug!(
                        group = %hex::encode(&app.group_id),
                        observed_epoch,
                        acked,
                        "GROUP-FS F6 S3: outstanding fan-out'ы ack'нуты",
                    );
                }
                // F5-group-history-ffi: persist incoming до emit (lxmf
                // timestamp как ts — единый для отправителя/нас, mirror
                // 1:1 inbox.received_at_ms).
                let recv_ts_ms = (lxmf.timestamp * 1000.0) as i64;
                if let Err(e) = store.group_inbox_insert(
                    &app.group_id,
                    lxmf.source_hash,
                    false,
                    &plaintext,
                    recv_ts_ms,
                ) {
                    tracing::warn!(error = %e, "F5 group_inbox_insert (incoming) failed");
                }
                emit(
                    tx,
                    NodeEvent::GroupMessageReceived {
                        group_id: app.group_id.clone(),
                        sender: lxmf.source_hash,
                        plaintext,
                    },
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&app.group_id),
                    "GROUP-FS F5: app_msg decrypted + event emitted",
                );
            }
            Err(e) => {
                // GROUP-FS F6 S3: decrypt fail обычно = наш epoch отстаёт
                // от sender'а (Commit ещё не пришёл). Буферизуем ct;
                // после следующего apply_commit'а flush повторит decrypt.
                // (retry-очередь decrypt'а).
                let now_ms = clock.unix_ms_i64();
                group_registry.buffer_app_msg(
                    app.group_id.clone(),
                    app.ciphertext.clone(),
                    lxmf.source_hash,
                    now_ms,
                );
                tracing::debug!(
                    error = ?e,
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&app.group_id),
                    "GROUP-FS F6 S3: app_msg decrypt failed → буферизован",
                );
            }
        }
        return true;
    }

    false
}

fn emit_lxmf_or_apply_receipt(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &min_store::Store,
    me: &PrivateIdentity,
    lxmf: crate::events::LxmfOutcome,
) {
    let is_meta = lxmf.content.is_empty() && lxmf.title.is_empty();
    if is_meta {
        // MSGR-DELIVERY (SIM-FIND-8): подтверждение доставки нашего сообщения.
        // Идёт ПЕРВЫМ среди meta-веток и всегда `return` — ACK не должен ни
        // попасть в историю, ни (главное) породить ответный ACK: петля из двух
        // узлов, бесконечно подтверждающих подтверждения, легко бы возникла.
        if let Some(msg_hash) = lxmf.delivery_ack {
            apply_incoming_delivery_ack(tx, store, lxmf.source_hash, msg_hash);
            return;
        }
        if let Some(read_to_f64) = lxmf.read_to {
            let now = clock.unix_ms_i64();
            match store.outbox_mark_read_to(lxmf.source_hash, read_to_f64, now) {
                Ok(count) => emit(
                    tx,
                    NodeEvent::ReadReceiptApplied {
                        peer_hash: lxmf.source_hash,
                        read_to_f64,
                        count,
                    },
                ),
                Err(e) => warn!(error = %e, "outbox_mark_read_to failed (read-receipt drop)"),
            }
            return;
        }
        if let Some(r) = lxmf.reaction {
            apply_incoming_reaction(clock, tx, store, lxmf.source_hash, r);
            return;
        }
        // MSGR-EDITDEL B3: peer-author редактирует своё ранее присланное.
        // Apply к inbox (наш слепок их сообщения). SEC-5 fired: edit_ref
        // обнулён на !verified в from_parsed → сюда дойдёт только verified.
        if let Some(e) = lxmf.edit_ref {
            let now = clock.unix_ms_i64();
            let bytes = e.new_content.as_bytes().to_vec();
            match store.inbox_set_edit(lxmf.source_hash, e.target_ts, &bytes, now) {
                Ok(count) => emit(
                    tx,
                    NodeEvent::EditApplied {
                        peer_hash: lxmf.source_hash,
                        target_ts_f64: e.target_ts,
                        new_content: bytes,
                        edit_at_ms: now,
                        count,
                    },
                ),
                Err(err) => warn!(error = %err, "inbox_set_edit failed (edit drop)"),
            }
            return;
        }
        if let Some(target_ts) = lxmf.delete_target_ts {
            let now = clock.unix_ms_i64();
            match store.inbox_set_deleted(lxmf.source_hash, target_ts, now) {
                Ok(count) => emit(
                    tx,
                    NodeEvent::DeleteApplied {
                        peer_hash: lxmf.source_hash,
                        target_ts_f64: target_ts,
                        deleted_at_ms: now,
                        count,
                    },
                ),
                Err(err) => warn!(error = %err, "inbox_set_deleted failed (delete drop)"),
            }
            return;
        }
        // MSGR-TYPING: meta-marker — fire event, не пишем в store. SEC-5
        // обеспечивает что unverified-typing обнулён до сюда.
        if lxmf.typing {
            emit(
                tx,
                NodeEvent::TypingReceived {
                    peer_hash: lxmf.source_hash,
                },
            );
            return;
        }
        // SCRSEC-2 A: peer прислал screen-policy (min:noss). Persist + FLAG_
        // SECURE — на UI-стороне. SEC-5 обеспечивает verified-only до сюда.
        if let Some(no_screenshot) = lxmf.noss {
            emit(
                tx,
                NodeEvent::ScreenPolicyReceived {
                    peer_hash: lxmf.source_hash,
                    no_screenshot,
                },
            );
            return;
        }
        // SCRSEC-2 уведомление: peer сделал скриншот (min:ss_taken).
        if lxmf.ss_taken {
            emit(
                tx,
                NodeEvent::ScreenshotTaken {
                    peer_hash: lxmf.source_hash,
                },
            );
            return;
        }
        // GROUP-leave-wire S2: member выходит из roster. Я-owner-R?
        // sender — реальный member R? Если да → roster_remove_member +
        // RosterMemberLeft. Mirror C-S2 forge-protection: mismatch/unknown
        // → silent drop (атакер не получит UI-event, не пошевелит state).
        if let Some(roster_id_hex) = lxmf.roster_leave.as_deref() {
            apply_incoming_roster_leave(tx, store, me, lxmf.source_hash, roster_id_hex);
            return;
        }
        // GROUP-remove-wire S2: owner R исключил member. sender == owner?
        // Если member == me → roster_delete + RosterRemovedSelf; иначе →
        // roster_remove_member + RosterMemberRemoved. Forge → silent drop.
        if let Some(rr) = lxmf.roster_remove.as_ref() {
            apply_incoming_roster_remove(tx, store, me, lxmf.source_hash, rr);
            return;
        }
    }
    // MSGR-CHANNEL C-S2: channel-post (min:channel set). Резолвим roster
    // в локальном store; sender-verification (source_hash == hash of
    // roster.owner_identity) защищает от forge — атакер не может выдать
    // свой DM за owner-post под тегом roster_id. Незнакомый roster /
    // невладельческий sender ⇒ silent drop (НЕ эмитим — UI не видит
    // мусора). Verified-флаг УЖЕ обеспечен SEC-5 from_parsed (unverified
    // ⇒ channel_id обнулён).
    if let Some(roster_id_hex) = lxmf.channel_id.as_deref() {
        if let Some(roster_id) = parse_roster_id_hex_node(roster_id_hex) {
            match store.roster_get(&roster_id) {
                Ok(Some(row)) => {
                    if let Ok(owner_pub) =
                        min_identity::PublicIdentity::from_hybrid_bytes(&row.owner_identity)
                    {
                        // S8c: owner_identity = hybrid (2016B) ⇒ BOUND ⇒
                        // lxmf_dest_hash_of = binding delivery-dest.
                        // source_hash = delivery-dest отправителя → сверяем с
                        // delivery-dest владельца, не с его identity-hash.
                        if lxmf_dest_hash_of(&owner_pub) == lxmf.source_hash {
                            // R-S4 persistence: пишем В roster_posts ДО emit.
                            // INSERT OR IGNORE снимает дубликаты при fan-out
                            // по нескольким путям. ts_unix → SystemTime::now
                            // (приближение `received_at_ms`); ts_f64 = wire-
                            // timestamp (для UI sort и dedup).
                            let now_ms = clock.unix_ms_i64();
                            if let Err(e) = store.roster_post_insert(
                                &roster_id,
                                &lxmf.source_hash,
                                &lxmf.content,
                                lxmf.timestamp,
                                now_ms,
                            ) {
                                warn!(
                                    error = %e,
                                    roster = %roster_id_hex,
                                    "roster_post_insert failed (post still emit'нется)"
                                );
                            }
                            // MSGR-GROUP G-S1: rel_from валиден ТОЛЬКО если он
                            // соответствует реальному member roster'а. Иначе
                            // дропаем атрибуцию (forward-compat не падает на
                            // мусоре). Member-lookup без отдельного store-call
                            // вынесен ниже — здесь просто propagate hex для UI.
                            let relayed_from_hex = lxmf.relayed_from.clone();
                            emit(
                                tx,
                                NodeEvent::ChannelPostReceived {
                                    roster_id_hex: roster_id_hex.to_string(),
                                    source_hash: lxmf.source_hash,
                                    timestamp: lxmf.timestamp,
                                    content: lxmf.content,
                                    relayed_from_hex,
                                },
                            );
                            return;
                        }
                        warn!(
                            roster = %roster_id_hex,
                            "channel-post sender ≠ owner — forge drop"
                        );
                    } else {
                        warn!(roster = %roster_id_hex, "roster.owner_identity corrupt — drop");
                    }
                }
                Ok(None) => {
                    // Roster не подписан локально: silent drop (fan-out копия
                    // к не-нашей identity / устаревший roster).
                }
                Err(e) => warn!(error = %e, "roster_get failed (channel-post drop)"),
            }
            return; // channel-метка стояла → НЕ падать через как обычный LxmfReceived
        }
        // Невалидный roster_id_hex (encode-side фильтр обычно гонит, но
        // forward-compat: drop вместо emit-as-DM).
        warn!(roster = %roster_id_hex, "channel_id invalid hex — drop");
        return;
    }
    // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: вторая копия уже доставленного
    // сообщения. Гейт стоит ЗДЕСЬ, в единственной точке эмита `LxmfReceived`,
    // а не у каждого из четырёх путей приёма: разойдясь, они дали бы «дубль
    // виден только по Resource» — ровно тот класс, из-за которого хвост приёма
    // сводили в `ingest_secure_app_body` (`PKT-F12-mtu-policy`). Meta-сообщения
    // сюда не доходят (ветки выше все с `return`), поэтому флаг относится
    // только к телам — а их дедуплицирует `inbox_insert_full`.
    if lxmf.duplicate {
        return;
    }
    emit(
        tx,
        NodeEvent::LxmfReceived {
            source_hash: lxmf.source_hash,
            timestamp: lxmf.timestamp,
            title: lxmf.title,
            content: lxmf.content,
            verified: lxmf.verified,
            reply_quote: lxmf.reply_quote,
            image: lxmf.image,
            files: lxmf.files,
            resource_rhash_hex: lxmf.resource_rhash_hex,
            via_relay: lxmf.via_relay,
        },
    );
}

/// MSGR-CHANNEL C-S2 helper: hex → 16B roster_id. Возврат `None` =
/// невалидный (drop). Сама `parse_roster_id_hex` живёт в min-ffi, тут
/// дублируется sync без alloc для node-loop hot path.
fn parse_roster_id_hex_node(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// MSGR-REACT: применить incoming reaction (side=Theirs) к store. Target
/// может быть в нашем outbox (peer реагирует на наше сообщение) ИЛИ inbox
/// (peer self-react на собственное сообщение, которое мы получили).
/// Пробуем outbox первым — более частый сценарий. Эмитит ReactionApplied
/// независимо от count (UI прикладывает оптимистично; count=0 = legacy
/// row без lxmf_ts).
/// MSGR-DELIVERY (SIM-FIND-8): применить входящее подтверждение доставки.
///
/// `msg_hash` присылает получатель ПОСЛЕ того, как расшифровал и записал наше
/// сообщение, поэтому переход сразу в терминальный `DeliveredLxmf` — «лежит у
/// адресата», а не «долетели байты».
///
/// Идемпотентность (класс SIM-FIND-4): `outbox_mark_delivered` не понижает
/// статус (`WHERE status IN (...)`), поэтому дубль ACK'а — тихий no-op. Событие
/// при этом эмитим повторно: оно однозначно (`Delivered`), а UI применяет его
/// идемпотентно; молчать было бы хуже — первое событие могло потеряться на
/// стыке с перезапуском UI.
///
/// Неизвестный `msg_hash` (строку уже вычистил retention, либо ACK на чужое) —
/// debug и выход, без ошибки: это не аномалия, а нормальная гонка с GC.
fn apply_incoming_delivery_ack(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer_hash: [u8; ADDRESS_LEN],
    msg_hash: [u8; 16],
) {
    let found = match store.outbox_by_msg_hash(&msg_hash) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "MSGR-DELIVERY: lookup по msg_hash сорвался — ACK потерян");
            return;
        }
    };
    let Some((outbox_id, send_id)) = found else {
        debug!(
            peer = %hex::encode(peer_hash),
            msg_hash = %hex::encode(msg_hash),
            "MSGR-DELIVERY: ACK на неизвестную строку (retention/чужое) — игнор",
        );
        return;
    };
    if let Err(e) = store.outbox_mark_delivered(outbox_id, min_store::outbox::ProofKind::Lxmf) {
        warn!(error = %e, outbox_id, "MSGR-DELIVERY: mark_delivered сорвался");
        return;
    }
    debug!(
        peer = %hex::encode(peer_hash),
        outbox_id,
        "MSGR-DELIVERY: доставлено (ACK получателя)",
    );
    if let Some(send_id) = send_id {
        emit(
            tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Delivered {
                    kind: ProofKind::Lxmf,
                },
            },
        );
    }
}

fn apply_incoming_reaction(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer_hash: [u8; ADDRESS_LEN],
    reaction: min_lxmf::ReactionRef,
) {
    let now = clock.unix_ms_i64();
    let ts = reaction.target_ts;
    let emoji = reaction.emoji;
    let try_apply = |table: &str, n: u64| {
        emit(
            tx,
            NodeEvent::ReactionApplied {
                peer_hash,
                target_ts_f64: ts,
                emoji: emoji.clone(),
                side: min_store::ReactionSide::Theirs,
                count: n,
            },
        );
        if n == 0 {
            tracing::debug!(
                table,
                target_ts = ts,
                "reaction target not found in {table} (legacy/no ts)"
            );
        }
    };
    match store.outbox_set_reaction(peer_hash, ts, min_store::ReactionSide::Theirs, &emoji, now) {
        Ok(n) if n > 0 => {
            try_apply("outbox", n);
            return;
        }
        Ok(_) => {}
        Err(e) => {
            warn!(error = %e, "outbox_set_reaction failed (incoming react drop)");
            return;
        }
    }
    // Fallback: peer self-react на собственное сообщение (наш inbox).
    match store.inbox_set_reaction(peer_hash, ts, min_store::ReactionSide::Theirs, &emoji, now) {
        Ok(n) => try_apply("inbox", n),
        Err(e) => warn!(error = %e, "inbox_set_reaction failed (incoming react drop)"),
    }
}

/// GROUP-leave-wire S2: применить incoming roster-leave. Mirror C-S2
/// forge-protection — silent drop при любом mismatch (атакер не получит
/// UI-event и не пошевелит state). Я-owner-R и sender — реальный member
/// R → roster_remove_member + RosterMemberLeft.
fn apply_incoming_roster_leave(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    me: &PrivateIdentity,
    source_hash: [u8; ADDRESS_LEN],
    roster_id_hex: &str,
) {
    let Some(roster_id) = parse_roster_id_hex_node(roster_id_hex) else {
        return;
    };
    let row = match store.roster_get(&roster_id) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "roster_get failed (rost_leave drop)");
            return;
        }
    };
    // Я-owner-R? Если roster есть локально, но я не owner — silent drop
    // (я просто член; leave должен идти owner'у, не member'у). S8c:
    // owner_identity = 2016B hybrid; matching по core-префиксу [..64].
    if row.owner_identity.get(..64) != Some(&me.public().to_bytes()[..]) {
        return;
    }
    // sender — реальный member R? Сравниваем 16B-hash через PublicIdentity.
    let members = match store.roster_list_members(&roster_id) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "roster_list_members failed (rost_leave drop)");
            return;
        }
    };
    let matched = members.into_iter().find_map(|m| {
        // S8c: member_identity = hybrid (2016B) ⇒ from_hybrid_bytes даёт BOUND
        // identity, lxmf_dest_hash_of = binding-адрес = source_hash отправителя.
        let pk = min_identity::PublicIdentity::from_hybrid_bytes(&m.member_identity).ok()?;
        // source_hash = delivery-dest отправителя → сверяем dest-hash члена.
        (lxmf_dest_hash_of(&pk) == source_hash).then_some(m.member_identity)
    });
    let Some(member_identity) = matched else {
        return;
    };
    if let Err(e) = store.roster_remove_member(&roster_id, &member_identity) {
        warn!(error = %e, "roster_remove_member failed (rost_leave drop)");
        return;
    }
    emit(
        tx,
        NodeEvent::RosterMemberLeft {
            roster_id_hex: roster_id_hex.to_string(),
            member_source_hash: source_hash,
        },
    );
}

/// GROUP-remove-wire S2: применить incoming roster-remove. Mirror C-S2
/// forge-protection. sender == hash(owner) — обязательно. Если member ==
/// me (по 64B pubkey, НЕ 16B hash — collision risk) → roster_delete +
/// RosterRemovedSelf; иначе → roster_remove_member + RosterMemberRemoved.
fn apply_incoming_roster_remove(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    me: &PrivateIdentity,
    source_hash: [u8; ADDRESS_LEN],
    rr: &min_lxmf::RosterRemoveRef,
) {
    let Some(roster_id) = parse_roster_id_hex_node(&rr.roster_id_hex) else {
        return;
    };
    let row = match store.roster_get(&roster_id) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "roster_get failed (rost_remove drop)");
            return;
        }
    };
    let owner_pub = match min_identity::PublicIdentity::from_hybrid_bytes(&row.owner_identity) {
        Ok(p) => p,
        Err(_) => {
            warn!("roster.owner_identity corrupt (rost_remove drop)");
            return;
        }
    };
    let members = match store.roster_list_members(&roster_id) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "roster_list_members failed (rost_remove drop)");
            return;
        }
    };
    // `ROSTER-REMOVE-RECV-IDHASH`: сверяем **delivery-dest** владельца, а не
    // его identity-hash. `source_hash` входящего LXMF — это адрес
    // `lxmf/delivery` отправителя (`min_lxmf::lxmf_source_hash`), а
    // `PublicIdentity::hash()` — хеш самих ключей. Совпасть они не могут по
    // построению (`dest = SHA-256(name_hash ‖ identity_hash)`), поэтому здесь
    // молча дропался КАЖДЫЙ входящий roster-remove, независимо от отправителя.
    // Соседние приёмники — `apply_incoming_roster_leave` и channel-post —
    // сверяют dest-hash; расходился ровно этот сайт.
    //
    // `ROSTER-ADMIN-REMOVE-DEAD`: принимался ТОЛЬКО владелец, поэтому
    // `RosterRole::Admin` жил в модели и в UI, а на проводе не значил ничего —
    // ни один получатель admin-remove не применял. Теперь роль отправителя
    // резолвится честно: owner-пин, иначе роль его строки в roster'е, иначе
    // (никем не опознан) — drop.
    let Some(actor_role) = roster_actor_role(&owner_pub, &members, source_hash) else {
        return;
    };
    let Some(member_identity) = parse_member_identity_hex(&rr.member_identity_hex) else {
        return;
    };
    // Роль цели — из той же таблицы; себя резолвим своей же строкой
    // (`row.my_role`), её в `roster_list_members` может не быть.
    let target_role = if member_identity == me.public().to_bytes() {
        roster_role_as_role(row.my_role)
    } else {
        match members
            .iter()
            .find(|m| m.member_identity.get(..64) == Some(&member_identity[..]))
        {
            Some(m) => roster_role_as_role(m.role),
            None => return, // цель не в roster'е — применять нечего
        }
    };
    // Иерархия — та же матрица, что и у групп: «кто кого вправе исключить» не
    // может отвечать по-разному в двух подсистемах одного приложения. `Kick`
    // не смотрит на openness/kind, ctx здесь формальный.
    if !crate::roles::can(
        actor_role,
        crate::roles::Action::Kick,
        Some(target_role),
        crate::roles::GroupCtx {
            openness: crate::roles::Openness::Closed,
            kind: crate::roles::GroupKind::Group,
        },
    ) {
        warn!(
            source = %hex::encode(source_hash),
            roster = %rr.roster_id_hex,
            ?actor_role,
            ?target_role,
            "roster remove: отправитель не вправе исключать эту цель — drop",
        );
        return;
    }
    // S8c: wire member_identity = 64B core (matching), roster хранит 2016B
    // hybrid. Self-check по core; для чужого — резолвим полный stored-identity
    // по core-префиксу и удаляем его (SQL match идёт по полным байтам).
    if member_identity == me.public().to_bytes() {
        if let Err(e) = store.roster_delete(&roster_id) {
            warn!(error = %e, "roster_delete self failed (rost_remove drop)");
            return;
        }
        emit(
            tx,
            NodeEvent::RosterRemovedSelf {
                roster_id_hex: rr.roster_id_hex.clone(),
            },
        );
    } else {
        // Строка цели уже найдена при резолве её роли — берём оттуда, а не
        // вторым запросом к store.
        let Some(target) = members
            .into_iter()
            .find(|m| m.member_identity.get(..64) == Some(&member_identity[..]))
            .map(|m| m.member_identity)
        else {
            return;
        };
        if let Err(e) = store.roster_remove_member(&roster_id, &target) {
            warn!(error = %e, "roster_remove_member failed (rost_remove drop)");
            return;
        }
        emit(
            tx,
            NodeEvent::RosterMemberRemoved {
                roster_id_hex: rr.roster_id_hex.clone(),
                member_identity_hex: rr.member_identity_hex.clone(),
            },
        );
    }
}

/// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: сопоставить MLS-credential'ы членов
/// группы их LXMF-адресам по **announce-проверенному** `path_table`.
///
/// Credential в нашей конвенции — raw Ed25519-pubkey (`Identity::
/// from_min_identity`), а announce подписан этим же ключом, поэтому пара
/// «ключ ↔ адрес» здесь доказана, а не предположена. Кого в `path_table` нет,
/// того просто нет в ответе: карта дополнится, когда он анонсируется.
fn resolve_members_via_path_table(
    path_table: &PathTable,
    credentials: &[Vec<u8>],
) -> Vec<([u8; ADDRESS_LEN], Vec<u8>)> {
    credentials
        .iter()
        .filter_map(|cred| {
            path_table
                .destinations()
                .find(|(_, e)| e.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                .map(|(dest, _)| (*dest, cred.clone()))
        })
        .collect()
}

/// `A-S1-DRIFT-AUTHENTICATED-PATH`: единственная точка, где расхождение
/// становится событием для UI. Оба плеча приёма — single-packet и Resource —
/// зовут её, чтобы диагноз не разъехался между ними.
///
/// До этого `SessionDesyncDetected` не эмитил никто: сигнал по restore-LR был
/// осознанно снят (привязать его к личности пира нечем, см. `link_restore`), а
/// замены не появилось. Настоящий drift виден именно здесь — на сессии,
/// установленной через identity-binding.
fn emit_session_desync(
    tx: &Option<EventSink>,
    dest_hash: [u8; ADDRESS_LEN],
    peer_credential_pk: Vec<u8>,
    own_epoch: u64,
    peer_epoch: u64,
) {
    warn!(
        peer = %hex::encode(dest_hash),
        own_epoch,
        peer_epoch,
        "A-S1: сессия разъехалась — подряд не открылось несколько сообщений",
    );
    emit(
        tx,
        NodeEvent::SessionDesyncDetected {
            peer_credential_pk,
            own_epoch,
            peer_epoch,
        },
    );
}

/// `ROSTER-ADMIN-REMOVE-DEAD`: роль roster'а → роль матрицы прав. Имена
/// совпадают, и матрица должна быть одна: вопрос «кто кого вправе исключить»
/// не может отвечать по-разному в группе и в roster'е.
fn roster_role_as_role(r: min_store::roster::RosterRole) -> crate::roles::Role {
    match r {
        min_store::roster::RosterRole::Owner => crate::roles::Role::Owner,
        min_store::roster::RosterRole::Admin => crate::roles::Role::Admin,
        min_store::roster::RosterRole::Member => crate::roles::Role::Member,
    }
}

/// Роль отправителя входящего roster-действия по его `source_hash`
/// (delivery-dest). Владелец — пином против `roster.owner_identity`; иначе
/// строка отправителя в списке членов. `None` = отправитель не опознан ни как
/// владелец, ни как член ⇒ fail-closed drop.
///
/// Сверяется именно delivery-dest, а не `PublicIdentity::hash()`: source_hash
/// входящего LXMF — это адрес, на котором отправитель слушает (см. соседний
/// комментарий про `ROSTER-REMOVE-RECV-IDHASH`).
fn roster_actor_role(
    owner_pub: &min_identity::PublicIdentity,
    members: &[min_store::roster::MemberRow],
    source_hash: [u8; ADDRESS_LEN],
) -> Option<crate::roles::Role> {
    if lxmf_dest_hash_of(owner_pub) == source_hash {
        return Some(crate::roles::Role::Owner);
    }
    members
        .iter()
        .find(|m| {
            min_identity::PublicIdentity::from_hybrid_bytes(&m.member_identity)
                .map(|p| lxmf_dest_hash_of(&p) == source_hash)
                .unwrap_or(false)
        })
        .map(|m| roster_role_as_role(m.role))
}

/// GROUP-remove-wire helper: hex(64B pubkey) → 64B. Возврат `None` =
/// невалидный (drop). Длина = 128 hex chars (mirror MEMBER_IDENTITY_HEX_LEN).
fn parse_member_identity_hex(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Двухполосный sink для `NodeEvent` (PROD-FFI-DROP-PATHS #2).
/// `events` — bounded (`EVENTS_BUFFER`), droppable при переполнении
/// (медленный consumer → warn+drop, loop не блокируется). `receipts` —
/// unbounded reliable-полоса для критичных статус-событий
/// (`SendReceipt`/`BackgroundMessageSpooled`): их потеря оставляла бы UI в
/// вечном `Sending` / теряла фоновую нотификацию. Unbounded безопасен:
/// объём receipt'ов ≤ числа отправок, `send` никогда не блокирует loop и не
/// дропает. `receipts == None` (тесты/CLI) ⇒ reliable-события идут в
/// `events`-полосу best-effort (один наблюдаемый канал — ассерты целы).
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
    /// P0-ёмкость: announce, погашенные SEC-10 rate-лимитером до verify.
    /// Высокая доля = сеть плотнее, чем лимитер рассчитан пропускать.
    pub announce_suppressed: AtomicU64,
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
    /// `BUNDLE-B-LAZY-PULL`: попытки собрать офлайн-конверт, отклонённые
    /// ИМЕННО отсутствием пре-ключа адресата (`OfflineDecline::NoPrekey`), а не
    /// отсутствием ноды или пути к ней.
    ///
    /// Это прибор к цене слайса. Без него «офлайн-плечо не сработало»
    /// неотличимо от «ноды нет», и ноль в отчёте читался бы как «такого не
    /// бывает», а не как «различить нечем»
    /// (`feedback_no_instrument_reads_as_coverage`).
    pub offline_seal_no_prekey: AtomicU64,
    /// `QUEUE-1`: оппортунистическая отправка выброшена, потому что очередь
    /// придержанных к этому пиру уже полна (`MAX_BLOCKED_SENDS_PER_PEER`).
    ///
    /// Различитель, а не кап. Кап осознан, а вот девятая отправка исчезала
    /// неотличимо от восьмой: обе логировались одним `debug!` с одинаковым
    /// `held`, обе возвращали `false`. Теряются ровно те потоки, у которых
    /// повтора нет вообще — `kp_req`, Welcome, первое app-сообщение группы.
    pub opportunistic_dropped_overflow: AtomicU64,
    /// `QUEUE-1`: очередь придержанных к пиру уничтожена целиком, потому что
    /// путь к нему пропал (`PqReadiness::Unknown`).
    ///
    /// Второй сайт того же класса, этажом выше: `drive_blocked_sends` делал
    /// `remove` молча. Считается ЧИСЛО ВЫБРОШЕННЫХ ОТПРАВОК, а не число
    /// пиров — иначе «потеряли одну» и «потеряли восемь» снова слились бы.
    pub opportunistic_dropped_no_path: AtomicU64,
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
    /// `LINK-COUNT-UNCAPPED`: непрошеные (responder) Link-сессии, вытесненные
    /// по капу [`crate::link_state::MAX_RESPONDER_LINKS`].
    ///
    /// Ненулевое значение — это либо флуд `LinkRequest`, либо честно
    /// исчерпанный потолок на большой сцене, и различает их только величина.
    /// Без счётчика оба выглядели бы как «у пира почему-то отвалился Link».
    pub responder_links_evicted: AtomicU64,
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
            announce_suppressed: self.announce_suppressed.load(Ordering::Relaxed),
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
            resource_tx_started: self.resource_tx_started.load(Ordering::Relaxed),
            resource_tx_readvertised: self.resource_tx_readvertised.load(Ordering::Relaxed),
            offline_seal_no_prekey: self.offline_seal_no_prekey.load(Ordering::Relaxed),
            opportunistic_dropped_overflow: self
                .opportunistic_dropped_overflow
                .load(Ordering::Relaxed),
            opportunistic_dropped_no_path: self
                .opportunistic_dropped_no_path
                .load(Ordering::Relaxed),
            transport_dropped_frames: self.transport_dropped_frames.load(Ordering::Relaxed),
            pending_secure_send_evicted: self.pending_secure_send_evicted.load(Ordering::Relaxed),
            responder_links_evicted: self.responder_links_evicted.load(Ordering::Relaxed),
            ratchet_hs_exhausted: self.ratchet_hs_exhausted.load(Ordering::Relaxed),
            delivery_redrive_backoff: self.delivery_redrive_backoff.load(Ordering::Relaxed),
            delivery_redrive_ack_window: self.delivery_redrive_ack_window.load(Ordering::Relaxed),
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
    pub announce_suppressed: u64,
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
    pub resource_tx_started: u64,
    pub resource_tx_readvertised: u64,
    /// `BUNDLE-B-LAZY-PULL` (см. одноимённое поле [`Metrics`]).
    pub offline_seal_no_prekey: u64,
    /// `QUEUE-1` (см. одноимённое поле [`Metrics`]).
    pub opportunistic_dropped_overflow: u64,
    /// `QUEUE-1` (см. одноимённое поле [`Metrics`]).
    pub opportunistic_dropped_no_path: u64,
    /// `QUEUE-2` (см. одноимённое поле [`Metrics`]).
    pub transport_dropped_frames: u64,
    /// `QUEUE-3` (см. одноимённое поле [`Metrics`]).
    pub pending_secure_send_evicted: u64,
    /// `LINK-COUNT-UNCAPPED` (см. одноимённое поле [`Metrics`]).
    pub responder_links_evicted: u64,
    /// `COLD-START-STALL-UNDER-LOSS` (см. одноимённое поле [`Metrics`]).
    pub ratchet_hs_exhausted: u64,
    /// `DELIVERY-REDRIVE-POLICY` (см. одноимённые поля [`Metrics`]).
    pub delivery_redrive_backoff: u64,
    pub delivery_redrive_ack_window: u64,
}

#[derive(Clone)]
pub struct EventSink {
    events: mpsc::Sender<NodeEvent>,
    receipts: Option<mpsc::UnboundedSender<NodeEvent>>,
    /// PROD-OBS-CRASH Part 2: общие счётчики. По умолчанию свежий Arc
    /// (тесты/CLI его игнорируют); production инъектит общий из `NodeApi`
    /// через [`EventSink::with_metrics`] ⇒ FFI snapshot'ит те же значения.
    metrics: Arc<Metrics>,
}

impl EventSink {
    /// Production-конструктор: обе полосы (bounded events + unbounded receipts).
    pub fn new(
        events: mpsc::Sender<NodeEvent>,
        receipts: mpsc::UnboundedSender<NodeEvent>,
    ) -> Self {
        Self {
            events,
            receipts: Some(receipts),
            metrics: Arc::new(Metrics::default()),
        }
    }

    /// Test/CLI-конструктор: одна наблюдаемая полоса. Reliable-события
    /// падают в неё же ⇒ существующие ассерты на `SendReceipt` целы.
    pub fn test(events: mpsc::Sender<NodeEvent>) -> Self {
        Self {
            events,
            receipts: None,
            metrics: Arc::new(Metrics::default()),
        }
    }

    /// Инъекция общих счётчиков (production: один Arc на процесс из `NodeApi`).
    /// Builder, чтобы не менять сигнатуры `new`/`test` (тест-конструкции целы).
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// SIM-1 S1b: учёт Resource-переотправок (re-REQ/re-send из watchdog-
    /// tick'а). Отдельный метод, а не event-вариант: повторы не событие UI.
    pub fn note_resource_retransmits(&self, n: u64) {
        if n > 0 {
            self.metrics
                .resource_retransmits
                .fetch_add(n, Ordering::Relaxed);
        }
    }

    /// `PKT-F1`: учёт стуков по молчащему proof'у (сторона отправителя).
    pub fn note_resource_proof_knocks(&self, n: u64) {
        if n > 0 {
            self.metrics
                .resource_proof_knocks
                .fetch_add(n, Ordering::Relaxed);
        }
    }

    /// `PKT-F20`: разложение Resource-REQ на «по таймауту» и «по ходу приёма»
    /// плюс отказы обеих сторон. Один метод на весь набор: счётчики
    /// снимаются в одних и тех же точках (tick драйвера и маршрутизация), и
    /// раздельные вызовы только плодили бы шум на call-сайтах.
    pub fn note_resource_arq(&self, timeout_requests: u64, window_requests: u64, gave_up: u64) {
        if timeout_requests > 0 {
            self.metrics
                .resource_rx_timeout_requests
                .fetch_add(timeout_requests, Ordering::Relaxed);
        }
        if window_requests > 0 {
            self.metrics
                .resource_rx_window_requests
                .fetch_add(window_requests, Ordering::Relaxed);
        }
        if gave_up > 0 {
            self.metrics
                .resource_rx_gave_up
                .fetch_add(gave_up, Ordering::Relaxed);
        }
    }

    /// `PKT-F20`: наш исходящий Resource убит пришедшим `RESOURCE_RCL` ⇒
    /// тело поедет заново целиком (resume нет).
    pub fn note_resource_tx_rejected(&self) {
        self.metrics
            .resource_tx_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `PKT-F20`: начат исходящий Resource под строку очереди.
    pub fn note_resource_tx_started(&self) {
        self.metrics
            .resource_tx_started
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `PKT-F20`: повторено объявление (`TxTick::Readvertise`).
    pub fn note_resource_tx_readvertised(&self, n: u64) {
        if n > 0 {
            self.metrics
                .resource_tx_readvertised
                .fetch_add(n, Ordering::Relaxed);
        }
    }

    /// `PKT-F1`: учёт повторных proof'ов из TIME_WAIT (сторона получателя).
    pub fn note_resource_proof_echo(&self) {
        self.metrics
            .resource_proof_echoes
            .fetch_add(1, Ordering::Relaxed);
    }

    /// P0: announce принят с wire (до rate-лимитера и до verify).
    pub fn note_announce_rx(&self) {
        self.metrics.announce_rx.fetch_add(1, Ordering::Relaxed);
    }

    /// P0: announce погашен SEC-10 rate-лимитером до verify.
    pub fn note_announce_suppressed(&self) {
        self.metrics
            .announce_suppressed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// P0: announce ретранслирован; `recipients` — сколько соседей его
    /// получило (цена флуда в передачах).
    pub fn note_announce_relayed(&self, recipients: u64) {
        self.metrics
            .announce_relayed
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .announce_relay_fanout
            .fetch_add(recipients, Ordering::Relaxed);
    }

    /// P0: текущее суммарное число вытеснений из `PathTable` (значение
    /// монотонно, поэтому пишем, а не инкрементим).
    pub fn note_path_evictions(&self, total: u64) {
        self.metrics.path_evictions.store(total, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: начата подтяжка бандла.
    pub fn note_pq_bundle_pull_started(&self) {
        self.metrics
            .pq_bundle_pull_started
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: Link под подтяжку поднялся, запрос бандла ушёл.
    pub fn note_pq_bundle_pull_requested(&self) {
        self.metrics
            .pq_bundle_pull_requested
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: до нас дошёл чужой запрос бандла (до всех проверок).
    pub fn note_pq_bundle_request_rx(&self) {
        self.metrics
            .pq_bundle_request_rx
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: мы ответили на чужой запрос бандла (ADV ушёл в эфир).
    pub fn note_pq_bundle_request_served(&self) {
        self.metrics
            .pq_bundle_request_served
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: подтяжка доехала — ключи проверены и привязаны.
    /// `BUNDLE-B-LAZY-PULL`: офлайн-конверт не собрался из-за отсутствия
    /// пре-ключа адресата — и только из-за него.
    pub fn note_offline_seal_no_prekey(&self) {
        self.metrics
            .offline_seal_no_prekey
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_pq_bundle_pull_bound(&self) {
        self.metrics
            .pq_bundle_pull_bound
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: подтяжка умерла по TTL. `parts` = `Some((принято,
    /// всего))`, если умирала УЖЕ на передаче бандла, и `None`, если Link даже
    /// не поднялся. Один метод на оба исхода намеренно: снаружи это одна
    /// смерть, и разводить её по двум вызовам значило бы позволить им
    /// разъехаться.
    pub fn note_pq_bundle_pull_timeout(&self, parts: Option<(usize, usize)>) {
        match parts {
            Some((received, total)) => {
                self.metrics
                    .pq_bundle_pull_timeout_transfer
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .pq_bundle_parts_discarded
                    .fetch_add(received as u64, Ordering::Relaxed);
                self.metrics
                    .pq_bundle_parts_expected
                    .fetch_add(total as u64, Ordering::Relaxed);
            }
            None => {
                self.metrics
                    .pq_bundle_pull_timeout_handshake
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// `PKT-F16`: окно ожидания `LinkProof` истекло впустую.
    pub fn note_link_proof_timeout(&self) {
        self.metrics
            .link_proof_timeout
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `QUEUE-1`: оппортунистическая отправка выброшена переполнением очереди
    /// придержанных.
    pub fn note_opportunistic_dropped_overflow(&self) {
        self.metrics
            .opportunistic_dropped_overflow
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `QUEUE-3`: `count` сообщений вытеснено из быстрой очереди 1-1 на
    /// durable-путь.
    pub fn note_pending_secure_send_evicted(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .pending_secure_send_evicted
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// `COLD-START-STALL-UNDER-LOSS`: опубликовать накопленное реестром число
    /// handshake'ов, снятых по исчерпанию ретрансмитов. Счётчик кумулятивный,
    /// поэтому `store`, а не `fetch_add`: реестр — его единственный владелец.
    pub fn set_ratchet_hs_exhausted(&self, total: u64) {
        self.metrics
            .ratchet_hs_exhausted
            .store(total, Ordering::Relaxed);
    }

    /// `LINK-COUNT-UNCAPPED`: непрошеная Link-сессия вытеснена по капу.
    pub fn note_responder_link_evicted(&self) {
        self.metrics
            .responder_links_evicted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `DELIVERY-REDRIVE-POLICY`: announce пира снял backoff с его строк —
    /// разложение по тому, было ли ACK-окно строки ещё открыто.
    pub fn note_delivery_redrive(&self, backoff: usize, ack_window: usize) {
        if backoff > 0 {
            self.metrics
                .delivery_redrive_backoff
                .fetch_add(backoff as u64, Ordering::Relaxed);
        }
        if ack_window > 0 {
            self.metrics
                .delivery_redrive_ack_window
                .fetch_add(ack_window as u64, Ordering::Relaxed);
        }
    }

    /// `QUEUE-2`: снять текущие показания транспорта. Значение монотонное,
    /// поэтому зеркалим его целиком (`store`), а не накапливаем — так метрика
    /// не разъедется с источником, даже если тик пропустит несколько срабатываний.
    pub fn note_transport_dropped_frames(&self, total: u64) {
        self.metrics
            .transport_dropped_frames
            .store(total, Ordering::Relaxed);
    }

    /// `QUEUE-1`: очередь придержанных выброшена целиком по потере пути.
    /// `count` — сколько отправок в ней лежало; ноль не считаем, иначе
    /// «путь пропал, а держать было нечего» попало бы в счётчик потерь.
    pub fn note_opportunistic_dropped_no_path(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_dropped_no_path
            .fetch_add(count as u64, Ordering::Relaxed);
    }
}

/// `true` для событий, потеря которых недопустима (reliable-полоса
/// `EventSink.receipts`): статус доставки и фоновый spool.
fn is_reliable(ev: &NodeEvent) -> bool {
    matches!(
        ev,
        NodeEvent::SendReceipt { .. } | NodeEvent::BackgroundMessageSpooled { .. }
    )
}

/// Push event в sink, если он есть. Reliable-события → unbounded receipts-
/// полоса (никогда не дропаются); остальные → bounded events-полоса с
/// `try_send` (overflow = warn+drop, loop никогда не блокируется).
fn emit(tx: &Option<EventSink>, ev: NodeEvent) {
    let Some(sink) = tx.as_ref() else { return };
    // PROD-OBS-CRASH Part 2: считаем по варианту в едином choke-point.
    // rx считается до try_send ⇒ «received & обработано», независимо от того,
    // переполнена ли UI-полоса (overflow тогда даст ещё и dropped++).
    match &ev {
        NodeEvent::LxmfReceived { .. } => {
            sink.metrics.rx.fetch_add(1, Ordering::Relaxed);
        }
        NodeEvent::SendReceipt {
            status: SendStatus::Sending,
            ..
        } => {
            sink.metrics.tx.fetch_add(1, Ordering::Relaxed);
        }
        NodeEvent::BackgroundMessageSpooled { .. } => {
            sink.metrics.spooled.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
    if is_reliable(&ev) {
        if let Some(receipts) = sink.receipts.as_ref() {
            // Unbounded: ошибка только если receiver закрыт (consumer ушёл).
            if receipts.send(ev).is_err() {
                tracing::trace!("receipts_tx closed (consumer dropped receiver)");
            }
            return;
        }
        // receipts-полосы нет (test/CLI) → best-effort в events-полосу.
    }
    if let Err(e) = sink.events.try_send(ev) {
        match e {
            mpsc::error::TrySendError::Full(_) => {
                sink.metrics.dropped.fetch_add(1, Ordering::Relaxed);
                warn!("events_tx overflow — dropping NodeEvent (consumer is slow)");
            }
            mpsc::error::TrySendError::Closed(_) => {
                tracing::trace!("events_tx closed (consumer dropped receiver)");
            }
        }
    }
}

/// Единый event-loop узла: announce-tick, watchdog, GC, relay, dispatch.
///
/// Generic над любым [`Transport`] — TCP, AutoInterface, BLE (Шаг 6).
pub async fn node_loop<T: Transport>(mut transport: T, ctx: NodeContext) -> Result<()> {
    let NodeContext {
        identity_name,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        store,
        seconds,
        config,
        events_tx,
        shutdown,
        mut commands,
        clock,
    } = ctx;

    // OPT-2-followup: ratchet-операции (MLS crypto + CAS-save) уходят в
    // spawn_blocking, которому нужен 'static-клон identity. PrivateIdentity
    // намеренно не Clone (key material) — Arc даёт shared-ref без копии
    // ключей; `&me` в существующих call-сайтах коэрсится в &PrivateIdentity.
    let me = Arc::new(me);

    // PQ-BODY-1 B.3: статический ML-KEM-1024 офлайн пре-ключ этого узла —
    // детерминирован из identity-seed, вычисляется ОДИН раз (keygen не бесплатен)
    // и объявляется во ВСЕХ self-announce'ах (`profile::encode`). По нему
    // отправитель запечатывает офлайн PQ-конверт, когда мы офлайн (P3-C). dk
    // (приватный) нужен на приёме (P3-D): открыть доставленный delivery-леном
    // ver=3 конверт. Держим в scope loop'а (keygen не бесплатен — деривим раз).
    let (offline_dk, my_mlkem_prekey) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&me.mlkem_derivation_seed());

    let self_announce_interval = Duration::from_secs(config.announce.self_interval_secs);
    let path_ttl = Duration::from_secs(config.path.ttl_secs);
    let our_transport_id = me.public().hash();

    // PROD-ASYNC-BLOCKING-IO (boot carry): boot-time bulk-SQLite чтения
    // (path-table warm-up + nonce-journal restore + group-session restore)
    // уносим в ОДИН spawn_blocking с owned-Store-move (паттерн OPT-2
    // `df6296a`) — иначе они блокируют 2-воркерный мобильный исполнитель на
    // старте узла (не под FFI-lock ⇒ lesser, но тот же класс). Владение store
    // возвращается; ephemeral on-open purge — отдельным spawn_blocking ПОСЛЕ
    // replay (порядок purge-после-replay сохранён, см. ниже).
    let me_boot = Arc::clone(&me);
    let (store, mut path_table, nonce_load, mut group_registry, group_restore) =
        tokio::task::spawn_blocking(move || {
            let mut path_table = PathTable::new();
            warm_up_path_table(clock, &store, &mut path_table);
            let nonce_load = store
                .nonce_journal_load_recent(clock.unix_ms_i64(), crate::nonce_cache::DEFAULT_TTL_MS);
            let mut group_registry = crate::group_session::GroupRegistry::new();
            let group_restore = group_registry.restore_from_store(&me_boot, &store);
            (store, path_table, nonce_load, group_registry, group_restore)
        })
        .await
        .expect("boot bulk-SQLite spawn_blocking panicked");
    let mut store = store;

    let mut link_registry = LinkRegistry::new();

    // FT-net4 bug-2/7 (sealed inbound spool): фоновая доставка вкл./выкл.
    // ВКЛ ⇒ входящее при locked-DEK копится в sealed spool, доезжает на unlock.
    // Дефолт ON; M3: `NodeCommand::SetBackgroundDelivery` (Android Privacy-
    // toggle) перехватывается в `cmd`-арме ниже и мутирует этот loop-local
    // (читается только на receive-path, line ~2224 — не тянем &mut через
    // god-сигнатуру `handle_command`).
    let mut background_delivery = true;

    // MSGR-DELIVERY (SIM-FIND-8): зеркало `background_delivery` для ИСХОДЯЩИХ.
    // ВКЛ ⇒ delivery-тик досылает очередь и при свёрнутом приложении (запертом
    // DEK) — он пересылает сохранённый шифротекст, ключ ему не нужен. ВЫКЛ ⇒
    // повторы ждут возвращения в приложение. Отдельный тумблер (решение
    // 2026-07-25), дефолт ON; мутируется `NodeCommand::SetBackgroundResend`.
    let mut background_resend = true;

    // MSGR-PROFILE: self-профиль (display-name + status) в announce app_data.
    // `identity_name` фиксируется на старте; `profile_status` — loop-local,
    // мутируется `NodeCommand::SetProfileStatus` (перехват в cmd-арме ниже,
    // mirror `background_delivery`). `announce_app_data` = `profile::encode`,
    // пересобирается при смене статуса и используется ВСЕМИ announce-сайтами
    // (тик/propagation/PathRequest-reply/ResolveContact) ⇒ они байт-идентичны.
    // Источник статуса — Android ProfileStore (push после старта + при edit).
    //
    // ANNOUNCE-A5: пре-ключ в визитке — `None` (`prekey_len = 0`). Он весит
    // 1568 Б при 175 Б самого announce, а нужен ровно тем, кто уже собрался
    // нам писать, — то есть тем, кто и так тянет PQ-бандл (A3b кладёт пре-ключ
    // в него). Периодически вещать его всей округе значило бы вернуть на
    // провод девять десятых веса, который слайс и убирает.
    let mut profile_status = String::new();
    let mut announce_app_data = crate::profile::encode(&identity_name, &profile_status, None);

    // C-S3 SEC-8 anti-replay: in-memory NonceTracker (10k/1h) + persist
    // в `nonce_journal`. На boot восстанавливаем кэш за TTL (загружен в
    // boot-spawn_blocking выше) — captured-replay в окне TTL отлавливается
    // даже после рестарта.
    let mut nonce_tracker = crate::nonce_cache::NonceTracker::new();
    match nonce_load {
        Ok(entries) => {
            let n = entries.len();
            nonce_tracker.populate_from(entries);
            if n > 0 {
                info!(loaded = n, "nonce_journal: restored NonceCache on boot");
            }
        }
        Err(e) => warn!(error = %e, "nonce_journal load_recent failed (continuing)"),
    }
    let mut nonce_persist_tick = tokio::time::interval(Duration::from_millis(500));
    nonce_persist_tick.tick().await; // skip immediate

    // `PKT-F10b`: политика приёма в propagation-очередь (оплата + потолки)
    // + разобранный allow-список. Считается один раз на старте: конфиг за
    // время жизни цикла не меняется, а hex-разбор на каждый конверт был бы
    // работой на входящем пакете — ровно то, чего анти-спам избегает.
    let propagation_gate = crate::propagation::PropagationGate::from_config(&config.propagation);

    let deadline =
        (seconds > 0).then(|| tokio::time::Instant::now() + Duration::from_secs(seconds));

    // ANNOUNCE-A6: интервал визитки остаётся КОНСТАНТОЙ из конфига.
    // Адаптивный вариант (потолок покоя 240 с + ускорение до 60 с, пока есть
    // незавершённая работа с пирами) был реализован и ОТКАЧЕН по замеру:
    // при фиксированном N=15 доставка `ble_crowd` 0.503 [0.437..0.530] против
    // 0.467 [0.387..0.510] у плоских 240 с и 0.477 [0.383..0.607] у плоских
    // 60 с — три рукава полностью перекрываются, а эфир под визитки удваивался
    // (0.3% → 0.6%). На churn-сценах при том же интервале p95 сдвинулся с 89 с
    // до 85 с (churn_cold) и не сдвинулся вовсе на churn_direct/ring5:
    // возвращение пира чинит durable-очередь MSGR-DELIVERY, а не визитка.
    // Подробности и цена ошибки в методике — `plans/announce-redesign.md`
    // «Итог A6».
    let mut announce_tick = tokio::time::interval(self_announce_interval);

    let mut watchdog_tick = tokio::time::interval(WATCHDOG_MAX_SLEEP);

    // PKT-F7: watchdog Resource'а — ОТДЕЛЬНЫЙ таймер (см. доки
    // [`RESOURCE_WATCHDOG_PERIOD`]). Обе константы RNS были транскрибированы,
    // но цикл заводился один — на Link'овые 5 с.
    let mut resource_watchdog_tick = tokio::time::interval(RESOURCE_WATCHDOG_PERIOD);

    let mut path_gc_tick = tokio::time::interval(Duration::from_secs(PATH_GC_INTERVAL_SECS));
    path_gc_tick.tick().await; // skip immediate tick

    let mut outbox_tick =
        tokio::time::interval(Duration::from_secs(config.outbox.tick_interval_secs.max(1)));
    outbox_tick.tick().await;
    // MSGR-DELIVERY (SIM-FIND-8): политика надёжной доставки 1-1 — один раз из
    // конфига, дальше по значению (Copy) в send-путь и delivery-тик.
    let delivery_policy = DeliveryPolicy::from_config(&config.outbox);
    let mut proof_gc_tick = tokio::time::interval(Duration::from_secs(60));
    proof_gc_tick.tick().await;
    let mut ephemeral_tick = tokio::time::interval(Duration::from_secs(EPHEMERAL_SWEEP_SECS));
    ephemeral_tick.tick().await; // skip immediate (startup-sweep ниже)

    let mut announce_limiter = AnnounceRateLimiter::new(
        config.announce.capacity_bps,
        config.announce.rate_cap_percent,
        Duration::from_secs(config.announce.window_secs),
    );

    // SEC-10 carry: per-source incoming announce rate-limit. Срабатывает
    // ДО Ed25519-verify в `handle_incoming_announce` и ДО relay-broadcast —
    // иначе flood амплифицируется через verify-CPU и broadcast-IO.
    // Дефолты: 10/60s per source, до 4096 tracked sources (LRU-evict).
    let mut announce_per_source_rl = IncomingPerSourceLimiter::new();

    let mut tag_cache = TagCache::new();
    // SIM-FIND-13: подавление дублей relay'а LR — по хопам, как у Data и
    // announce. Прежнее окно 500 мс (SIM-FIND-4) петлю НЕ держало: копия
    // обходит меш дольше окна, и на замере `ble_sparse` r=30 394 оригинала LR
    // давали 530 тыс. ретрансляций (×1346, 72% эфира сцены).
    let mut lr_relay_dedup = PacketDedup::new(LR_RELAY_MEMORY_TTL);
    // SIM-FIND-10: подавление дублей relay'а Data. До этого Data релеился
    // вообще без dedup — единственным ограничителем был MAX_HOPS = 128, и в
    // топологии с циклами копия жила 128 ретрансляций (замер: 50% эфира).
    let mut data_relay_dedup = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
    // ANNOUNCE-A6: то же подавление для визиток. Их relay-арм был ЕДИНСТВЕННЫМ
    // без dedup: ограничивал его только per-originator кап 10/60s, то есть
    // каждый узел ретранслировал до десяти копий каждого автора в минуту.
    // Замер `ble_sparse` r=60 (relay_all, 30 узлов): 187-байтовая визитка ела
    // 12.4% эфира при интервале 240 с и 28.2% при 60 с — это дублирование, а
    // не размер. Прежний отрицательный результат по этой же гипотезе
    // (SIM-FIND-10) снят по посылке: он мерился на 7-килобайтной визитке,
    // которая по SIM-FIND-11 не доживала до размножения.
    let mut announce_relay_dedup = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
    // SIM-FIND-10: обратные пути для ответов, у которых НЕТ destination_hash и
    // которые поэтому нельзя маршрутизировать по path-table:
    //   link_table    — link_id пройденного LR → сосед, куда вернуть LinkProof;
    //   reverse_table — packet_hash пройденного Data → сосед, куда вернуть Proof.
    // Раньше оба шли флудом; LinkProof один давал 48% эфира.
    // PKT-F14: в записи не только сосед, но и адрес отвечающего — им проверяется
    // подпись вернувшегося LinkProof (без проверки транзит правил маршруты по
    // пакету, который подделывал любой слышавший LR).
    let mut link_table: ReversePathTable<LinkTransit<TransportAddr>> =
        ReversePathTable::new(REVERSE_PATH_TTL);
    // SIM-FIND-13 S2: путь Link'а под ВЕСЬ его трафик — отдельная таблица, а не
    // расширение `link_table`. Причина — замер: `Data` = 96% эфира плотной
    // сцены, и 100% этого Data адресовано `link_id` (`DataTarget::Single` —
    // ноль передач), то есть по path-table такой пакет не маршрутизируется в
    // принципе, а путь уже проложен handshake'ом.
    //
    // Почему НЕ переиспользована `link_table`: её запись ОДНОРАЗОВАЯ, и эта
    // одноразовость служит подавлением дублей ответа — первый LP забирает
    // запись, копии по петле дропаются. Трафику линка нужно ровно обратное:
    // запись обязана жить весь Link. Слив их в одну таблицу означал бы отдать
    // LP на амплификацию (у него своего дедупа нет), поэтому у LP поведение
    // осталось байт-в-байт прежним.
    let mut link_paths: LinkPathTable<TransportAddr> = LinkPathTable::new(LINK_PATH_TTL);
    let mut reverse_table: ReversePathTable<TransportAddr> =
        ReversePathTable::new(REVERSE_PATH_TTL);
    if config.transport.mode != TransportMode::Off {
        info!(mode = ?config.transport.mode, "transport relay enabled — forwarding packets");
    }

    let pathfinder_cfg = config.pathfinder;
    let mut pending_path: HashMap<[u8; ADDRESS_LEN], PendingResolve> = HashMap::new();
    // R4b-integ: исходящие Resource-Link'и в ожидании LinkProof + живые
    // per-Link Resource-контексты (initiator и responder, keyed by link_id).
    let mut pending_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingResourceLink> =
        HashMap::new();
    // P2-A.2: link_id → отложенная propagation-доставка (envelope+transient_id),
    // ждём LP получателя. Отдельно от `pending_links` (delete-on-proof, не outbox).
    let mut pending_delivery_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingDeliveryLink> =
        HashMap::new();
    // `PKT-F10d` G1: клиентское плечо синка — Link'и к propagation-ноде,
    // поднятые ради «забери мою почту». Ждут LP; после него переезжают в
    // `sync_links` (реестр незакрытого запроса на этом Link'е).
    let mut pending_sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingSyncLink> =
        HashMap::new();
    let mut sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState> = HashMap::new();
    let mut resource_links: HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext> =
        HashMap::new();
    // `PKT-F10b-UPLOAD-REJECT-SILENT`: чья отправка ушла Resource'ом по этому
    // Link'у — `(send_id, outbox_id)`.
    //
    // Карта нужна ровно потому, что привязка в `ResourceLinkContext`
    // (`outgoing_ids`) снимается РАНЬШЕ, чем приходит прикладной вердикт: на
    // Resource-proof `r.delivered` контекст удаляется целиком (см. арм
    // `outbox_mark_delivered` ниже). Proof — транспортный («байты у меня»),
    // отказ — прикладной («конверт не принят»), и первый обгоняет второй
    // всегда: оба рождаются из одного `on_link_packet`, но proof уходит на
    // сборке, а ingest происходит уже после неё. Без этой карты отказ прилетал
    // бы «ничей».
    //
    // Живёт столько же, сколько Link (чистится там же, где `resource_links`, —
    // LINKCLOSE и STALE-teardown), плюс снимается самим отказом.
    let mut tracked_uploads: HashMap<[u8; min_packet::LINK_ID_LEN], (String, i64)> = HashMap::new();
    // ANNOUNCE-A3b: идущие подтяжки PQ-бандла, keyed by link_id. Одна карта на
    // обе фазы (ждём LP → ждём Resource): снаружи это одна операция «получить
    // PQ-ключи пира», и её исход тоже один.
    let mut bundle_pulls: HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull> = HashMap::new();
    // ANNOUNCE-A5: расшифрованный LXMF от отправителя, чью личность ещё нечем
    // проверить, — ждёт его PQ-бандла. Один слот на адрес (свежий вытесняет
    // старый) и потолок на карту: это буфер первого контакта, а не очередь.
    let mut awaiting_sender_bundle: HashMap<[u8; ADDRESS_LEN], Vec<u8>> = HashMap::new();
    // ANNOUNCE-A5: оппортунистические отправки, придержанные до подтяжки
    // бандла адресата (шифровать нечем — ключ конверта солится адресом).
    // Разбирается на `PqBundleBound`.
    let mut blocked_sends: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
    // ANNOUNCE-A3b (сторона отвечающего): на каких Link'ах бандл уже отдан.
    // Повтор запроса на том же Link'е — идемпотентный no-op, а не вторая
    // передача 6.9 КБ: потерю чинит ARQ самого Resource'а, а не повторный
    // запрос (тот же урок, что SIM-FIND-4 про дубли LR/BUNDLE_REQUEST).
    // Живёт ровно столько же, сколько сам Link — чистится там же, где
    // `resource_links`.
    let mut bundle_served: std::collections::HashSet<([u8; min_packet::LINK_ID_LEN], u8)> =
        std::collections::HashSet::new();
    // A-S4c2: secure sessions (PQXDH→MLS) registry + outgoing-Link pre-state.
    let mut ratchet_registry = RatchetRegistry::new(my_lxmf_dest.hash);
    ratchet_registry.set_clock(clock);
    ratchet_registry.set_handshake_fail_fast(config.ratchet.handshake_fail_fast);
    ratchet_registry.set_handshake_stage_grace(std::time::Duration::from_secs(
        config.ratchet.handshake_stage_grace_secs,
    ));
    let mut pending_ratchet_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink> =
        HashMap::new();
    // S6-A4c: pre-Link PQ-handshake состояние (фрагментация + DoS-guard +
    // initiated-pending). Cookie-secret = свежий 32B на жизнь loop'а (ротация
    // = A4c-followup). Транспортный PQ-Link слой ортогонален ratchet/MLS
    // (in-tunnel PQXDH цел — advisor P1-B).
    let mut pq_link_state = {
        use rand::RngCore;
        let mut secret = [0u8; min_crypto::cookie::COOKIE_SECRET_LEN];
        rand::thread_rng().fill_bytes(&mut secret);
        crate::pq_link::PqLinkState::new(secret)
    };
    // A-S4c2-miss-resume: dest'ы с отложенным EstablishSecureSession, ждущие
    // path-resolution (MISS). Resume на AnnounceReceived; TTL-эвикт в тике.
    let mut pending_secure_establish: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant> =
        HashMap::new();
    // PQ-BODY-1 P1b: очередь 1-1 LXMF-сообщений, ждущих Established secure-MLS
    // сессии (флип дефолта: тело 1-1 = secure, fail-closed без opportunistic-
    // fallback). Ключ = dest_hash. Флашится в `secure_flush_tick` когда сессия
    // Established; establish-timeout → Failed. Каналы/группы сюда НЕ попадают
    // (перехват только при channel_id_hex==None).
    let mut pending_secure_send: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> =
        HashMap::new();
    // PKT-F19: сессия только что поднялась ⇒ прогнать delivery-тик, не дожидаясь
    // его периода. `pending_secure_send` — быстрый путь только для сообщений
    // МОЛОЖЕ `SECURE_SEND_ESTABLISH_TTL`; всё, что этот TTL уже выселил в
    // durable-очередь, до этого ждало 10-секундного `outbox_tick`, а с ростом
    // `attempts` — и вовсе backoff'а до часа. Первый контакт по длинному пути
    // как раз выходит за 30 с (две последовательные подтяжки PQ-бандла), то
    // есть выселяются ВСЕ сообщения первого контакта.
    let mut delivery_kick = false;
    // GROUP-FS F4: MLS-группы registry создан и
    // восстановлен (sealed mls_groups → active GroupEntry) в boot-spawn_blocking
    // выше — без этой проводки группы не переживают рестарт узла. Skip-
    // tombstone / skip-corrupt policy: warn-log + продолжаем.
    match group_restore {
        Ok(0) => {}
        Ok(n) => tracing::info!(restored = n, "GROUP restored active sessions from store"),
        Err(e) => {
            warn!(error = %e, "GROUP restore_from_store failed (SQL-level); continuing fresh")
        }
    }
    let mut group_pending_tick = tokio::time::interval(Duration::from_secs(60));
    group_pending_tick.tick().await; // skip immediate
    let mut kp_req_retry_tick = tokio::time::interval(KP_REQ_RETRY_INTERVAL);
    kp_req_retry_tick.tick().await; // skip immediate
    let mut blocked_pull_tick = tokio::time::interval(BLOCKED_SEND_PULL_KICK);
    // `A5-PULL-STARTS-ON-A-TIMER`: первый тик НЕ съедаем — он и есть ранний
    // старт (арм всё равно закрыт условием, пока очередь пуста). `Delay`, а не
    // дефолтный `Burst`: пока арм выключен, таймер не опрашивается, дедлайн
    // уходит в прошлое, и `Burst` отдал бы пачку пропущенных тиков подряд —
    // столько же лишних проходов по очереди.
    blocked_pull_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut path_retry_tick = tokio::time::interval(Duration::from_millis(PATH_RETRY_TICK_MS));
    path_retry_tick.tick().await; // skip immediate fire
                                  // PKT-F15: чужие path-request'ы, на которые мы собираемся ответить из своей
                                  // таблицы, — `target_hash → когда отвечать`. Пауза (`PATH_REQUEST_GRACE`)
                                  // нужна, потому что в меше путь знают ВСЕ соседи разом: без неё они
                                  // ответили бы одной вспышкой. Запись снимается, как только визитка этого
                                  // адресата услышана — неважно, ответил ли сосед или объявился сам адресат.
                                  // Гонять отдельный таймер незачем: тик `path_retry_tick` (500 мс) уже
                                  // подходящей частоты, а его несинхронность между узлами работает как
                                  // джиттер и помогает одному ответу выиграть у остальных.
    let mut pending_path_answers: HashMap<[u8; ADDRESS_LEN], std::time::Instant> = HashMap::new();
    // PQ-BODY-1 P1b: flush-тик очереди отложенных secure 1-1 сообщений.
    let mut secure_flush_tick = tokio::time::interval(Duration::from_millis(SECURE_FLUSH_TICK_MS));
    secure_flush_tick.tick().await; // skip immediate fire

    // Stage-4 Phase 3c: startup replay — поднимаем outbox после рестарта.
    // resurrect_in_flight + list_pending + emit Queued + process_outbox_row
    // на каждой строке. Запускается synchronously до главного `select!` —
    // первый `outbox_tick` подхватит хвост, если > 256 строк.
    replay_outbox_at_startup(clock, &mut store, &transport, &events_tx).await;

    // MSGR-EPHEMERAL (E1b-node): on-open sweep — сообщения, истёкшие пока
    // узел был выключен, удаляются сразу при старте (не висят до первого
    // периодического тика). Зеркалит идиому startup-replay выше. PROD-ASYNC-
    // BLOCKING-IO: DELETE-sweep в отдельном spawn_blocking (owned-Store-move) —
    // порядок purge-ПОСЛЕ-replay сохранён (истёкший pending-outbox
    // обрабатывается replay'ем до удаления, как в исходнике).
    let (store_back, purge_res) = tokio::task::spawn_blocking(move || {
        let r = store.purge_expired(clock.unix_ms_i64());
        (store, r)
    })
    .await
    .expect("ephemeral on-open purge spawn_blocking panicked");
    let mut store = store_back;
    match purge_res {
        Ok(n) if n > 0 => tracing::debug!(purged = n, "MSGR-EPHEMERAL on-open sweep"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "ephemeral on-open purge failed"),
    }

    loop {
        let deadline_fut = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        };

        let cancel_fut = async {
            match shutdown.as_ref() {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        let cmd_fut = async {
            match commands.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending::<Option<NodeCommand>>().await,
            }
        };

        tokio::select! {
                                            _ = announce_tick.tick() => {
                                                let raw = crate::handlers::announce_wire_observed(
                                                    &build_self_announce(&me, &announce_app_data, &my_lxmf_dest),
                                                    "self-tick",
                                                );
                                                let bytes = raw.len() as u64;
                                                let now = clock.now();
                                                if !announce_limiter.can_send(now, bytes) {
                                                    tracing::warn!(
                                                        bytes_in_window = announce_limiter.bytes_in_window(now),
                                                        "announce rate-cap hit, skipping self-announce"
                                                    );
                                                } else {
                                                    let n = transport.broadcast(raw).await;
                                                    if n > 0 {
                                                        announce_limiter.record_sent(now, bytes);
                                                        tracing::debug!(receivers = n, "self-announce broadcast");
                                                    } else {
                                                        tracing::trace!("self-announce: no peers connected");
                                                    }
                                                }
                                                // 2b-3d: propagation-нода также анонсит свой `lxmf.propagation`
                                                // dest — иначе клиенты не узнают её destination-hash для
                                                // `node_dest_hex`. Тот же rate-cap (announce_limiter общий).
                                                // `PKT-F10d` G6: `app_data` тут — визитка УЗЛА, а не профиль
                                                // пользователя (цена штампа, флаг работы, имя).
                                                if let Some(prop_dest) = &my_propagation_dest {
                                                    let pn_app_data = propagation_app_data(
                                                        &config.propagation, &identity_name, clock,
                                                    );
                                                    let praw =
                                                        crate::handlers::announce_wire_observed(
                                                            &build_self_announce(&me, &pn_app_data, prop_dest),
                                                            "propagation-tick",
                                                        );
                                                    let pbytes = praw.len() as u64;
                                                    let pnow = clock.now();
                                                    if !announce_limiter.can_send(pnow, pbytes) {
                                                        tracing::warn!(
                                                            "announce rate-cap hit, skipping propagation self-announce"
                                                        );
                                                    } else {
                                                        let pn = transport.broadcast(praw).await;
                                                        if pn > 0 {
                                                            announce_limiter.record_sent(pnow, pbytes);
                                                            tracing::debug!(
                                                                receivers = pn,
                                                                "propagation self-announce broadcast"
                                                            );
                                                        }
                                                    }
                                                }
                                            }

                                            cmd = cmd_fut => {
                                                if let Some(command) = cmd {
                                                    // FT-net4 bug-2/7 (M3): тоггл живёт как loop-local
                                                    // (мутируется только здесь, читается на receive-path) —
                                                    // перехватываем до dispatch, не протягивая &mut через
                                                    // god-сигнатуру handle_command.
                                                    if let NodeCommand::SetBackgroundDelivery { enabled } = command {
                                                        background_delivery = enabled;
                                                        info!(enabled, "FT-net4: background_delivery toggle применён");
                                                        continue;
                                                    }
                                                    // MSGR-DELIVERY: тумблер досылки исходящих в фоне
                                                    // (mirror SetBackgroundDelivery — loop-local, читается
                                                    // только delivery-тиком).
                                                    if let NodeCommand::SetBackgroundResend { enabled } = command {
                                                        background_resend = enabled;
                                                        info!(enabled, "MSGR-DELIVERY: background_resend toggle применён");
                                                        continue;
                                                    }
                                                    // `PKT-F10d` G1: «забери мою почту». Перехват здесь,
                                                    // а не в `handle_command`, — тому нужны ещё две
                                                    // loop-local вещи (`config.propagation` и карта
                                                    // sync-Link'ов), а его сигнатура и без того god-.
                                                    if let NodeCommand::SyncPropagation = command {
                                                        begin_propagation_sync(
                                                            my_lxmf_dest.hash,
                                                            &config.propagation,
                                                            &path_table,
                                                            &mut store,
                                                            &transport,
                                                            &events_tx,
                                                            &mut pending_sync_links,
                                                        )
                                                        .await;
                                                        continue;
                                                    }
                                                    // MSGR-DELIVERY: ручной повтор — воскрешаем строку
                                                    // очереди; отправит ближайший delivery-тик тем же
                                                    // путём, что и оригинал (без понижения транспорта).
                                                    if let NodeCommand::ResendOutbox { send_id } = command {
                                                        let now_ms = clock.unix_ms_i64();
                                                        match store.outbox_revive_for_resend(&send_id, now_ms) {
                                                            Ok(Some(id)) => {
                                                                info!(outbox_id = id, %send_id,
                                                                    "MSGR-DELIVERY: ручной повтор — строка воскрешена");
                                                                emit(&events_tx, NodeEvent::SendReceipt {
                                                                    send_id,
                                                                    status: SendStatus::Queued,
                                                                });
                                                            }
                                                            Ok(None) => {
                                                                // Строки нет либо она уже доставлена —
                                                                // повторять нечего (не ошибка: пользователь
                                                                // мог нажать на устаревшем экране).
                                                                debug!(%send_id,
                                                                    "MSGR-DELIVERY: повтор без подходящей строки");
                                                            }
                                                            Err(e) => warn!(error = %e, %send_id,
                                                                "MSGR-DELIVERY: повтор не удался"),
                                                        }
                                                        continue;
                                                    }
                                                    // MSGR-PROFILE: обновить self-статус → пересобрать
                                                    // announce_app_data (mirror SetBackgroundDelivery: loop-local,
                                                    // перехват до god-сигнатуры handle_command). Следующий
                                                    // announce-тик несёт новый статус.
                                                    if let NodeCommand::SetProfileStatus { status } = command {
                                                        profile_status = status;
                                                        announce_app_data = crate::profile::encode(
                                                            &identity_name,
                                                            &profile_status,
                                                            None,
                                                        );
                                                        info!(
                                                            status_len = profile_status.len(),
                                                            "MSGR-PROFILE: self-статус обновлён"
                                                        );
                                                        continue;
                                                    }
                                                    // OPT-2-followup: MLS encrypt + CAS-save уходят в
                                                    // spawn_blocking, которому нужны owned Store/RatchetRegistry
                                                    // — недостижимо через &mut в god-сигнатуре handle_command.
                                                    // Перехват до dispatch (mirror SetBackgroundDelivery),
                                                    // владение возвращается из хелпера.
                                                    if let NodeCommand::SendLxmfSecure {
                                                        send_id,
                                                        recipient_hash,
                                                        title,
                                                        content,
                                                        ttl_secs,
                                                        reply_quote,
                                                        image,
                                                        files,
                                                    } = command
                                                    {
                                                        let (st, reg) = handle_send_secure(
                                clock,
                                                            send_id,
                                                            recipient_hash,
                                                            title,
                                                            content,
                                                            ttl_secs,
                                                            reply_quote,
                                                            image,
                                                            files,
                                                            &me,
                                                            store,
                                                            ratchet_registry,
                                                            &link_registry,
                                                            &transport,
                                                            &events_tx,
                                                            // Explicit P1a-путь outbox-строки не заводит
                                                            // ⇒ ни истории, ни повтора (UI на него больше
                                                            // не ходит — шлёт через SendLxmf).
                                                            None,
                                                            None,
                                                            delivery_policy,
                                                            &mut resource_links,
                                                        )
                                                        .await;
                                                        store = st;
                                                        ratchet_registry = reg;
                                                        continue;
                                                    }
                                                    // C1: DekUnlock — drain spool'а после unlock тяжёлый
                                                    // (blocking-IO на каждую строку) ⇒ уносится в spawn_blocking
                                                    // с owned-Store-move (недостижимо через &mut в god-сигнатуре
                                                    // handle_command). Перехват до dispatch (mirror
                                                    // SendLxmfSecure), владение Store возвращается из хелпера.
                                                    if let NodeCommand::DekUnlock { dek } = command {
                                                        store = handle_dek_unlock(dek, Arc::clone(&me), store, &events_tx).await;
                                                        continue;
                                                    }
                                                    // PQ-BODY-1 P1b: флип дефолта — тело 1-1 (channel_id_hex==None)
                                                    // роутится через secure-MLS (fail-closed, БЕЗ opportunistic-
                                                    // fallback). Channel-посты (channel_id_hex==Some) проваливаются
                                                    // в handle_command → прежний opportunistic путь (отдельный
                                                    // namespace, целы). Перехват здесь — mirror SendLxmfSecure:
                                                    // secure-send нужен owned Store/RatchetRegistry для spawn_blocking
                                                    // encrypt (недостижимо через &mut god-сигнатуры handle_command).
                                                    if let NodeCommand::SendLxmf {
                                                        channel_id_hex: None,
                                                        ..
                                                    } = &command
                                                    {
                                                        let NodeCommand::SendLxmf {
                                                            send_id,
                                                            recipient_hash,
                                                            title,
                                                            content,
                                                            ttl_secs,
                                                            reply_quote,
                                                            image,
                                                            files,
                                                            ..
                                                        } = command
                                                        else {
                                                            unreachable!("подтверждено паттерном выше")
                                                        };
                                                        let (st, reg) = handle_send_lxmf_secure_routed(
                                clock,
                                                            send_id,
                                                            recipient_hash,
                                                            title,
                                                            content,
                                                            ttl_secs,
                                                            reply_quote,
                                                            image,
                                                            files,
                                                            &me,
                                                            store,
                                                            ratchet_registry,
                                                            &link_registry,
                                                            &transport,
                                                            &events_tx,
                                                            &mut pending_secure_send,
                                                            &mut pending_ratchet_links,
                                                            &mut bundle_pulls,
                                                            &mut pending_secure_establish,
                                                            &path_table,
                                                            delivery_policy,
                                                            &mut resource_links,
                                                        )
                                                        .await;
                                                        store = st;
                                                        ratchet_registry = reg;
                                                        continue;
                                                    }
                                                    handle_command(
                                clock,
                                                        command,
                                                        &me,
                                                        &announce_app_data,
                                                        &my_lxmf_dest,
                                                        &mut announce_limiter,
                                                        &mut path_table,
                                                        &mut store,
                                                        &transport,
                                                        &events_tx,
                                                        &mut pending_path,
                                                        &mut pending_links,
                                                        &mut pending_ratchet_links,
                                                        &mut bundle_pulls,
                                                        &mut pending_secure_establish,
                                                        &mut ratchet_registry,
                                                        &mut group_registry,
                                                        &pathfinder_cfg,
                                                        &mut pq_link_state,
                                                        &mut blocked_sends,
                                                    ).await;
                                                }
                                            }

                                            _ = kp_req_retry_tick.tick() => {
                                                // ANNOUNCE-A5: повтор kp_req по незакрытым
                                                // приглашениям. Первое сообщение новому
                                                // собеседнику заведомо не проверяется (он знает
                                                // нас только по слим-визитке и сперва тянет наш
                                                // бандл), поэтому одноразовый kp_req терял бы
                                                // группу молча.
                                                let now_ms = clock.unix_ms_i64();
                                                let due = group_registry.pending_invites_due(
                                                    now_ms,
                                                    KP_REQ_RETRY_INTERVAL.as_millis() as i64,
                                                );
                                                let now_f64 = clock.unix_secs_f64();
                                                for (peer_hash, group_id) in due {
                                                    let Some(entry) = path_table.get(&peer_hash) else {
                                                        continue;
                                                    };
                                                    let recipient_pub = entry.public_identity.clone();
                                                    // A5: без бандла адресата конверт не откроется —
                                                    // сперва подтяжка, kp_req уйдёт следующим тиком.
                                                    if !recipient_pub.is_pq_bound() {
                                                        if let PqReadiness::NeedsBundle(core_pub) =
                                                            pq_readiness(&peer_hash, &path_table, &store)
                                                        {
                                                            // Мы его приглашаем — значит будем ему писать.
                                                            let noted = note_prekey_intent(
                                                                &store, peer_hash, PullIntent::ToSend,
                                                            );
                                                            initiate_bundle_pull(
                                                                peer_hash, core_pub,
                                                                PqBundleWant::Verify, noted,
                                                                &transport,
                                                                &mut bundle_pulls, &events_tx,
                                                            )
                                                            .await;
                                                        }
                                                        continue;
                                                    }
                                                    let signed_lxmf =
                                                        min_lxmf::build_kp_request(&me, peer_hash, now_f64);
                                                    send_opportunistic(
                                                        &transport, peer_hash, &recipient_pub, &signed_lxmf, &mut blocked_sends,
                                                        &events_tx,)
                                                    .await;
                                                    tracing::debug!(
                                                        peer = %hex::encode(peer_hash),
                                                        group = %hex::encode(&group_id),
                                                        "A5: повтор kp_req по pending-invite"
                                                    );
                                                }

                                                // ANNOUNCE-A5: члены наших групп — это список
                                                // тех, кому мы ОБЯЗАНЫ уметь написать
                                                // оппортунистически (commit'ы, Welcome-relay,
                                                // роли, блокировки), а после слима для этого
                                                // нужен их PQ-бандл. Подтягиваем заранее и
                                                // здесь же: иначе fan-out упирался бы в
                                                // непривязанного соседа и молча пропускался, а
                                                // повода подтянуть у нас бы не возникло —
                                                // отправка сама себя отменяла бы.
                                                // Список ограничен размером групп; подтяжка
                                                // идемпотентна по пиру.
                                                for cred in group_registry.all_other_member_credentials() {
                                                    let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                                                        path_table.destinations().find_map(|(d, entry)| {
                                                            (entry.public_identity.sign_pub_bytes().as_slice()
                                                                == cred.as_slice())
                                                            .then(|| (*d, entry.public_identity.clone()))
                                                        });
                                                    let Some((dest_hash, member_pub)) = resolved else {
                                                        continue;
                                                    };
                                                    if member_pub.is_pq_bound() {
                                                        continue;
                                                    }
                                                    if let PqReadiness::NeedsBundle(core_pub) =
                                                        pq_readiness(&dest_hash, &path_table, &store)
                                                    {
                                                        // Fan-out member_block — наше исходящее.
                                                        let noted = note_prekey_intent(
                                                            &store, dest_hash, PullIntent::ToSend,
                                                        );
                                                        initiate_bundle_pull(
                                                            dest_hash, core_pub,
                                                            PqBundleWant::Verify, noted,
                                                            &transport,
                                                            &mut bundle_pulls, &events_tx,
                                                        )
                                                        .await;
                                                    }
                                                }
                                            }

                                            // `A5-PULL-STARTS-ON-A-TIMER`: свой двигатель очереди
                                            // придержанных отправок. Условие арма — «есть кого
                                            // тянуть, и по нему ещё не тянем»: в покое таймер не
                                            // опрашивается, а как только `send_opportunistic`
                                            // придержала первую отправку, подтяжка стартует на
                                            // ближайшей итерации, а не через
                                            // `KP_REQ_RETRY_INTERVAL`.
                                            _ = blocked_pull_tick.tick(),
                                                if blocked_send_needs_pull(&blocked_sends, &bundle_pulls) => {
                                                drive_blocked_sends(
                                                    &mut blocked_sends,
                                                    &mut bundle_pulls,
                                                    &path_table,
                                                    &mut store,
                                                    &transport,
                                                    &events_tx,
                                                )
                                                .await;
                                            }

                                            _ = group_pending_tick.tick() => {
                                                // GROUP-FS F4: prune expired pending-invites (TTL=1h).
                                                // На каждый expired эмитим GroupMemberInviteFailed —
                                                // UI рисует «не удалось пригласить X».
                                                let now_ms = clock.unix_ms_i64();
                                                let expired = group_registry.gc_expired_pending(now_ms);
                                                for (member_source_hash, group_id) in expired {
                                                    emit(
                                                        &events_tx,
                                                        NodeEvent::GroupMemberInviteFailed {
                                                            group_id,
                                                            member_source_hash,
                                                            reason: "pending-invite TTL expired".into(),
                                                        },
                                                    );
                                                }

                                                // GROUP-FS F6 S3: retry outstanding fan-out'ов + expire +
                                                // GC буфера. Retry: для каждого outstanding с last_sent_ms
                                                // ≥60s назад — lookup target_cred → path_table → fan-out
                                                // повтор (mirror F6 S2 send-path). Expire: outstanding
                                                // старше 1h → GroupMemberInviteFailed{reason=ack-timeout}.
                                                let (retries, expired_fanouts) =
                                                    group_registry.tick_outstanding(now_ms);
                                                for retry in retries {
                                                    let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                                                        path_table.destinations().find_map(|(d, entry)| {
                                                            (entry.public_identity.sign_pub_bytes().as_slice()
                                                                == retry.target_cred.as_slice())
                                                                .then(|| (*d, entry.public_identity.clone()))
                                                        });
                                                    let Some((dest_hash, member_pub)) = resolved else {
                                                        tracing::debug!(
                                                            cred = %hex::encode(&retry.target_cred),
                                                            group = %hex::encode(&retry.group_id),
                                                            "F6 S3 retry: no path для target — skip (next tick попробует ещё)",
                                                        );
                                                        continue;
                                                    };
                                                    // GROUP-WIRE-NO-SIZE-GATE: повторять отправку
                                                    // поля, которое `encode_payload` вырежет по
                                                    // cap'у, значит каждый тик класть в эфир
                                                    // пустой meta-LXMF. Пропускаем и говорим.
                                                    let signed_lxmf = match &retry.kind {
                                                        crate::group_session::FanoutKind::Welcome(w)
                                                            if (w.len() as u64) > min_lxmf::MAX_WELCOME_BYTES =>
                                                        {
                                                            warn!(
                                                                group = %hex::encode(&retry.group_id),
                                                                welcome_len = w.len(),
                                                                cap = min_lxmf::MAX_WELCOME_BYTES,
                                                                "GROUP-WIRE-NO-SIZE-GATE: retry Welcome за cap'ом — skip",
                                                            );
                                                            continue;
                                                        }
                                                        crate::group_session::FanoutKind::Commit(c)
                                                            if (c.len() as u64) > min_lxmf::MAX_COMMIT_BYTES =>
                                                        {
                                                            warn!(
                                                                group = %hex::encode(&retry.group_id),
                                                                commit_len = c.len(),
                                                                cap = min_lxmf::MAX_COMMIT_BYTES,
                                                                "GROUP-WIRE-NO-SIZE-GATE: retry Commit за cap'ом — skip",
                                                            );
                                                            continue;
                                                        }
                                                        // SEC-1-P1b: повтор идёт от owner'а (outstanding
                                                        // fan-out'ы заводит только add_member) ⇒ anchor
                                                        // пересобирается тем же ключом. Без него получатель
                                                        // fail-closed отбросил бы каждый повтор.
                                                        crate::group_session::FanoutKind::Welcome(w) => {
                                                            min_lxmf::build_mls_welcome_anchored(
                                                                &me, dest_hash, clock.unix_ms_i64() as f64 / 1000.0, w,
                                                                &me.public_hybrid_bytes(),
                                                                &me.sign(&welcome_owner_anchor_msg(w)),
                                                            )
                                                        }
                                                        crate::group_session::FanoutKind::Commit(c) => {
                                                            min_lxmf::build_mls_commit(
                                                                &me, dest_hash, clock.unix_ms_i64() as f64 / 1000.0, c,
                                                            )
                                                        }
                                                    };
                                                    send_opportunistic(&transport, dest_hash, &member_pub, &signed_lxmf, &mut blocked_sends, &events_tx).await;
                                                    tracing::debug!(
                                                        peer = %hex::encode(dest_hash),
                                                        group = %hex::encode(&retry.group_id),
                                                        kind = match retry.kind {
                                                            crate::group_session::FanoutKind::Welcome(_) => "welcome",
                                                            crate::group_session::FanoutKind::Commit(_) => "commit",
                                                        },
                                                        "F6 S3 retry: fan-out повтор",
                                                    );
                                                }
                                                for expired in expired_fanouts {
                                                    // target_cred хранит sign_pub новых членов — для UI
                                                    // mapping'а на dest_hash используем path_table. Если
                                                    // path пропал → шлём всё-нули dest (UI отрисует как
                                                    // «неизвестно», что честно: мы не знаем кого именно).
                                                    let member_source_hash: [u8; ADDRESS_LEN] = path_table
                                                        .destinations()
                                                        .find_map(|(d, entry)| {
                                                            (entry.public_identity.sign_pub_bytes().as_slice()
                                                                == expired.target_cred.as_slice())
                                                                .then_some(*d)
                                                        })
                                                        .unwrap_or([0u8; ADDRESS_LEN]);
                                                    emit(
                                                        &events_tx,
                                                        NodeEvent::GroupMemberInviteFailed {
                                                            group_id: expired.group_id,
                                                            member_source_hash,
                                                            reason: "commit-ack-timeout".into(),
                                                        },
                                                    );
                                                }
                                                let dropped = group_registry.gc_expired_buffered(now_ms);
                                                if dropped > 0 {
                                                    tracing::debug!(
                                                        dropped,
                                                        "GROUP-FS F6 S3: gc_expired_buffered дропнул stale ct'ы",
                                                    );
                                                }
                                            }

                                            _ = path_retry_tick.tick() => {
                                                // `QUEUE-2`: снять показания транспорта. Отдельного
                                                // таймера не заводим намеренно — `ffi_lifecycle`
                                                // чувствителен к длине стартового пути, а частота
                                                // 500 мс для монотонного счётчика избыточна и так.
                                                if let Some(sink) = &events_tx {
                                                    sink.note_transport_dropped_frames(
                                                        transport.dropped_frames(),
                                                    );
                                                }

                                                drive_pending_path(
                                                    &mut pending_path,
                                                    &pathfinder_cfg,
                                                    &mut store,
                                                    &transport,
                                                    &events_tx,
                                                ).await;

                                                // PKT-F15: подошедшие по grace ответы на чужие
                                                // path-request'ы. Ответ строится ЗДЕСЬ, а не при
                                                // приёме запроса: за время паузы таблица могла
                                                // обновиться, и отдавать надо свежее, что есть.
                                                // Эфир ограничен тем же `announce_limiter`, что и
                                                // собственные визитки: ответ — такая же визитка на
                                                // проводе, и отдельного бюджета у неё быть не должно.
                                                let now_pa = clock.now();
                                                let due: Vec<[u8; ADDRESS_LEN]> = pending_path_answers
                                                    .iter()
                                                    .filter(|(_, at)| now_pa >= **at)
                                                    .map(|(t, _)| *t)
                                                    .collect();
                                                for target in due {
                                                    pending_path_answers.remove(&target);
                                                    let answer = crate::relay::path_answer_from_table(
                                                        &min_packet::PathRequest {
                                                            target_hash: target,
                                                            tag: [0u8; min_packet::TAG_LEN],
                                                            // Спрашивающего здесь уже нет: гейт
                                                            // «запросивший = наш next_hop» отработал
                                                            // при приёме, где `transport_id` был.
                                                            transport_id: None,
                                                            hops: 0,
                                                        },
                                                        path_table.get(&target),
                                                        our_transport_id,
                                                    );
                                                    let crate::relay::PathAnswer::Send(wire) = answer else {
                                                        tracing::debug!(
                                                            target = %hex::encode(target),
                                                            "F15: за время grace отвечать стало нечем",
                                                        );
                                                        continue;
                                                    };
                                                    let bytes = wire.len() as u64;
                                                    if !announce_limiter.can_send(now_pa, bytes) {
                                                        tracing::debug!(
                                                            target = %hex::encode(target),
                                                            "F15: ответ на path-request скушан rate-cap'ом",
                                                        );
                                                        continue;
                                                    }
                                                    let n = transport.broadcast(wire).await;
                                                    announce_limiter.record_sent(now_pa, bytes);
                                                    tracing::debug!(
                                                        target = %hex::encode(target),
                                                        receivers = n,
                                                        "F15: ответили на чужой path-request из своей таблицы",
                                                    );
                                                }

                                                // R4b-integ: pending_links TTL — LP не пришёл за
                                                // `lp_wait` → honest Failed (НЕ висим вечно;
                                                // урок G1/G2 live_links). PKT-F16: окно своё у
                                                // каждой записи, по расстоянию до адресата.
                                                let now = tokio::time::Instant::now();
                                                let expired: Vec<[u8; min_packet::LINK_ID_LEN]> = pending_links
                                                    .iter()
                                                    .filter(|(_, pl)| {
                                                        now.duration_since(pl.created_at) > pl.lp_wait
                                                    })
                                                    .map(|(k, _)| *k)
                                                    .collect();
                                                for link_id in expired {
                                                    if let Some(pl) = pending_links.remove(&link_id) {
                                                        if let Some(sink) = events_tx.as_ref() {
                                                            sink.note_link_proof_timeout();
                                                        }
                                                        info!(
                                                            send_id = %pl.send_id,
                                                            link_id = %hex::encode(link_id),
                                                            waited_s = pl.lp_wait.as_secs(),
                                                            "R4b-integ: LinkProof timeout → отправка не удалась"
                                                        );
                                                        // PKT-F9: строку очереди этот исход НЕ хоронит.
                                                        fail_upload_attempt(
                                                            &store,
                                                            &events_tx,
                                                            pl.outbox_id,
                                                            pl.send_id,
                                                            "Resource-Link handshake timeout",
                                                            "Resource-Link handshake timeout (no LinkProof)",
                                                        );
                                                    }
                                                }
                                                // P2-A.2: pending_delivery_links TTL — получатель не
                                                // прислал LP за `lp_wait` → дропаем Link. Конверт
                                                // ОСТАЁТСЯ в propagation-store (ретрай на след. announce);
                                                // нет outbox — нет Failed-эмита (мы relay, не sender).
                                                let expired_dl: Vec<[u8; min_packet::LINK_ID_LEN]> = pending_delivery_links
                                                    .iter()
                                                    .filter(|(_, dl)| {
                                                        now.duration_since(dl.created_at) > dl.lp_wait
                                                    })
                                                    .map(|(k, _)| *k)
                                                    .collect();
                                                for link_id in expired_dl {
                                                    if let Some(dl) = pending_delivery_links.remove(&link_id) {
                                                        if let Some(sink) = events_tx.as_ref() {
                                                            sink.note_link_proof_timeout();
                                                        }
                                                        info!(
                                                            tid = %hex::encode(&dl.transient_id),
                                                            link_id = %hex::encode(link_id),
                                                            waited_s = dl.lp_wait.as_secs(),
                                                            "P2-A.2: delivery LinkProof timeout → drop Link (envelope retained)"
                                                        );
                                                    }
                                                }
                                                // `PKT-F10d` G1: sync-Link не поднялся за `lp_wait`.
                                                // Хоронить нечего — почта осталась на ноде; но
                                                // молчать нельзя, иначе UI ждёт вечно.
                                                let expired_sync: Vec<[u8; min_packet::LINK_ID_LEN]> = pending_sync_links
                                                    .iter()
                                                    .filter(|(_, sl)| {
                                                        now.duration_since(sl.created_at) > sl.lp_wait
                                                    })
                                                    .map(|(k, _)| *k)
                                                    .collect();
                                                for link_id in expired_sync {
                                                    if let Some(sl) = pending_sync_links.remove(&link_id) {
                                                        if let Some(sink) = events_tx.as_ref() {
                                                            sink.note_link_proof_timeout();
                                                        }
                                                        info!(
                                                            link_id = %hex::encode(link_id),
                                                            waited_s = sl.lp_wait.as_secs(),
                                                            "PKT-F10d G1: нода не ответила на LR — синк не начался"
                                                        );
                                                        emit(&events_tx, NodeEvent::PropagationSyncState {
                                                            status: crate::events::PropagationSyncStatus::Failed {
                                                                reason: "нода не ответила на Link-request".into(),
                                                            },
                                                        });
                                                    }
                                                }
                                                // `PKT-F10d-G1-SYNC-NO-TIMEOUT`: Link поднялся,
                                                // запрос ушёл — и нода замолчала. Слот `awaiting`
                                                // снимался ТОЛЬКО по LINKCLOSE от неё и по
                                                // разобранному ответу, поэтому молчание держало
                                                // клиента в незакрытом синке навсегда: `Failed` не
                                                // эмитился, а UI «забери мою почту» висел без
                                                // исхода. Своё окно на фазу, потому что хоронить
                                                // по-прежнему нечего (почта осталась на ноде) —
                                                // но сказать обязаны.
                                                let expired_sync_req: Vec<[u8; min_packet::LINK_ID_LEN]> = sync_links
                                                    .iter()
                                                    .filter(|(_, st)| {
                                                        now.duration_since(st.awaiting_since) > st.response_wait
                                                    })
                                                    .map(|(k, _)| *k)
                                                    .collect();
                                                for link_id in expired_sync_req {
                                                    if let Some(st) = sync_links.remove(&link_id) {
                                                        info!(
                                                            link_id = %hex::encode(link_id),
                                                            waited_s = st.response_wait.as_secs(),
                                                            "PKT-F10d G1: нода приняла Link, но на запрос не ответила"
                                                        );
                                                        emit(&events_tx, NodeEvent::PropagationSyncState {
                                                            status: crate::events::PropagationSyncStatus::Failed {
                                                                reason: "нода не ответила на запрос почты".into(),
                                                            },
                                                        });
                                                    }
                                                }
                                                // ANNOUNCE-A3b: подтяжка бандла не уложилась в
                                                // PQ_BUNDLE_PULL_TTL (LP не пришёл ЛИБО бандл не
                                                // доехал). Одно окно на обе фазы: наружу это один
                                                // исход — ключей нет. Честный Failed, чтобы A4 мог
                                                // отличить «ещё нет» от «не будет».
                                                let expired_bp: Vec<[u8; min_packet::LINK_ID_LEN]> = bundle_pulls
                                                    .iter()
                                                    .filter(|(_, p)| p.expired(now))
                                                    .map(|(k, _)| *k)
                                                    .collect();
                                                for link_id in expired_bp {
                                                    if let Some(p) = bundle_pulls.remove(&link_id) {
                                                        // SIM-FIND-13-S3: чем именно кончилась
                                                        // смерть — Link не поднялся ЛИБО бандл не
                                                        // доехал, и во втором случае сколько
                                                        // part'ов выброшено. Посылка «почти
                                                        // собранные 7 КБ» проверяема только так.
                                                        let discarded = match p.phase {
                                                            BundlePullPhase::AwaitingLinkProof(_) => None,
                                                            BundlePullPhase::AwaitingBundle { .. } => Some(
                                                                resource_links
                                                                    .get(&link_id)
                                                                    .map(|r| r.incoming_parts())
                                                                    .unwrap_or((0, 0)),
                                                            ),
                                                        };
                                                        if let Some(sink) = events_tx.as_ref() {
                                                            sink.note_pq_bundle_pull_timeout(discarded);
                                                        }
                                                        info!(
                                                            peer = %hex::encode(p.peer),
                                                            link_id = %hex::encode(link_id),
                                                            discarded_parts = ?discarded,
                                                            "A3b: PQ-bundle pull timeout"
                                                        );
                                                        emit(&events_tx, NodeEvent::PqBundleFailed {
                                                            dest_hash: p.peer,
                                                            reason: "bundle pull timeout".to_string(),
                                                        });
                                                    }
                                                }
                                                // SIM-FIND-13-S3: повтор ЗАПРОСА бандла с тем же
                                                // backoff'ом, что у LR. Запрос — 26 Б в одном
                                                // Link-пакете, и он был одноразовым: замер дал
                                                // 23% ушедших запросов, не дошедших до пира, а
                                                // цена каждого — целое окно молчания и подтяжка
                                                // заново. Повтор безопасен по конструкции:
                                                // отвечающий отдаёт бандл один раз на Link
                                                // (`bundle_served`), поэтому дубль запроса — no-op
                                                // (SIM-FIND-4), а не второй Resource на 6.9 КБ.
                                                // Повторяем ТОЛЬКО пока не пришёл ADV: как только
                                                // передача началась, дыры лечит ARQ Resource'а.
                                                for (link_id, bp) in bundle_pulls.iter_mut() {
                                                    let BundlePullPhase::AwaitingBundle {
                                                        req_wire,
                                                        last_req_sent,
                                                        attempts,
                                                    } = &mut bp.phase
                                                    else {
                                                        continue;
                                                    };
                                                    let adv_arrived = resource_links
                                                        .get(link_id)
                                                        .map(|r| r.incoming_parts().1 > 0)
                                                        .unwrap_or(false);
                                                    if adv_arrived {
                                                        continue;
                                                    }
                                                    if lr_retransmit_due(now, *last_req_sent, *attempts) {
                                                        let pkt = DataPacket::new_for_link(
                                                            *link_id,
                                                            req_wire.clone(),
                                                            min_packet::CONTEXT_PQ_BUNDLE_REQ,
                                                        );
                                                        transport.broadcast(pkt.to_bytes()).await;
                                                        *attempts += 1;
                                                        *last_req_sent = now;
                                                        tracing::debug!(
                                                            peer = %hex::encode(bp.peer),
                                                            attempt = *attempts,
                                                            "SIM-FIND-13-S3: PQ-bundle request retransmit"
                                                        );
                                                    }
                                                }
                                                // SIM-FIND-6: LR-ретрансмит с backoff 1s/2s/4s
                                                // внутри RATCHET_LINK_TTL. Лечит дроп LR
                                                // напрямую и дроп LP косвенно (ре-LR с тем же
                                                // link_id → идемпотентный responder ре-шлёт LP).
                                                for prl in pending_ratchet_links.values_mut() {
                                                    if lr_retransmit_due(now, prl.last_lr_sent, prl.attempts) {
                                                        transport.broadcast(prl.lr_wire.clone()).await;
                                                        prl.attempts += 1;
                                                        prl.last_lr_sent = now;
                                                        tracing::debug!(
                                                            dest = %hex::encode(prl.peer_dest_hash),
                                                            attempt = prl.attempts,
                                                            "SIM-FIND-6: LR retransmit"
                                                        );
                                                    }
                                                }
                                                // SIM-FIND-6: ретрансмит handshake-стадий поверх
                                                // живого Link'а (BUNDLE/RESPONSE/WELCOME).
                                                for act in ratchet_registry.tick_retransmits(clock.now()) {
                                                    let RatchetAction::SendOnLink {
                                                        link_id,
                                                        wrapper_flags,
                                                        plain,
                                                    } = act
                                                    else {
                                                        continue;
                                                    };
                                                    let (Some(link_key), Some(dir)) = (
                                                        link_registry.derived_key(&link_id),
                                                        link_registry.get(&link_id).map(|s| s.role.tx_dir()),
                                                    ) else {
                                                        continue;
                                                    };
                                                    let wrapped = wrap_for_ratchet(
                                                        &plain, &link_id, dir, wrapper_flags, &link_key,
                                                    );
                                                    let pkt = DataPacket::new_for_link(
                                                        link_id, wrapped, min_packet::CONTEXT_RATCHET,
                                                    );
                                                    transport.broadcast(pkt.to_bytes()).await;
                                                    tracing::debug!(
                                                        link_id = %hex::encode(link_id),
                                                        "SIM-FIND-6: handshake-stage retransmit"
                                                    );
                                                }
                                                // A-S4c2: pending_ratchet_links TTL — LP не пришёл
                                                // → SecureSessionFailed.
                                                let expired_rl: Vec<[u8; min_packet::LINK_ID_LEN]> = pending_ratchet_links
                                                    .iter()
                                                    .filter(|(_, prl)| {
                                                        now.duration_since(prl.created_at) > prl.lp_wait
                                                    })
                                                    .map(|(k, _)| *k)
                                                    .collect();
                                                for link_id in expired_rl {
                                                    if let Some(prl) = pending_ratchet_links.remove(&link_id) {
                                                        if let Some(sink) = events_tx.as_ref() {
                                                            sink.note_link_proof_timeout();
                                                        }
                                                        tracing::debug!(
                                                            dest = %hex::encode(prl.peer_dest_hash),
                                                            waited_s = prl.lp_wait.as_secs(),
                                                            restore = prl.restore.is_some(),
                                                            "PKT-F16: окно ожидания LinkProof истекло"
                                                        );
                                                        if prl.restore.is_some() {
                                                            // A-S1 S3c: restore-LR не получил LP — у responder'а нет
                                                            // matching persisted state (wiped / vanilla peer) и он
                                                            // silent-drop'нул. Fallback на свежий vanilla BUNDLE
                                                            // (allow_restore=false ⇒ нет повторного restore → нет
                                                            // петли; vanilla-timeout даст честный Failed).
                                                            match PublicIdentity::from_bytes(
                                                                &prl.pending.responder_long_term_pub,
                                                            ) {
                                                                Ok(recipient_pub) => {
                                                                    info!(
                                                                        dest = %hex::encode(prl.peer_dest_hash),
                                                                        "A-S1 S3c: restore-LR timeout → vanilla BUNDLE fallback"
                                                                    );
                                                                    let hops = crate::link_budget::hops_to(
                                                                        &prl.peer_dest_hash,
                                                                        Some(&path_table),
                                                                        Some(&store),
                                                                    );
                                                                    initiate_ratchet_link(
                                                                        prl.peer_dest_hash,
                                                                        recipient_pub,
                                                                        &me,
                                                                        &mut ratchet_registry,
                                                                        &transport,
                                                                        &mut pending_ratchet_links,
                                                                        &events_tx,
                                                                        &mut store,
                                                                        false,
                                                                        hops,
                                                                    )
                                                                    .await;
                                                                }
                                                                Err(e) => {
                                                                    warn!(error = %e,
                                                                        "restore fallback: bad responder pub — Failed");
                                                                    emit(&events_tx, NodeEvent::SecureSessionFailed {
                                                                        dest_hash: prl.peer_dest_hash,
                                                                        reason: "ratchet Link handshake timeout (no LinkProof)"
                                                                            .into(),
                                                                    });
                                                                }
                                                            }
                                                        } else {
                                                            emit(&events_tx, NodeEvent::SecureSessionFailed {
                                                                dest_hash: prl.peer_dest_hash,
                                                                reason: "ratchet Link handshake timeout (no LinkProof)".into(),
                                                            });
                                                        }
                                                    }
                                                }
                                                // A-S4c2-miss-resume: path не резолвился за TTL → честный Failed
                                                // (вместо вечного ожидания resolve, который не придёт).
                                                let expired_se: Vec<[u8; ADDRESS_LEN]> = pending_secure_establish
                                                    .iter()
                                                    .filter(|(_, started)| {
                                                        now.duration_since(**started) > RATCHET_ESTABLISH_PATH_TTL
                                                    })
                                                    .map(|(k, _)| *k)
                                                    .collect();
                                                for dest_hash in expired_se {
                                                    pending_secure_establish.remove(&dest_hash);
                                                    emit(&events_tx, NodeEvent::SecureSessionFailed {
                                                        dest_hash,
                                                        reason: "no path к peer (PathRequest timeout)".into(),
                                                    });
                                                }
                                                // A-S4c2: gc_expired эвиктит Pending* старше RATCHET_PENDING_TTL
                                                // ЛИБО исчерпавшие ретрансмиты стадии
                                                // (`COLD-START-STALL-UNDER-LOSS`).
                                                let now_std = clock.now();
                                                let expired_sessions = ratchet_registry.gc_expired(now_std);
                                                for (dest_hash, why) in expired_sessions {
                                                    match why {
                                                        crate::ratchet_session::ExpiredBy::Ttl => {
                                                            emit(&events_tx, NodeEvent::SecureSessionFailed {
                                                                dest_hash,
                                                                reason: "ratchet handshake timeout (>30s без завершения)"
                                                                    .into(),
                                                            });
                                                        }
                                                        // `COLD-START-STALL-UNDER-LOSS`: стадия сдалась, но это
                                                        // не отказ — очередь тут же поднимет новую попытку.
                                                        // `SecureSessionFailed` доезжает до Android и печатает
                                                        // тост «Secure session: …», то есть ошибка на экране
                                                        // появлялась бы РОВНО там, где переустановка успешна.
                                                        crate::ratchet_session::ExpiredBy::StageExhausted => {
                                                            tracing::debug!(
                                                                dest = %hex::encode(dest_hash),
                                                                "COLD-START: стадия handshake'а исчерпала \
                                                                 ретрансмиты — запись снята под новую попытку"
                                                            );
                                                        }
                                                    }
                                                }
                                                // `COLD-START-STALL-UNDER-LOSS`: часть снятых выше умерла
                                                // не по TTL, а по исчерпанию ретрансмитов стадии.
                                                if let Some(sink) = events_tx.as_ref() {
                                                    sink.set_ratchet_hs_exhausted(
                                                        ratchet_registry.hs_exhausted(),
                                                    );
                                                }
                                            }

                                            _ = watchdog_tick.tick() => {
                                                let actions = link_registry.tick(clock.now());
                                                for action in actions {
                                                    match action {
                                                        link_state::TickAction::SendKeepalive { link_id } => {
                                                            // RNS-2: initiator-side keepalive probe (0xFF).
                                                            // Peer-responder ответит echo 0xFE → наш
                                                            // last_inbound освежится; мёртвый peer промолчит
                                                            // → STALE → teardown. Mirror Link.py:846-851.
                                                            let Some(key) = link_registry.derived_key(&link_id)
                                                            else { continue };
                                                            match link_state::build_keepalive_packet(link_id, &key) {
                                                                Ok(pkt) => {
                                                                    let _ = transport.broadcast(pkt.to_bytes()).await;
                                                                    link_registry.note_keepalive_sent(
                                                                        &link_id, clock.now(),
                                                                    );
                                                                    tracing::debug!(
                                                                        link_id = %hex::encode(link_id),
                                                                        "keepalive probe sent");
                                                                }
                                                                Err(e) => {
                                                                    warn!(error = %e,
                                                                        "build_keepalive_packet failed");
                                                                }
                                                            }
                                                        }
                                                        link_state::TickAction::SendTeardown { link_id, derived_key, dir } => {
                                                            match link_state::build_linkclose_packet(link_id, &derived_key, dir) {
                                                                Ok(pkt) => {
                                                                    info!(link_id = %hex::encode(link_id),
                                                                        "Link STALE → teardown");
                                                                    let _ = transport.broadcast(pkt.to_bytes()).await;
                                                                }
                                                                Err(e) => {
                                                                    warn!(error = %e, "build_linkclose_packet failed");
                                                                }
                                                            }
                                                            // R4b-integ lifetime-sync: Link мёртв →
                                                            // незавершённые исходящие Resource'ы не
                                                            // доедут. Чистим контекст + honest Failed
                                                            // (UI не виснет; advisor-обязательно),
                                                            // отметку «бандл отдан», незакрытый `/get`,
                                                            // привязку заливки и secure-сессию.
                                                            //
                                                            // `LINK-COUNT-UNCAPPED`: та же уборка, что
                                                            // на LINKCLOSE и на вытеснении капом —
                                                            // ОДНОЙ функцией. Три рукописные копии и
                                                            // разошлись: в LINKCLOSE-копии не хватало
                                                            // `resource_links`, и это была утечка,
                                                            // которую уже некому подобрать.
                                                            forget_link_satellites(
                                                                &link_id,
                                                                &mut resource_links,
                                                                &mut bundle_served,
                                                                &mut sync_links,
                                                                &mut tracked_uploads,
                                                                &mut ratchet_registry,
                                                                &store,
                                                                &events_tx,
                                                                "STALE",
                                                            );
                                                        }
                                                    }
                                                }
                                            }

                                            _ = resource_watchdog_tick.tick() => {
                                                // RESOURCE-RETRY (roadmap §2.2): tick всех Resource-Link
                                                // сессий — пере-REQ потерянных part'ов + fail зависших
                                                // transfer'ов (faithful-bounded watchdog port).
                                                //
                                                // PKT-F7: СВОЙ таймер, не `watchdog_tick`. У RNS два
                                                // watchdog'а с разными периодами (`Resource.py:137` = 1 с,
                                                // `Link.py:108` = 5 с), и деления таймаутов Resource'а на
                                                // окна по 6 с (`PART_RTX_TIMEOUT`) хватает только при
                                                // опросе раз в секунду: тик реже периода лишь округляет
                                                // дедлайн ВВЕРХ до кратного себе.
                                                let res_now = clock.unix_secs_f64();
                                                for (link_id, rctx) in resource_links.iter_mut() {
                                                    // RNS-C2-S3b: освежить link-RTT (LRRTT мог прийти после
                                                    // создания контекста) ⇒ новые transfer'ы возьмут адаптивный
                                                    // part-rtx-таймаут вместо консервативного ASSUMED_RTT.
                                                    rctx.set_rtt(link_registry.rtt(link_id));
                                                    // PKT-F1: политика стуков по proof'у — из конфига узла
                                                    // (тем же путём, что RTT: единственные две точки, где
                                                    // драйвер вообще говорит с Resource-сессией).
                                                    rctx.set_proof_knocks(config.resource.proof_knocks);
                                                    let rt = rctx.tick(res_now);
                                                    // S1b: всё, что tick шлёт — timeout-повтор (re-REQ /
                                                    // re-send), считаем в retransmit-метрику.
                                                    if let Some(sink) = &events_tx {
                                                        sink.note_resource_retransmits(rt.sends.len() as u64);
                                                        sink.note_resource_proof_knocks(rt.proof_knocks);
                                                        // PKT-F20: из чего именно состоит этот повтор —
                                                        // REQ по молчанию и отказы приёма. Оконные REQ
                                                        // сюда не попадают по построению: их порождает
                                                        // маршрутизация, а не тик.
                                                        sink.note_resource_arq(
                                                            rt.timeout_requests, 0, rt.gave_up,
                                                        );
                                                        sink.note_resource_tx_readvertised(
                                                            rt.readvertised,
                                                        );
                                                    }
                                                    for (ctx, payload) in rt.sends {
                                                        let pkt = DataPacket::new_for_link(*link_id, payload, ctx);
                                                        transport.broadcast(pkt.to_bytes()).await;
                                                    }
                                                    for (sid, oid) in rt.failed {
                                                        // PKT-F9: молчание получателя = провал попытки,
                                                        // а не приговор строке очереди.
                                                        fail_upload_attempt(
                                                            &store,
                                                            &events_tx,
                                                            oid,
                                                            sid,
                                                            "Resource retry timeout (peer silent)",
                                                            "Resource transfer timed out (no proof)",
                                                        );
                                                    }
                                                }
                                            }

                                            _ = path_gc_tick.tick() => {
                                                let evicted = path_table.gc(clock.now(), path_ttl);
                                                if evicted > 0 {
                                                    info!(evicted, remaining = path_table.len(),
                                                        "path-table GC: evicted stale entries");
                                                }
                                            }

                                            _ = outbox_tick.tick() => {
                                                // Forward-looking: в steady-state startup-replay уже забрал
                                                // все pending+due строки, и `handle_command` оставляет новые
                                                // в `in_flight` сразу после broadcast. outbox_tick'у есть
                                                // что делать только когда какой-то будущий путь (transport
                                                // failure retry, manual resurrect через UI) положит row
                                                // обратно в `pending` с просроченным `next_attempt_at_ms`.
                                                let now_ms = clock.unix_ms_i64();
                                                match store.outbox_list_pending(now_ms, 64) {
                                                    Ok(entries) => {
                                                        for entry in entries {
                                                            if pending_path.contains_key(&entry.dest_hash) {
                                                                // BUG-1: строка в активной path-резолюции —
                                                                // её жизненным циклом владеет drive_pending_path
                                                                // (resume на Announce / NoPath на исчерпании).
                                                                // Убийство empty-payload здесь = ложный
                                                                // Failed{lost-during-resolution}. Skip — startup
                                                                // replay (pending_path пуст) не затронут.
                                                                continue;
                                                            }
                                                            let send_id = entry.send_id.clone()
                                                                .unwrap_or_else(generate_replay_send_id);
                                                            process_outbox_row(
                clock,
                                                                entry, send_id, &mut store, &transport, &events_tx,
                                                            ).await;
                                                        }
                                                    }
                                                    Err(e) => warn!(error = %e, "outbox_list_pending failed on tick"),
                                                }
                                                // MSGR-DELIVERY (SIM-FIND-8): очередь secure 1-1 живёт в
                                                // `in_flight` (её строки opportunistic-путь трогать не
                                                // должен) ⇒ отдельный проход по неподтверждённым.
                                                let (st, reg, needs_establish) = delivery_tick(
                                                    clock, delivery_policy, background_resend, &me,
                                                    store, ratchet_registry, &link_registry,
                                                    &transport, &events_tx, &mut resource_links,
                                                    &path_table, &config.propagation, &mut pending_links,
                                                )
                                                .await;
                                                store = st;
                                                ratchet_registry = reg;
                                                // PKT-F19: строка ждёт, сессии нет — поднять её ЗДЕСЬ.
                                                // Раньше повторный establish запускал только входящий
                                                // announce адресата, и он пропадал впустую, если
                                                // заставал в реестре ещё не собранный gc-тиком мёртвый
                                                // `Pending*` (`start_initiator` → `AlreadyInFlight`).
                                                // Условие — то же, что на announce-пути, чтобы не
                                                // заводить второй handshake к тому же пиру.
                                                for dest in needs_establish {
                                                    let in_flight = pending_secure_establish
                                                        .contains_key(&dest)
                                                        || pending_ratchet_links.values().any(|p| {
                                                            p.peer_dest_hash == dest
                                                        });
                                                    if in_flight
                                                        || ratchet_registry.is_established(&dest)
                                                    {
                                                        continue;
                                                    }
                                                    begin_secure_establish(
                                                        dest,
                                                        &me,
                                                        &mut ratchet_registry,
                                                        &transport,
                                                        &mut pending_ratchet_links,
                                                        &mut bundle_pulls,
                                                        &events_tx,
                                                        &mut store,
                                                        &path_table,
                                                        true,
                                                    )
                                                    .await;
                                                }
                                            }

                                            _ = secure_flush_tick.tick() => {
                                                // PQ-BODY-1 P1b: flush очереди отложенных secure 1-1 сообщений.
                                                // (1) dest'ы, ставшие Established → дреним очередь через
                                                // handle_send_secure (size-gate + MLS encrypt + Link-broadcast,
                                                // owned Store/registry move-return — тот же путь, что opt-in
                                                // SendLxmfSecure). (2) записи старше SECURE_SEND_ESTABLISH_TTL и
                                                // всё ещё не Established → из RAM-карты выбрасываются, а строка
                                                // очереди ОСТАЁТСЯ (`MSGR-DELIVERY`/`SIM-FIND-8`, см. код ветки
                                                // ниже): «не доставлено» решает только TTL очереди. Прежний
                                                // `Failed` + `mark_dead` здесь и давал «45/45 потеряно» в
                                                // churn-сценариях. Fail-closed остаётся в силе — opportunistic-
                                                // fallback'а для тела 1-1 нет.
                                                // TTL(30s) > path(15s)+LP(10s у СОСЕДА), поэтому
                                                // покрывает и restore→vanilla fallback-ретрай (даём handshake'у
                                                // дозреть). PKT-F16: у дальнего пира окно LP растёт по хопам и
                                                // сумма перестаёт помещаться — см. док SECURE_SEND_ESTABLISH_TTL.
                                                if !pending_secure_send.is_empty() {
                                                    let ready: Vec<[u8; ADDRESS_LEN]> = pending_secure_send
                                                        .keys()
                                                        .filter(|d| ratchet_registry.is_established(d))
                                                        .copied()
                                                        .collect();
                                                    for dest in ready {
                                                        let Some(queue) = pending_secure_send.remove(&dest) else {
                                                            continue;
                                                        };
                                                        for item in queue {
                                                            let (st, reg) = handle_send_secure(
                                clock,
                                                                item.send_id,
                                                                dest,
                                                                item.title,
                                                                item.content,
                                                                item.ttl_secs,
                                                                item.reply_quote,
                                                                item.image,
                                                                item.files,
                                                                &me,
                                                                store,
                                                                ratchet_registry,
                                                                &link_registry,
                                                                &transport,
                                                                &events_tx,
                                                                Some(item.outbox_id),
                                                                Some(item.wire_ts),
                                                                delivery_policy,
                                                                &mut resource_links,
                                                            )
                                                            .await;
                                                            store = st;
                                                            ratchet_registry = reg;
                                                        }
                                                    }
                                                    let now = tokio::time::Instant::now();
                                                    let expired: Vec<[u8; ADDRESS_LEN]> = pending_secure_send
                                                        .iter()
                                                        .filter(|(d, q)| {
                                                            !ratchet_registry.is_established(d)
                                                                && q.iter().any(|i| {
                                                                    now.duration_since(i.enqueued_at)
                                                                        > SECURE_SEND_ESTABLISH_TTL
                                                                })
                                                        })
                                                        .map(|(d, _)| *d)
                                                        .collect();
                                                    for dest in expired {
                                                        let Some(queue) = pending_secure_send.remove(&dest) else {
                                                            continue;
                                                        };
                                                        // P3-C.2: получатель офлайн (secure establish timeout).
                                                        // Известен статич. ML-KEM пре-ключ + настроена propagation-
                                                        // нода? → PQ офлайн-конверт на ноду (fail-closed PQ, НЕ
                                                        // classic opportunistic).
                                                        let target = offline_target(dest, &path_table, &store, &config.propagation);
                                                        // `BUNDLE-B-LAZY-PULL`: отказ офлайн-плеча теперь
                                                        // НАЗВАН. Раньше все причины схлопывались в `None`
                                                        // и наружу выходил один `debug!` «establish не
                                                        // успел» — по нему нельзя было отличить «ноды нет»
                                                        // от «пре-ключа нет», а лечения у них разные.
                                                        if let Err(why) = target.as_ref() {
                                                            if *why == OfflineDecline::NoPrekey {
                                                                if let Some(sink) = events_tx.as_ref() {
                                                                    sink.note_offline_seal_no_prekey();
                                                                }
                                                            }
                                                            info!(
                                                                peer = %hex::encode(dest),
                                                                reason = why.as_str(),
                                                                queued = queue.len(),
                                                                "офлайн-плечо не собрано — сообщение ждёт прямого пути",
                                                            );
                                                        }
                                                        for item in queue {
                                                            if let Ok(t) = target.as_ref() {
                                                                let pushed = try_pq_offline_propagation(
                                                                    item.offline_body(),
                                                                    dest,
                                                                    t.node_hash,
                                                                    &t.node_identity,
                                                                    &t.recipient_pub,
                                                                    &t.recipient_ek,
                                                                    &me,
                                                                    &mut store,
                                                                    &transport,
                                                                    &events_tx,
                                                                    &mut pending_links,
                                                                    &config.propagation,
                                                                    t.node_stamp_cost,
                                                                )
                                                                .await;
                                                                if pushed {
                                                                    continue;
                                                                }
                                                            }
                                                            // MSGR-DELIVERY (SIM-FIND-8): раньше здесь было
                                                            // mark_dead + Failed — сообщение умирало через
                                                            // 30 секунд только потому, что адресат ещё не
                                                            // появился в сети. Это и давало «45/45 потеряно»
                                                            // в churn-сценариях. Теперь строка остаётся в
                                                            // долговременной очереди (она уже in_flight):
                                                            // delivery-тик поднимет сессию по announce
                                                            // адресата и дошлёт, а «не доставлено»
                                                            // наступит только по TTL очереди.
                                                            // Из памяти запись уходит — тело живёт в строке.
                                                            debug!(
                                                                outbox_id = item.outbox_id,
                                                                peer = %hex::encode(dest),
                                                                "MSGR-DELIVERY: establish не успел — сообщение остаётся в очереди",
                                                            );
                                                        }
                                                    }
                                                }
                                                // PKT-F19: сессия поднялась ⇒ дожать durable-очередь
                                                // здесь, а не через период `outbox_tick`. Флаг, а не
                                                // безусловный прогон: SELECT'ы по outbox четыре раза
                                                // в секунду на телефоне — цена без повода.
                                                if delivery_kick {
                                                    delivery_kick = false;
                                                    let (st, reg, _needs) = delivery_tick(
                                                        clock, delivery_policy, background_resend, &me,
                                                        store, ratchet_registry, &link_registry,
                                                        &transport, &events_tx, &mut resource_links,
                                                        &path_table, &config.propagation,
                                                        &mut pending_links,
                                                    )
                                                    .await;
                                                    store = st;
                                                    ratchet_registry = reg;
                                                }
                                            }

                                            _ = ephemeral_tick.tick() => {
                                                match store.purge_expired(clock.unix_ms_i64()) {
                                                    Ok(n) if n > 0 => {
                                                        tracing::debug!(purged = n, "MSGR-EPHEMERAL sweep")
                                                    }
                                                    Ok(_) => {}
                                                    Err(e) => warn!(error = %e, "ephemeral purge failed"),
                                                }
                                            }

                                            _ = nonce_persist_tick.tick() => {
                                                // C-S3c: async-batched persist + periodic gc для NonceTracker.
                                                let now = clock.unix_ms_i64();
                                                let pending = nonce_tracker.drain_pending();
                                                if !pending.is_empty() {
                                                    if let Err(e) = store.nonce_journal_append_batch(&pending) {
                                                        warn!(error = %e, "nonce_journal append_batch failed");
                                                    }
                                                }
                                                nonce_tracker.evict_expired(now);
                                                if let Err(e) = store
                                                    .nonce_journal_purge_expired(now, crate::nonce_cache::DEFAULT_TTL_MS)
                                                {
                                                    warn!(error = %e, "nonce_journal purge_expired failed");
                                                }
                                            }

                                            _ = proof_gc_tick.tick() => {
                                                let now = clock.unix_ms_i64();
                                                match store.proof_gc(now) {
                                                    Ok(n) if n > 0 => tracing::debug!(removed = n, "proof_index GC"),
                                                    Ok(_) => {}
                                                    Err(e) => warn!(error = %e, "proof_gc failed"),
                                                }
                                                if config.propagation.enabled {
                                                    // LXMF MESSAGE_EXPIRY = 30 дней.
                                                    const PROP_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
                                                    match store.propagation_gc(now, PROP_TTL_MS) {
                                                        Ok(n) if n > 0 => {
                                                            tracing::debug!(removed = n, "propagation_queue GC")
                                                        }
                                                        Ok(_) => {}
                                                        Err(e) => warn!(error = %e, "propagation_gc failed"),
                                                    }
                                                }
                                                // `PREKEY-WANTED-NEVER-EXPIRES`: протухшие отметки намерения.
                                                // Гейт части Б и без уборки их не пропустит (он смотрит на
                                                // возраст), но «я собирался написать по этому адресу» —
                                                // per-peer метаданные, и держать их вечно незачем. Cutoff
                                                // берём с оси `min_store::now_ms()` — той же, которой отметку
                                                // ставит `note_prekey_intent`, а НЕ с `clock`, как соседние
                                                // GC в этом тике: под `Clock::virtual_paused` это разные оси
                                                // со сдвигом в произвольную сторону (сегодняшняя sim-эпоха
                                                // `SIM_WALL_EPOCH_MS` отстаёт от системных часов, то есть
                                                // cutoff по `clock` не удалял бы НИЧЕГО, а срок годности
                                                // молча стал бы бесконечным — ровно та беда, что чинится).
                                                match store.prekey_wanted_gc(min_store::now_ms(), PREKEY_WANTED_TTL_MS) {
                                                    Ok(n) if n > 0 => tracing::debug!(removed = n, "prekey_wanted GC"),
                                                    Ok(_) => {}
                                                    Err(e) => warn!(error = %e, "prekey_wanted_gc failed"),
                                                }
                                                // PROD-STORE-RETENTION: growth-cap на таблицы сообщений (gc-fns
                                                // были реализованы ранее, но не вызывались — tick-wiring).
                                                for (table, res) in [
                                                    ("inbox", store.inbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
                                                    ("outbox", store.outbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
                                                    ("group_inbox", store.group_inbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
                                                ] {
                                                    match res {
                                                        Ok(n) if n > 0 => {
                                                            tracing::debug!(table, removed = n, "retention GC")
                                                        }
                                                        Ok(_) => {}
                                                        Err(e) => warn!(error = %e, table, "retention GC failed"),
                                                    }
                                                }
                                            }

                                            ev = transport.recv() => {
                                                let Some(event) = ev else { return Ok(()) };
                                                match event {
                                                    TransportEvent::PeerConnected(addr) => {
                                                        info!(?addr, "peer connected");
                                                        emit(&events_tx, NodeEvent::PeerConnected { addr });
                                                    }
                                                    TransportEvent::PeerDisconnected(addr) => {
                                                        info!(?addr, "peer disconnected");
                                                        emit(&events_tx, NodeEvent::PeerDisconnected { addr });
                                                    }
                                                    TransportEvent::Packet { from, packet } => {
                                                        // SEC-10: pre-verify rate-limit на announce per
                                                        // transport-source. Гасим CPU-вектор (Ed25519-verify) и
                                                        // IO-вектор (relay-broadcast) ещё до dispatch'а. Не
                                                        // ограничивает Data/PathRequest/Link* — у них свои
                                                        // защиты (proof_index, tag_cache, LinkRegistry).
                                                        if let IncomingPacket::Announce(a) = &*packet {
                                                            // P0: считаем ДО лимитера — базис доли служебного трафика.
                                                            if let Some(sink) = &events_tx {
                                                                sink.note_announce_rx();
                                                            }
                                                            // SIM-FIND-5: гибрид per-neighbor + per-originator
                                                            // (destination_hash парсится pre-verify бесплатно).
                                                            if !announce_per_source_rl.allow(
                                                                from,
                                                                a.destination_hash,
                                                                clock.now(),
                                                            ) {
                                                                tracing::trace!(?from, "SEC-10: announce rate-limited per-source");
                                                                if let Some(sink) = &events_tx {
                                                                    sink.note_announce_suppressed();
                                                                }
                                                                continue;
                                                            }
                                                        }
                                                        if config.transport.mode != TransportMode::Off {
                                                            let now = clock.now();
                                                            match &*packet {
                                                                IncomingPacket::Announce(a) => {
                                                                    // ANNOUNCE-A6 (SEC-ANNOUNCE-RELAY-PREVERIFY):
                                                                    // ретранслируем только то, что проверили. До A5
                                                                    // порядок был обратным осознанно — визитка несла
                                                                    // ML-DSA-подпись, и verify до релея сам становился
                                                                    // CPU-усилителем. После слима в визитке остался
                                                                    // Ed25519, и причина порядка ушла вместе с
                                                                    // PQ-материалом.
                                                                    //
                                                                    // Ключ берём ТОЛЬКО из RAM (`store = None`): на
                                                                    // пути релея синхронное чтение SQLite стоило бы
                                                                    // дороже самой проверки, а известные пиры и так
                                                                    // подняты в PathTable warm-up'ом. Знаем пира ⇒
                                                                    // подделка на его адрес не уезжает дальше нас
                                                                    // (`DestinationMismatch`); не знаем ⇒ проверяется
                                                                    // подпись, и мусор без ключа не размножается.
                                                                    let known = crate::pq_bundle_session::bound_identity(
                                                                        &a.destination_hash, &path_table, None,
                                                                    );
                                                                    match relay_announce(
                                                                        a,
                                                                        our_transport_id,
                                                                        known.as_ref().and_then(|id| id.mldsa_public()),
                                                                        &mut announce_relay_dedup,
                                                                        now,
                                                                    ) {
                                                                        AnnounceRelay::Send { wire, hops } => {
                                                                            let n = transport
                                                                                .broadcast_except(from, wire)
                                                                                .await;
                                                                            tracing::debug!(?from, hops, recipients = n,
                                                                                "relayed Announce");
                                                                            // P0: цена флуда — 1 релей × n получателей.
                                                                            if let Some(sink) = &events_tx {
                                                                                sink.note_announce_relayed(n as u64);
                                                                            }
                                                                        }
                                                                        AnnounceRelay::Unverified(e) => tracing::debug!(?from, error = %e,
                                                                            "A6: announce не прошёл verify — не ретранслируем"),
                                                                        AnnounceRelay::Duplicate => tracing::trace!(?from,
                                                                            "A6: дубль announce в окне релея, drop"),
                                                                        AnnounceRelay::HopLimit => tracing::trace!(?from,
                                                                            "announce исчерпал счётчик хопов, drop"),
                                                                        AnnounceRelay::PathResponse => tracing::trace!(?from,
                                                                            "PATH-RESPONSE: ответ на чужой path-request не ретранслируем"),
                                                                    }
                                                                }
                                                                IncomingPacket::Data(d) => {
                                                                    if let Some(r) = prepare_relayed_data(d, our_transport_id) {
                                                                        let wire = r.to_bytes();
                                                                        // SIM-FIND-10: identity пакета
                                                                        // relay-инвариантна (hops и
                                                                        // transport_id вне хеша), поэтому
                                                                        // вернувшаяся по петле копия даёт
                                                                        // тот же ключ. Решение — по `hops`
                                                                        // ПРИНЯТОГО пакета (`d.hops`, не
                                                                        // `r.hops`): петля всегда прошла
                                                                        // больше хопов, ретрансмит — столько
                                                                        // же, сколько оригинал.
                                                                        let id = min_packet::compute_packet_hash(&wire);
                                                                        let fresh = match id {
                                                                            Some(h) => data_relay_dedup.try_record(h, d.hops, now),
                                                                            // Хеш не считается только на
                                                                            // битом буфере — не релеим.
                                                                            None => false,
                                                                        };
                                                                        if fresh {
                                                                            // Обратный путь для будущего
                                                                            // PROOF: он адресован
                                                                            // packet_hash'ем и иначе
                                                                            // маршрутизируется только флудом.
                                                                            if let Some(h) = id {
                                                                                reverse_table.record(h, from, now);
                                                                            }
                                                                            // SIM-FIND-13 S2: пакет Link'а идёт
                                                                            // по проложенному handshake'ом
                                                                            // пути. Это 96% эфира плотной
                                                                            // сцены при усилении ≈ числу узлов:
                                                                            // флуд работал штатно, дорога была
                                                                            // сама конструкция.
                                                                            //
                                                                            // НЕТ ПУТИ ⇒ ДРОП, не флуд. Мы не
                                                                            // на цепочке этого Link'а: цепочку
                                                                            // проложили те узлы, через которые
                                                                            // прошёл LR и вернулся LP, и
                                                                            // только они знают обе стороны.
                                                                            // Фолбэк в широковещание выглядит
                                                                            // безопаснее, но ЗАМЕРЕН и
                                                                            // отвергнут: с ним каждый
                                                                            // не-цепочный узел продолжал
                                                                            // флудить, усиление оставалось ≈ N,
                                                                            // и механизм не давал ничего
                                                                            // (406..480 кадров/сообщение против
                                                                            // 412..491 без него).
                                                                            match r.target.as_link() {
                                                                                Some(link_id) => {
                                                                                    match link_paths.next_hop(link_id, &from, now) {
                                                                                        Some(via) => match transport.send_to(via, wire).await {
                                                                                            Ok(()) => tracing::debug!(?from, ?via,
                                                                                                hops = r.hops, "relayed Data (link path)"),
                                                                                            Err(e) => tracing::debug!(?via, error = %e,
                                                                                                "Data link-path send failed"),
                                                                                        },
                                                                                        None => tracing::trace!(?from,
                                                                                            link_id = %hex::encode(link_id),
                                                                                            "S2: пакет Link'а не на нашей цепочке, drop"),
                                                                                    }
                                                                                }
                                                                                // Адресованный destination'у Data
                                                                                // маршрутизировать по-прежнему
                                                                                // нечем (в path-table нет
                                                                                // соседа) — флуд, как до S2.
                                                                                None => {
                                                                                    let n = transport
                                                                                        .broadcast_except(from, wire)
                                                                                        .await;
                                                                                    tracing::debug!(?from, hops = r.hops, recipients = n,
                                                                                        "relayed Data (flood, single)");
                                                                                }
                                                                            }
                                                                        } else {
                                                                            tracing::trace!(?from,
                                                                                "SIM-FIND-10: duplicate Data in relay window, drop");
                                                                        }
                                                                    }
                                                                }
                                                                IncomingPacket::PathRequest(pr) => {
                                                                    if tag_cache.try_record(pr.target_hash, pr.tag, now) {
                                                                        if let Some(r) =
                                                                            prepare_relayed_path_request(pr, our_transport_id)
                                                                        {
                                                                            let n = transport
                                                                                .broadcast_except(from, r.to_bytes())
                                                                                .await;
                                                                            tracing::debug!(
                                                                                ?from, target = %hex::encode(pr.target_hash),
                                                                                hops = r.hops, recipients = n,
                                                                                "relayed PathRequest"
                                                                            );
                                                                        }
                                                                    } else {
                                                                        tracing::trace!(
                                                                            ?from, target = %hex::encode(pr.target_hash),
                                                                            tag = %hex::encode(pr.tag),
                                                                            "PathRequest duplicate in tag-cache window, drop"
                                                                        );
                                                                    }
                                                                }
                                                                // SIM-FIND-1: relay LR/LP/Proof флудом
                                                                // (hops-guard, симметрично Data). Без этого
                                                                // multi-hop secure 1-1 не устанавливается —
                                                                // LinkRequest не доходит до off-mesh пира,
                                                                // LinkProof не возвращается. compute_link_id
                                                                // не зависит от hops ⇒ обе стороны сходятся;
                                                                // не-целевые узлы молча дропают чужие LR/LP/
                                                                // Proof (адресация по dest/link_id/pkt_hash).
                                                                IncomingPacket::LinkRequest(lr) => {
                                                                    match relay_link_request(lr, &mut lr_relay_dedup, now) {
                                                                        LinkRequestRelay::Send { lr: r, link_id } => {
                                                                            // SIM-FIND-10: проходка LR
                                                                            // прокладывает обратный путь для
                                                                            // LinkProof — он адресован
                                                                            // link_id'ом, в нём нет
                                                                            // destination_hash, и по
                                                                            // path-table его не отправить.
                                                                            // PKT-F14: вместе с соседом
                                                                            // запоминаем адрес отвечающего —
                                                                            // без него нечем проверить
                                                                            // подпись вернувшегося LP.
                                                                            link_table.record(
                                                                                link_id,
                                                                                LinkTransit {
                                                                                    via: from,
                                                                                    dest_hash: lr.destination_hash,
                                                                                },
                                                                                now,
                                                                            );
                                                                            // S2: та же проходка — половина
                                                                            // пути для всего трафика Link'а.
                                                                            link_paths.record(
                                                                                link_id,
                                                                                LinkSide::Initiator,
                                                                                from,
                                                                                now,
                                                                            );
                                                                            let n = transport
                                                                                .broadcast_except(from, r.to_bytes())
                                                                                .await;
                                                                            tracing::debug!(?from, hops = r.hops, recipients = n,
                                                                                "relayed LinkRequest");
                                                                        }
                                                                        LinkRequestRelay::Duplicate => tracing::trace!(?from,
                                                                            "SIM-FIND-13: копия LinkRequest по петле, drop"),
                                                                        LinkRequestRelay::HopLimit => tracing::trace!(?from,
                                                                            "LinkRequest исчерпал счётчик хопов, drop"),
                                                                    }
                                                                }
                                                                // SIM-FIND-10: LinkProof и Proof больше НЕ
                                                                // флудятся. Оба — ответы, и обратный путь
                                                                // известен бесплатно: через нас проходил
                                                                // соответствующий LR (Data), мы запомнили
                                                                // соседа. Один unicast вместо широковещания
                                                                // снимает амплификацию структурно, без окна
                                                                // дедупа. Нет записи ⇒ дроп: слепой флуд
                                                                // как фолбэк вернул бы шторм.
                                                                IncomingPacket::LinkProof(lp) => {
                                                                    // PKT-F14: сперва ПРОВЕРКА, потом всё
                                                                    // остальное. Раньше здесь безусловно и
                                                                    // первой стояла запись стороны
                                                                    // `Responder`, а следом потреблялась
                                                                    // одноразовая запись `link_table` —
                                                                    // и то и другое по НЕПРОВЕРЕННОМУ
                                                                    // пакету. `link_id` вычисляет любой,
                                                                    // кто слышал широковещательный LR, так
                                                                    // что один подделанный LP и сжигал
                                                                    // обратный путь (настоящий уходил в
                                                                    // «без пути, drop»), и разворачивал
                                                                    // трафик Link'а на атакующего.
                                                                    // Ключ отвечающего берём ТОЛЬКО из RAM
                                                                    // (как A6 для визиток): синхронный
                                                                    // SQLite на пути релея стоил бы дороже
                                                                    // самой проверки.
                                                                    let transit = link_table
                                                                        .peek(&lp.link_id, now)
                                                                        .cloned();
                                                                    let responder = transit.as_ref().and_then(|t| {
                                                                        path_table
                                                                            .get(&t.dest_hash)
                                                                            .map(|e| e.public_identity.clone())
                                                                    });
                                                                    match relay_link_proof(
                                                                        lp,
                                                                        transit.as_ref(),
                                                                        responder.as_ref(),
                                                                    ) {
                                                                        LinkProofRelay::Send { lp: r, via } => {
                                                                            // Одноразовость записи — это
                                                                            // подавление дублей ответа;
                                                                            // потребляем её ровно теперь,
                                                                            // когда LP доказан настоящим.
                                                                            link_table.take(&lp.link_id, now);
                                                                            // S2: вторая половина пути
                                                                            // Link'а — сосед, ОТ которого
                                                                            // пришёл проверенный LP.
                                                                            link_paths.record(
                                                                                lp.link_id,
                                                                                LinkSide::Responder,
                                                                                from,
                                                                                now,
                                                                            );
                                                                            match transport.send_to(via, r.to_bytes()).await {
                                                                                Ok(()) => tracing::debug!(?from, ?via,
                                                                                    hops = r.hops, "relayed LinkProof (reverse path)"),
                                                                                Err(e) => tracing::debug!(?via, error = %e,
                                                                                    "LinkProof reverse-path send failed"),
                                                                            }
                                                                        }
                                                                        LinkProofRelay::NoReversePath => tracing::trace!(?from,
                                                                            link_id = %hex::encode(lp.link_id),
                                                                            "LinkProof без обратного пути, drop"),
                                                                        LinkProofRelay::UnknownResponder => tracing::debug!(?from,
                                                                            link_id = %hex::encode(lp.link_id),
                                                                            "F14: ключей отвечающего нет — LP не пересылаем"),
                                                                        LinkProofRelay::Unverified => tracing::warn!(?from,
                                                                            link_id = %hex::encode(lp.link_id),
                                                                            "F14: подпись LinkProof не сошлась — подделка, drop"),
                                                                        LinkProofRelay::HopLimit => tracing::trace!(?from,
                                                                            "LinkProof исчерпал счётчик хопов, drop"),
                                                                    }
                                                                }
                                                                IncomingPacket::Proof(proof) => {
                                                                    match reverse_table.take(&proof.packet_hash, now) {
                                                                        Some(via) => {
                                                                            if let Some(r) = prepare_relayed_proof(proof) {
                                                                                match transport.send_to(via, r.to_bytes()).await {
                                                                                    Ok(()) => tracing::debug!(?from, ?via,
                                                                                        hops = r.hops, "relayed Proof (reverse path)"),
                                                                                    Err(e) => tracing::debug!(?via, error = %e,
                                                                                        "Proof reverse-path send failed"),
                                                                                }
                                                                            }
                                                                        }
                                                                        None => tracing::trace!(?from,
                                                                            packet_hash = %hex::encode(proof.packet_hash),
                                                                            "Proof без обратного пути, drop"),
                                                                    }
                                                                }
                                                                // S6-A4c: pre-Link PQ-фрагменты НЕ релеим
                                                                // (point-to-point pre-auth handshake).
                                                                IncomingPacket::PreauthFragment(_) => {}
                                                            }
                                                        }

                                                        match *packet {
                                                            IncomingPacket::Announce(announce) => {
                                                                tracing::debug!(?from, "announce from peer");
                                                                // PKT-F15: визитка этого адресата уже в эфире —
                                                                // ответил сосед либо объявился он сам. Наш
                                                                // отложенный ответ теперь лишний. Снимаем ДО
                                                                // verify: даже если визитка окажется битой, факт
                                                                // «в эфире уже летает ответ на этот адрес» верен,
                                                                // а повторный запрос заведёт запись заново.
                                                                pending_path_answers.remove(&announce.destination_hash);
                                                                if let Some(outcome) = handle_incoming_announce(
        clock,
                                                                    &announce, &mut path_table, Some(&store),
                                                                ) {
                                                                    // P0: announce — единственный путь роста таблицы,
                                                                    // значит и единственный источник cap-вытеснений.
                                                                    // Синхронизируем сразу здесь (а не по gc-тику раз
                                                                    // в 60s), иначе короткий прогон теряет хвост.
                                                                    if let Some(sink) = &events_tx {
                                                                        sink.note_path_evictions(path_table.evictions());
                                                                    }
                                                                    // Pathfinder resume: если pending_path ждёт
                                                                    // этот destination — поднимаем pub_id из verify()
                                                                    // и отправляем отложенный LXMF.
                                                                    if let Some(resolve) =
                                                                        pending_path.remove(&outcome.destination_hash)
                                                                    {
                                                                        if let Some(entry) =
                                                                            path_table.get(&outcome.destination_hash)
                                                                        {
                                                                            let recipient_pub = entry.public_identity.clone();
                                                                            let attempt = resolve.attempt;
                                                                            for waiter in resolve.waiters {
                                                                                resume_pending_send(
                                clock,
                                                                                    waiter,
                                                                                    attempt,
                                                                                    outcome.destination_hash,
                                                                                    &recipient_pub,
                                                                                    &me,
                                                                                    &mut store,
                                                                                    &transport,
                                                                                    &events_tx,
                                                                                    &mut pending_links,
                                                                                ).await;
                                                                            }
                                                                        }
                                                                    }
                                                                    // A-S4c2-miss-resume: отложенный
                                                                    // EstablishSecureSession ждал path к этому
                                                                    // dest — теперь резолвлен, поднимаем Link.
                                                                    if pending_secure_establish
                                                                        .remove(&outcome.destination_hash)
                                                                        .is_some()
                                                                    {
                                                                        let started = begin_secure_establish(
                                                                            outcome.destination_hash,
                                                                            &me,
                                                                            &mut ratchet_registry,
                                                                            &transport,
                                                                            &mut pending_ratchet_links,
                                                                            &mut bundle_pulls,
                                                                            &events_tx,
                                                                            &mut store,
                                                                            &path_table,
                                                                            true,
                                                                        )
                                                                        .await;
                                                                        // BUG-ESTABLISH-LOST-ON-PULL: правило — в
                                                                        // `keeps_request_pending`; здесь важно, что
                                                                        // исход больше НЕ отбрасывается.
                                                                        if started.keeps_request_pending() {
                                                                            pending_secure_establish.insert(
                                                                                outcome.destination_hash,
                                                                                tokio::time::Instant::now(),
                                                                            );
                                                                        }
                                                                    }
                                                                    // MSGR-DELIVERY (SIM-FIND-8): peer снова в
                                                                    // сети ⇒ его строки очереди становятся
                                                                    // готовыми немедленно, не дожидаясь
                                                                    // backoff'а (иначе сообщение лежало бы час
                                                                    // после его возвращения через минуту).
                                                                    redrive_delivery_queue(
                                                                        &store,
                                                                        outcome.destination_hash,
                                                                        clock.unix_ms_i64(),
                                                                        delivery_policy,
                                                                        &events_tx,
                                                                    );
                                                                    // SIM-FIND-9: peer вернулся (его announce)
                                                                    // при in-flight LR — ре-шлём сохранённый LR
                                                                    // сразу, не дожидаясь RATCHET_LINK_TTL-
                                                                    // fallback'а (≈9.3s лага). Дубль LR безопасен:
                                                                    // responder идемпотентен (SIM-FIND-4);
                                                                    // min-gap гасит мульти-соседние копии
                                                                    // announce-волны.
                                                                    {
                                                                        let rl_now = tokio::time::Instant::now();
                                                                        for prl in pending_ratchet_links.values_mut() {
                                                                            if prl.peer_dest_hash == outcome.destination_hash
                                                                                && rl_now.duration_since(prl.last_lr_sent)
                                                                                    >= LR_ANNOUNCE_RESEND_MIN_GAP
                                                                            {
                                                                                transport.broadcast(prl.lr_wire.clone()).await;
                                                                                prl.last_lr_sent = rl_now;
                                                                                // Peer доказал liveness — даём
                                                                                // ре-send'у полное LP-окно.
                                                                                prl.created_at = rl_now;
                                                                                info!(
                                                                                    dest = %hex::encode(outcome.destination_hash),
                                                                                    link_id = %hex::encode(prl.pending.expected_link_id),
                                                                                    "SIM-FIND-9: announce от peer'а — ре-send in-flight LR"
                                                                                );
                                                                            }
                                                                        }
                                                                        // ANNOUNCE-A5: то же самое для LR подтяжки
                                                                        // бандла. После слима первый контакт
                                                                        // НАЧИНАЕТСЯ с него, и без ре-send'а
                                                                        // потерянный LR стоил бы всего окна
                                                                        // PQ_BUNDLE_PULL_TTL (30 с) молчания —
                                                                        // ровно тот лаг, который SIM-FIND-9 убрал
                                                                        // у handshake'а.
                                                                        for bp in bundle_pulls.values_mut() {
                                                                            if bp.peer == outcome.destination_hash
                                                                                && matches!(
                                                                                    bp.phase,
                                                                                    BundlePullPhase::AwaitingLinkProof(_)
                                                                                )
                                                                                && rl_now.duration_since(bp.last_lr_sent)
                                                                                    >= LR_ANNOUNCE_RESEND_MIN_GAP
                                                                            {
                                                                                transport.broadcast(bp.lr_wire.clone()).await;
                                                                                bp.last_lr_sent = rl_now;
                                                                                bp.created_at = rl_now;
                                                                                info!(
                                                                                    dest = %hex::encode(outcome.destination_hash),
                                                                                    "A5: announce от peer'а — ре-send LR подтяжки бандла"
                                                                                );
                                                                            }
                                                                        }
                                                                    }
                                                                    // SIM-FIND-9: непустая secure-очередь без
                                                                    // establishment вообще (in-flight LR истёк
                                                                    // TTL-sweep'ом до возврата peer'а) — новый
                                                                    // establish, очередь дренится flush-тиком.
                                                                    {
                                                                        // MSGR-DELIVERY (SIM-FIND-8): очередь
                                                                        // теперь бывает и durable — строки
                                                                        // пережили и уход пира, и наш рестарт.
                                                                        // Без этого условия повтор упирался бы
                                                                        // в мёртвый Link: сессия отвалилась
                                                                        // вместе с уходом адресата, а поднять
                                                                        // её было некому.
                                                                        let has_queue = pending_secure_send
                                                                            .get(&outcome.destination_hash)
                                                                            .is_some_and(|q| !q.is_empty())
                                                                            || store
                                                                                .outbox_has_unacked(
                                                                                    outcome.destination_hash,
                                                                                )
                                                                                .unwrap_or(false);
                                                                        let in_flight = pending_secure_establish
                                                                            .contains_key(&outcome.destination_hash)
                                                                            || pending_ratchet_links.values().any(|p| {
                                                                                p.peer_dest_hash == outcome.destination_hash
                                                                            });
                                                                        if has_queue
                                                                            && !in_flight
                                                                            && !ratchet_registry
                                                                                .is_established(&outcome.destination_hash)
                                                                        {
                                                                            begin_secure_establish(
                                                                                outcome.destination_hash,
                                                                                &me,
                                                                                &mut ratchet_registry,
                                                                                &transport,
                                                                                &mut pending_ratchet_links,
                                                                                &mut bundle_pulls,
                                                                                &events_tx,
                                                                                &mut store,
                                                                                &path_table,
                                                                                true,
                                                                            )
                                                                            .await;
                                                                        }
                                                                    }
                                                                    // Propagation delivery (Шаг 4.5 Phase 2b-3):
                                                                    // узел-нода при Announce получателя с очередью
                                                                    // доставляет отложенное. ack = optimistic
                                                                    // delete (PROP-ACK-MVP).
                                                                    if config.propagation.enabled {
                                                                        if let Some(entry) =
                                                                            path_table.get(&outcome.destination_hash)
                                                                        {
                                                                            let recipient_pub =
                                                                                entry.public_identity.clone();
                                                                            deliver_propagation_queue(
                                                                                outcome.destination_hash,
                                                                                &recipient_pub,
                                                                                &mut store,
                                                                                &transport,
                                                                                &mut pending_delivery_links,
                                                                            )
                                                                            .await;
                                                                        }
                                                                    }
                                                                    emit(&events_tx, NodeEvent::AnnounceReceived {
                                                                        destination_hash: outcome.destination_hash,
                                                                        identity_hash: outcome.identity_hash,
                                                                        app_data: outcome.app_data,
                                                                    });
                                                                }
                                                            }
                                                            IncomingPacket::Data(data) => {
                                                                tracing::debug!(?from, "data from peer");
                                                                if let Some(link_id) = data.target.as_link().copied() {
                                                                    // A-S4c2: RATCHET-контекст peek ДО Resource
                                                                    // (новый dedicated 0x10 — не пересекается).
                                                                    if is_ratchet_context(data.context) {
                                                                        if let Some(dk) =
                                                                            link_registry.derived_key(&link_id)
                                                                        {
                                                                            // OPT-2-followup: on_link_message выполняет sync MLS
                                                                            // decrypt + sync rusqlite save (persist_after_op →
                                                                            // mls_state_save_cas) — уносим в spawn_blocking
                                                                            // (block_in_place пинил worker и паниковал бы на
                                                                            // current_thread runtime). Store/registry move-and-
                                                                            // return через blocking-task; await инлайн сохраняет
                                                                            // save-before-send порядок (A-S1-persist S3).
                                                                            // peer_lookup не может ссылаться на path_table из
                                                                            // 'static-замыкания — снапшот pubkey-половин
                                                                            // (таблица мала: SEC-10 cap, mobile-mesh).
                                                                            let peer_pubs: HashMap<[u8; ADDRESS_LEN], [u8; 32]> =
                                                                                path_table
                                                                                    .destinations()
                                                                                    .map(|(dh, e)| {
                                                                                        let mut out = [0u8; 32];
                                                                                        out.copy_from_slice(
                                                                                            &e.public_identity.to_bytes()[32..],
                                                                                        );
                                                                                        (*dh, out)
                                                                                    })
                                                                                    .collect();
                                                                            // S4: роль Link-сессии → dir AAD
                                                                            // (anti-reflection). peer_dir для open
                                                                            // входящего, my_dir для seal ответов.
                                                                            let Some(link_role) = link_registry
                                                                                .get(&link_id)
                                                                                .map(|s| s.role)
                                                                            else {
                                                                                tracing::warn!(
                                                                                    link = %hex::encode(link_id),
                                                                                    "link session gone after dk fetch (TOCTOU); dropping packet"
                                                                                );
                                                                                continue;
                                                                            };
                                                                            let peer_dir = link_role.rx_dir();
                                                                            let my_dir = link_role.tx_dir();
                                                                            let me_bg = Arc::clone(&me);
                                                                            let token = data.encrypted_token;
                                                                            let mut st = store;
                                                                            let mut reg = ratchet_registry;
                                                                            let (res, st_back, reg_back) =
                                                                                tokio::task::spawn_blocking(move || {
                                                                                    let r = reg.on_link_message(
                                                                                        link_id,
                                                                                        dk,
                                                                                        peer_dir,
                                                                                        &token,
                                                                                        &me_bg,
                                                                                        |dh| peer_pubs.get(dh).copied(),
                                                                                        &mut st,
                                                                                    );
                                                                                    (r, st, reg)
                                                                                })
                                                                                .await
                                                                                .expect("ratchet RX blocking task panicked");
                                                                            store = st_back;
                                                                            ratchet_registry = reg_back;
                                                                            // ANNOUNCE-A4 (сторона отвечающего):
                                                                            // BUNDLE_REQUEST назвал адрес инициатора —
                                                                            // это первый момент, когда мы знаем, КТО с
                                                                            // нами говорит. Личность непроверена ⇒
                                                                            // отвечать нечем: подпись её сообщений мы
                                                                            // сверить не сможем (`lxmf_source_hash`
                                                                            // выводится из полной identity), и тело
                                                                            // резал бы SEC-5. Снимаем pending, тянем
                                                                            // бандл; повтор запроса (SIM-FIND-6, ~1 с)
                                                                            // застанет нас готовыми.
                                                                            if let Some(peer) =
                                                                                ratchet_registry.dest_for_link(&link_id)
                                                                            {
                                                                                if let PqReadiness::NeedsBundle(core) =
                                                                                    pq_readiness(&peer, &path_table, &store)
                                                                                {
                                                                                    if ratchet_registry
                                                                                        .drop_pending_responder(&peer)
                                                                                    {
                                                                                        info!(
                                                                                            peer = %hex::encode(peer),
                                                                                            "A4: handshake от непроверенной личности — сперва её PQ-бандл"
                                                                                        );
                                                                                        // Пир жив и только что писал —
                                                                                        // Link не должен протухнуть из-за
                                                                                        // того, что мы отложили ответ.
                                                                                        link_registry.note_inbound(
                                                                                            &link_id, clock.now(),
                                                                                        );
                                                                                        // Нам ПИШУТ. Нужна только
                                                                                        // личность — сверить
                                                                                        // подпись; его офлайн
                                                                                        // пре-ключ здесь не
                                                                                        // участвует.
                                                                                        let noted = note_prekey_intent(
                                                                                            &store, peer,
                                                                                            PullIntent::ToVerify,
                                                                                        );
                                                                                        initiate_bundle_pull(
                                                                                            peer, core,
                                                                                            PqBundleWant::Verify,
                                                                                            noted, &transport,
                                                                                            &mut bundle_pulls,
                                                                                            &events_tx,
                                                                                        )
                                                                                        .await;
                                                                                        continue;
                                                                                    }
                                                                                }
                                                                            }
                                                                            match res {
                                                                                Ok(actions) => {
                                                                                    link_registry.note_inbound(
                                                                                        &link_id, clock.now(),
                                                                                    );
                                                                                    // MSGR-DELIVERY: подтверждения,
                                                                                    // накопленные за разбор пачки
                                                                                    // (peer_dest, msg_hash). Шлём ПОСЛЕ
                                                                                    // цикла — encrypt_app требует
                                                                                    // owned store/registry, а внутри
                                                                                    // они заняты обходом actions.
                                                                                    let mut pending_acks: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])> = Vec::new();
                                                                                    for a in actions {
                                                                                        match a {
                                                                                            RatchetAction::SendOnLink {
                                                                                                link_id: lid,
                                                                                                wrapper_flags,
                                                                                                plain,
                                                                                            } => {
                                                                                                let wrapped = wrap_for_ratchet(
                                                                                                    &plain, &lid, my_dir,
                                                                                                    wrapper_flags, &dk,
                                                                                                );
                                                                                                let pkt =
                                                                                                    DataPacket::new_for_link(
                                                                                                        lid, wrapped,
                                                                                                        min_packet::CONTEXT_RATCHET,
                                                                                                    );
                                                                                                transport.broadcast(
                                                                                                    pkt.to_bytes(),
                                                                                                ).await;
                                                                                            }
                                                                                            RatchetAction::Established {
                                                                                                dest_hash, role,
                                                                                            } => {
                                                                                                // MSGR-DELIVERY (SIM-FIND-8):
                                                                                                // сессия с пиром установлена
                                                                                                // ЗАНОВО ⇒ сохранённые кадры
                                                                                                // сделаны прежним ratchet'ом и
                                                                                                // принадлежат прошлой эпохе MLS —
                                                                                                // получатель их отвергнет
                                                                                                // («Wrong Epoch»). Сбрасываем,
                                                                                                // чтобы delivery-тик перешифровал
                                                                                                // из строки текущей сессией.
                                                                                                if let Err(e) = store
                                                                                                    .outbox_clear_retry_frames(dest_hash)
                                                                                                {
                                                                                                    warn!(error = %e,
                                                                                                        "MSGR-DELIVERY: сброс кадров после establish не удался");
                                                                                                }
                                                                                                // PKT-F19: строки этого пира
                                                                                                // снова отправляемы — снять
                                                                                                // backoff и дожать ближайшим
                                                                                                // flush-тиком.
                                                                                                redrive_after_session_up(
                                                                                                    &store, dest_hash,
                                                                                                    clock.unix_ms_i64(),
                                                                                                );
                                                                                                delivery_kick = true;
                                                                                                emit(&events_tx,
                                                                                                    NodeEvent::SecureSessionEstablished {
                                                                                                        dest_hash, role,
                                                                                                    });
                                                                                            }
                                                                                            RatchetAction::Failed {
                                                                                                dest_hash, reason,
                                                                                            } => {
                                                                                                emit(&events_tx,
                                                                                                    NodeEvent::SecureSessionFailed {
                                                                                                        dest_hash, reason,
                                                                                                    });
                                                                                            }
                                                                                            RatchetAction::DecryptedApp {
                                                                                                dest_hash: peer_dest, plaintext,
                                                                                            } => {
                                                                                                // `PKT-F12-mtu-policy`: общий хвост
                                                                                                // с Resource-плечом. `rhash` = None:
                                                                                                // это single-packet, прогресс-бара
                                                                                                // приёма у него нет.
                                                                                                ingest_secure_app_body(
                                                                                                    clock,
                                                                                                    &plaintext,
                                                                                                    peer_dest,
                                                                                                    None,
                                                                                                    &me,
                                                                                                    &path_table,
                                                                                                    &mut store,
                                                                                                    &transport,
                                                                                                    &events_tx,
                                                                                                    &mut group_registry,
                                                                                                    &mut blocked_sends,
                                                                                                    background_delivery,
                                                                                                    &mut pending_acks,
                                                                                                )
                                                                                                .await;
                                                                                            }
                                                                                            RatchetAction::DesyncDetected {
                                                                                                dest_hash,
                                                                                                peer_credential_pk,
                                                                                                own_epoch,
                                                                                                peer_epoch,
                                                                                            } => emit_session_desync(
                                                                                                &events_tx,
                                                                                                dest_hash,
                                                                                                peer_credential_pk,
                                                                                                own_epoch,
                                                                                                peer_epoch,
                                                                                            ),
                                                                                        }
                                                                                    }
                                                                                    if !pending_acks.is_empty() {
                                                                                        let (st, reg) = send_delivery_acks(
                                                                                            pending_acks, clock, &me, store,
                                                                                            ratchet_registry, &link_registry,
                                                                                            &transport,
                                                                                        )
                                                                                        .await;
                                                                                        store = st;
                                                                                        ratchet_registry = reg;
                                                                                    }
                                                                                }
                                                                                Err(e) => {
                                                                                    warn!(error = %e,
                                                                                        link_id = %hex::encode(link_id),
                                                                                        "ratchet on_link_message failed");
                                                                                }
                                                                            }
                                                                        } else {
                                                                            tracing::debug!(
                                                                                link_id = %hex::encode(link_id),
                                                                                "ratchet-data на Link без derived_key, игнор"
                                                                            );
                                                                        }
                                                                    } else if is_resource_context(data.context)
                                                                        && resource_links.contains_key(&link_id)
                                                                    {
                                                                        // ANNOUNCE-A5: признак снимаем ДО
                                                                        // разбора — завершающая часть
                                                                        // бандла удаляет запись
                                                                        // `bundle_pulls` ниже, и проверка
                                                                        // после неё выпустила бы наружу
                                                                        // ровно один progress = 1.0, то
                                                                        // есть мигающий прогресс-бар
                                                                        // вместо ни одного.
                                                                        let is_bundle_link =
                                                                            bundle_pulls.contains_key(&link_id);
                                                                        let rctx =
                                                                            resource_links.get_mut(&link_id).unwrap();
                                                                        // RNS-C2-S3b: освежить link-RTT до route'а —
                                                                        // входящий ADV создаёт receiver с адаптивным
                                                                        // part-rtx-таймаутом (если LRRTT уже пришёл).
                                                                        rctx.set_rtt(link_registry.rtt(&link_id));
                                                                        // PKT-F1: та же политика стуков, что в tick'е —
                                                                        // здесь она решает, оставлять ли TIME_WAIT-след
                                                                        // после сборки.
                                                                        rctx.set_proof_knocks(
                                                                            config.resource.proof_knocks,
                                                                        );
                                                                        let r = rctx.on_link_packet(
                                                                            data.context,
                                                                            &data.encrypted_token,
                                                                            clock.unix_secs_f64(),
                                                                        );
                                                                        if r.proof_echo {
                                                                            if let Some(sink) = &events_tx {
                                                                                sink.note_resource_proof_echo();
                                                                            }
                                                                        }
                                                                        // PKT-F20: оконные REQ рождаются здесь
                                                                        // (ход приёма), таймаутные — в тике.
                                                                        if let Some(sink) = &events_tx {
                                                                            sink.note_resource_arq(
                                                                                0, r.window_requests, 0,
                                                                            );
                                                                            if r.rejected_any {
                                                                                sink.note_resource_tx_rejected();
                                                                            }
                                                                        }
                                                                        link_registry.note_inbound(
                                                                            &link_id, clock.now(),
                                                                        );
                                                                        // SIM-FIND-13-S3: по этой подтяжке приехали
                                                                        // байты (ADV либо part) ⇒ передача жива, и
                                                                        // тишину отсчитываем заново. Именно здесь, а
                                                                        // не в арме собранного бандла: смысл правки —
                                                                        // не убивать ИДУЩУЮ передачу.
                                                                        if is_bundle_link {
                                                                            if let Some(bp) =
                                                                                bundle_pulls.get_mut(&link_id)
                                                                            {
                                                                                bp.note_progress(
                                                                                    tokio::time::Instant::now(),
                                                                                );
                                                                            }
                                                                        }
                                                                        for (ctx, payload) in r.sends {
                                                                            let pkt = DataPacket::new_for_link(
                                                                                link_id, payload, ctx,
                                                                            );
                                                                            transport.broadcast(pkt.to_bytes()).await;
                                                                        }
                                                                        // PKT-F8: получатель сдался и прислал
                                                                        // RESOURCE_RCL. Раньше отправитель молча
                                                                        // исчезал, и «отправляется» висело до
                                                                        // смерти Link'а (STALE_TIME, 720 с), а при
                                                                        // живом keepalive — вовсе бессрочно. Исход
                                                                        // тот же, что у таймаута (PKT-F9: провал
                                                                        // попытки, не приговор строке очереди).
                                                                        if let Some((sid, oid)) = r.rejected {
                                                                            fail_upload_attempt(
                                                                                &store,
                                                                                &events_tx,
                                                                                oid,
                                                                                sid,
                                                                                "Resource rejected by receiver (RCL)",
                                                                                "Receiver gave up on the transfer",
                                                                            );
                                                                        }
                                                                        if let Some(raw) = r.completed_lxmf {
                                                                            // ANNOUNCE-A3b: ответ на наш запрос
                                                                            // PQ-бандла — не LXMF и не конверт.
                                                                            // Решает КОНТЕКСТ, а не содержимое:
                                                                            // бандл принимается, только если на
                                                                            // этом Link'е его запрашивали (тогда же
                                                                            // известен адрес для проверки), и лишь
                                                                            // потом смотрим форму. Одного тега
                                                                            // `0xC1` мало — подписанный LXMF
                                                                            // начинается со случайного байта
                                                                            // `destination_hash`, и каждое 256-е
                                                                            // сообщение уехало бы не в ту ветку.
                                                                            // S4: части две, и обе приезжают по
                                                                            // ЭТОМУ Link'у. Часть Б — не «ещё один
                                                                            // бандл», а вторая половина того же
                                                                            // знакомства, поэтому запись подтяжки
                                                                            // живёт до неё.
                                                                            let is_part_a =
                                                                                is_pq_bundle_part_a_payload(&raw);
                                                                            let is_part_b =
                                                                                is_pq_bundle_part_b_payload(&raw);
                                                                            let awaited_peer = bundle_pulls
                                                                                .get(&link_id)
                                                                                .map(|p| p.peer)
                                                                                .filter(|_| is_part_a || is_part_b);
                                                                            if let Some(peer) = awaited_peer {
                                                                                if is_part_b {
                                                                                    // Пре-ключ — последнее, что нам
                                                                                    // от пира нужно.
                                                                                    bundle_pulls.remove(&link_id);
                                                                                }
                                                                                let bind_result = if is_part_a {
                                                                                    bind_verified_part_a(
                                                                                        &raw, peer,
                                                                                        &mut path_table, &store,
                                                                                        clock.unix_ms_i64(),
                                                                                    )
                                                                                } else {
                                                                                    bind_verified_part_b(
                                                                                        &raw, peer,
                                                                                        &path_table, &store,
                                                                                        clock.unix_ms_i64(),
                                                                                    )
                                                                                };
                                                                                match bind_result {
                                                                                    Ok(()) => {
                                                                                        if let Some(sink) = events_tx.as_ref() {
                                                                                            sink.note_pq_bundle_pull_bound();
                                                                                        }
                                                                                        info!(
                                                                                            peer = %hex::encode(peer),
                                                                                            link_id = %hex::encode(link_id),
                                                                                            "A3b: PQ-bundle verified against the address → peer is PQ-bound"
                                                                                        );
                                                                                        emit(
                                                                                            &events_tx,
                                                                                            if is_part_a {
                                                                                                NodeEvent::PqBundleBound {
                                                                                                    dest_hash: peer,
                                                                                                }
                                                                                            } else {
                                                                                                NodeEvent::PqPrekeyBound {
                                                                                                    dest_hash: peer,
                                                                                                }
                                                                                            },
                                                                                        );
                                                                                        resume_send_after_bundle(
                                                                                            peer,
                                                                                            &me,
                                                                                            &mut ratchet_registry,
                                                                                            &transport,
                                                                                            &mut pending_ratchet_links,
                                                                                            &mut bundle_pulls,
                                                                                            &mut pending_secure_send,
                                                                                            &mut pending_secure_establish,
                                                                                            &events_tx,
                                                                                            &mut store,
                                                                                            &path_table,
                                                                                        )
                                                                                        .await;
                                                                                        // S4: часть Б — В ФОНЕ, ПОКА
                                                                                        // ПИР ЕЩЁ ЗДЕСЬ. Отложить её
                                                                                        // «до надобности» нельзя:
                                                                                        // нужна она ровно тогда,
                                                                                        // когда адресат уже
                                                                                        // недостижим, а тянуть можно
                                                                                        // только у присутствующего.
                                                                                        // Отправку это не
                                                                                        // задерживает — сессия уже
                                                                                        // поднята выше.
                                                                                        //
                                                                                        // `BUNDLE-B-LAZY-PULL`: но
                                                                                        // «пока пир здесь» — это ответ
                                                                                        // на вопрос КОГДА, а не КОМУ.
                                                                                        // Часть Б нужна тому, кто
                                                                                        // СОБИРАЕТСЯ писать: конверт
                                                                                        // печатает отправитель, и
                                                                                        // единственный потребитель
                                                                                        // хранимого пре-ключа —
                                                                                        // `offline_target`. Тот, кто
                                                                                        // подтянул бандл лишь чтобы
                                                                                        // проверить подпись
                                                                                        // входящего, платил 4963 Б за
                                                                                        // байты, которые не прочтёт
                                                                                        // никогда. Гейт —
                                                                                        // `prekey_wanted`.
                                                                                        //
                                                                                        // `PREKEY-WANTED-NEVER-EXPIRES`:
                                                                                        // и намерение это со сроком
                                                                                        // годности —
                                                                                        // `PREKEY_WANTED_TTL_MS`. Сюда
                                                                                        // приходят и по чужому поводу
                                                                                        // (входящий handshake тянет
                                                                                        // часть А `ToVerify`), и без
                                                                                        // срока пир, которому мы писали
                                                                                        // однажды, платил бы за часть Б
                                                                                        // при каждой такой привязке.
                                                                                        // Ось времени — `now_ms()`, та
                                                                                        // же, которой отметку СТАВИТ
                                                                                        // `note_prekey_intent`: под
                                                                                        // `Clock::virtual_paused`
                                                                                        // `clock` идёт по своей шкале, и
                                                                                        // сравнение вышло бы между
                                                                                        // разными часами.
                                                                                        let prekey_wanted = is_part_a
                                                                                            && store
                                                                                                .prekey_wanted_is_set(
                                                                                                    peer,
                                                                                                    min_store::now_ms(),
                                                                                                    PREKEY_WANTED_TTL_MS,
                                                                                                )
                                                                                                .unwrap_or(false);
                                                                                        if is_part_a && !prekey_wanted {
                                                                                            // Подтяжка КОНЧЕНА: часть А
                                                                                            // — всё, что нам было
                                                                                            // нужно. Без снятия записи
                                                                                            // слот остаётся в
                                                                                            // `AwaitingBundle`, и S3
                                                                                            // повторяет запрос до
                                                                                            // `PQ_BUNDLE_PULL_TTL` —
                                                                                            // замер поймал ровно это:
                                                                                            // `pq_pull_timeout_transfer`
                                                                                            // 0 → 1 и лишние
                                                                                            // `ctx.pq_bundle_req`.
                                                                                            // `resume_send_after_bundle`
                                                                                            // снимает её только под
                                                                                            // ждущую отправку, а у
                                                                                            // проверяющей стороны её
                                                                                            // нет по определению.
                                                                                            bundle_pulls.remove(&link_id);
                                                                                            debug!(
                                                                                                peer = %hex::encode(peer),
                                                                                                "BUNDLE-B-LAZY-PULL: часть Б не запрошена — писать этому пиру мы не собираемся",
                                                                                            );
                                                                                        }
                                                                                        if prekey_wanted {
                                                                                            if let Some(dk) =
                                                                                                link_registry
                                                                                                    .derived_key(&link_id)
                                                                                            {
                                                                                                let req = seal_split_request(
                                                                                                    &peer,
                                                                                                    PqBundleWant::Prekey,
                                                                                                    &link_id,
                                                                                                    crate::events::LinkRole::Initiator,
                                                                                                    &dk,
                                                                                                );
                                                                                                let pkt = DataPacket::new_for_link(
                                                                                                    link_id,
                                                                                                    req.clone(),
                                                                                                    min_packet::CONTEXT_PQ_BUNDLE_REQ,
                                                                                                );
                                                                                                transport
                                                                                                    .broadcast(pkt.to_bytes())
                                                                                                    .await;
                                                                                                // Запись подтяжки заводим ЗАНОВО: `resume_send_after_bundle`
                                                                                                // выше уже снял прежнюю — для него подтяжка кончилась,
                                                                                                // сессия поднята. Часть Б ждём той же машинерией повтора,
                                                                                                // что и часть А (S3); `lr_wire` пуст намеренно — ре-send LR
                                                                                                // живёт только в фазе `AwaitingLinkProof`, а мы уже на
                                                                                                // установленном Link'е.
                                                                                                let now_b = tokio::time::Instant::now();
                                                                                                bundle_pulls.insert(
                                                                                                    link_id,
                                                                                                    BundlePull {
                                                                                                        peer,
                                                                                                        want: PqBundleWant::Prekey,
                                                                                                        created_at: now_b,
                                                                                                        phase: BundlePullPhase::AwaitingBundle {
                                                                                                            req_wire: req,
                                                                                                            last_req_sent: now_b,
                                                                                                            attempts: 0,
                                                                                                        },
                                                                                                        lr_wire: Vec::new(),
                                                                                                        last_lr_sent: now_b,
                                                                                                        last_progress: now_b,
                                                                                                    },
                                                                                                );
                                                                                                debug!(
                                                                                                    peer = %hex::encode(peer),
                                                                                                    link_id = %hex::encode(link_id),
                                                                                                    "S4: часть А привязана → часть Б запрошена в фоне"
                                                                                                );
                                                                                            } else {
                                                                                                // Ключа нет ⇒ Link уже
                                                                                                // не наш: часть Б
                                                                                                // приедет при
                                                                                                // следующей встрече,
                                                                                                // офлайн-путь до тех
                                                                                                // пор fail-closed.
                                                                                                bundle_pulls.remove(&link_id);
                                                                                            }
                                                                                        }
                                                                                        // ANNOUNCE-A5: шифровать
                                                                                        // теперь есть чем — выпускаем
                                                                                        // придержанные отправки
                                                                                        // этому адресату (kp_req,
                                                                                        // Welcome, app-сообщения
                                                                                        // группы). Порядок сохранён.
                                                                                        if let Some(queued) =
                                                                                            blocked_sends.remove(&peer)
                                                                                        {
                                                                                            // Берём проверенную
                                                                                            // identity ОТКУДА УГОДНО
                                                                                            // (RAM либо диск): у пира
                                                                                            // без прежней записи в
                                                                                            // path-table привязка
                                                                                            // легла только в store, и
                                                                                            // чтение из RAM молча
                                                                                            // выбросило бы очередь.
                                                                                            let bound_pub =
                                                                                                crate::pq_bundle_session::bound_identity(
                                                                                                    &peer, &path_table, Some(&store),
                                                                                                );
                                                                                            if let Some(bp) = bound_pub {
                                                                                                let n = queued.len();
                                                                                                for wire in queued {
                                                                                                    send_opportunistic(
                                                                                                        &transport, peer, &bp,
                                                                                                        &wire,
                                                                                                        &mut blocked_sends,
                                                                                                        &events_tx,
                                                                                                    )
                                                                                                    .await;
                                                                                                }
                                                                                                info!(
                                                                                                    peer = %hex::encode(peer),
                                                                                                    count = n,
                                                                                                    "A5: придержанные отправки выпущены после привязки"
                                                                                                );
                                                                                            }
                                                                                        }
                                                                                        // ANNOUNCE-A5: личность
                                                                                        // доказана — разбираем
                                                                                        // придержанное сообщение
                                                                                        // этого отправителя заново.
                                                                                        // Именно здесь окупается
                                                                                        // придерживание: у групповой
                                                                                        // меты и app-сообщений
                                                                                        // повтора нет, и без
                                                                                        // повторного разбора первое
                                                                                        // сообщение от каждого
                                                                                        // нового собеседника
                                                                                        // терялось бы навсегда.
                                                                                        if let Some(wire) =
                                                                                            awaiting_sender_bundle.remove(&peer)
                                                                                        {
                                                                                            if let Some(lxmf) =
                                                                                                crate::handlers::ingest_link_lxmf(
                                                                                                    clock, &wire, &path_table,
                                                                                                    Some(&store), &me,
                                                                                                    background_delivery, None,
                                                                                                )
                                                                                            {
                                                                                                let relay_pkts =
                                                                                                    prepare_relay_packets(
                                                                                                        clock, &lxmf, &store, &me,
                                                                                                    );
                                                                                                let consumed =
                                                                                                    handle_incoming_group_meta(
                                                                                                        clock, &events_tx,
                                                                                                        &mut store, &me,
                                                                                                        &transport, &path_table,
                                                                                                        &mut group_registry,
                                                                                                        &lxmf,
                                                                                                        &mut blocked_sends,
                                                                                                    )
                                                                                                    .await;
                                                                                                if !consumed {
                                                                                                    emit_lxmf_or_apply_receipt(
                                                                                                        clock, &events_tx,
                                                                                                        &store, &me, lxmf,
                                                                                                    );
                                                                                                }
                                                                                                broadcast_relay_packets(
                                                                                                    relay_pkts, &transport,
                                                                                                )
                                                                                                .await;
                                                                                                info!(
                                                                                                    peer = %hex::encode(peer),
                                                                                                    "A5: придержанное сообщение разобрано после привязки"
                                                                                                );
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                    Err(e) => {
                                                                                        warn!(
                                                                                            peer = %hex::encode(peer),
                                                                                            error = %e,
                                                                                            "A3b: PQ-bundle rejected"
                                                                                        );
                                                                                        // ANNOUNCE-A6 S5
                                                                                        // (`ANNOUNCE-A5-COREONLY-TOFU`):
                                                                                        // бандл ПРИЕХАЛ и не сошёлся с
                                                                                        // адресом — это доказательство,
                                                                                        // что core-ключи в нашей записи
                                                                                        // этому адресу не принадлежат.
                                                                                        // Забываем непроверенную запись,
                                                                                        // чтобы слот достался следующей
                                                                                        // визитке: иначе первая же
                                                                                        // подделка запирала пира до
                                                                                        // истечения TTL пути, а каждая
                                                                                        // отправка упиралась в этот же
                                                                                        // отказ. Только AddressMismatch:
                                                                                        // таймаут или битый Link ничего
                                                                                        // не доказывают, и по ним
                                                                                        // выбрасывать запись нельзя.
                                                                                        // Проверенную (hybrid) запись
                                                                                        // не тронет и это — условие
                                                                                        // стоит в SQL.
                                                                                        if matches!(
                                                                                            e,
                                                                                            BundleBindError::Verify(
                                                                                                min_ratchet::pq_bundle::PqBundleError::AddressMismatch
                                                                                            )
                                                                                        ) {
                                                                                            match store.known_dest_forget_unverified(peer) {
                                                                                                Ok(true) => {
                                                                                                    path_table.remove(&peer);
                                                                                                    warn!(
                                                                                                        peer = %hex::encode(peer),
                                                                                                        "A6: непроверенная запись опровергнута бандлом — забыта, слот открыт следующей визитке"
                                                                                                    );
                                                                                                }
                                                                                                Ok(false) => {}
                                                                                                Err(err) => warn!(error = %err,
                                                                                                    "A6: не удалось забыть опровергнутую запись"),
                                                                                            }
                                                                                        }
                                                                                        emit(&events_tx,
                                                                                            NodeEvent::PqBundleFailed {
                                                                                                dest_hash: peer,
                                                                                                reason: e.to_string(),
                                                                                            });
                                                                                    }
                                                                                }
                                                                            }
                                                                            // P2-A: Resource поверх Propagation-link
                                                                            // несёт opaque envelope (0xC0), НЕ LXMF —
                                                                            // роутим в propagation-очередь (нода
                                                                            // decrypt НЕ может), не parse'я как LXMF.
                                                                            else if raw.first()
                                                                                == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
                                                                                && link_registry
                                                                                    .get(&link_id)
                                                                                    .map(|s| s.target_kind)
                                                                                    == Some(link_state::LinkTargetKind::Propagation)
                                                                            {
                                                                                let policy = propagation_gate
                                                                                    .for_uploader(link_registry.verified_identity(&link_id));
                                                                                let ingest = crate::propagation::ingest_propagation_envelope(
                                                                                    &store, &raw, clock.unix_ms_i64(), policy,
                                                                                );
                                                                                tracing::info!(
                                                                                    outcome = ?ingest,
                                                                                    "P2-A: propagation envelope via Resource ingested (opaque)"
                                                                                );
                                                                                // `PKT-F10b-UPLOAD-REJECT-SILENT`: живой
                                                                                // прод-путь заливки. Resource-proof выше
                                                                                // честен (байты приняты), но он про
                                                                                // транспорт; принял ли конверт ПРИКЛАДНОЙ
                                                                                // слой — отдельный ответ, и до этой правки
                                                                                // его не было вовсе.
                                                                                if let Some(verdict) = ingest.verdict() {
                                                                                    send_upload_verdict(
                                                                                        &link_registry, &transport,
                                                                                        link_id, verdict,
                                                                                    )
                                                                                    .await;
                                                                                }
                                                                            }
                                                                            // `PKT-F12-mtu-policy`: длинное 1-1 тело,
                                                                            // приехавшее Resource'ом поверх ЭТОГО же
                                                                            // secure-Link'а. Внутри — MLS-шифротекст,
                                                                            // то есть криптокласс тот же, что у
                                                                            // single-packet: длинный текст НЕ едет
                                                                            // слабее короткого (`PQ-BODY-1 P1b`).
                                                                            //
                                                                            // Демукс решает КОНТЕКСТ — на этом Link'е
                                                                            // стоит MLS-сессия, — а тег `0xC5` лишь
                                                                            // подтверждает форму. Наоборот было бы
                                                                            // повторением `BUG-ENVELOPE-PREFIX-
                                                                            // COLLISION`: подписанный LXMF начинается
                                                                            // со случайного байта, и «сниффинг по
                                                                            // первому байту» уводил бы часть
                                                                            // сообщений не в ту ветку.
                                                                            else if ratchet_registry
                                                                                .dest_for_link(&link_id)
                                                                                .is_some()
                                                                                && crate::ratchet_session::unwrap_secure_resource(&raw)
                                                                                    .is_some()
                                                                            {
                                                                                let ct = crate::ratchet_session::unwrap_secure_resource(&raw)
                                                                                    .expect("проверено условием ветки");
                                                                                let rhash_hex =
                                                                                    r.completed_rhash_hex.clone();
                                                                                let res = ratchet_registry
                                                                                    .on_resource_app_message(
                                                                                        link_id, ct, &mut store,
                                                                                    );
                                                                                match res {
                                                                                    Ok(actions) => {
                                                                                        let mut pending_acks: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])> = Vec::new();
                                                                                        for a in actions {
                                                                                            // `dispatch_app` отдаёт
                                                                                            // ровно `DecryptedApp`;
                                                                                            // остальное — не наш арм.
                                                                                            if let RatchetAction::DesyncDetected {
                                                                                                dest_hash,
                                                                                                peer_credential_pk,
                                                                                                own_epoch,
                                                                                                peer_epoch,
                                                                                            } = &a
                                                                                            {
                                                                                                emit_session_desync(
                                                                                                    &events_tx,
                                                                                                    *dest_hash,
                                                                                                    peer_credential_pk.clone(),
                                                                                                    *own_epoch,
                                                                                                    *peer_epoch,
                                                                                                );
                                                                                            }
                                                                                            if let RatchetAction::DecryptedApp {
                                                                                                dest_hash: peer_dest,
                                                                                                plaintext,
                                                                                            } = a
                                                                                            {
                                                                                                ingest_secure_app_body(
                                                                                                    clock,
                                                                                                    &plaintext,
                                                                                                    peer_dest,
                                                                                                    rhash_hex.clone(),
                                                                                                    &me,
                                                                                                    &path_table,
                                                                                                    &mut store,
                                                                                                    &transport,
                                                                                                    &events_tx,
                                                                                                    &mut group_registry,
                                                                                                    &mut blocked_sends,
                                                                                                    background_delivery,
                                                                                                    &mut pending_acks,
                                                                                                )
                                                                                                .await;
                                                                                            }
                                                                                        }
                                                                                        if !pending_acks.is_empty() {
                                                                                            let (st, reg) =
                                                                                                send_delivery_acks(
                                                                                                    pending_acks,
                                                                                                    clock,
                                                                                                    &me,
                                                                                                    store,
                                                                                                    ratchet_registry,
                                                                                                    &link_registry,
                                                                                                    &transport,
                                                                                                )
                                                                                                .await;
                                                                                            store = st;
                                                                                            ratchet_registry = reg;
                                                                                        }
                                                                                    }
                                                                                    Err(e) => {
                                                                                        // Байты доехали, а открыть их
                                                                                        // нечем (чужая эпоха MLS,
                                                                                        // сессия пересоздана). Молчать
                                                                                        // нельзя: отправитель уже
                                                                                        // получил Resource-proof.
                                                                                        warn!(
                                                                                            error = %e,
                                                                                            link_id = %hex::encode(link_id),
                                                                                            "PKT-F12-mtu-policy: secure-resource decrypt failed"
                                                                                        );
                                                                                    }
                                                                                }
                                                                            } else {
                                                                            // P3-D: PQ офлайн-конверт (0xC0),
                                                                            // доставленный delivery-леном (P2-A.2), —
                                                                            // адресован НАМ. Открываем статич. ML-KEM
                                                                            // dk + долговременным X25519 → LXMF-wire.
                                                                            // `ver=4` (PKT-F10b) открывается тем же
                                                                            // кодом: штамп оплачивал вход на ноду, а
                                                                            // получателю он не нужен и в AEAD не входит.
                                                                            // Иначе это обычный LXMF-Resource (as-is).
                                                                            let lxmf_owned: Option<Vec<u8>> = if raw
                                                                                .first()
                                                                                == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
                                                                                && raw.get(1).is_some_and(|v| {
                                                                                    min_ratchet::offline_envelope::is_offline_envelope_version(*v)
                                                                                })
                                                                            {
                                                                                match min_ratchet::offline_envelope::open_offline_envelope(
                                                                                    &me, &offline_dk, &raw,
                                                                                ) {
                                                                                    Ok((_dest, body)) => {
                                                                                        tracing::info!(
                                                                                            body_len = body.len(),
                                                                                            "P3-D: PQ offline envelope (ver=3) opened → LXMF"
                                                                                        );
                                                                                        Some(body)
                                                                                    }
                                                                                    Err(e) => {
                                                                                        warn!(error = %e,
                                                                                            "P3-D: open_offline_envelope failed, drop");
                                                                                        None
                                                                                    }
                                                                                }
                                                                            } else {
                                                                                Some(raw)
                                                                            };
                                                                            // MSGR-ATTACH-progress receiver-bar:
                                                                            // Resource-path → выдать rhash_hex
                                                                            // в LxmfOutcome (UI матчит против
                                                                            // ResourceReceiveProgress).
                                                                            if let Some(lxmf_bytes) = lxmf_owned {
                                                                            let rhash_hex = r.completed_rhash_hex.clone();
                                                                            if let Some(lxmf) =
                                                                                crate::handlers::ingest_link_lxmf(
        clock,
                                                                                    &lxmf_bytes, &path_table, Some(&store),
                                                                                    &me, background_delivery,
                                                                                    rhash_hex,
                                                                                )
                                                                            {
                                                                                let relay_pkts =
                                                                                    prepare_relay_packets(clock, &lxmf, &store, &me);
                                                                                let consumed = handle_incoming_group_meta(
                                clock,
                                                                                    &events_tx,
                                                                                    &mut store,
                                                                                    &me,
                                                                                    &transport,
                                                                                    &path_table,
                                                                                    &mut group_registry,
                                                                                    &lxmf,
                                                                                    &mut blocked_sends,
                                                                                )
                                                                                .await;
                                                                                if !consumed {
                                                                                    // FT-net4 bug-2/7: Resource-over-
                                                                                    // Link вложение спулилось (locked-
                                                                                    // DEK, фон) ⇒ нотиф вместо
                                                                                    // LxmfReceived (drain на unlock).
                                                                                    if let Some(src) = lxmf.spooled_sender {
                                                                                        emit(&events_tx,
                                                                                            NodeEvent::BackgroundMessageSpooled {
                                                                                                source_hash: src,
                                                                                            });
                                                                                    } else {
                                                                                        emit_lxmf_or_apply_receipt(
                clock,
                                                                                            &events_tx, &store, &me, lxmf,
                                                                                        );
                                                                                    }
                                                                                }
                                                                                broadcast_relay_packets(
                                                                                    relay_pkts, &transport,
                                                                                )
                                                                                .await;
                                                                            }
                                                                            }
                                                                            }
                                                                        }
                                                                        if let Some((sid, oid)) = r.delivered {
                                                                            // `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`:
                                                                            // Resource-proof доказывает, что байты
                                                                            // приняла ДРУГАЯ СТОРОНА ЛИНКА. На прямом
                                                                            // 1-1 пути другая сторона и есть адресат,
                                                                            // и proof — настоящая доставка. На заливке
                                                                            // это propagation-нода: она приняла
                                                                            // транспорт, а прикладной исход скажет
                                                                            // вердиктом (`apply_upload_verdict`).
                                                                            // Различитель — `tracked_uploads`, куда
                                                                            // строка попадает ТОЛЬКО при
                                                                            // `pl.to_propagation_node`.
                                                                            let is_upload_to_node =
                                                                                tracked_uploads.contains_key(&link_id);
                                                                            resource_links.remove(&link_id);
                                                                            if is_upload_to_node {
                                                                                debug!(
                                                                                    send_id = %sid,
                                                                                    outbox_id = oid,
                                                                                    link_id = %hex::encode(link_id),
                                                                                    "заливка доехала до ноды транспортно; исход ждём вердиктом"
                                                                                );
                                                                            } else {
                                                                                if let Err(e) = store
                                                                                    .outbox_mark_delivered(
                                                                                        oid,
                                                                                        min_store::outbox::ProofKind::Lxmf,
                                                                                    )
                                                                                {
                                                                                    warn!(error = %e, outbox_id = oid,
                                                                                        "outbox_mark_delivered (resource) failed");
                                                                                }
                                                                                emit(&events_tx, NodeEvent::SendReceipt {
                                                                                    send_id: sid,
                                                                                    status: SendStatus::Delivered {
                                                                                        kind: min_packet::ProofKind::Lxmf,
                                                                                    },
                                                                                });
                                                                            }
                                                                        }
                                                                        // P2-A.2 delete-on-proof: Resource-proof
                                                                        // получателя на delivery-конверт → удаляем
                                                                        // хранимую запись (не раньше). Отдельный
                                                                        // канал от `delivered` (нет outbox-строки).
                                                                        if let Some(tid) = r.delivered_delivery {
                                                                            match store.propagation_delete(&tid) {
                                                                                Ok(removed) => info!(
                                                                                    tid = %hex::encode(&tid),
                                                                                    removed,
                                                                                    link_id = %hex::encode(link_id),
                                                                                    "P2-A.2: delivery proven → propagation entry deleted"
                                                                                ),
                                                                                Err(e) => warn!(error = %e,
                                                                                    tid = %hex::encode(&tid),
                                                                                    "P2-A.2: propagation_delete after proof failed"),
                                                                            }
                                                                            // `PKT-F10d` G1: контекст сносим, только
                                                                            // если на Link'е ничего не осталось.
                                                                            // Пуш поднимает Link на КАЖДЫЙ конверт, и
                                                                            // безусловный remove был там верен; синк
                                                                            // отдаёт по одному Link'у сколько
                                                                            // попросили, и первый же proof уносил бы
                                                                            // остальные передачи вместе с приёмной
                                                                            // половиной контекста.
                                                                            let done = resource_links
                                                                                .get(&link_id)
                                                                                .map(|c| !c.has_pending_transfers())
                                                                                .unwrap_or(true);
                                                                            if done {
                                                                                resource_links.remove(&link_id);
                                                                            }
                                                                        }
                                                                        // MSGR-ATTACH-progress: эмит после каждого REQ-батча.
                                                                        if let Some((sid, p)) = r.progress {
                                                                            emit(&events_tx,
                                                                                NodeEvent::ResourceSendProgress {
                                                                                    send_id: sid, progress: p,
                                                                                });
                                                                        }
                                                                        // MSGR-ATTACH-progress-rx: эмит после каждого
                                                                        // продвигающего part'а. UI ключует placeholder
                                                                        // по rhash_hex.
                                                                        //
                                                                        // ANNOUNCE-A5: подтяжка PQ-бандла едет тем же
                                                                        // Resource'ом (6.9 КБ = 17 частей), но это не
                                                                        // пользовательская передача — как и сами
                                                                        // `PqBundleBound`/`PqBundleFailed`, она не
                                                                        // имеет FFI-зеркала (A3b). До слима бандл
                                                                        // тянули редко, после — при КАЖДОМ первом
                                                                        // контакте, и UI рисовал бы фантомный
                                                                        // прогресс-бар «принимаю файл» на каждого
                                                                        // нового собеседника.
                                                                        if let Some((rh, p)) = r.incoming_progress {
                                                                            if !is_bundle_link {
                                                                                emit(&events_tx,
                                                                                    NodeEvent::ResourceReceiveProgress {
                                                                                        rhash_hex: rh, progress: p,
                                                                                    });
                                                                            }
                                                                        }
                                                                    } else {
                                                                        let ld_outcome = handle_incoming_link_data(
        clock,
                                                                            &data, &mut link_registry,
                                                                            Some(&store), &mut nonce_tracker,
                                                                            clock.unix_ms_i64(),
                                                                            &propagation_gate,
                                                                        );
                                                                        if let Some((link_id, pubkey64)) =
                                                                            ld_outcome.identified
                                                                        {
                                                                            emit(&events_tx,
                                                                                NodeEvent::LinkIdentified {
                                                                                    link_id, pubkey64,
                                                                                });
                                                                        }
                                                                        // A-S4c2-link-reuse lifetime-sync:
                                                                        // peer закрыл Link (LINKCLOSE) —
                                                                        // снять ВСЕХ спутников (mirror
                                                                        // STALE-teardown arm).
                                                                        //
                                                                        // `LINK-COUNT-UNCAPPED`: до этой
                                                                        // правки арм чистил `bundle_served`,
                                                                        // `sync_links` и ratchet, но НЕ
                                                                        // `resource_links` — а сессию
                                                                        // `registry.close` уже снёс. Значит
                                                                        // Resource-контекст оставался висеть
                                                                        // навсегда: watchdog ходит по
                                                                        // `link_registry`, и выселенного
                                                                        // link_id для него не существует.
                                                                        // Утечка без верхней границы и без
                                                                        // срока — по записи на каждый
                                                                        // закрытый пиром Link, то есть ею
                                                                        // управлял кто угодно снаружи.
                                                                        if let Some(closed) =
                                                                            ld_outcome.closed_link_id
                                                                        {
                                                                            forget_link_satellites(
                                                                                &closed,
                                                                                &mut resource_links,
                                                                                &mut bundle_served,
                                                                                &mut sync_links,
                                                                                &mut tracked_uploads,
                                                                                &mut ratchet_registry,
                                                                                &store,
                                                                                &events_tx,
                                                                                "peer LINKCLOSE",
                                                                            );
                                                                        }
                                                                        // ANNOUNCE-A3b: у нас просят PQ-бандл.
                                                                        // Отвечаем только за СВОЙ delivery-адрес
                                                                        // и только один раз на Link (повтор чинит
                                                                        // ARQ Resource'а, а не второй запрос).
                                                                        if let Some((link_id, wanted, want)) =
                                                                            ld_outcome.pq_bundle_request
                                                                        {
                                                                            if let Some(sink) = events_tx.as_ref() {
                                                                                sink.note_pq_bundle_request_rx();
                                                                            }
                                                                            if wanted != my_lxmf_dest.hash {
                                                                                tracing::debug!(
                                                                                    wanted = %hex::encode(wanted),
                                                                                    "A3b: запрошен бандл чужого адреса, игнор"
                                                                                );
                                                                            } else if !bundle_served
                                                                .insert((link_id, want.to_wire()))
                                                            {
                                                                                tracing::debug!(
                                                                                    link_id = %hex::encode(link_id),
                                                                                    "A3b: бандл на этом Link'е уже отдан, дубль игнорируем"
                                                                                );
                                                                            } else if let Some(rctx) =
                                                                                resource_links.get_mut(&link_id)
                                                                            {
                                                                                // S4: какую часть отдать, говорит
                                                                                // запрос. Часть А идёт при первом
                                                                                // контакте, часть Б — фоновым
                                                                                // запросом, пока Link ещё жив.
                                                                                let wire = match want {
                                                                                    PqBundleWant::Verify => {
                                                                                        build_own_part_a(
                                                                                            &me, &my_lxmf_dest,
                                                                                        )
                                                                                    }
                                                                                    PqBundleWant::Prekey => {
                                                                                        build_own_part_b(
                                                                                            &me, &my_lxmf_dest,
                                                                                            &my_mlkem_prekey,
                                                                                            crate::handlers::generate_random_hash(),
                                                                                        )
                                                                                    }
                                                                                };
                                                                                // `PKT-F6b`: освежить RTT ДО
                                                                                // создания sender'а. LRRTT приезжает
                                                                                // сразу за LP, а `set_rtt` иначе
                                                                                // случится только на следующем
                                                                                // resource-watchdog-тике (1 с) —
                                                                                // то есть уже после того, как
                                                                                // передача бандла заведена с
                                                                                // консервативным ASSUMED_RTT.
                                                                                rctx.set_rtt(
                                                                                    link_registry.rtt(&link_id),
                                                                                );
                                                                                // Collision-retry ≤2 с новым
                                                                                // resource_random — как у остальных
                                                                                // start_send-сайтов.
                                                                                let mut adv: Option<(u8, Vec<u8>)> = None;
                                                                                for attempt in 0..3 {
                                                                                    match rctx.start_send_untracked(
                                                                                        &wire, &random4(), &random4(),
                                                                                    ) {
                                                                                        Ok(a) => {
                                                                                            adv = Some(a);
                                                                                            break;
                                                                                        }
                                                                                        Err(e) if attempt < 2 => warn!(
                                                                                            error = %e, attempt,
                                                                                            "A3b: bundle start_send collision, retry"
                                                                                        ),
                                                                                        Err(e) => warn!(
                                                                                            error = %e,
                                                                                            "A3b: bundle start_send failed"
                                                                                        ),
                                                                                    }
                                                                                }
                                                                                match adv {
                                                                                    Some((ctx, payload)) => {
                                                                                        let pkt =
                                                                                            DataPacket::new_for_link(
                                                                                                link_id, payload, ctx,
                                                                                            );
                                                                                        transport
                                                                                            .broadcast(pkt.to_bytes())
                                                                                            .await;
                                                                                        if let Some(sink) = events_tx.as_ref() {
                                                                                            sink.note_pq_bundle_request_served();
                                                                                        }
                                                                                        info!(
                                                                                            link_id = %hex::encode(link_id),
                                                                                            bytes = wire.len(),
                                                                                            "A3b: PQ-bundle answered via Resource"
                                                                                        );
                                                                                    }
                                                                                    None => {
                                                                                        // Отдать не смогли — снимаем
                                                                                        // отметку, повторный запрос
                                                                                        // на этом Link'е допустим.
                                                                                        bundle_served.remove(&(
                                                                                            link_id,
                                                                                            want.to_wire(),
                                                                                        ));
                                                                                    }
                                                                                }
                                                                            } else {
                                                                                bundle_served
                                                                                    .remove(&(link_id, want.to_wire()));
                                                                                warn!(
                                                                                    link_id = %hex::encode(link_id),
                                                                                    "A3b: запрос бандла на Link'е без Resource-контекста, drop"
                                                                                );
                                                                            }
                                                                        }
                                                                        // RNS-2: echo-reply 0xFE на probe —
                                                                        // иначе initiator-сторона peer'а
                                                                        // считает живой link мёртвым (STALE
                                                                        // через 720s). Mirror Link.py:1149-53.
                                                                        if let Some(link_id) =
                                                                            ld_outcome.keepalive_reply
                                                                        {
                                                                            if let Some(key) = link_registry
                                                                                .derived_key(&link_id)
                                                                            {
                                                                                match link_state::
                                                                                    build_keepalive_reply_packet(
                                                                                        link_id, &key,
                                                                                    )
                                                                                {
                                                                                    Ok(pkt) => {
                                                                                        if let Err(e) = transport
                                                                                            .send_to(from,
                                                                                                pkt.to_bytes())
                                                                                            .await
                                                                                        {
                                                                                            tracing::debug!(
                                                                                                error = %e, ?from,
                                                                                                "keepalive reply \
                                                                                                 send_to failed");
                                                                                        }
                                                                                    }
                                                                                    Err(e) => {
                                                                                        warn!(error = %e,
                                                                                            "build_keepalive_\
                                                                                             reply_packet failed");
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                        // `PKT-F10d` G1 (нода): `/get` от клиента.
                                                                        // Гейт тройной: узел объявлен propagation-
                                                                        // нодой, Link пришёл именно на её
                                                                        // destination, путь запроса — наш. Иначе
                                                                        // обычный delivery-Link отвечал бы за
                                                                        // хранилище, которого у него нет.
                                                                        if let Some((link_id, request_id, req)) =
                                                                            ld_outcome.request.as_ref()
                                                                        {
                                                                            let is_prop_link = link_registry
                                                                                .get(link_id)
                                                                                .map(|s| s.target_kind)
                                                                                == Some(link_state::LinkTargetKind::Propagation);
                                                                            if config.propagation.enabled
                                                                                && is_prop_link
                                                                                && req.path_hash
                                                                                    == crate::propagation_sync::sync_path_hash()
                                                                            {
                                                                                serve_sync_request(
                                                                                    *link_id, *request_id, req,
                                                                                    &link_registry,
                                                                                    &mut resource_links,
                                                                                    &mut store, &path_table, &transport,
                                                                                )
                                                                                .await;
                                                                            } else {
                                                                                tracing::debug!(
                                                                                    link_id = %hex::encode(link_id),
                                                                                    enabled = config.propagation.enabled,
                                                                                    is_prop_link,
                                                                                    "REQUEST на необслуживаемый путь — drop"
                                                                                );
                                                                            }
                                                                        }
                                                                        // `PKT-F10d` G1 (клиент): ответ ноды.
                                                                        if let Some((link_id, resp)) =
                                                                            ld_outcome.response.as_ref()
                                                                        {
                                                                            advance_sync_response(
                                                                                *link_id, resp, &mut sync_links,
                                                                                &link_registry, &transport,
                                                                                &events_tx, clock,
                                                                            )
                                                                            .await;
                                                                        }
                                                                        // `PKT-F10b-UPLOAD-REJECT-SILENT` (нода):
                                                                        // заливка одним link-пакетом отвергнута —
                                                                        // называем причину по тому же Link'у.
                                                                        if let Some((link_id, verdict)) =
                                                                            ld_outcome.upload_verdict_out
                                                                        {
                                                                            send_upload_verdict(
                                                                                &link_registry, &transport,
                                                                                link_id, verdict,
                                                                            )
                                                                            .await;
                                                                        }
                                                                        // Клиентская половина: нода назвала исход
                                                                        // нашей заливки — принята либо отвергнута.
                                                                        if let Some((link_id, verdict)) =
                                                                            ld_outcome.upload_verdict_in
                                                                        {
                                                                            apply_upload_verdict(
                                                                                &store, &events_tx,
                                                                                &mut tracked_uploads,
                                                                                link_id, verdict,
                                                                            );
                                                                        }
                                                                    }
                                                                } else {
                                                                    let outcome = handle_incoming_data(
        clock,
                                                                        &data, &me, &my_lxmf_dest.hash,
                                                                        my_propagation_dest.as_ref().map(|d| &d.hash),
                                                                        &path_table, Some(&store),
                                                                        background_delivery,
                                                                        &propagation_gate,
                                                                    );
                                                                    for p in outcome.proofs {
                                                                        if let Err(e) = transport.send_to(from, p).await {
                                                                            tracing::debug!(error = %e, ?from,
                                                                                "PROOF send_to failed");
                                                                        }
                                                                    }
                                                                    // ANNOUNCE-A5: отправитель непроверяем —
                                                                    // либо core-only, либо не известен вовсе
                                                                    // (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`).
                                                                    // Сообщение не принято и не подтверждено.
                                                                    // Бандл тянем только когда есть ЧЕМ: у
                                                                    // core-only есть адрес и ключ ядра, у
                                                                    // незнакомца нет ни того, ни другого —
                                                                    // `pq_readiness` отдаёт `Unknown`, и запись
                                                                    // ждёт его визитки (тик ≤ секунды).
                                                                    if let Some((src, wire)) = outcome.needs_bundle {
                                                                        if awaiting_sender_bundle.len()
                                                                            < MAX_AWAITING_SENDER_BUNDLE
                                                                            || awaiting_sender_bundle.contains_key(&src)
                                                                        {
                                                                            awaiting_sender_bundle.insert(src, wire);
                                                                        }
                                                                        if let PqReadiness::NeedsBundle(core_pub) =
                                                                            pq_readiness(&src, &path_table, &store)
                                                                        {
                                                                            // Входящее письмо от непроверенного
                                                                            // отправителя: нужна его подпись, не
                                                                            // его пре-ключ.
                                                                            let noted = note_prekey_intent(
                                                                                &store, src,
                                                                                PullIntent::ToVerify,
                                                                            );
                                                                            initiate_bundle_pull(
                                                                                src, core_pub,
                                                                                PqBundleWant::Verify, noted,
                                                                                &transport,
                                                                                &mut bundle_pulls, &events_tx,
                                                                            )
                                                                            .await;
                                                                        }
                                                                    }
                                                                    // FT-net4 bug-2/7 (M4): входящее ушло в sealed
                                                                    // spool (locked-DEK, фон) ⇒ контент-less нотиф-
                                                                    // event. Взаимоисключимо с outcome.lxmf (при
                                                                    // spool live-outcome подавлен). Реальная вставка
                                                                    // + LxmfReceived — на drain (unlock).
                                                                    if let Some(src) = outcome.spooled_sender {
                                                                        emit(&events_tx,
                                                                            NodeEvent::BackgroundMessageSpooled {
                                                                                source_hash: src,
                                                                            });
                                                                    }
                                                                    if let Some(lxmf) = outcome.lxmf {
                                                                        let relay_pkts =
                                                                            prepare_relay_packets(clock, &lxmf, &store, &me);
                                                                        let consumed = handle_incoming_group_meta(
                                clock,
                                                                            &events_tx,
                                                                            &mut store,
                                                                            &me,
                                                                            &transport,
                                                                            &path_table,
                                                                            &mut group_registry,
                                                                            &lxmf,
                                                                            &mut blocked_sends,
                                                                        )
                                                                        .await;
                                                                        if !consumed {
                                                                            emit_lxmf_or_apply_receipt(
                clock,
                                                                                &events_tx, &store, &me, lxmf,
                                                                            );
                                                                        }
                                                                        broadcast_relay_packets(relay_pkts, &transport).await;
                                                                    }
                                                                }
                                                            }
                                                            IncomingPacket::LinkRequest(lr) => {
                                                                info!(?from,
                                                                    link_id = %hex::encode(min_packet::compute_link_id(&lr)),
                                                                    has_restore_marker = lr.restore_marker.is_some(),
                                                                    "LR received");
                                                                // A-S1 S3b: pre-dispatch для restore-LR. Match-
                                                                // fast-path (resume без BUNDLE) = carry [A-S1-
                                                                // resume-fast-path]; нет match'а — silent-drop.
                                                                // Vanilla LR (marker=None) → существующий flow.
                                                                //
                                                                // A-S1-RESTORE-SCAN-PREAUTH: адресат проверяется
                                                                // ЗДЕСЬ, до lookup'а. Раньше первой же работой на
                                                                // неаутентифицированном LR был перебор mls_state, а
                                                                // «этот LR вообще не к нам» выяснялось лишь внутри
                                                                // handle_incoming_link_request — то есть после. Всё
                                                                // это тело исполняется синхронно в арме `select!`:
                                                                // пока оно считает, узел не обслуживает ничего.
                                                                let addressed_to_us = lr.destination_hash
                                                                    == my_lxmf_dest.hash
                                                                    || my_propagation_dest
                                                                        .as_ref()
                                                                        .is_some_and(|d| {
                                                                            d.hash == lr.destination_hash
                                                                        });
                                                                if !addressed_to_us {
                                                                    tracing::debug!(?from,
                                                                        target_hash = %hex::encode(
                                                                            lr.destination_hash),
                                                                        "LR не к нашему destination — drop до \
                                                                         любого lookup'а");
                                                                    continue;
                                                                }
                                                                if let Some(marker) = lr.restore_marker {
                                                                    use crate::link_restore::{
                                                                        resolve_restore_marker, RestoreOutcome,
                                                                    };
                                                                    // Свести decision к Send-значению ДО любого
                                                                    // await: RestoreOutcome::Match держит
                                                                    // Box<Session> (min_ratchet::Session !Send) —
                                                                    // удержание через .await сделало бы node_loop
                                                                    // future !Send. peer_dest = Send.
                                                                    let (outcome, scan_cost) =
                                                                        resolve_restore_marker(&marker, &store);
                                                                    let resume_peer: Option<[u8; ADDRESS_LEN]> =
                                                                        match outcome {
                                                                            RestoreOutcome::Match {
                                                                                peer_credential_pk,
                                                                                ..
                                                                            } => {
                                                                                if peer_credential_pk.len() == ADDRESS_LEN {
                                                                                    let mut peer_dest = [0u8; ADDRESS_LEN];
                                                                                    peer_dest.copy_from_slice(
                                                                                        &peer_credential_pk,
                                                                                    );
                                                                                    Some(peer_dest)
                                                                                } else {
                                                                                    tracing::debug!(?from,
                                                                                        "restore-LR match non-16B key \
                                                                                         — drop");
                                                                                    None
                                                                                }
                                                                            }
                                                                            RestoreOutcome::NoMatch => {
                                                                                // Никакого UI-события: маркер не
                                                                                // аутентифицирован, а совпадение
                                                                                // одного epoch'а раньше называло
                                                                                // произвольного пира и толкало
                                                                                // автора к ResetRatchet поверх
                                                                                // исправной сессии (см. модульную
                                                                                // документацию link_restore).
                                                                                tracing::debug!(?from,
                                                                                    "restore-LR no-match — silent drop \
                                                                                     (initiator falls back to vanilla)");
                                                                                None
                                                                            }
                                                                        };
                                                                    tracing::trace!(
                                                                        rows_examined = scan_cost.rows_examined,
                                                                        blobs_unsealed = scan_cost.blobs_unsealed,
                                                                        sessions_decoded = scan_cost.sessions_decoded,
                                                                        "restore-LR lookup cost"
                                                                    );
                                                                    // RestoreOutcome (Box<Session>) уже dropped —
                                                                    // теперь безопасно await'ить.
                                                                    if let Some(peer_dest) = resume_peer {
                                                                        // A-S1 S3c: full resume. Reuse vanilla
                                                                        // responder-крипто (LP build+send+register),
                                                                        // затем resume session bound к Link'у — без
                                                                        // BUNDLE.
                                                                        if let Some(outcome) =
                                                                            handle_incoming_link_request(
        clock,
                                                                                &lr, &me, &my_lxmf_dest,
                                                                                my_propagation_dest.as_ref(),
                                                                                &transport, from, &mut link_registry,
                                                                            ).await
                                                                        {
                                                                            // `LINK-COUNT-UNCAPPED`: см.
                                                                            // vanilla-арм ниже — restore-LR
                                                                            // поднимает такую же непрошеную
                                                                            // сессию и так же может выселить
                                                                            // чужую.
                                                                            if let Some(ev) = outcome.evicted_link_id {
                                                                                if let Some(sink) = events_tx.as_ref() {
                                                                                    sink.note_responder_link_evicted();
                                                                                }
                                                                                forget_link_satellites(
                                                                                    &ev,
                                                                                    &mut resource_links,
                                                                                    &mut bundle_served,
                                                                                    &mut sync_links,
                                                                                    &mut tracked_uploads,
                                                                                    &mut ratchet_registry,
                                                                                    &store,
                                                                                    &events_tx,
                                                                                    "responder cap eviction",
                                                                                );
                                                                            }
                                                                            if let Some(dk) = link_registry
                                                                                .derived_key(&outcome.link_id)
                                                                            {
                                                                                // R4b-integ symmetry: пир может
                                                                                // слать Resource поверх Link'а.
                                                                                resource_links
                                                                                    .entry(outcome.link_id)
                                                                                    .or_insert_with(|| {
                                                                                        ResourceLinkContext::new(
                                                                                            dk, outcome.link_id, outcome.role,
                                                                                        )
                                                                                    });
                                                                                emit(&events_tx,
                                                                                    NodeEvent::LinkEstablished {
                                                                                        link_id: outcome.link_id,
                                                                                        role: outcome.role,
                                                                                    });
                                                                                match store
                                                                                    .mls_state_load(&peer_dest)
                                                                                {
                                                                                    Ok(Some(row)) => {
                                                                                        match ratchet_registry
                                                                                            .restore_established(
                                                                                                peer_dest,
                                                                                                &row.blob,
                                                                                                outcome.link_id,
                                                                                                dk,
                                                                                                crate::events::
                                                                                                    LinkRole::Responder,
                                                                                                row.version,
                                                                                            )
                                                                                        {
                                                                                            Ok(()) => {
                                                                                                // PKT-F19: см. Established
                                                                                                // на пути инициатора.
                                                                                                redrive_after_session_up(
                                                                                                    &store, peer_dest,
                                                                                                    clock.unix_ms_i64(),
                                                                                                );
                                                                                                delivery_kick = true;
                                                                                                emit(&events_tx,
                                                                                                    NodeEvent::
                                                                                                    SecureSessionEstablished {
                                                                                                        dest_hash:
                                                                                                            peer_dest,
                                                                                                        role:
                                                                                                            crate::events::
                                                                                                            LinkRole::Responder,
                                                                                                    });
                                                                                                info!(
                                                                                                    peer = %hex::encode(
                                                                                                        peer_dest),
                                                                                                    link_id = %hex::encode(
                                                                                                        outcome.link_id),
                                                                                                    "A-S1 S3c: restore-LR \
                                                                                                     match → resumed \
                                                                                                     (responder, no BUNDLE)"
                                                                                                );
                                                                                            }
                                                                                            Err(e) => warn!(error = %e,
                                                                                                "restore_established \
                                                                                                 (responder) failed"),
                                                                                        }
                                                                                    }
                                                                                    _ => warn!(
                                                                                        peer = %hex::encode(peer_dest),
                                                                                        "restore-LR matched but mls_state \
                                                                                         row vanished — drop"
                                                                                    ),
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                    continue;
                                                                }
                                                                if let Some(outcome) = handle_incoming_link_request(
        clock,
                                                                    &lr, &me, &my_lxmf_dest,
                                                                    my_propagation_dest.as_ref(),
                                                                    &transport, from,
                                                                    &mut link_registry,
                                                                ).await {
                                                                    // `LINK-COUNT-UNCAPPED`: кап реестра
                                                                    // выселил чужую сессию ради этой —
                                                                    // снять её спутников ЗДЕСЬ. Иначе кап
                                                                    // не давал бы ничего: `link_registry`
                                                                    // держался бы в потолке, а
                                                                    // `resource_links` рос бы дальше.
                                                                    if let Some(ev) = outcome.evicted_link_id {
                                                                        if let Some(sink) = events_tx.as_ref() {
                                                                            sink.note_responder_link_evicted();
                                                                        }
                                                                        forget_link_satellites(
                                                                            &ev,
                                                                            &mut resource_links,
                                                                            &mut bundle_served,
                                                                            &mut sync_links,
                                                                            &mut tracked_uploads,
                                                                            &mut ratchet_registry,
                                                                            &store,
                                                                            &events_tx,
                                                                            "responder cap eviction",
                                                                        );
                                                                    }
                                                                    // R4b-integ: responder готов принять
                                                                    // Resource ADV поверх этого Link (тот
                                                                    // же router, что у initiator'а).
                                                                    if let Some(dk) =
                                                                        link_registry.derived_key(&outcome.link_id)
                                                                    {
                                                                        resource_links
                                                                            .entry(outcome.link_id)
                                                                            .or_insert_with(|| {
                                                                                ResourceLinkContext::new(
                                                                                    dk, outcome.link_id, outcome.role,
                                                                                )
                                                                            });
                                                                    }
                                                                    emit(&events_tx, NodeEvent::LinkEstablished {
                                                                        link_id: outcome.link_id,
                                                                        role: outcome.role,
                                                                    });
                                                                }
                                                            }
                                                            IncomingPacket::PathRequest(pr) => {
                                                                // FT-1: PathRequest на НАШ destination → отвечаем
                                                                // self-announce'ом. RNS-семантика: запросивший
                                                                // (напр. отправитель QR-инициированного контакта,
                                                                // у которого нет нашего pub-identity) так узнаёт
                                                                // наш ключ → может зашифровать/верифицировать.
                                                                // Без этого ответа MISS-парк отправителя не
                                                                // резолвится между периодическими announce-тиками.
                                                                // Reuse `build_self_announce` ⇒ байт-идентично
                                                                // тиковому announce (wire не меняется). Флуд-защита
                                                                // = общий `announce_limiter` rate-cap (tag_cache
                                                                // тут НЕ использовать — relay-блок выше уже мог
                                                                // consume'нуть тот же (target,tag) при mode≠Off).
                                                                let now_pr = clock.now();
                                                                let for_delivery = pr.target_hash == my_lxmf_dest.hash;
                                                                let for_propagation = my_propagation_dest
                                                                    .as_ref()
                                                                    .is_some_and(|d| pr.target_hash == d.hash);
                                                                if for_delivery || for_propagation {
                                                                    let dest = if for_delivery {
                                                                        &my_lxmf_dest
                                                                    } else {
                                                                        my_propagation_dest
                                                                            .as_ref()
                                                                            .expect("for_propagation ⇒ Some")
                                                                    };
                                                                    // `PKT-F10d` G6: ответ на path-request
                                                                    // обязан нести ТЕ ЖЕ поля, что тиковый
                                                                    // announce того же адреса, — иначе визитка
                                                                    // узла зависела бы от того, каким путём
                                                                    // клиент её получил.
                                                                    let pr_app_data = if for_delivery {
                                                                        announce_app_data.clone()
                                                                    } else {
                                                                        propagation_app_data(
                                                                            &config.propagation, &identity_name, clock,
                                                                        )
                                                                    };
                                                                    // `PATH-RESPONSE-CONTEXT`: ответ помечается
                                                                    // контекстом `0x0B` (RNS
                                                                    // `announce(path_response=True)`,
                                                                    // `Transport.py:2930`). До этого ответ был
                                                                    // байт-идентичен тиковой визитке, и на
                                                                    // трассе «ответ на запрос пути» был
                                                                    // неотличим от периодического announce.
                                                                    let raw = crate::handlers::announce_wire_observed(
                                                                        &build_path_response_announce(
                                                                            &me, &pr_app_data, dest,
                                                                        ),
                                                                        "path-response",
                                                                    );
                                                                    let bytes = raw.len() as u64;
                                                                    if announce_limiter.can_send(now_pr, bytes) {
                                                                        let n = transport.broadcast(raw).await;
                                                                        announce_limiter.record_sent(now_pr, bytes);
                                                                        tracing::info!(
                                                                            ?from,
                                                                            target = %hex::encode(pr.target_hash),
                                                                            receivers = n,
                                                                            "PathRequest for own dest → self-announce reply",
                                                                        );
                                                                    } else {
                                                                        tracing::debug!(
                                                                            target = %hex::encode(pr.target_hash),
                                                                            "PathRequest answer skipped (announce rate-cap)",
                                                                        );
                                                                    }
                                                } else {
                                                                    // PKT-F15: чужой адрес — но путь к нему
                                                                    // можем знать мы. До этого ветка была
                                                                    // «not own — relay-only», и резолюция
                                                                    // работала только пока адресат сам в
                                                                    // эфире; соседи вокруг держали и путь, и
                                                                    // его identity, и не имели способа это
                                                                    // сообщить. Отвечаем не сразу: ставим в
                                                                    // очередь на `PATH_REQUEST_GRACE`, чтобы
                                                                    // не отвечать всей толпой сразу.
                                                                    match crate::relay::path_answer_from_table(
                                                                        &pr,
                                                                        path_table.get(&pr.target_hash),
                                                                        our_transport_id,
                                                                    ) {
                                                                        crate::relay::PathAnswer::Send(_) => {
                                                                            if pending_path_answers.len()
                                                                                < PATH_ANSWER_MAX_PENDING
                                                                            {
                                                                                pending_path_answers
                                                                                    .entry(pr.target_hash)
                                                                                    .or_insert(
                                                                                        now_pr + crate::relay::PATH_REQUEST_GRACE,
                                                                                    );
                                                                                tracing::debug!(
                                                                                    ?from,
                                                                                    target = %hex::encode(pr.target_hash),
                                                                                    "F15: путь знаем — ответим после grace",
                                                                                );
                                                                            } else {
                                                                                tracing::debug!(
                                                                                    target = %hex::encode(pr.target_hash),
                                                                                    "F15: очередь ответов заполнена, пропускаем",
                                                                                );
                                                                            }
                                                                        }
                                                                        other => tracing::debug!(
                                                                            ?from,
                                                                            target = %hex::encode(pr.target_hash),
                                                                            tag = %hex::encode(pr.tag),
                                                                            reason = ?other,
                                                                            "PathRequest received (not own, ответить нечем)",
                                                                        ),
                                                                    }
                                                                }
                                                            }
                                                            IncomingPacket::LinkProof(lp) => {
                                                                // A-S4c2: ratchet-Link LP — отдельная map от
                                                                // pending_links (post-LP-action разный).
                                                                if let Some(prl) = pending_ratchet_links.remove(&lp.link_id) {
                                                                    match crate::link_initiator::complete_initiated_link(
                                                                        &prl.pending, &lp,
                                                                    ) {
                                                                        Some(dk) => {
                                                                            let link_id = prl.pending.expected_link_id;
                                                                            let now = clock.now();
                                                                            let _ = link_registry.insert(
                                                                                link_state::LinkSession {
                                                                                    link_id,
                                                                                    derived_key: Zeroizing::new(dk),
                                                                                    role: link_state::LinkRole::Initiator,
                                                                                    target_kind:
                                                                                        link_state::LinkTargetKind::Delivery,
                                                                                    state: link_state::LinkState::Active,
                                                                                    activated_at: now,
                                                                                    last_inbound: now,
                                                                                    last_keepalive_sent: None,
                                                                                    verified_identity: None,
                                                                                    rtt: None,
                                                                                    responder_lp_wire: None,
                                                                                },
                                                                            );
                                                                            // `PKT-F6b`: RTT меряем от ПОСЛЕДНЕГО
                                                                            // ушедшего LR, а не от `created_at`:
                                                                            // у ratchet-Link'а есть backoff-
                                                                            // ретрансмит (SIM-FIND-6), и от
                                                                            // создания записи вышло бы окно
                                                                            // ожидания, а не RTT.
                                                                            note_and_send_link_rtt(
                                                                                &mut link_registry,
                                                                                &transport,
                                                                                link_id,
                                                                                handshake_rtt_secs(prl.last_lr_sent),
                                                                            )
                                                                            .await;
                                                                            // `PKT-F12-mtu-policy`: та же
                                                                            // R4b-integ-симметрия, что у
                                                                            // responder'а и у PQ-Link'а, — здесь
                                                                            // её не было. Пир на том конце
                                                                            // secure-Link'а вправе прислать
                                                                            // длинное тело Resource'ом, а без
                                                                            // контекста его ADV молча падал бы:
                                                                            // приёмный арм требует записи в
                                                                            // `resource_links`.
                                                                            resource_links.entry(link_id)
                                                                                .or_insert_with(|| {
                                                                                    ResourceLinkContext::new(
                                                                                        dk, link_id,
                                                                                        crate::events::LinkRole::Initiator,
                                                                                    )
                                                                                });
                                                                            emit(&events_tx, NodeEvent::LinkEstablished {
                                                                                link_id,
                                                                                role: crate::events::LinkRole::Initiator,
                                                                            });
                                                                            if let Some(rp) = &prl.restore {
                                                                                // A-S1 S3c: resume persisted
                                                                                // session bound to this fresh
                                                                                // Link — skip BUNDLE. Обе стороны
                                                                                // достигают Established сразу.
                                                                                match ratchet_registry
                                                                                    .restore_established(
                                                                                        prl.peer_dest_hash,
                                                                                        &rp.blob,
                                                                                        link_id,
                                                                                        dk,
                                                                                        crate::events::LinkRole::Initiator,
                                                                                        rp.version,
                                                                                    )
                                                                                {
                                                                                    Ok(()) => {
                                                                                        // PKT-F19: см. Established на
                                                                                        // пути инициатора.
                                                                                        redrive_after_session_up(
                                                                                            &store, prl.peer_dest_hash,
                                                                                            clock.unix_ms_i64(),
                                                                                        );
                                                                                        delivery_kick = true;
                                                                                        emit(&events_tx,
                                                                                            NodeEvent::SecureSessionEstablished {
                                                                                                dest_hash:
                                                                                                    prl.peer_dest_hash,
                                                                                                role: crate::events::
                                                                                                    LinkRole::Initiator,
                                                                                            });
                                                                                        info!(
                                                                                            dest = %hex::encode(
                                                                                                prl.peer_dest_hash),
                                                                                            link_id = %hex::encode(link_id),
                                                                                            "A-S1 S3c: Link up → session \
                                                                                             resumed (initiator, no BUNDLE)"
                                                                                        );
                                                                                    }
                                                                                    Err(e) => {
                                                                                        warn!(error = %e,
                                                                                            "ratchet restore_established \
                                                                                             (initiator) failed");
                                                                                        emit(&events_tx,
                                                                                            NodeEvent::SecureSessionFailed {
                                                                                                dest_hash:
                                                                                                    prl.peer_dest_hash,
                                                                                                reason: format!(
                                                                                                    "restore_established: {e}"
                                                                                                ),
                                                                                            });
                                                                                    }
                                                                                }
                                                                            } else {
                                                                            match ratchet_registry
                                                                                .on_link_established_as_initiator(
                                                                                    prl.peer_dest_hash, link_id,
                                                                                )
                                                                            {
                                                                                Ok(actions) => {
                                                                                    for a in actions {
                                                                                        if let RatchetAction::SendOnLink {
                                                                                            link_id: lid,
                                                                                            wrapper_flags,
                                                                                            plain,
                                                                                        } = a
                                                                                        {
                                                                                            // S4: этот путь —
                                                                                            // on_link_established_as_initiator
                                                                                            // ⇒ наша роль = Initiator.
                                                                                            let wrapped = wrap_for_ratchet(
                                                                                                &plain, &lid,
                                                                                                min_crypto::LINK_DIR_INITIATOR,
                                                                                                wrapper_flags, &dk,
                                                                                            );
                                                                                            let pkt = DataPacket::new_for_link(
                                                                                                lid, wrapped,
                                                                                                min_packet::CONTEXT_RATCHET,
                                                                                            );
                                                                                            transport.broadcast(
                                                                                                pkt.to_bytes(),
                                                                                            ).await;
                                                                                        }
                                                                                    }
                                                                                    info!(
                                                                                        dest = %hex::encode(prl.peer_dest_hash),
                                                                                        link_id = %hex::encode(link_id),
                                                                                        "A-S4c2: Link up → BUNDLE_REQUEST sent"
                                                                                    );
                                                                                }
                                                                                Err(e) => {
                                                                                    warn!(error = %e,
                                                                                        "ratchet on_link_established failed");
                                                                                    emit(&events_tx,
                                                                                        NodeEvent::SecureSessionFailed {
                                                                                            dest_hash: prl.peer_dest_hash,
                                                                                            reason: format!(
                                                                                                "on_link_established: {e}"
                                                                                            ),
                                                                                        });
                                                                                }
                                                                            }
                                                                            }
                                                                        }
                                                                        None => {
                                                                            warn!(?from,
                                                                                link_id = %hex::encode(lp.link_id),
                                                                                "LP verify failed — ratchet Link rejected");
                                                                            emit(&events_tx, NodeEvent::SecureSessionFailed {
                                                                                dest_hash: prl.peer_dest_hash,
                                                                                reason: "Link handshake rejected (LP verify)"
                                                                                    .into(),
                                                                            });
                                                                        }
                                                                    }
                                                                } else if let Some(pl) = pending_links.remove(&lp.link_id) {
                                                                    match crate::link_initiator::complete_initiated_link(
                                                                        &pl.pending, &lp,
                                                                    ) {
                                                                        Some(dk) => {
                                                                            let link_id = pl.pending.expected_link_id;
                                                                            let now = clock.now();
                                                                            // Initiator LinkSession — watchdog/
                                                                            // keepalive + handle_incoming_link_data
                                                                            // decrypt (keepalive/linkclose).
                                                                            let _ = link_registry.insert(
                                                                                link_state::LinkSession {
                                                                                    link_id,
                                                                                    // SEC-4: session key zeroize-on-drop.
                                                                                    derived_key: Zeroizing::new(dk),
                                                                                    role: link_state::LinkRole::Initiator,
                                                                                    target_kind:
                                                                                        link_state::LinkTargetKind::Delivery,
                                                                                    state: link_state::LinkState::Active,
                                                                                    activated_at: now,
                                                                                    last_inbound: now,
                                                                                    last_keepalive_sent: None,
                                                                                    verified_identity: None,
                                                                                    rtt: None,
                                                                                    responder_lp_wire: None,
                                                                                },
                                                                            );
                                                                            // `PKT-F6b`: у Resource-Link'а
                                                                            // LR-ретрансмита нет, поэтому
                                                                            // `created_at` (момент постановки
                                                                            // записи, он же момент отправки LR)
                                                                            // и есть начало handshake'а.
                                                                            note_and_send_link_rtt(
                                                                                &mut link_registry,
                                                                                &transport,
                                                                                link_id,
                                                                                handshake_rtt_secs(pl.created_at),
                                                                            )
                                                                            .await;
                                                                            emit(&events_tx,
                                                                                NodeEvent::LinkEstablished {
                                                                                    link_id,
                                                                                    role: crate::events::LinkRole::Initiator,
                                                                                });
                                                                            // `PKT-F10b`: заливка без PoW разрешена только
                                                                            // тому, кого нода знает по имени, — называемся
                                                                            // ДО Resource ADV, иначе конверт приедет
                                                                            // раньше доказательства и будет отвергнут.
                                                                            if pl.identify_on_up {
                                                                                match crate::link_state::build_identify_packet(
                                                                                    link_id, &dk, &me,
                                                                                ) {
                                                                                    Ok(pkt) => {
                                                                                        transport.broadcast(pkt.to_bytes()).await;
                                                                                        info!(
                                                                                            link_id = %hex::encode(link_id),
                                                                                            "PKT-F10b: LINKIDENTIFY отправлен (upload_auth=identify)"
                                                                                        );
                                                                                    }
                                                                                    Err(e) => warn!(error = %e,
                                                                                        "PKT-F10b: build_identify_packet failed — нода потребует штамп"),
                                                                                }
                                                                            }
                                                                            // S4: этот узел — initiator данного Link.
                                                                            let mut rctx = ResourceLinkContext::new(
                                                                                dk, link_id, crate::events::LinkRole::Initiator,
                                                                            );
                                                                            // `PKT-F6b`: RTT мы только что измерили
                                                                            // сами (строкой выше); без этой строки
                                                                            // он дошёл бы до передачи лишь на
                                                                            // следующем watchdog-тике.
                                                                            rctx.set_rtt(link_registry.rtt(&link_id));
                                                                            // Collision-retry ≤2 с новым
                                                                            // resource_random (advisor R4a-инв.).
                                                                            let mut adv: Option<(u8, Vec<u8>)> = None;
                                                                            for attempt in 0..3 {
                                                                                match rctx.start_send_tracked(
                                                                                    &pl.lxmf_wire,
                                                                                    &random4(),
                                                                                    &random4(),
                                                                                    pl.send_id.clone(),
                                                                                    pl.outbox_id,
                                                                                ) {
                                                                                    Ok(a) => {
                                                                                        adv = Some(a);
                                                                                        break;
                                                                                    }
                                                                                    Err(e) if attempt < 2 => warn!(
                                                                                        error = %e, attempt,
                                                                                        "resource start_send collision, retry"
                                                                                    ),
                                                                                    Err(e) => warn!(
                                                                                        error = %e,
                                                                                        "resource start_send failed"
                                                                                    ),
                                                                                }
                                                                            }
                                                                            match adv {
                                                                                Some((ctx, payload)) => {
                                                                                    resource_links
                                                                                        .insert(link_id, rctx);
                                                                                    let pkt =
                                                                                        DataPacket::new_for_link(
                                                                                            link_id, payload, ctx,
                                                                                        );
                                                                                    // `PKT-F10b-UPLOAD-REJECT-SILENT`:
                                                                                    // запоминаем, ЧЬЯ это передача, —
                                                                                    // прикладной отказ ноды придёт
                                                                                    // уже после того, как привязку
                                                                                    // снимет Resource-proof. ТОЛЬКО
                                                                                    // для заливки на ноду: на Link'е
                                                                                    // к адресату отказывать в заливке
                                                                                    // некому, и запись там означала бы
                                                                                    // «любой пир может похоронить моё
                                                                                    // вложение одним пакетом».
                                                                                    if pl.to_propagation_node {
                                                                                        tracked_uploads.insert(
                                                                                            link_id,
                                                                                            (
                                                                                                pl.send_id.clone(),
                                                                                                pl.outbox_id,
                                                                                            ),
                                                                                        );
                                                                                    }
                                                                                    transport
                                                                                        .broadcast(pkt.to_bytes())
                                                                                        .await;
                                                                                    info!(
                                                                                        send_id = %pl.send_id,
                                                                                        link_id = %hex::encode(link_id),
                                                                                        "R4b-integ: Link up → Resource ADV sent"
                                                                                    );
                                                                                }
                                                                                None => {
                                                                                    // PKT-F9: строка очереди
                                                                                    // переживает и это.
                                                                                    fail_upload_attempt(
                                                                                        &store,
                                                                                        &events_tx,
                                                                                        pl.outbox_id,
                                                                                        pl.send_id,
                                                                                        "resource start_send failed",
                                                                                        "resource init failed",
                                                                                    );
                                                                                }
                                                                            }
                                                                        }
                                                                        None => {
                                                                            warn!(?from,
                                                                                link_id = %hex::encode(lp.link_id),
                                                                                "LP verify failed — Resource-Link rejected");
                                                                            // PKT-F9: отвергнутый LP хоронит
                                                                            // попытку, но не строку очереди.
                                                                            fail_upload_attempt(
                                                                                &store,
                                                                                &events_tx,
                                                                                pl.outbox_id,
                                                                                pl.send_id,
                                                                                "LP rejected",
                                                                                "Link handshake rejected",
                                                                            );
                                                                        }
                                                                    }
                                                                } else if let Some(dl) =
                                                                    pending_delivery_links.remove(&lp.link_id)
                                                                {
                                                                    // P2-A.2: LP получателя на delivery-Link →
                                                                    // заливаем хранимый конверт Resource'ом.
                                                                    // Delete-on-proof: НЕ удаляем store-запись
                                                                    // здесь; удалим только по Resource-proof
                                                                    // (`delivered_delivery`). LP-fail / start_send-
                                                                    // fail → конверт остаётся (ретрай на announce).
                                                                    match crate::link_initiator::complete_initiated_link(
                                                                        &dl.pending, &lp,
                                                                    ) {
                                                                        Some(dk) => {
                                                                            let link_id = dl.pending.expected_link_id;
                                                                            let now = clock.now();
                                                                            let _ = link_registry.insert(
                                                                                link_state::LinkSession {
                                                                                    link_id,
                                                                                    derived_key: Zeroizing::new(dk),
                                                                                    role: link_state::LinkRole::Initiator,
                                                                                    target_kind:
                                                                                        link_state::LinkTargetKind::Delivery,
                                                                                    state: link_state::LinkState::Active,
                                                                                    activated_at: now,
                                                                                    last_inbound: now,
                                                                                    last_keepalive_sent: None,
                                                                                    verified_identity: None,
                                                                                    rtt: None,
                                                                                    responder_lp_wire: None,
                                                                                },
                                                                            );
                                                                            // `PKT-F6b`: delivery-Link ноды —
                                                                            // ретрансмита LR нет, начало
                                                                            // handshake'а = `created_at`.
                                                                            note_and_send_link_rtt(
                                                                                &mut link_registry,
                                                                                &transport,
                                                                                link_id,
                                                                                handshake_rtt_secs(dl.created_at),
                                                                            )
                                                                            .await;
                                                                            emit(&events_tx,
                                                                                NodeEvent::LinkEstablished {
                                                                                    link_id,
                                                                                    role: crate::events::LinkRole::Initiator,
                                                                                });
                                                                            let mut rctx = ResourceLinkContext::new(
                                                                                dk, link_id, crate::events::LinkRole::Initiator,
                                                                            );
                                                                            // `PKT-F6b`: см. выше — RTT в передачу
                                                                            // должен попасть в момент её создания,
                                                                            // а не тиком позже.
                                                                            rctx.set_rtt(link_registry.rtt(&link_id));
                                                                            let mut adv: Option<(u8, Vec<u8>)> = None;
                                                                            for attempt in 0..3 {
                                                                                match rctx.start_send_delivery(
                                                                                    &dl.envelope,
                                                                                    &random4(),
                                                                                    &random4(),
                                                                                    dl.transient_id.clone(),
                                                                                ) {
                                                                                    Ok(a) => {
                                                                                        adv = Some(a);
                                                                                        break;
                                                                                    }
                                                                                    Err(e) if attempt < 2 => warn!(
                                                                                        error = %e, attempt,
                                                                                        "P2-A.2: delivery start_send collision, retry"
                                                                                    ),
                                                                                    Err(e) => warn!(
                                                                                        error = %e,
                                                                                        "P2-A.2: delivery start_send failed"
                                                                                    ),
                                                                                }
                                                                            }
                                                                            match adv {
                                                                                Some((ctx, payload)) => {
                                                                                    resource_links
                                                                                        .insert(link_id, rctx);
                                                                                    let pkt =
                                                                                        DataPacket::new_for_link(
                                                                                            link_id, payload, ctx,
                                                                                        );
                                                                                    transport
                                                                                        .broadcast(pkt.to_bytes())
                                                                                        .await;
                                                                                    info!(
                                                                                        dest = %hex::encode(dl.dest_hash),
                                                                                        tid = %hex::encode(&dl.transient_id),
                                                                                        link_id = %hex::encode(link_id),
                                                                                        "P2-A.2: delivery Link up → Resource ADV sent (delete-on-proof)"
                                                                                    );
                                                                                }
                                                                                None => warn!(
                                                                                    tid = %hex::encode(&dl.transient_id),
                                                                                    "P2-A.2: delivery resource init failed — envelope retained"
                                                                                ),
                                                                            }
                                                                        }
                                                                        None => warn!(?from,
                                                                            link_id = %hex::encode(lp.link_id),
                                                                            "P2-A.2: delivery Link LP verify failed — envelope retained"),
                                                                    }
                                                                } else if let Some(sl) =
                                                                    pending_sync_links.remove(&lp.link_id)
                                                                {
                                                                    // `PKT-F10d` G1: Link к propagation-ноде под
                                                                    // «забери мою почту» поднялся.
                                                                    match crate::link_initiator::complete_initiated_link(
                                                                        &sl.pending, &lp,
                                                                    ) {
                                                                        Some(dk) => {
                                                                            let link_id = sl.pending.expected_link_id;
                                                                            let now = clock.now();
                                                                            let _ = link_registry.insert(
                                                                                link_state::LinkSession {
                                                                                    link_id,
                                                                                    derived_key: Zeroizing::new(dk),
                                                                                    role: link_state::LinkRole::Initiator,
                                                                                    target_kind:
                                                                                        link_state::LinkTargetKind::Delivery,
                                                                                    state: link_state::LinkState::Active,
                                                                                    activated_at: now,
                                                                                    last_inbound: now,
                                                                                    last_keepalive_sent: None,
                                                                                    verified_identity: None,
                                                                                    rtt: None,
                                                                                    responder_lp_wire: None,
                                                                                },
                                                                            );
                                                                            note_and_send_link_rtt(
                                                                                &mut link_registry,
                                                                                &transport,
                                                                                link_id,
                                                                                handshake_rtt_secs(sl.created_at),
                                                                            )
                                                                            .await;
                                                                            emit(&events_tx,
                                                                                NodeEvent::LinkEstablished {
                                                                                    link_id,
                                                                                    role: crate::events::LinkRole::Initiator,
                                                                                });
                                                                            // Тела приедут Resource'ом ⇒ контекст
                                                                            // нужен ДО запроса (тот же порядок, что
                                                                            // у подтяжки PQ-бандла).
                                                                            resource_links.entry(link_id)
                                                                                .or_insert_with(|| {
                                                                                    ResourceLinkContext::new(
                                                                                        dk, link_id,
                                                                                        crate::events::LinkRole::Initiator,
                                                                                    )
                                                                                });
                                                                            // Назваться ОБЯЗАТЕЛЬНО и до запроса:
                                                                            // нода не отдаёт почту тому, чьё
                                                                            // владение адресом не доказано, а
                                                                            // единственное доказательство —
                                                                            // LINKIDENTIFY.
                                                                            match crate::link_state::build_identify_packet(
                                                                                link_id, &dk, &me,
                                                                            ) {
                                                                                Ok(pkt) => {
                                                                                    transport.broadcast(pkt.to_bytes()).await;
                                                                                }
                                                                                Err(e) => warn!(error = %e,
                                                                                    "PKT-F10d G1: build_identify_packet failed — нода откажет"),
                                                                            }
                                                                            sync_links.insert(link_id, SyncLinkState {
                                                                                my_dest: sl.my_dest,
                                                                                awaiting: [0u8; min_packet::request::TRUNCATED_HASH_LEN],
                                                                                awaiting_since: tokio::time::Instant::now(),
                                                                                response_wait: sl.lp_wait,
                                                                                requested: HashSet::new(),
                                                                                list_rounds: 0,
                                                                                more_expected: false,
                                                                            });
                                                                            let req = crate::propagation_sync::SyncRequest::list(sl.my_dest);
                                                                            if send_sync_request(
                                                                                link_id, &req, &link_registry,
                                                                                &transport, clock, &mut sync_links,
                                                                            ).await {
                                                                                info!(
                                                                                    link_id = %hex::encode(link_id),
                                                                                    "PKT-F10d G1: sync-Link up → запрошен список почты"
                                                                                );
                                                                                emit(&events_tx, NodeEvent::PropagationSyncState {
                                                                                    status: crate::events::PropagationSyncStatus::Requested,
                                                                                });
                                                                            } else {
                                                                                sync_links.remove(&link_id);
                                                                                emit(&events_tx, NodeEvent::PropagationSyncState {
                                                                                    status: crate::events::PropagationSyncStatus::Failed {
                                                                                        reason: "Link исчез до запроса списка".into(),
                                                                                    },
                                                                                });
                                                                            }
                                                                        }
                                                                        None => {
                                                                            warn!(?from,
                                                                                link_id = %hex::encode(lp.link_id),
                                                                                "PKT-F10d G1: sync-Link LP verify failed");
                                                                            emit(&events_tx, NodeEvent::PropagationSyncState {
                                                                                status: crate::events::PropagationSyncStatus::Failed {
                                                                                    reason: "нода отвергла Link (LP verify)".into(),
                                                                                },
                                                                            });
                                                                        }
                                                                    }
                                                                } else if let Some(pull) =
                                                                    bundle_pulls.remove(&lp.link_id)
                                                                {
                                                                    // ANNOUNCE-A3b: Link под подтяжку бандла
                                                                    // поднялся → шлём запрос и переходим в
                                                                    // ожидание Resource'а с ответом.
                                                                    let peer = pull.peer;
                                                                    let want = pull.want;
                                                                    let created_at = pull.created_at;
                                                                    // A5: LR переносим в новую запись — фаза
                                                                    // сменилась, но пир тот же, и ре-send на его
                                                                    // announce остаётся осмысленным ровно до
                                                                    // прихода бандла.
                                                                    let lr_wire = pull.lr_wire;
                                                                    let last_lr_sent = pull.last_lr_sent;
                                                                    // S3: LP — это признак жизни: пир на связи,
                                                                    // и тишину отсчитываем заново.
                                                                    let last_progress = tokio::time::Instant::now();
                                                                    match pull.phase {
                                                                    // Дубль LP на уже поднятом Link'е (responder
                                                                    // идемпотентен, SIM-FIND-4): запрос уже
                                                                    // отправлен — возвращаем запись и ждём ответ.
                                                                    // Состояние повтора запроса (S3) переносим
                                                                    // как есть: сбросить его значило бы начать
                                                                    // backoff заново на каждом дубле LP.
                                                                    awaiting @ BundlePullPhase::AwaitingBundle { .. } => {
                                                                        bundle_pulls.insert(
                                                                            lp.link_id,
                                                                            BundlePull {
                                                                                peer,
                                                                                want,
                                                                                created_at,
                                                                                phase: awaiting,
                                                                                lr_wire,
                                                                                last_lr_sent,
                                                                                last_progress,
                                                                            },
                                                                        );
                                                                        tracing::debug!(
                                                                            link_id = %hex::encode(lp.link_id),
                                                                            "A3b: duplicate LP, запрос уже в пути"
                                                                        );
                                                                    }
                                                                    BundlePullPhase::AwaitingLinkProof(pending) => {
                                                                    match crate::link_initiator::complete_initiated_link(
                                                                        &pending, &lp,
                                                                    ) {
                                                                        Some(dk) => {
                                                                            let link_id = pending.expected_link_id;
                                                                            let now = clock.now();
                                                                            let _ = link_registry.insert(
                                                                                link_state::LinkSession {
                                                                                    link_id,
                                                                                    derived_key: Zeroizing::new(dk),
                                                                                    role: link_state::LinkRole::Initiator,
                                                                                    target_kind:
                                                                                        link_state::LinkTargetKind::Delivery,
                                                                                    state: link_state::LinkState::Active,
                                                                                    activated_at: now,
                                                                                    last_inbound: now,
                                                                                    last_keepalive_sent: None,
                                                                                    verified_identity: None,
                                                                                    rtt: None,
                                                                                    responder_lp_wire: None,
                                                                                },
                                                                            );
                                                                            // `PKT-F6b`: у подтяжки бандла LR
                                                                            // ре-шлётся по announce пира (A5),
                                                                            // поэтому от `created_at` вышло бы
                                                                            // время ожидания, а не RTT.
                                                                            note_and_send_link_rtt(
                                                                                &mut link_registry,
                                                                                &transport,
                                                                                link_id,
                                                                                handshake_rtt_secs(last_lr_sent),
                                                                            )
                                                                            .await;
                                                                            emit(&events_tx,
                                                                                NodeEvent::LinkEstablished {
                                                                                    link_id,
                                                                                    role: crate::events::LinkRole::Initiator,
                                                                                });
                                                                            // Ответ приедет Resource'ом ⇒ контекст
                                                                            // нужен ДО отправки запроса.
                                                                            resource_links.entry(link_id).or_insert_with(
                                                                                || ResourceLinkContext::new(
                                                                                    dk, link_id,
                                                                                    crate::events::LinkRole::Initiator,
                                                                                ),
                                                                            );
                                                                            // `BUNDLE-B-LAZY-PULL`: какую часть
                                                                            // просит первый запрос, решено при
                                                                            // старте подтяжки. `Prekey` —
                                                                            // догон пре-ключа у пира, чья
                                                                            // личность уже проверена.
                                                                            let payload = seal_split_request(
                                                                                &peer,
                                                                                want,
                                                                                &link_id,
                                                                                crate::events::LinkRole::Initiator,
                                                                                &dk,
                                                                            );
                                                                            let pkt = DataPacket::new_for_link(
                                                                                link_id, payload.clone(),
                                                                                min_packet::CONTEXT_PQ_BUNDLE_REQ,
                                                                            );
                                                                            transport.broadcast(pkt.to_bytes()).await;
                                                                            bundle_pulls.insert(
                                                                                link_id,
                                                                                BundlePull {
                                                                                    peer,
                                                                                    want,
                                                                                    created_at,
                                                                                    // S3: запрос храним для повтора
                                                                                    // (см. `AwaitingBundle`).
                                                                                    phase:
                                                                                        BundlePullPhase::AwaitingBundle {
                                                                                            req_wire: payload,
                                                                                            last_req_sent: tokio::time::Instant::now(),
                                                                                            attempts: 0,
                                                                                        },
                                                                                    lr_wire,
                                                                                    last_lr_sent,
                                                                                    last_progress,
                                                                                },
                                                                            );
                                                                            if let Some(sink) = events_tx.as_ref() {
                                                                                sink.note_pq_bundle_pull_requested();
                                                                            }
                                                                            info!(
                                                                                peer = %hex::encode(peer),
                                                                                link_id = %hex::encode(link_id),
                                                                                "A3b: Link up → PQ-bundle requested"
                                                                            );
                                                                        }
                                                                        None => {
                                                                            warn!(?from,
                                                                                link_id = %hex::encode(lp.link_id),
                                                                                "A3b: LP verify failed — bundle pull aborted");
                                                                            emit(&events_tx, NodeEvent::PqBundleFailed {
                                                                                dest_hash: peer,
                                                                                reason: "LP rejected".to_string(),
                                                                            });
                                                                        }
                                                                    }
                                                                    }
                                                                    }
                                                                } else {
                                                                    tracing::debug!(?from,
                                                                        "LP без pending_links match, игнор");
                                                                }
                                                            }
                                                            IncomingPacket::Proof(proof) => {
                                                                if let Some(outcome) =
                                                                    handle_incoming_proof(&proof, &store, &path_table)
                                                                {
                                                                    if let Some(send_id) = outcome.send_id {
                                                                        emit(&events_tx, NodeEvent::SendReceipt {
                                                                            send_id,
                                                                            status: SendStatus::Delivered { kind: outcome.kind },
                                                                        });
                                                                    }
                                                                }
                                                            }
                                                            IncomingPacket::PreauthFragment(frag) => {
                                                                // S6-A4c: pre-Link PQ-handshake. Реассемблим
                                                                // через guard (DoS-cap+TTL); на Complete →
                                                                // respond (responder) / finish (initiator) →
                                                                // регистрируем 64B hybrid-base как Link-сессию.
                                                                let now = clock.now();
                                                                let my_delivery = my_lxmf_dest.hash;
                                                                let my_prop =
                                                                    my_propagation_dest.as_ref().map(|d| d.hash);
                                                                let dispatch = pq_link_state.on_fragment(
                                                                    &frag, from, now, &me,
                                                                    |lr| {
                                                                        lr.destination_hash == my_delivery
                                                                            || my_prop == Some(lr.destination_hash)
                                                                    },
                                                                );
                                                                match dispatch {
                                                                    crate::pq_link::PqDispatch::RespondAndEstablish {
                                                                        link_id, base, framed_lp_fragments, matched_dest,
                                                                    } => {
                                                                        // A4c-followup: тег сессии по тому, какой
                                                                        // наш destination matched в LR. Propagation-
                                                                        // Link демуксится иначе (handlers.rs:835 —
                                                                        // 0xC0-batch ingest vs delivery-decrypt),
                                                                        // потому хардкод Delivery ронял бы prop-трафик.
                                                                        let target_kind = if my_prop == Some(matched_dest) {
                                                                            link_state::LinkTargetKind::Propagation
                                                                        } else {
                                                                            link_state::LinkTargetKind::Delivery
                                                                        };
                                                                        let pq_evicted = link_registry.insert(
                                                                            link_state::LinkSession {
                                                                            link_id,
                                                                            derived_key: base,
                                                                            role: link_state::LinkRole::Responder,
                                                                            target_kind,
                                                                            state: link_state::LinkState::Active,
                                                                            activated_at: now,
                                                                            last_inbound: now,
                                                                            last_keepalive_sent: None,
                                                                            verified_identity: None,
                                                                            rtt: None,
                                                                            // PQ-Link: dup-защита LR живёт в
                                                                            // preauth_guard (Replayed), LP-wire
                                                                            // не храним.
                                                                            responder_lp_wire: None,
                                                                        });
                                                                        // `LINK-COUNT-UNCAPPED`: PQ-preauth —
                                                                        // ВТОРАЯ дверь к непрошеной responder-
                                                                        // сессии, и она тоже неаутентифицирована.
                                                                        // Пропустить уборку здесь значило бы
                                                                        // оставить ровно ту же утечку
                                                                        // `resource_links`, что чинит слайс:
                                                                        // реестр стоял бы в потолке, а карта
                                                                        // росла бы дальше.
                                                                        if let Some(ev) = pq_evicted {
                                                                            if let Some(sink) = events_tx.as_ref() {
                                                                                sink.note_responder_link_evicted();
                                                                            }
                                                                            forget_link_satellites(
                                                                                &ev.link_id,
                                                                                &mut resource_links,
                                                                                &mut bundle_served,
                                                                                &mut sync_links,
                                                                                &mut tracked_uploads,
                                                                                &mut ratchet_registry,
                                                                                &store,
                                                                                &events_tx,
                                                                                "responder cap eviction",
                                                                            );
                                                                        }
                                                                        // R4b-integ symmetry: пир может слать
                                                                        // Resource поверх этого PQ-Link'а.
                                                                        if let Some(dk) =
                                                                            link_registry.derived_key(&link_id)
                                                                        {
                                                                            resource_links
                                                                                .entry(link_id)
                                                                                .or_insert_with(|| {
                                                                                    ResourceLinkContext::new(
                                                                                        dk, link_id,
                                                                                        crate::events::LinkRole::Responder,
                                                                                    )
                                                                                });
                                                                        }
                                                                        for f in framed_lp_fragments {
                                                                            if let Err(e) =
                                                                                transport.send_to(from, f).await
                                                                            {
                                                                                tracing::debug!(error = %e, ?from,
                                                                                    "PQ-LP fragment send_to failed");
                                                                            }
                                                                        }
                                                                        info!(
                                                                            link_id = %hex::encode(link_id),
                                                                            peer = ?from,
                                                                            "S6-A4c: PQ-Link established (responder)"
                                                                        );
                                                                        emit(&events_tx, NodeEvent::LinkEstablished {
                                                                            link_id,
                                                                            role: crate::events::LinkRole::Responder,
                                                                        });
                                                                    }
                                                                    crate::pq_link::PqDispatch::FinishAndEstablish {
                                                                        link_id, dest_hash, base, rtt,
                                                                    } => {
                                                                        let _ = link_registry.insert(link_state::LinkSession {
                                                                            link_id,
                                                                            derived_key: base,
                                                                            role: link_state::LinkRole::Initiator,
                                                                            target_kind:
                                                                                link_state::LinkTargetKind::Delivery,
                                                                            state: link_state::LinkState::Active,
                                                                            activated_at: now,
                                                                            last_inbound: now,
                                                                            last_keepalive_sent: None,
                                                                            verified_identity: None,
                                                                            rtt,
                                                                            responder_lp_wire: None,
                                                                        });
                                                                        // RNS-C2-S3b (LRRTT, Link.py:440): initiator
                                                                        // знает handshake-RTT ⇒ шлёт его responder'у
                                                                        // (питает его Resource-ретрансмиссию). rtt
                                                                        // уже в нашей сессии (поле выше).
                                                                        // `PKT-F6b`: тот же хелпер, что у четырёх
                                                                        // классических сайтов — здесь он был
                                                                        // инлайном и оставался единственной живой
                                                                        // копией механизма на мёртвой ветке.
                                                                        if let Some(rtt) = rtt {
                                                                            note_and_send_link_rtt(
                                                                                &mut link_registry,
                                                                                &transport,
                                                                                link_id,
                                                                                rtt,
                                                                            )
                                                                            .await;
                                                                        }
                                                                        if let Some(dk) =
                                                                            link_registry.derived_key(&link_id)
                                                                        {
                                                                            resource_links
                                                                                .entry(link_id)
                                                                                .or_insert_with(|| {
                                                                                    ResourceLinkContext::new(
                                                                                        dk, link_id,
                                                                                        crate::events::LinkRole::Initiator,
                                                                                    )
                                                                                });
                                                                        }
                                                                        info!(
                                                                            link_id = %hex::encode(link_id),
                                                                            dest = %hex::encode(dest_hash),
                                                                            "S6-A4c: PQ-Link established (initiator)"
                                                                        );
                                                                        emit(&events_tx, NodeEvent::LinkEstablished {
                                                                            link_id,
                                                                            role: crate::events::LinkRole::Initiator,
                                                                        });
                                                                    }
                                                                    crate::pq_link::PqDispatch::Pending => {}
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }

                                            _ = deadline_fut => {
                                                info!("node-loop window elapsed");
                                                return Ok(());
                                            }

                                            _ = cancel_fut => {
                                                info!("node-loop shutdown requested");
                                                return Ok(());
                                            }
                                        }
    }
}

/// Открыть SQLite-store по пути и обернуть ошибку с контекстом.
pub fn open_store(path: &std::path::Path) -> Result<min_store::Store> {
    min_store::Store::open(path, None).with_context(|| format!("open min-store {}", path.display()))
}

/// A-S4c2-link-reuse (lifetime-sync): Link выселен из LinkRegistry (локальный
/// STALE-teardown или peer LINKCLOSE) — синхронизировать RatchetRegistry.
/// Pending-handshake → честный `SecureSessionFailed`; Established → тихий
/// detach (persisted snapshot остаётся, следующий send пере-establish'ится
/// restore-LR fast-path'ом — `SecureSessionFailed` тут был бы ложной ошибкой).
fn note_ratchet_link_closed(
    ratchet_registry: &mut RatchetRegistry,
    link_id: &[u8; 16],
    events_tx: &Option<EventSink>,
) {
    use crate::ratchet_session::LinkClosedOutcome;
    match ratchet_registry.on_link_closed(link_id) {
        Some(LinkClosedOutcome::PendingAborted { dest_hash }) => {
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash,
                    reason: "Link torn down mid-handshake".into(),
                },
            );
        }
        Some(LinkClosedOutcome::EstablishedDetached { dest_hash }) => {
            info!(
                dest = %hex::encode(dest_hash),
                link_id = %hex::encode(link_id),
                "A-S4c2: Link умер — Established-сессия отвязана (resume через restore-LR)"
            );
        }
        None => {}
    }
}

/// `LINK-COUNT-UNCAPPED`: снять с карт `node_loop` всё, что живёт ровно
/// столько же, сколько сам Link.
///
/// Спутники заводятся на КАЖДОМ поднятом Link'е (`resource_links` — безусловно
/// при establish, `bundle_served` — при первом запросе бандла, `sync_links` —
/// на клиентском плече синка) и не имеют собственного срока жизни: их
/// единственный сборщик — смерть Link'а. Пропустить хотя бы одну карту здесь
/// значит оставить утечку, которую уже ничто не подберёт: watchdog ходит по
/// `link_registry`, а выселенного оттуда link_id для него не существует.
///
/// Ровно так и протекала `resource_links` на LINKCLOSE: сессию сносил
/// `registry.close`, соседние карты арм чистил, а Resource-контекст оставался
/// висеть навсегда — по записи на каждый закрытый пиром Link.
#[allow(clippy::too_many_arguments)]
fn forget_link_satellites(
    link_id: &[u8; min_packet::LINK_ID_LEN],
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    bundle_served: &mut std::collections::HashSet<([u8; min_packet::LINK_ID_LEN], u8)>,
    sync_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
    tracked_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], (String, i64)>,
    ratchet_registry: &mut RatchetRegistry,
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    reason: &str,
) {
    bundle_served.retain(|(l, _)| l != link_id);
    // `PKT-F10b-UPLOAD-REJECT-SILENT`: привязка «на этом Link'е летит заливка»
    // — пятый спутник того же класса. По мёртвому Link'у отказ уже не придёт,
    // а собственного срока жизни у карты нет. Заведена волной E отдельно от
    // остальных четырёх и потому чистилась только на двух путях смерти из
    // пяти — ровно та утечка, о которой предупреждает шапка этой функции.
    tracked_uploads.remove(link_id);
    if sync_links.remove(link_id).is_some() {
        emit(
            events_tx,
            NodeEvent::PropagationSyncState {
                status: crate::events::PropagationSyncStatus::Failed {
                    reason: format!("Link к ноде умер ({reason}) до ответа"),
                },
            },
        );
    }
    if let Some(mut rctx) = resource_links.remove(link_id) {
        for (sid, oid) in rctx.drain_outgoing() {
            // PKT-F9: строка очереди переживает обрыв Link'а, но молчать
            // нельзя — иначе отправка висит в UI «в пути» вечно.
            fail_upload_attempt(
                store,
                events_tx,
                oid,
                sid,
                &format!("Resource-Link torn down ({reason})"),
                "Resource-Link torn down before delivery",
            );
        }
    }
    note_ratchet_link_closed(ratchet_registry, link_id, events_tx);
}

/// A-S4c2: общий шов «поднять direct-Link под PQXDH→MLS handshake».
/// Зовётся из `EstablishSecureSession` (HIT) и из MISS-resume (после
/// path-resolution на `AnnounceReceived`). На ошибке `start_initiator`
/// эмитит `SecureSessionFailed`. Mirror R4b-integ HIT-large-attach initiator.
#[allow(clippy::too_many_arguments)]
async fn initiate_ratchet_link<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: PublicIdentity,
    me: &PrivateIdentity,
    ratchet_registry: &mut RatchetRegistry,
    transport: &T,
    pending_ratchet_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    events_tx: &Option<EventSink>,
    // `&mut` (не `&`): Store не Sync (RefCell) ⇒ `&Store` !Send ⇒ future !Send
    // при await внутри node_loop. `&mut Store` Send (Store: Send).
    store: &mut min_store::Store,
    allow_restore: bool,
    // `PKT-F16`: расстояние до адресата в хопах (`link_budget::hops_to`).
    // Считает вызывающий: у него на руках свежая RAM-таблица путей, сюда же
    // приезжает только store.
    hops: Option<u8>,
) {
    let lp_wait = crate::link_budget::link_proof_wait(RATCHET_LINK_TTL_BASE, hops);
    // A-S1 S3c: если есть persisted MLS-session с пиром — пробуем resume без
    // BUNDLE через restore-LR (epoch+fingerprint marker). Responder через
    // `resolve_restore_marker` ищет match; нет match'а → silent-drop → нет LP
    // → RATCHET_LINK_TTL fallback'ит на vanilla (allow_restore=false). Locked
    // store / битый snapshot → молча vanilla. start_initiator НЕ зовём в
    // restore-режиме (BUNDLE-handshake не используется; на LP идёт
    // `restore_established`).
    if allow_restore {
        if let Ok(Some(row)) = store.mls_state_load(&dest_hash) {
            // Session (!Send) роняем сразу после извлечения fingerprint — иначе
            // удержание через transport.broadcast().await сделало бы future !Send.
            let fp_opt = min_ratchet::Session::from_snapshot(&row.blob)
                .ok()
                .map(|s| s.state_fingerprint());
            if let Some(fp) = fp_opt {
                let built = crate::link_initiator::build_restore_link_request(
                    dest_hash,
                    recipient_pub.to_bytes(),
                    fp,
                );
                let expected_link_id = built.pending.expected_link_id;
                let lr_wire = built.lr.to_bytes();
                transport.broadcast(lr_wire.clone()).await;
                let sent_at = tokio::time::Instant::now();
                pending_ratchet_links.insert(
                    expected_link_id,
                    PendingRatchetLink {
                        pending: built.pending,
                        peer_dest_hash: dest_hash,
                        created_at: sent_at,
                        restore: Some(RatchetRestorePending {
                            blob: row.blob,
                            version: row.version,
                        }),
                        lr_wire,
                        last_lr_sent: sent_at,
                        attempts: 0,
                        lp_wait,
                    },
                );
                info!(
                    dest = %hex::encode(dest_hash),
                    link_id = %hex::encode(expected_link_id),
                    epoch = fp.epoch,
                    hops = ?hops,
                    lp_wait_s = lp_wait.as_secs(),
                    "A-S1 S3c: secure session → restore-Link initiated (resume on match)"
                );
                return;
            }
        }
    }
    // Vanilla path: fresh BUNDLE handshake.
    // SIM-FIND-9: если прежний LR умер по TTL (нет pending_ratchet_links-entry
    // для этого dest), его pre-LP PendingInitiator в registry — сирота (LP
    // некому обработать) и лишь блокирует start_initiator до 30s-gc. Снимаем.
    let lr_in_flight = pending_ratchet_links
        .values()
        .any(|p| p.peer_dest_hash == dest_hash);
    if !lr_in_flight && ratchet_registry.clear_orphaned_initiator(&dest_hash) {
        tracing::debug!(
            dest = %hex::encode(dest_hash),
            "SIM-FIND-9: снят осиротевший PendingInitiator (LR умер по TTL)"
        );
    }
    match ratchet_registry.start_initiator(dest_hash, me) {
        Ok(crate::ratchet_session::StartInitiator::Started) => {}
        Ok(crate::ratchet_session::StartInitiator::AlreadyInFlight) => {
            // ANNOUNCE-A5: не отказ, а «уже поднимается». Второй LR тут
            // означал бы второй handshake к тому же пиру.
            tracing::debug!(
                dest = %hex::encode(dest_hash),
                "handshake уже в полёте — повторный establish пропущен"
            );
            return;
        }
        Err(e) => {
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash,
                    reason: format!("start_initiator: {e}"),
                },
            );
            return;
        }
    }
    let built_lr =
        crate::link_initiator::build_direct_link_request(dest_hash, recipient_pub.to_bytes());
    let expected_link_id = built_lr.pending.expected_link_id;
    let lr_wire = built_lr.lr.to_bytes();
    transport.broadcast(lr_wire.clone()).await;
    let sent_at = tokio::time::Instant::now();
    pending_ratchet_links.insert(
        expected_link_id,
        PendingRatchetLink {
            pending: built_lr.pending,
            peer_dest_hash: dest_hash,
            created_at: sent_at,
            restore: None,
            lr_wire,
            last_lr_sent: sent_at,
            attempts: 0,
            lp_wait,
        },
    );
    info!(
        dest = %hex::encode(dest_hash),
        link_id = %hex::encode(expected_link_id),
        hops = ?hops,
        lp_wait_s = lp_wait.as_secs(),
        "A-S4c2: secure session → direct-Link initiated"
    );
}

/// ANNOUNCE-A3b: поднять классический Link под подтяжку PQ-бандла пира.
///
/// Отдельная карта от `pending_ratchet_links`/`pending_links` по той же
/// причине, что и они друг от друга: пост-LP действие иное — не handshake и не
/// отправка Resource'а, а запрос и ожидание ответа.
///
/// Классический Link здесь достаточен и курицы-с-яйцом не создаёт: он держится
/// на X25519+Ed25519, ML-DSA на этом пути не нужен (`plans/announce-redesign.md`
/// §6.3). Именно поэтому бандл можно тянуть у пира, о котором известны ТОЛЬКО
/// core-ключи.
/// `BUNDLE-B-LAZY-PULL`: доказательство, что намерение по этому пиру уже
/// записано в Store. Сконструировать его умеет только [`note_prekey_intent`],
/// поэтому новый сайт подтяжки физически не может «забыть» ответить на вопрос
/// «а зачем мы тянем» — тип не даст скомпилироваться
/// (`feedback_audit_by_class_not_by_site`).
#[derive(Debug, Clone, Copy)]
struct IntentNoted(PullIntent);

/// Записать намерение перед подтяжкой бандла. **Синхронно и до любого
/// `.await`**: `min_store::Store` не `Sync`, и ссылка на него, живущая через
/// точку ожидания, сделала бы весь `node_loop` не-`Send`.
///
/// Отметка ставится ДО идемпотентного выхода из [`initiate_bundle_pull`]: иначе
/// «уже тянем ради проверки подписи» съело бы намерение «а теперь я сам ему
/// пишу», и часть Б не приехала бы никогда.
#[must_use]
fn note_prekey_intent(
    store: &min_store::Store,
    dest_hash: [u8; ADDRESS_LEN],
    intent: PullIntent,
) -> IntentNoted {
    if intent == PullIntent::ToSend {
        if let Err(e) = store.prekey_wanted_mark(dest_hash, min_store::now_ms()) {
            warn!(
                dest = %hex::encode(dest_hash),
                error = %e,
                "BUNDLE-B-LAZY-PULL: намерение не сохранено (locked store?) — часть Б приедет при следующей встрече"
            );
        }
    }
    IntentNoted(intent)
}

async fn initiate_bundle_pull<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    peer_pub: PublicIdentity,
    want: PqBundleWant,
    intent: IntentNoted,
    transport: &T,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    events_tx: &Option<EventSink>,
) {
    let IntentNoted(intent) = intent;
    // Идемпотентность: вторая команда к тому же пиру, пока первая в работе,
    // подняла бы второй Link и вторую передачу 6.9 КБ.
    if bundle_pulls.values().any(|p| p.peer == dest_hash) {
        info!(
            dest = %hex::encode(dest_hash),
            "A3b: подтяжка бандла уже идёт, идемпотентный игнор"
        );
        return;
    }
    let built = crate::link_initiator::build_direct_link_request(dest_hash, peer_pub.to_bytes());
    let link_id = built.pending.expected_link_id;
    let lr_wire = built.lr.to_bytes();
    transport.broadcast(lr_wire.clone()).await;
    let sent_at = tokio::time::Instant::now();
    bundle_pulls.insert(
        link_id,
        BundlePull {
            peer: dest_hash,
            want,
            created_at: sent_at,
            phase: BundlePullPhase::AwaitingLinkProof(Box::new(built.pending)),
            lr_wire,
            last_lr_sent: sent_at,
            last_progress: sent_at,
        },
    );
    if let Some(sink) = events_tx.as_ref() {
        sink.note_pq_bundle_pull_started();
    }
    info!(
        dest = %hex::encode(dest_hash),
        link_id = %hex::encode(link_id),
        ?want,
        ?intent,
        "A3b: PQ-bundle pull → direct-Link initiated"
    );
}

/// `BUNDLE-B-LAZY-PULL`: мы собираемся писать этому пиру — значит его офлайн
/// пре-ключ понадобится. Отметить намерение и решить, нужен ли догон части Б.
///
/// Синхронная половина: всё чтение Store — до первого `.await` вызывающего
/// (`Store` не `Sync`). `Some` ⇒ пира надо догнать одной частью Б.
///
/// **Почему догон стоит на отправке, а не там, где конверт реально
/// заваривается.** Оба сайта офлайн-плеча — истечение
/// [`SECURE_SEND_ESTABLISH_TTL`] и hand-off по молчанию после
/// `offline_handoff_after_attempts` — срабатывают ровно тогда, когда адресат
/// УЖЕ недостижим: первый по определению (сессия не поднялась за окно), второй
/// по симптому (ACK'ов нет). Подтягивать в тот момент не у кого, и попытка была
/// бы театром. Здесь пир достижим ровно настолько, насколько достижим адресат
/// нашего сообщения.
///
/// **Случай, ради которого догон существует** — самый частый на телефоне: нам
/// написали первыми, мы подтянули бандл лишь чтобы проверить подпись
/// ([`PullIntent::ToVerify`] ⇒ часть Б не просили), а теперь отвечаем сами.
/// Обычный триггер подтяжки при этом молчит — пир уже `Bound`, `pq_readiness`
/// не вернёт `NeedsBundle` никогда, — и без догона офлайн-конверт такому
/// собеседнику не собрался бы вовсе.
fn plan_prekey_top_up(
    dest_hash: [u8; ADDRESS_LEN],
    store: &min_store::Store,
    path_table: &PathTable,
    noted: IntentNoted,
) -> Option<(PublicIdentity, IntentNoted)> {
    if store.known_dest_prekey(dest_hash).ok().flatten().is_some() {
        // Ключ уже есть — догонять нечего.
        return None;
    }
    // Личность ещё не проверена ⇒ часть Б просить НЕЛЬЗЯ: `verify` требует
    // привязанную личность и вернёт `PeerNotBound`. Её принесёт обычная
    // подтяжка (`begin_secure_establish` → `NeedsBundle`) — намерение к тому
    // моменту уже отмечено, и часть Б приедет тем же Link'ом, что часть А.
    let bound_pub = crate::pq_bundle_session::bound_identity(&dest_hash, path_table, Some(store))?;
    Some((bound_pub, noted))
}

/// Чем закончилась попытка начать secure-сессию ([`begin_secure_establish`]).
#[derive(Debug, PartialEq, Eq)]
enum SecureEstablishStart {
    /// Личность проверена — ушёл ratchet-`LinkRequest`.
    RatchetLink,
    /// Знаем только core-ключи — ушёл запрос PQ-бандла; handshake будет после
    /// успешной проверки (см. resume по `PqBundleBound`).
    BundlePull,
    /// О пире не известно ничего: нужен `PathRequest`, решает вызывающий.
    Unknown,
}

impl SecureEstablishStart {
    /// Осталась ли просьба «подними сессию» НЕВЫПОЛНЕННОЙ после этой попытки.
    ///
    /// `BundlePull` — это вторая фаза той же просьбы, а не её исполнение:
    /// handshake начнётся только после `PqBundleBound`, а аргументом
    /// возобновления там служит запись в `pending_secure_establish` (у явной
    /// команды нет ни сообщения в RAM-очереди, ни строки в outbox'е — судить
    /// больше не по чему).
    ///
    /// Правило живёт методом, а не копией на каждом сайте, ровно потому, что
    /// расхождение копий им и было: A5 закрыл случай в арме команды, а
    /// announce-resume молча отбрасывал исход — и явная команда,
    /// пришедшая ДО первой визитки пира, повисала навсегда
    /// (`BUG-ESTABLISH-LOST-ON-PULL`).
    fn keeps_request_pending(self) -> bool {
        matches!(self, SecureEstablishStart::BundlePull)
    }
}

/// ANNOUNCE-A4: единственная воронка «начать secure-сессию с пиром».
///
/// **Гейт:** тело 1-1 шифруется только тому, чья личность ДОКАЗАНА — то есть
/// чей адрес пересчитывается из известных нам ключей (S8c). Пока визитка
/// толстая, таковы все пиры, и гейт молча пропускает. После слима (A5) визитка
/// перестаёт быть проверяемой: любой может опубликовать чужой адрес со своим
/// Ed25519, а identity-binding handshake'а сверяется именно с ним
/// (`ratchet_session::check_identity_binding`) — то есть без этого гейта первый
/// контакт уводился бы к самозванцу. Ровно та дыра, через которую взломали
/// Bridgefy (`plans/announce-redesign.md` §5); закрывает её подтяжка бандла,
/// поэтому она здесь не оптимизация, а предусловие.
///
/// Решение принимается по АДРЕСУ (`pq_readiness`), а не по переданной
/// `PublicIdentity`: в некоторых точках у нас на руках лишь 64-байтовый
/// long-term pub из `PendingLink`, который core-only by construction и о
/// проверенности записи ничего не говорит.
#[allow(clippy::too_many_arguments)]
async fn begin_secure_establish<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    ratchet_registry: &mut RatchetRegistry,
    transport: &T,
    pending_ratchet_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    events_tx: &Option<EventSink>,
    store: &mut min_store::Store,
    path_table: &PathTable,
    allow_restore: bool,
) -> SecureEstablishStart {
    match pq_readiness(&dest_hash, path_table, store) {
        PqReadiness::Bound(recipient_pub) => {
            // `PKT-F16`: расстояние читается здесь, где RAM-таблица под рукой.
            let hops = crate::link_budget::hops_to(&dest_hash, Some(path_table), Some(store));
            initiate_ratchet_link(
                dest_hash,
                recipient_pub,
                me,
                ratchet_registry,
                transport,
                pending_ratchet_links,
                events_tx,
                store,
                allow_restore,
                hops,
            )
            .await;
            SecureEstablishStart::RatchetLink
        }
        PqReadiness::NeedsBundle(core_pub) => {
            info!(
                dest = %hex::encode(dest_hash),
                "A4: личность пира не проверена — сперва PQ-бандл, handshake после"
            );
            // Подъём secure-сессии затевается ради отправки ⇒ пре-ключ
            // адресата понадобится, когда он уйдёт в офлайн.
            let noted = note_prekey_intent(store, dest_hash, PullIntent::ToSend);
            initiate_bundle_pull(
                dest_hash,
                core_pub,
                PqBundleWant::Verify,
                noted,
                transport,
                bundle_pulls,
                events_tx,
            )
            .await;
            SecureEstablishStart::BundlePull
        }
        PqReadiness::Unknown => SecureEstablishStart::Unknown,
    }
}

/// ANNOUNCE-A4: бандл привязан — поднять secure-сессию, ради которой подтяжка и
/// затевалась.
///
/// Ждущей отправкой считается и RAM-очередь (`pending_secure_send`), и строка
/// долговременной очереди на диске (`outbox_has_unacked`): после `MSGR-DELIVERY`
/// сообщение переживает и уход пира, и наш рестарт, поэтому судить только по
/// RAM значило бы не заметить ровно тот случай, ради которого очередь durable.
///
/// **Окно establish'а начинается здесь.** `SECURE_SEND_ESTABLISH_TTL` меряет
/// время на handshake, а подтяжка бандла — отдельная предшествующая фаза; не
/// сбросив `enqueued_at`, мы бы отдали handshake'у остаток чужого бюджета и на
/// медленном линке гарантированно не уложились. Сброс одноразов по конструкции:
/// повторной подтяжки у того же пира не будет — он уже bound.
#[allow(clippy::too_many_arguments)]
async fn resume_send_after_bundle<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    ratchet_registry: &mut RatchetRegistry,
    transport: &T,
    pending_ratchet_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    pending_secure_send: &mut HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>>,
    pending_secure_establish: &mut HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    events_tx: &Option<EventSink>,
    store: &mut min_store::Store,
    path_table: &PathTable,
) {
    // Ждущим считается и явная команда `EstablishSecureSession` (A5): у неё
    // нет ни сообщения в RAM-очереди, ни строки в outbox'е, но сессию просили
    // поднять — и просьба переживает подтяжку бандла.
    let explicit = pending_secure_establish.remove(&peer).is_some();
    let waiting = explicit
        || pending_secure_send
            .get(&peer)
            .is_some_and(|q| !q.is_empty())
        || store.outbox_has_unacked(peer).unwrap_or(false);
    if !waiting {
        return;
    }
    if ratchet_registry.is_established(&peer)
        || pending_ratchet_links
            .values()
            .any(|p| p.peer_dest_hash == peer)
    {
        return;
    }
    let now = tokio::time::Instant::now();
    if let Some(queue) = pending_secure_send.get_mut(&peer) {
        for item in queue.iter_mut() {
            item.enqueued_at = now;
        }
    }
    info!(
        dest = %hex::encode(peer),
        "A4: личность проверена бандлом — поднимаем secure-сессию под ждущую отправку"
    );
    begin_secure_establish(
        peer,
        me,
        ratchet_registry,
        transport,
        pending_ratchet_links,
        bundle_pulls,
        events_tx,
        store,
        path_table,
        true,
    )
    .await;
}

/// FT-net4 bug-2/7 (sealed inbound spool): на DEK-unlock (возврат на
/// foreground) распечатать накопленный за фоновый период spool и перенести в
/// inbox. Per-row: `unseal` приватным ключом identity → decode → `inbox_insert`
/// (+meta) → `spool_delete` → emit `LxmfReceived`.
///
/// Порядок insert→delete→emit намеренный: `inbox_insert` НЕ дедупит, поэтому
/// строку из spool удаляем ДО emit — упавший emit (`try_send`+warn, может
/// молча дропнуть на overflow) восстановится при следующей загрузке inbox, а
/// вот неудачный delete после успешного insert дал бы дубль на следующем drain.
/// Corrupt-строка (unseal/decode fail) → `spool_delete` (poison-row не должна
/// блокировать будущие drain'ы). `inbox_insert` всё ещё `Err` (напр. снова
/// Locked гонкой) → строку ОСТАВЛЯЕМ (retry на следующем unlock).
/// C1: sync-часть drain'а spool'а — `store` unseal + `inbox_insert_full` +
/// `spool_delete` на каждую строку. Тяжёлый blocking-IO ⇒ зовётся ТОЛЬКО из
/// `spawn_blocking` (см. `handle_dek_unlock`), НЕ на executor-потоке node_loop.
/// Возвращает `Vec<NodeEvent>` вместо inline-emit — caller эмитит после
/// `.await` (emit = non-blocking try_send). Семантика 1:1 со старым inline-drain.
fn drain_inbound_spool_sync(store: &min_store::Store, me: &PrivateIdentity) -> Vec<NodeEvent> {
    let mut events = Vec::new();
    let rows = match store.spool_list() {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "FT-net4: spool_list на drain failed — пропуск");
            return events;
        }
    };
    if rows.is_empty() {
        return events;
    }
    info!(count = rows.len(), "FT-net4: drain inbound spool на unlock");
    for (id, sealed) in rows {
        let rec = match crate::spool::unseal(me, &sealed) {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, spool_id = id,
                    "FT-net4: spool unseal/decode failed — удаляю poison-строку");
                if let Err(e2) = store.spool_delete(id) {
                    warn!(error = %e2, spool_id = id, "FT-net4: spool_delete (poison) failed");
                }
                continue;
            }
        };
        let title: Option<&[u8]> = rec.title.as_deref();
        // PROD-STORE-TX: атомарный insert. FT-net4 follow-up: inline-вложения
        // (SpoolRecord v2) восстанавливаются тем же insert'ом, что и live-приём.
        match store.inbox_insert_full(min_store::inbox::InboxInsertFull {
            from_hash: rec.source_hash,
            title,
            content: &rec.content,
            received_at_ms: rec.received_at,
            expires_at_ms: ttl_deadline(rec.received_at, rec.ttl_secs),
            reply_quote: rec.reply_quote.as_deref(),
            lxmf_timestamp_f64: Some(rec.lxmf_timestamp),
            image_bytes: rec.image.as_ref().map(|(_, b)| b.as_slice()),
            image_type: rec.image.as_ref().map(|(t, _)| t.as_str()),
            file_name: rec.file.as_ref().map(|(n, _)| n.as_bytes()),
            file_bytes: rec.file.as_ref().map(|(_, b)| b.as_slice()),
            msg_hash: rec.msg_hash.as_ref(),
        }) {
            // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: `Ok(None)` — эту копию
            // мы уже положили (обе доехали, пока приложение было свёрнуто).
            // Строку spool'а всё равно удаляем и события НЕ эмитим: она
            // отработана, а повтор drain'а иначе крутил бы её вечно.
            Ok(None) => {
                debug!(
                    spool_id = id,
                    "drain: дубль входящего — строка снята без emit'а"
                );
                if let Err(e) = store.spool_delete(id) {
                    warn!(error = %e, spool_id = id, "spool_delete (дубль) failed");
                }
            }
            Ok(Some(_inbox_id)) => {
                // insert→delete→emit (idempotency, см. doc выше).
                if let Err(e) = store.spool_delete(id) {
                    warn!(error = %e, spool_id = id,
                        "FT-net4: spool_delete после insert failed (возможен дубль)");
                }
                // reply_quote round-trip Vec<u8>→Option<String> для UI-события
                // (persist выше через &[u8] — без потерь; невалидный UTF-8 → None).
                let reply_quote = rec
                    .reply_quote
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(|s| s.to_string());
                events.push(NodeEvent::LxmfReceived {
                    source_hash: rec.source_hash,
                    timestamp: rec.lxmf_timestamp,
                    title: rec.title.unwrap_or_default(),
                    content: rec.content,
                    // SEC-инвариант: true БЕЗ ре-проверки Ed25519 — HMAC
                    // seal'а гарантирует, что запись писал этот узел, а
                    // spool_append зовётся ТОЛЬКО из verified-ветки
                    // (spool_locked_inbound внутри `if verified`). Если
                    // когда-нибудь spool начнёт принимать unverified —
                    // этот флаг обязан стать полем SpoolRecord.
                    verified: true,
                    reply_quote,
                    // FT-net4 follow-up: inline image/file восстановлены из
                    // SpoolRecord v2 (drain отдаёт тот же контент, что live).
                    image: rec.image,
                    files: rec.file.map(|f| vec![f]).unwrap_or_default(),
                    resource_rhash_hex: None,
                    // via_relay не сохранялся в spool (cosmetic UX-D-3).
                    via_relay: false,
                });
            }
            Err(e) => {
                warn!(error = %e, spool_id = id,
                    "FT-net4: drain inbox_insert failed — оставляю строку для retry");
            }
        }
    }
    events
}

/// C1: SEC-9 APPLOCK unlock (`NodeCommand::DekUnlock`), вынесен из
/// `handle_command`. После восстановления DEK нужно распечатать spool,
/// накопленный за фоновый период (unseal + `inbox_insert_full` + `spool_delete`
/// на каждую строку — тяжёлый синхронный blocking-IO). Прямой вызов на
/// executor-потоке фризил бы весь node_loop (announce/watchdog/keepalive/
/// dispatch) на сотни мс–секунды при большом спуле → линки уходят в STALE.
/// Drain уносится в `spawn_blocking` с owned-Store-move (паттерн OPT-2 /
/// PROD-ASYNC-BLOCKING-IO); владение `Store` возвращается caller'у. Порядок
/// «drain до того как UI увидит unlocked» сохранён — `emit` после `.await`.
async fn handle_dek_unlock(
    dek: [u8; 32],
    me: Arc<PrivateIdentity>,
    mut store: min_store::Store,
    events_tx: &Option<EventSink>,
) -> min_store::Store {
    // unlock — дешёвая in-memory операция (восстановление DEK), безопасна на
    // executor-потоке. Тяжёлый drain уходит в spawn_blocking ниже.
    store.unlock(dek);
    info!("SEC-9: Store unlocked — at-rest операции возобновлены");
    let (store, events) = tokio::task::spawn_blocking(move || {
        let evs = drain_inbound_spool_sync(&store, &me);
        (store, evs)
    })
    .await
    .expect("drain_inbound_spool blocking task panicked");
    for ev in events {
        emit(events_tx, ev);
    }
    store
}

/// PQ-BODY-1 P1b: роутинг тела 1-1 (`SendLxmf`, `channel_id_hex==None`) через
/// secure-MLS — флип дефолта (было: opportunistic X25519-only). Перехват в
/// `node_loop` до `handle_command` (owned Store/RatchetRegistry для
/// spawn_blocking encrypt). Логика:
/// 1. Персист в outbox с ПУСТЫМ payload + promote `in_flight` — fail-closed-
///    якорь: startup-replay такую строку `mark_dead`'ит, НЕ шлёт opportunistic
///    (тело 1-1 НИКОГДА не деградирует до classical). Производные (title/ttl/
///    reply/attach) — в колонках, для UI-истории.
/// 2. Established уже сейчас → secure-send немедленно (`handle_send_secure`).
/// 3. Иначе → enqueue в `pending_secure_send` + авто-establish на ПЕРВОМ item'е
///    для dest'а (HIT `initiate_ratchet_link` / MISS PathRequest +
///    `pending_secure_establish`); флаш — в `secure_flush_tick` по Established.
///
/// НЕТ opportunistic-fallback для тела 1-1 (fail-closed, red-line PQ-BODY-1).
/// Каналы/группы сюда не попадают (перехват только `channel_id_hex==None`).
#[allow(clippy::too_many_arguments)]
async fn handle_send_lxmf_secure_routed<T: Transport>(
    clock: Clock,
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
    me: &PrivateIdentity,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    link_registry: &LinkRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    pending_secure_send: &mut HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>>,
    pending_ratchet_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    pending_secure_establish: &mut HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    path_table: &PathTable,
    delivery: DeliveryPolicy,
    // `PKT-F12-mtu-policy`: проброс до `handle_send_secure` — длинное тело
    // уезжает Resource'ом, его состояние живёт в этой карте.
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
) -> (min_store::Store, RatchetRegistry) {
    let now_ms = clock.unix_ms_i64();
    // MSGR-DELIVERY: wire-timestamp фиксируется ОДИН раз на сообщение и
    // переживает все попытки — см. `PendingSecureSend::wire_ts`.
    let wire_ts = clock.unix_secs_f64();
    // 0. Early fail-closed size-gate для вложений. `PKT-F12-mtu-policy`
    //    сдвинул ПОРОГ, но не смысл: превышение single-packet теперь выбирает
    //    Resource, а отказывать надо там, где не справится и Resource. Сам
    //    ранний отказ остался ценным — он не поднимает напрасно Link/ratchet
    //    и не оставляет outbox-строку. Текст всегда < потолка ⇒ гейтим только
    //    при наличии вложения (не строим wire дважды на общем текстовом пути).
    //    `handle_send_secure` держит тот же гейт backstop'ом на flush-пути, и
    //    формулировка отказа там ТА ЖЕ — расхождение текста читалось бы как
    //    две разные причины.
    if image.is_some() || !files.is_empty() {
        let ts = clock.unix_secs_f64();
        let probe = min_lxmf::build_with_attachments(
            me,
            recipient_hash,
            ts,
            &content,
            ttl_secs,
            reply_quote.as_deref(),
            image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
            &files,
        );
        if probe.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
            warn!(
                len = probe.len(),
                "PKT-F12-mtu-policy: 1-1 вложение больше Resource MAX_EFFICIENT_SIZE"
            );
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: SECURE_BODY_OVER_RESOURCE_CAP.into(),
                    },
                },
            );
            return (store, registry);
        }
    }
    // 1. Персист + promote in_flight с ACK-дедлайном (MSGR-DELIVERY).
    let f0 = files.first();
    let outbox_id = match store.outbox_insert_full(min_store::outbox::OutboxInsertFull {
        send_id: &send_id,
        dest_hash: recipient_hash,
        payload: &[],
        title: if title.is_empty() {
            None
        } else {
            Some(&title[..])
        },
        content: &content,
        now_ms,
        expires_at_ms: ttl_deadline(now_ms, ttl_secs),
        reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
        // MSGR-DELIVERY: раньше здесь была `None` — из-за чего secure-строки
        // не матчились cursor'ом отметок о прочтении (`outbox_mark_read_to`
        // пропускает строки без timestamp'а). Теперь тот же ts, что уходит
        // в wire.
        lxmf_timestamp_f64: Some(wire_ts),
        image_bytes: image.as_ref().map(|(_, b)| b.as_slice()),
        image_type: image.as_ref().map(|(t, _)| t.as_str()),
        file_name: f0.map(|(n, _)| n.as_bytes()),
        file_bytes: f0.map(|(_, b)| b.as_slice()),
    }) {
        Ok(id) => id,
        Err(e) => {
            warn!(error = %e, send_id = %send_id, "P1b: secure outbox_insert failed");
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: format!("store: {e}"),
                    },
                },
            );
            return (store, registry);
        }
    };
    // MSGR-DELIVERY: in_flight с дедлайном ACK'а. `payload` остаётся пустым
    // (opportunistic-replay такую строку не отправит — fail-closed якорь
    // P1b цел), но байты для ПОВТОРА кладёт `handle_send_secure` в
    // `retry_frame` сразу после успешного encrypt'а. По истечении дедлайна
    // строку подхватывает delivery-тик (`outbox_due_unacked`).
    if let Err(e) =
        store.outbox_promote_to_in_flight_until(outbox_id, delivery.ack_deadline_at(now_ms))
    {
        warn!(error = %e, outbox_id, "P1b: promote_to_in_flight failed");
    }

    // 1b. `BUNDLE-B-LAZY-PULL`: отправка — то самое осознанное действие, после
    //     которого офлайн пре-ключ адресата станет нужен. Отмечаем намерение и
    //     (если личность уже проверена, а ключа нет) догоняем часть Б, пока
    //     адресат достижим. Стоит ДО ветвления на established/queued: в первой
    //     ветке `begin_secure_establish` не вызывается вовсе, и пир, которому мы
    //     отвечаем на его же сообщение, остался бы без пре-ключа навсегда.
    let noted = note_prekey_intent(&store, recipient_hash, PullIntent::ToSend);

    // 2. Established уже сейчас → secure-send немедленно (тот же путь, что P1a
    //    opt-in SendLxmfSecure).
    if registry.is_established(&recipient_hash) {
        // `BUNDLE-B-LAZY-PULL`: догон части Б живёт ИМЕННО в этой ветке.
        //
        // Здесь сессия уже поднята ⇒ (а) пир доказанно на связи, (б) отдельный
        // Link под часть Б ни с чем не конкурирует. В ветке ниже handshake
        // только начинается, и вторая подтяжка делила бы с ним эфир — а
        // случай, ради которого догон нужен, именно этот: нам написали первыми,
        // мы подтянули бандл лишь ради подписи (`ToVerify`), и теперь отвечаем.
        // У непроверенного пира подтяжку и часть Б обеспечит
        // `begin_secure_establish` по общему пути.
        if let Some((bound_pub, noted)) =
            plan_prekey_top_up(recipient_hash, &store, path_table, noted)
        {
            initiate_bundle_pull(
                recipient_hash,
                bound_pub,
                PqBundleWant::Prekey,
                noted,
                transport,
                bundle_pulls,
                events_tx,
            )
            .await;
        }
        return handle_send_secure(
            clock,
            send_id,
            recipient_hash,
            title,
            content,
            ttl_secs,
            reply_quote,
            image,
            files,
            me,
            store,
            registry,
            link_registry,
            transport,
            events_tx,
            Some(outbox_id),
            Some(wire_ts),
            delivery,
            resource_links,
        )
        .await;
    }

    // 3. Не Established → enqueue + (первый item для dest) авто-establish.
    //
    // PKT-F9: метку «строка принадлежит secure-очереди» (`msg_hash`) ставим
    // ЗДЕСЬ, а не при первом успешном шифровании. По этой метке announce
    // вернувшегося адресата решает, поднимать ли сессию под ждущую отправку
    // (`outbox_has_unacked`), — а сообщение к пиру, которого в сети ещё ни
    // разу не было, до шифрования и не доходит: `handle_send_secure` вызовется
    // только после Established. Такая строка оставалась без метки навсегда:
    // RAM-запись снимал `SECURE_SEND_ESTABLISH_TTL`, строка честно лежала в
    // очереди, но возвращение адресата её больше не оживляло — она молча
    // доживала до TTL очереди. Стоимость метки — одна детерминированная
    // подпись; хэш совпадёт с посчитанным при отправке, потому что wire там
    // собирается тем же билдером с тем же `wire_ts`.
    {
        let queued_wire = min_lxmf::build_with_attachments(
            me,
            recipient_hash,
            wire_ts,
            &content,
            ttl_secs,
            reply_quote.as_deref(),
            image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
            &files,
        );
        let msg_hash = min_identity::truncated_hash(&queued_wire);
        if let Err(e) = store.outbox_set_msg_hash(outbox_id, &msg_hash) {
            warn!(error = %e, outbox_id, "PKT-F9: msg_hash не записан при постановке в очередь");
        }
    }
    let evicted = enforce_secure_send_caps(pending_secure_send, recipient_hash);
    if evicted > 0 {
        if let Some(sink) = events_tx {
            sink.note_pending_secure_send_evicted(evicted);
        }
    }
    let queue = pending_secure_send.entry(recipient_hash).or_default();
    let first = queue.is_empty();
    queue.push(PendingSecureSend {
        send_id: send_id.clone(),
        outbox_id,
        title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
        enqueued_at: tokio::time::Instant::now(),
        wire_ts,
    });
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Queued,
        },
    );

    // Авто-establish только если handshake ещё не в полёте (idempotent guard:
    // повторные send'ы до Established НЕ плодят дублирующие LinkRequest'ы).
    let establish_in_flight = pending_secure_establish.contains_key(&recipient_hash)
        || pending_ratchet_links
            .values()
            .any(|p| p.peer_dest_hash == recipient_hash);
    if first && !establish_in_flight {
        // ANNOUNCE-A4: воронка сама решает — поднимать handshake или сперва
        // подтянуть PQ-бандл. Сообщение в обоих случаях уже в очереди, и
        // отправится, когда сессия появится (`secure_flush_tick`).
        let started = begin_secure_establish(
            recipient_hash,
            me,
            &mut registry,
            transport,
            pending_ratchet_links,
            bundle_pulls,
            events_tx,
            &mut store,
            path_table,
            true,
        )
        .await;
        if started == SecureEstablishStart::Unknown {
            broadcast_path_request(recipient_hash, transport).await;
            pending_secure_establish.insert(recipient_hash, tokio::time::Instant::now());
            info!(
                dest = %hex::encode(recipient_hash),
                "P1b: secure 1-1 send, path MISS — PathRequest broadcast, ждём resolve"
            );
        }
    }
    (store, registry)
}

/// MSGR-DELIVERY: всё, что нужно для повторной отправки сохранённого кадра.
/// Собирается синхронно (ссылки на `Store`/`RatchetRegistry` не `Sync`,
/// держать их через `.await` нельзя), затем уходит в broadcast.
struct QueuedResend {
    frame: Vec<u8>,
    flags: u8,
    link_id: [u8; 16],
    link_key: [u8; 64],
    my_dir: u8,
}

/// MSGR-DELIVERY (SIM-FIND-8): сколько строк очереди обрабатываем за один тик.
/// Ограничение против длинной блокирующей пачки на старте после долгого офлайна
/// (каждая строка = MLS-encrypt либо broadcast); недообработанные подождут
/// следующего тика — их дедлайн уже в прошлом, порядок сохраняется по
/// `next_attempt_at_ms, id`.
const DELIVERY_TICK_BATCH: usize = 32;

/// MSGR-DELIVERY (SIM-FIND-8): тик надёжной доставки 1-1.
///
/// Разбирает `in_flight`-строки, по которым не пришёл ACK к дедлайну, и решает
/// судьбу каждой:
/// 1. истёк TTL очереди → `dead` + честный `Failed` (в UI «не доставлено»);
/// 2. сессии с пиром нет (он офлайн) → отложить с backoff'ом и назвать пира в
///    возвращаемом списке — сессию поднимает вызывающий (`PKT-F19`);
/// 3. есть сессия и сохранённый кадр → переслать кадр и отложить дедлайн.
///
/// Пересылается именно сохранённый MLS-шифротекст, а не свежее шифрование:
/// тело лежит в sealed-колонке и при запертом DEK недоступно, а «Досылка в
/// фоне» должна работать со свёрнутым приложением. Link-обёртка при этом
/// пересобирается на АКТУАЛЬНОМ Link'е — старый умер вместе с уходом пира.
///
/// `PKT-F19`: третий элемент результата — пиры, у которых есть подошедшая по
/// дедлайну строка и НЕТ сессии. До этого тик умел только переслать по готовой
/// сессии либо отложиться, а поднять сессию заново было некому: единственным
/// триггером повторного establish'а был входящий announce адресата, и тот
/// молча пропадал, если натыкался на ещё не собранный gc-тиком мёртвый
/// `Pending*` (окно между истечением `RATCHET_PENDING_TTL` и ближайшим
/// `PATH_RETRY_TICK_MS`-тиком). Следующего шанса приходилось ждать целый
/// `self_announce_interval_secs` (по умолчанию 240 с) — либо не дождаться.
#[allow(clippy::too_many_arguments)]
async fn delivery_tick<T: Transport>(
    clock: Clock,
    delivery: DeliveryPolicy,
    background_resend: bool,
    me: &PrivateIdentity,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    link_registry: &LinkRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    // `PKT-F12-mtu-policy`: проброс до `handle_send_secure` (длинное тело
    // повторяется тем же Resource-путём).
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: всё, что нужно офлайн-плечу.
    // `pending_uploads` тут не только приёмник новой заливки, но и признак
    // «заливка по этой строке уже в полёте» — отдельного флага заводить не
    // пришлось, состояние и так живёт ровно в этой карте.
    path_table: &PathTable,
    propagation_cfg: &crate::config::PropagationConfig,
    pending_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingResourceLink>,
) -> (min_store::Store, RatchetRegistry, Vec<[u8; ADDRESS_LEN]>) {
    let mut needs_establish: Vec<[u8; ADDRESS_LEN]> = Vec::new();
    let now_ms = clock.unix_ms_i64();
    let due = match store.outbox_due_unacked(now_ms, DELIVERY_TICK_BATCH) {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "MSGR-DELIVERY: выборка неподтверждённых сорвалась");
            return (store, registry, needs_establish);
        }
    };
    if due.is_empty() {
        return (store, registry, needs_establish);
    }
    // Приложение свёрнуто (DEK заперт) и пользователь выключил досылку в фоне —
    // тик молчит целиком. Истечение TTL тоже ждёт: пометить «не доставлено», не
    // сделав последней попытки, было бы враньём в пользу пессимизма.
    if store.is_locked() && !background_resend {
        return (store, registry, needs_establish);
    }
    for row in due {
        if delivery.queue_expired(row.created_at_ms, now_ms) {
            if let Err(e) = store.outbox_mark_dead(row.id, DELIVERY_EXPIRED_REASON) {
                warn!(error = %e, outbox_id = row.id, "MSGR-DELIVERY: mark_dead сорвался");
                continue;
            }
            info!(
                outbox_id = row.id,
                peer = %hex::encode(row.dest_hash),
                attempts = row.attempts,
                "MSGR-DELIVERY: истёк срок очереди — не доставлено",
            );
            if let Some(send_id) = row.send_id.clone() {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: DELIVERY_EXPIRED_REASON.into(),
                        },
                    },
                );
            }
            continue;
        }

        // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: ACK не пришёл за отведённое
        // число повторов ⇒ отдаём сообщение ещё и офлайн-плечу.
        //
        // Ветка стоит ПЕРЕД повтором по сессии намеренно: у пира, с которым
        // сессия уже была, прямой путь выглядит рабочим сколь угодно долго —
        // `is_established` держится до teardown'а Link'а, а тот наступает лишь
        // через `STALE_TIME + STALE_GRACE` = 725 с тишины. Единственная улика
        // «его там нет» — молчание, и другого триггера тут быть не может.
        //
        // Дальше по циклу сообщение всё равно уйдёт прямым повтором: два пути
        // не исключают друг друга, а страхуют. Ровно поэтому дедуп у
        // получателя (`inbox_insert_full` по `msg_hash`) — не украшение к этой
        // правке, а её предусловие.
        //
        // `is_locked` в условии — не осторожность, а необходимость: тело лежит
        // в sealed-колонке, и запечатать конверт при запертом DEK нечем. Без
        // проверки каждый тик делал бы обречённый `outbox_get` и писал warn.
        // Сообщение при этом не теряется — уедет прямым повтором сохранённого
        // кадра, а плечо получит его после разблокировки.
        // `PKT-F20`: «передача уже идёт» — это ДВА состояния, а не одно.
        // `pending_uploads` покрывает только ожидание `LinkProof` (Link ещё не
        // поднялся). Как только Link поднялся и Resource поехал, строка
        // остаётся `in_flight`, но прежний гейт её уже не видит — и повтор ниже
        // стартует ВТОРУЮ передачу того же тела поверх первой, не сняв первую.
        //
        // Замер (`long_body`, 128 КБ, одиночная отправка, 5 seed'ов): при
        // передаче ~87 с и тике очереди 10 с счётчик начатых Resource'ов
        // показывал **9 стартов на одно сообщение** при одном повторе
        // объявления — то есть тело уезжало заново девять раз.
        //
        // `PKT-F21`: предикат — «передача существует», а не «движется». Вторая
        // формулировка была компенсацией за дефект в ветке прямого повтора ниже
        // (кадр в 200 КБ уходил одним Link-пакетом и рвал соединение) и стоила
        // лишней полной копии тела на КАЖДОЕ сообщение — окно между ADV и первым
        // REQ ненулевое всегда, и тик, попавший в него, начинал вторую передачу.
        let resource_in_flight = resource_links
            .values()
            .any(|rctx| rctx.has_outgoing_for_outbox(row.id));
        let upload_in_flight =
            resource_in_flight || pending_uploads.values().any(|p| p.outbox_id == row.id);
        if row.attempts >= delivery.offline_handoff_after_attempts
            && !upload_in_flight
            && !store.is_locked()
        {
            // Читаем всё до `.await` (Store не `Sync`); обе функции отдают
            // owned-данные.
            let target = offline_target(row.dest_hash, path_table, &store, propagation_cfg);
            if let Err(why) = &target {
                // `BUNDLE-B-LAZY-PULL`: тот же различитель, что и на
                // establish-таймауте. `debug!`, а не `info!`: сюда мы попадаем
                // на КАЖДОМ delivery-тике, пока строка жива.
                if *why == OfflineDecline::NoPrekey {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_offline_seal_no_prekey();
                    }
                }
                tracing::debug!(
                    outbox_id = row.id,
                    peer = %hex::encode(row.dest_hash),
                    reason = why.as_str(),
                    "hand-off на propagation-ноду не собран — строка остаётся в очереди",
                );
            }
            let handoff = target.ok().zip(load_queued_message(&store, row.id));
            if let Some((target, msg)) = handoff {
                let pushed = try_pq_offline_propagation(
                    msg.offline_body(),
                    row.dest_hash,
                    target.node_hash,
                    &target.node_identity,
                    &target.recipient_pub,
                    &target.recipient_ek,
                    me,
                    &mut store,
                    transport,
                    events_tx,
                    pending_uploads,
                    propagation_cfg,
                    target.node_stamp_cost,
                )
                .await;
                if pushed {
                    info!(
                        outbox_id = row.id,
                        peer = %hex::encode(row.dest_hash),
                        attempts = row.attempts,
                        "PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: молчание ⇒ конверт на propagation-ноду",
                    );
                }
            }
        }

        // Повтор ПЕРЕШИФРОВЫВАЕТ, а не пересылает сохранённый кадр, когда ключ
        // доступен. Причина не в удобстве: сохранённый шифротекст занимает
        // фиксированное поколение ratchet'а, а пока сообщение лежит в очереди,
        // к тому же адресату уходят новые — и приёмник продвигает своё
        // состояние вперёд. Старое поколение выходит за окно допустимого
        // рассинхрона (`out_of_order_tolerance`) и отвергается: в замерах
        // 282 пересылки кадров давали ~6 доставок. Свежее шифрование всегда
        // попадает в голову ratchet'а. Кадр остаётся запасным путём для
        // запертого ключа — там перешифровать нечем.
        //
        // `PKT-F20`: но не поверх уже идущей передачи. Перешифровать имеет
        // смысл, когда прежняя попытка кончилась; пока Resource качает части,
        // вторая копия не ускоряет доставку, а делит с первой один и тот же
        // эфир — и обе замедляются. Строку при этом НЕ трогаем: она остаётся
        // `in_flight`, и как только передача завершится или провалится, этот
        // же тик отработает её обычным порядком.
        let can_reencrypt =
            !store.is_locked() && registry.is_established(&row.dest_hash) && !resource_in_flight;
        if can_reencrypt {
            let (st, reg) = reencrypt_and_send_queued(
                clock,
                delivery,
                row.id,
                me,
                store,
                registry,
                link_registry,
                transport,
                events_tx,
                resource_links,
            )
            .await;
            store = st;
            registry = reg;
            // Здесь стоял `continue`, и он уносил строку МИМО reschedule внизу
            // (`f1e1932`, SIM-FIND-8). Последствие — не косметика: единственное
            // место, которое двигает `next_attempt_at_ms` и `attempts` у
            // `in_flight`-строки, — это `outbox_reschedule_unacked`, поэтому
            // строка на пути перешифровки оставалась «просроченной» навсегда:
            // её брал КАЖДЫЙ delivery-тик (10 с), каждый раз проворачивая
            // ratchet на отправке в никуда, а `attempts` не рос вовсе — то есть
            // backoff «30 с → 1 ч», описанный тут же в комментарии, к этому
            // пути не применялся ни разу. Намерение было записано в коде
            // («Откладываем в любом случае: и после пересылки, и когда переслать
            // нечем») — расходился с ним ровно `continue`.
        } else {
            // Всё чтение состояния — до `.await`: `&Store`/`&RatchetRegistry` не
            // `Sync`, и удержание ссылки через await сделало бы future узлового
            // цикла не-`Send` (он уходит в `tokio::spawn`).
            let resend: Option<QueuedResend> = if row.has_retry_frame {
                registry
                    .established_link_id(&row.dest_hash)
                    .and_then(|link_id| {
                        let (frame, flags) = store.outbox_retry_frame(row.id).ok().flatten()?;
                        let key = link_registry.derived_key(&link_id)?;
                        let dir = link_registry.get(&link_id).map(|s| s.role.tx_dir())?;
                        Some(QueuedResend {
                            frame,
                            flags,
                            link_id,
                            link_key: key,
                            my_dir: dir,
                        })
                    })
            } else {
                None
            };
            // `PKT-F21`: повтор обязан выбирать транспорт по тем же правилам,
            // что первая отправка. Сохранённый кадр — это MLS-шифротекст ЦЕЛОГО
            // тела, и у длинного тела первая попытка уже увела его в Resource
            // (`PKT-F12-mtu-policy`). Здесь эта развилки нет, поэтому до правки
            // повтор слал те же сотни килобайт ОДНИМ Link-пакетом.
            //
            // Замер, которым это вскрылось (`attachment_e2e`, 200 КБ, гейт
            // `PKT-F20` в варианте «передача существует»): кадр 200 358 Б при
            // бюджете 475 уходил в `broadcast`, и через 4 мс ОБА loopback-TCP
            // соединения рвались — вместе с ними умирала идущая Resource-
            // передача, которую этот же гейт и оберегал. Наружу это выглядело
            // как «первая передача встала на нуле» (заведено как `PKT-F21`), а
            // на деле её убивал повтор из этой ветки.
            //
            // Отказ здесь ничего не теряет: строка остаётся в очереди, и её
            // возьмёт `reencrypt_and_send_queued`, как только освободится
            // Resource-плечо (либо DEK разблокируется). Пересылать нечем — не то
            // же самое, что «не доставлено»; приговор по-прежнему выносит TTL.
            if let Some(r) = resend {
                match crate::sender::build_ratchet_datapacket_checked(
                    &r.frame,
                    &r.link_id,
                    r.my_dir,
                    r.flags,
                    &r.link_key,
                ) {
                    Ok(wire) => {
                        transport.broadcast(wire).await;
                        debug!(
                            outbox_id = row.id,
                            peer = %hex::encode(row.dest_hash),
                            attempts = row.attempts,
                            "MSGR-DELIVERY: повтор отправки",
                        );
                    }
                    Err(e) => debug!(
                        error = %e,
                        outbox_id = row.id,
                        peer = %hex::encode(row.dest_hash),
                        "PKT-F21: сохранённый кадр принадлежит Resource-пути — \
                         повтор одним пакетом отменён",
                    ),
                }
            } else if !registry.is_established(&row.dest_hash)
                && !needs_establish.contains(&row.dest_hash)
            {
                // PKT-F19: строка дошла до дедлайна, а сессии нет — это и есть
                // заявка на новый establish. Backoff строки (`attempts`) уже
                // ограничивает частоту, поэтому «пир офлайн неделю» не даёт
                // LR-шторма: 30 с → 60 с → 120 с … до часа.
                needs_establish.push(row.dest_hash);
            }
        }
        // Откладываем в любом случае: и после пересылки (ждём ACK), и когда
        // переслать нечем (пир офлайн / кадр сброшен ре-ключом). Backoff растёт
        // по `attempts`, поэтому «пир офлайн неделю» не превращается в
        // непрерывный радиошум.
        let next_at = now_ms.saturating_add(delivery_backoff_ms(row.attempts));
        if let Err(e) = store.outbox_reschedule_unacked(row.id, next_at) {
            warn!(error = %e, outbox_id = row.id, "MSGR-DELIVERY: reschedule сорвался");
        }
    }
    (store, registry, needs_establish)
}

/// MSGR-DELIVERY (SIM-FIND-8): собрать сообщение из строки очереди заново и
/// отправить по текущей сессии.
///
/// Нужно там, где переслать сохранённый шифротекст нельзя: сообщение встало в
/// очередь до появления сессии, либо кадр сброшен ре-ключом. Требует
/// разблокированного device-DEK — тело лежит в sealed-колонках.
///
/// Wire собирается с ИСХОДНЫМ `lxmf_timestamp_f64`, поэтому повторная сборка
/// байт-идентична первой (Ed25519 детерминирован) — `msg_hash` совпадёт с
/// прежним, и ACK на любую из попыток закроет строку.
#[allow(clippy::too_many_arguments)]
async fn reencrypt_and_send_queued<T: Transport>(
    clock: Clock,
    delivery: DeliveryPolicy,
    outbox_id: i64,
    me: &PrivateIdentity,
    store: min_store::Store,
    registry: RatchetRegistry,
    link_registry: &LinkRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    // `PKT-F12-mtu-policy`: повтор длинного тела уезжает тем же Resource-путём,
    // что и первая попытка — перешифровав, а не переслав сохранённый кадр.
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
) -> (min_store::Store, RatchetRegistry) {
    let Some(msg) = load_queued_message(&store, outbox_id) else {
        return (store, registry);
    };
    handle_send_secure(
        clock,
        msg.send_id,
        msg.dest_hash,
        msg.title,
        msg.content,
        msg.ttl_secs,
        msg.reply_quote,
        msg.image,
        msg.files,
        me,
        store,
        registry,
        link_registry,
        transport,
        events_tx,
        Some(outbox_id),
        Some(msg.wire_ts),
        delivery,
        resource_links,
    )
    .await
}

/// MSGR-DELIVERY: сообщение, восстановленное из строки долговременной очереди —
/// ровно те поля, из которых собирается подписанный LXMF-wire.
///
/// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: восстановление живёт в ОДНОМ месте,
/// потому что его читателей стало два — повтор по живой сессии
/// ([`reencrypt_and_send_queued`]) и передача в офлайн-плечо
/// ([`handoff_row_to_propagation`]). Две инлайн-копии разошлись бы молча, и
/// разошлись бы именно в мелочах (ttl обратной операцией из `expires_at`,
/// `title` по умолчанию пустой, файл склеивается из двух колонок) — а цена
/// расхождения здесь не косметическая: другой набор полей даёт другой wire,
/// другой `msg_hash`, и ACK перестаёт находить строку.
struct QueuedMessage {
    send_id: String,
    outbox_id: i64,
    dest_hash: [u8; ADDRESS_LEN],
    /// Зафиксированный на сообщение wire-timestamp: пересборка обязана быть
    /// байт-идентичной первой попытке.
    wire_ts: f64,
    title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
}

/// Прочитать строку очереди и восстановить из неё сообщение. `None` — строки
/// нет, тело недоступно (запертый DEK) либо у неё нет исходного wire-timestamp'а
/// (legacy до v20): без него пересборка дала бы другой хэш и ACK уже не нашёл
/// бы строку, поэтому такие доживают до TTL, а не отправляются наугад.
fn load_queued_message(store: &min_store::Store, outbox_id: i64) -> Option<QueuedMessage> {
    let row = match store.outbox_get(outbox_id) {
        Ok(Some(r)) => r,
        Ok(None) => return None,
        Err(e) => {
            warn!(error = %e, outbox_id, "MSGR-DELIVERY: строка очереди не читается");
            return None;
        }
    };
    let Some(wire_ts) = row.lxmf_timestamp_f64 else {
        debug!(
            outbox_id,
            "MSGR-DELIVERY: строка без wire-timestamp — пропуск"
        );
        return None;
    };
    let content = row.content.clone()?;
    let files = match (row.file_name.clone(), row.file_bytes.clone()) {
        (Some(n), Some(b)) => vec![(String::from_utf8_lossy(&n).into_owned(), b)],
        _ => Vec::new(),
    };
    let image = match (row.image_type.clone(), row.image_bytes.clone()) {
        (Some(t), Some(b)) => Some((t, b)),
        _ => None,
    };
    // ttl восстанавливаем из expires_at (обратная операция `ttl_deadline`).
    let ttl_secs = row
        .expires_at_ms
        .map(|exp| ((exp - row.created_at_ms).max(0) / 1000) as u32)
        .filter(|t| *t > 0);
    Some(QueuedMessage {
        send_id: row.send_id.clone().unwrap_or_else(generate_replay_send_id),
        outbox_id,
        dest_hash: row.dest_hash,
        wire_ts,
        title: row.title.clone().unwrap_or_default(),
        content,
        ttl_secs,
        reply_quote: row
            .reply_quote
            .as_deref()
            .map(|q| String::from_utf8_lossy(q).into_owned()),
        image,
        files,
    })
}

/// MSGR-DELIVERY: причина в `last_error` и в `Failed`-событии по истечении TTL.
/// Пользовательская формулировка, а не техническая: строка доезжает до UI.
const DELIVERY_EXPIRED_REASON: &str = "не доставлено: истёк срок ожидания";

/// MSGR-DELIVERY: пауза до следующей попытки. Переиспользует существующую
/// кривую `min_store::retry::next_backoff` (30 с → 1 ч + jitter). Отличие от
/// её контракта одно: исчерпание `MAX_ATTEMPTS` НЕ означает сдаться — сдаёмся
/// только по TTL очереди (иначе она молча умирала бы через ~5 часов вместо
/// выбранных 7 суток), поэтому дальше просто идём с потолочным интервалом.
fn delivery_backoff_ms(attempts: u32) -> i64 {
    min_store::retry::next_backoff(attempts)
        .unwrap_or(min_store::retry::MAX)
        .as_millis() as i64
}

/// PKT-F9: одна попытка передачи не сложилась (LinkProof не пришёл, Link
/// оборвался, Resource не собрался). Для одноразовой отправки это честный
/// конец — `dead` + `Failed` в UI. Для строки долговременной очереди 1-1 —
/// нет: у неё впереди `queue_ttl_secs` и повторы delivery-тика, и прежний
/// безусловный `mark_dead` их отменял. Ровно поэтому настроенная
/// propagation-нода СНИЖАЛА надёжность: без неё сообщение ждало возвращения
/// адресата семь суток, с ней — умирало через 10 с от одного потерянного
/// `LinkProof`, а на BLE тот доходит в ~77% случаев (замер `SIM-FIND-13`).
///
/// Отличать одно от другого — задача [`Store::outbox_mark_dead_unless_queued`]
/// (условие в SQL), чтобы новый упавший путь не пришлось вспоминать заново.
/// Строку очереди в UI не трогаем вовсе: она остаётся `Sending`, а «не
/// доставлено» отдаст delivery-тик по истечении TTL — единственное место,
/// которое вправе это решать.
fn fail_upload_attempt(
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    outbox_id: i64,
    send_id: String,
    store_reason: &str,
    ui_reason: &str,
) {
    match store.outbox_mark_dead_unless_queued(outbox_id, store_reason) {
        Ok(true) => emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: ui_reason.to_string(),
                },
            },
        ),
        Ok(false) => debug!(
            outbox_id,
            reason = store_reason,
            "PKT-F9: попытка передачи не сложилась — строка остаётся в очереди",
        ),
        // Судьба строки неизвестна ⇒ молчим: `Failed` на живой строке очереди
        // был бы враньём в UI, а «Sending» на мёртвой поправит outbox-тик.
        Err(e) => warn!(error = %e, outbox_id,
            "PKT-F9: outbox_mark_dead_unless_queued сорвался"),
    }
}

/// `PKT-F10b-UPLOAD-REJECT-SILENT` (**нода**): назвать заливающему причину, по
/// которой его конверт не принят.
///
/// Отказ едет отдельным пакетом поверх того же Link'а — так же, как у LXMF
/// (`LXMRouter.py:2136-2138`) и по той же причине: у заливки нет REQUEST'а,
/// значит нет и `request_id`, которым отвечает механизм `/get`
/// (`serve_sync_request`). Link при этом НЕ рвём, в отличие от референса
/// (`packet.link.teardown()`): у нас по одному Link'у идёт ровно одна заливка,
/// и она уже закончилась — рвать нечего, а лишний teardown стоил бы клиенту
/// повторного handshake'а на ровном месте.
async fn send_upload_verdict<T: Transport>(
    link_registry: &link_state::LinkRegistry,
    transport: &T,
    link_id: [u8; min_packet::LINK_ID_LEN],
    verdict: crate::propagation::UploadVerdict,
) {
    let (Some(dk), Some(session)) = (
        link_registry.derived_key(&link_id),
        link_registry.get(&link_id),
    ) else {
        warn!(
            link_id = %hex::encode(link_id),
            "PKT-F10b: вердикт по заливке вынесен, но Link уже мёртв — сказать некому"
        );
        return;
    };
    let pkt = crate::propagation::build_upload_verdict_packet(
        link_id,
        &dk,
        session.role.tx_dir(),
        verdict,
    );
    transport.broadcast(pkt.to_bytes()).await;
    info!(
        link_id = %hex::encode(link_id),
        code = format!("0x{:02X}", verdict.to_byte()),
        "PKT-F10b: исход заливки назван клиенту"
    );
}

/// `PKT-F10b-UPLOAD-REJECT-SILENT` (**клиент**): нода назвала причину отказа в
/// нашей заливке.
///
/// Отличие от [`fail_upload_attempt`] (таймаут LP, RCL получателя) — там
/// пришла ТИШИНА и судьба попытки неизвестна, поэтому `PKT-F9` и запрещает
/// хоронить строку долговременной очереди. Здесь пришёл **ответ**: он
/// терминален для этого плеча (повтор той же заливки на ту же ноду будет
/// отвергнут так же), но не для сообщения — прямая доставка адресату остаётся
/// возможной. Отсюда разделение:
/// - строку очереди по-прежнему НЕ хороним (`outbox_mark_dead_unless_queued`);
/// - но причину эмитим **всегда**, а не только когда строка умерла. Именно её
///   отсутствие и есть закрываемый дефект: клиент не мог отличить «не
///   долетело» от «не оплачено».
///
/// Оговорка про первый пункт, чтобы он не читался сильнее, чем есть: на
/// сегодняшнем единственном пути заливки вызов **всегда** no-op. Офлайн-плечо
/// кормится только строками secure-очереди, а им `msg_hash` проставлен
/// (`handle_send_lxmf_secure_routed`, `delivery_tick`), и условие `msg_hash IS
/// NULL` в SQL их не берёт. Вызов оставлен как выражение политики, а не как
/// работающая ветка: появись здесь одноразовая строка — хоронить её правильно.
///
/// Приём же терминален в другую сторону и **не означает доставки адресату** —
/// только «конверт лежит на ноде». Что с этим делает книжка очереди, решает
/// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`; здесь — только разбор вердикта.
fn apply_upload_verdict(
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    tracked_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], (String, i64)>,
    link_id: [u8; min_packet::LINK_ID_LEN],
    verdict: crate::propagation::UploadVerdict,
) {
    // `remove`, а не `get`: повторный вердикт (ретрансмит ноды) не должен
    // эмитить исход во второй раз.
    let Some((send_id, outbox_id)) = tracked_uploads.remove(&link_id) else {
        debug!(
            link_id = %hex::encode(link_id),
            "PKT-F10b: вердикт на Link'е без нашей заливки — относить не к чему"
        );
        return;
    };
    let reject = match verdict {
        crate::propagation::UploadVerdict::Accepted => {
            // Терминал офлайн-пути, и он НЕ `Delivered`: конверт лежит на
            // ноде, адресат его ещё не видел. Строка уходит из `in_flight`,
            // чтобы delivery-тик не перезаливал уже принятое, но в
            // `delivered_*` не повышается никогда — доказательства вручения
            // у отправителя не появится.
            match store.outbox_mark_stored_on_node(outbox_id) {
                Ok(moved) => info!(
                    outbox_id,
                    send_id = %send_id,
                    moved,
                    "нода приняла заливку на хранение"
                ),
                Err(e) => warn!(error = %e, outbox_id,
                    "outbox_mark_stored_on_node сорвался"),
            }
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::StoredOnNode,
                },
            );
            return;
        }
        crate::propagation::UploadVerdict::Rejected(r) => r,
    };
    match store.outbox_mark_dead_unless_queued(outbox_id, reject.reason()) {
        Ok(dead) => debug!(
            outbox_id,
            dead, "PKT-F10b: заливка отвергнута нодой — судьба строки очереди"
        ),
        Err(e) => warn!(error = %e, outbox_id,
            "PKT-F10b: outbox_mark_dead_unless_queued сорвался"),
    }
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Failed {
                reason: reject.reason().to_string(),
            },
        },
    );
}

/// MSGR-DELIVERY (SIM-FIND-8): пир объявился — подтянуть его строки очереди
/// НЕМЕДЛЕННО, не дожидаясь backoff'а. Без этого сообщение, отложенное на час,
/// пролежало бы час, хотя адресат вернулся в сеть через минуту: именно так
/// выглядела «потеря» в churn-сценариях симуляции.
///
/// Тот же приём, что SIM-FIND-9 применил к in-flight LR (`d3905e9`), только
/// для очереди сообщений.
///
/// `DELIVERY-REDRIVE-POLICY`: широта захвата — ручка (`[outbox]
/// redrive_on_announce`), потому что широкий захват берёт и строки с ещё
/// открытым ACK-окном, а это второй экземпляр сообщения на wire.
///
/// Порядок вызовов внутри широкой руки не косметика: узкий `UPDATE` идёт
/// первым и сдвигает свои строки на «сейчас», поэтому широкий, отбирающий по
/// `next_attempt_at_ms > now`, их уже не увидит. Так два обычных запроса дают
/// разложение re-drive'а без остатка — без третьего SQL-метода и без
/// вычитания, которое разъехалось бы при гонке с delivery-тиком.
fn redrive_delivery_queue(
    store: &min_store::Store,
    peer_dest: [u8; ADDRESS_LEN],
    now_ms: i64,
    policy: DeliveryPolicy,
    events_tx: &Option<EventSink>,
) {
    use crate::config::RedriveOnAnnounce;
    if policy.redrive_on_announce == RedriveOnAnnounce::Off {
        return;
    }
    let backoff = match store.outbox_redrive_retried(peer_dest, now_ms) {
        Ok(n) => n,
        Err(e) => {
            warn!(error = %e, "MSGR-DELIVERY: re-drive очереди сорвался");
            return;
        }
    };
    let ack_window = if policy.redrive_on_announce == RedriveOnAnnounce::All {
        match store.outbox_redrive_unacked(peer_dest, now_ms) {
            Ok(n) => n,
            Err(e) => {
                warn!(error = %e, "MSGR-DELIVERY: re-drive очереди сорвался");
                0
            }
        }
    } else {
        0
    };
    if let Some(sink) = events_tx.as_ref() {
        sink.note_delivery_redrive(backoff, ack_window);
    }
    if backoff + ack_window > 0 {
        debug!(
            peer = %hex::encode(peer_dest),
            rows_backoff = backoff,
            rows_ack_window = ack_window,
            "MSGR-DELIVERY: пир вернулся — очередь подтянута",
        );
    }
}

/// PKT-F19: сессия с пиром появилась ⇒ снять backoff с его строк, чтобы
/// ближайший flush-тик их дожал, а не ждал следующего окна (30 с → … → час).
///
/// Отличие от [`redrive_delivery_queue`] — ACK-окно не трогаем: момент
/// появления сессии бывает и возобновлением сессии с пиром, которому мы только
/// что отправляли, и безусловный перенос дал бы дубли на wire
/// ([`min_store::Store::outbox_redrive_retried`]).
fn redrive_after_session_up(store: &min_store::Store, peer_dest: [u8; ADDRESS_LEN], now_ms: i64) {
    match store.outbox_redrive_retried(peer_dest, now_ms) {
        Ok(0) => {}
        Ok(n) => debug!(
            peer = %hex::encode(peer_dest),
            rows = n,
            "PKT-F19: сессия поднялась — очередь снята с backoff'а",
        ),
        Err(e) => warn!(error = %e, "PKT-F19: re-drive после establish сорвался"),
    }
}

/// MSGR-DELIVERY (SIM-FIND-8): разослать накопленные подтверждения доставки
/// поверх тех же secure-сессий, по которым пришли подтверждаемые сообщения.
///
/// ACK — обычное «пустое» LXMF-сообщение с `min:ack`, зашифрованное тем же
/// ratchet'ом, что и тело ⇒ наблюдателю на wire оно неотличимо от короткого
/// сообщения, а адрес и содержимое подтверждения не утекают.
///
/// Best-effort по построению: потерянный ACK не теряет сообщение — отправитель
/// просто повторит по дедлайну, а получатель на дубль ответит новым ACK'ом
/// (`outbox_mark_delivered` идемпотентен). Поэтому любая осечка здесь — `warn`,
/// а не ошибка: единственное следствие — лишний повтор.
async fn send_delivery_acks<T: Transport>(
    acks: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])>,
    clock: Clock,
    me: &PrivateIdentity,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    link_registry: &LinkRegistry,
    transport: &T,
) -> (min_store::Store, RatchetRegistry) {
    for (peer_dest, msg_hash) in acks {
        if !registry.is_established(&peer_dest) {
            debug!(
                peer = %hex::encode(peer_dest),
                "MSGR-DELIVERY: сессия ушла до отправки ACK — отправитель повторит",
            );
            continue;
        }
        let ack_wire =
            min_lxmf::build_delivery_ack(me, peer_dest, clock.unix_secs_f64(), &msg_hash);
        let (res, st_back, reg_back) = tokio::task::spawn_blocking(move || {
            let r = registry.encrypt_app(&peer_dest, &ack_wire, &mut store);
            (r, store, registry)
        })
        .await
        .expect("delivery-ACK encrypt blocking task panicked");
        store = st_back;
        registry = reg_back;
        let Ok(RatchetAction::SendOnLink {
            link_id,
            wrapper_flags,
            plain,
        }) = res
        else {
            warn!(
                peer = %hex::encode(peer_dest),
                "MSGR-DELIVERY: encrypt ACK не дал SendOnLink — пропуск",
            );
            continue;
        };
        let (Some(link_key), Some(my_dir)) = (
            link_registry.derived_key(&link_id),
            link_registry.get(&link_id).map(|s| s.role.tx_dir()),
        ) else {
            warn!(
                link = %hex::encode(link_id),
                "MSGR-DELIVERY: Link умер до отправки ACK — отправитель повторит",
            );
            continue;
        };
        let wire = crate::sender::build_ratchet_datapacket(
            &plain,
            &link_id,
            my_dir,
            wrapper_flags,
            &link_key,
        );
        transport.broadcast(wire).await;
        debug!(
            peer = %hex::encode(peer_dest),
            msg_hash = %hex::encode(msg_hash),
            "MSGR-DELIVERY: ACK отправлен",
        );
    }
    (store, registry)
}

/// A-S4c2 secure-send (`NodeCommand::SendLxmfSecure`), вынесен из
/// `handle_command`: MLS encrypt + CAS-save синхронны и тяжёлые ⇒ уходят в
/// `spawn_blocking`, которому нужны owned `Store`/`RatchetRegistry`
/// (OPT-2-followup). Вызывается из cmd-арма `node_loop` (перехват до
/// dispatch, mirror `SetBackgroundDelivery`); владение возвращается caller'у.
/// await инлайн ⇒ save-before-send порядок (A-S1-persist S3) сохранён.
///
/// PQ-BODY-1 P1a: полный wire-паритет 1-1 тела с opportunistic `SendLxmf`
/// (ttl/reply/малое вложение через `build_with_attachments`). `title` НЕ
/// едет на wire — так же, как opportunistic (`build_lxmf_datapacket`
/// игнорит `_title`; title = локальное поле outbox).
/// **`PKT-F12-mtu-policy`:** raw `lxmf_wire` >
/// [`crate::sender::SECURE_BODY_LXMF_MAX`] выбирает ТРАНСПОРТ — тело едет
/// Resource'ом поверх того же secure-Link'а, тем же MLS-шифротекстом; тихого
/// opportunistic-fallback'а по-прежнему нет (fail-closed цел), а честный
/// `Failed` остался за потолком `MAX_EFFICIENT_SIZE`. Strict-explicit: требует
/// Established, NoSession → Failed; авто-роутинг живёт на `SendLxmf` (P1b).
///
/// P1a scope-fence: БЕЗ outbox-persist/receipts — персист secure-тела
/// связан с retransmit-дизайном (MLS-ct нельзя хранить для replay: ratchet
/// advance per encrypt) ⇒ заходит в P1b вместе с флипом дефолта. Здесь
/// (opt-in путь) поведение персиста = прежнее A-S4c2 (нет), 0 регрессии.
#[allow(clippy::too_many_arguments)]
async fn handle_send_secure<T: Transport>(
    clock: Clock,
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    _title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
    me: &PrivateIdentity,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    link_registry: &LinkRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    // MSGR-DELIVERY: строка очереди, которую эта отправка обслуживает.
    // `None` — explicit-путь `NodeCommand::SendLxmfSecure` (P1a opt-in),
    // он outbox-строку не заводит ⇒ повторять нечего.
    outbox_id: Option<i64>,
    // MSGR-DELIVERY: зафиксированный wire-timestamp (см. `PendingSecureSend`).
    // `None` ⇒ взять текущее время (explicit-путь без очереди).
    wire_ts: Option<f64>,
    delivery: DeliveryPolicy,
    // `PKT-F12-mtu-policy`: Resource-контексты живого node_loop'а. Нужны,
    // когда тело не влезло в single-packet: длинное сообщение едет Resource'ом
    // поверх того же secure-Link'а, а его состояние живёт здесь.
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
) -> (min_store::Store, RatchetRegistry) {
    if !registry.is_established(&recipient_hash) {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "no secure session to recipient \
                             (вызовите EstablishSecureSession)"
                        .into(),
                },
            },
        );
        return (store, registry);
    }
    // Build signed LXMF wire — тот же builder, что opportunistic
    // (`build_with_attachments`), ⇒ байт-идентичный симметричный wire
    // (receive-side `ingest_link_lxmf` уже парсит ttl/reply/attach).
    let timestamp = wire_ts.unwrap_or_else(|| clock.unix_secs_f64());
    let lxmf_wire = min_lxmf::build_with_attachments(
        me,
        recipient_hash,
        timestamp,
        &content,
        ttl_secs,
        reply_quote.as_deref(),
        image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
        &files,
    );
    // `PKT-F12-mtu-policy` (решение автора 2026-07-31): размер выбирает
    // ТРАНСПОРТ, а не приговор. Не влезло в single-packet — едем Resource'ом
    // поверх ТОГО ЖЕ secure-Link'а: у Resource ARQ по частям, и потеря чинится
    // ретрансмитом одной части, тогда как крупный пакет на BLE рассыпается на
    // фрагменты, где потеря любого убивает целое (замер `SIM-FIND-11`).
    //
    // Криптокласс при этом НЕ понижается — и это главное требование к правке:
    // Resource везёт тот же MLS-шифротекст (`encrypt_app` ниже), а не открытое
    // тело. Иначе длинный текст ехал бы слабее короткого, что прямо
    // противоречит `PQ-BODY-1 P1b` (1-1 тело fail-closed secure-MLS).
    let via_resource = lxmf_wire.len() > crate::sender::SECURE_BODY_LXMF_MAX;
    // Потолок Resource'а проверяем ДО handshake и ДО encrypt'а — иначе
    // `ResourceSender::new` упал бы internal'ом не на красивой границе
    // (тот же чекпоинт, что на opportunistic-пути R4b).
    if via_resource && lxmf_wire.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
        warn!(
            len = lxmf_wire.len(),
            has_attach = image.is_some() || !files.is_empty(),
            "PKT-F12-mtu-policy: тело больше Resource MAX_EFFICIENT_SIZE"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: SECURE_BODY_OVER_RESOURCE_CAP.into(),
                },
            },
        );
        return (store, registry);
    }
    // MSGR-DELIVERY: ключ сопоставления delivery-ACK'а со строкой очереди.
    // Считается ДО encrypt'а (дальше `lxmf_wire` уезжает в spawn_blocking);
    // получатель выведет тот же хэш из расшифрованного тела.
    let msg_hash = min_identity::truncated_hash(&lxmf_wire);
    // Пишем хэш СРАЗУ, не дожидаясь успешного шифрования: он же метит строку
    // как принадлежащую secure-очереди, а по этой метке announce вернувшегося
    // адресата решает поднимать сессию. Пока запись стояла после encrypt'а,
    // сообщения из offline-окна оставались без метки — и очередь к вернувшемуся
    // адресату не оживала вовсе.
    if let Some(id) = outbox_id {
        if let Err(e) = store.outbox_set_msg_hash(id, &msg_hash) {
            warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: msg_hash не записан");
        }
    }
    // MSGR-DELIVERY (SIM-FIND-8): Link к адресату мёртв (он ушёл из сети) —
    // НЕ шифруем. Тот же принцип, что у size-gate выше: `encrypt_app`
    // проворачивает ratchet, и поколение, потраченное на отправку в никуда,
    // получатель потом пропустит. Пока адресата нет, десятки таких поколений
    // уводят стороны за окно допустимого рассинхрона, и даже дошедший позже
    // шифротекст уже не открывается — ровно это оставляло churn-сообщения
    // недоставленными. Строка очереди просто ждёт: delivery-тик зашифрует её
    // текущей сессией, когда адресат вернётся.
    let link_alive = registry
        .established_link_id(&recipient_hash)
        .is_some_and(|lid| link_registry.derived_key(&lid).is_some());
    if !link_alive && outbox_id.is_some() {
        debug!(
            peer = %hex::encode(recipient_hash),
            "MSGR-DELIVERY: Link мёртв — откладываем шифрование до возвращения адресата",
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Sending,
            },
        );
        return (store, registry);
    }
    // Длина подписанного тела — для лога после того, как `lxmf_wire` уедет
    // в blocking-задачу по значению.
    let lxmf_len = lxmf_wire.len();
    let (res, st_back, reg_back) = tokio::task::spawn_blocking(move || {
        let r = registry.encrypt_app(&recipient_hash, &lxmf_wire, &mut store);
        (r, store, registry)
    })
    .await
    .expect("ratchet TX blocking task panicked");
    let store = st_back;
    let registry = reg_back;
    let action = match res {
        Ok(a) => a,
        Err(e) => {
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: format!("ratchet encrypt: {e}"),
                    },
                },
            );
            return (store, registry);
        }
    };
    let RatchetAction::SendOnLink {
        link_id,
        wrapper_flags,
        plain,
    } = action
    else {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "ratchet encrypt: неожиданный action".into(),
                },
            },
        );
        return (store, registry);
    };
    // MSGR-DELIVERY (SIM-FIND-8): сохраняем всё нужное для повтора СРАЗУ после
    // успешного шифрования — до проверок живости Link'а. Порядок принципиален:
    // именно в churn-сценарии Link уже мёртв (адресат ушёл), и при сохранении
    // «перед broadcast'ом» функция выходила по guard'у раньше, чем кадр
    // попадал в строку. Ratchet при этом уже провернулся, то есть сообщение
    // было потеряно безвозвратно — ровно те «45/45 молча» из симуляции.
    //
    // `plain` = MLS PrivateMessage, уже шифротекст для адресата, поэтому
    // колонка не sealed и читается при запертом DEK (фоновая досылка).
    // Link-обёртка (`wrap_for_ratchet`) намеренно НЕ сохраняется: она привязана
    // к конкретному `link_id` и умирает вместе с Link'ом — повтор соберёт её
    // на актуальном. `msg_hash` считается от подписанного LXMF-wire, то есть
    // получатель выведет тот же хэш из расшифрованного тела и вернёт в ACK'е.
    if let Some(id) = outbox_id {
        if let Err(e) = store.outbox_set_retry_frame(id, &plain, wrapper_flags, &msg_hash) {
            warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: retry-кадр не сохранён — повтор будет требовать re-encrypt");
        }
        // Перевод в in_flight нужен строкам из очереди `pending_secure_send`
        // (они остались pending с момента постановки); для только что
        // промоученных это no-op по `WHERE status='pending'`.
        let deadline = delivery.ack_deadline_at(clock.unix_ms_i64());
        if let Err(e) = store.outbox_promote_to_in_flight_until(id, deadline) {
            warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: promote failed");
        }
    }
    // Link мёртв (teardown / адресат ушёл). Для строки очереди это НЕ провал:
    // кадр сохранён, delivery-тик поднимет сессию по announce адресата и
    // дошлёт. Честный `Failed` остаётся только для explicit-пути без строки —
    // там повторять действительно нечего.
    //
    // `PKT-F12-mtu-policy`: отсюда же берётся и роль в Link'е для Resource-
    // контекста — одним lookup'ом, а не вторым. AAD внешнего слоя направленный
    // (anti-reflection), угаданная роль означала бы, что пир не откроет ни
    // одной части; отдельная проверка «а есть ли сессия» была бы недостижимой
    // веткой — её уже сделал этот guard. В крейте два одноимённых `LinkRole`
    // (`link_state` — транспортный, `events` — тот, что принимает
    // Resource-контекст) без конверсии между ними; мэппим по месту.
    let link_alive = link_registry.derived_key(&link_id).zip(
        link_registry
            .get(&link_id)
            .map(|s| (s.role.tx_dir(), s.role))
            .map(|(dir, role)| {
                let ev_role = match role {
                    crate::link_state::LinkRole::Initiator => crate::events::LinkRole::Initiator,
                    crate::link_state::LinkRole::Responder => crate::events::LinkRole::Responder,
                };
                (dir, ev_role)
            }),
    );
    let Some((link_key, (my_dir, link_role))) = link_alive else {
        let status = if outbox_id.is_some() {
            SendStatus::Sending
        } else {
            SendStatus::Failed {
                reason: format!(
                    "link {} session не активна (teardown?)",
                    hex::encode(link_id)
                ),
            }
        };
        emit(events_tx, NodeEvent::SendReceipt { send_id, status });
        return (store, registry);
    };
    if via_resource {
        // `PKT-F12-mtu-policy`: тот же шифротекст, другой транспорт.
        let payload = crate::ratchet_session::wrap_secure_resource(&plain);
        let rctx = resource_links
            .entry(link_id)
            .or_insert_with(|| ResourceLinkContext::new(link_key, link_id, link_role));
        rctx.set_rtt(link_registry.rtt(&link_id));
        // Collision-retry ≤2 с новым `resource_random` — тот же инвариант, что
        // на opportunistic Resource-пути (advisor R4a).
        let mut adv: Option<(u8, Vec<u8>)> = None;
        for attempt in 0..3 {
            // Строка очереди есть ⇒ tracked: её судьбу решают proof и таймаут.
            // Explicit-путь (`SendLxmfSecure` без очереди) — untracked: там
            // нечего помечать доставленным и нечего повторять, а sentinel-id
            // в карте `outgoing_ids` означал бы `fail_upload_attempt` по
            // несуществующей строке.
            let started = match outbox_id {
                Some(id) => {
                    rctx.start_send_tracked(&payload, &random4(), &random4(), send_id.clone(), id)
                }
                None => rctx.start_send_untracked(&payload, &random4(), &random4()),
            };
            match started {
                Ok(a) => {
                    // PKT-F20: считаем только успешный старт — тогда
                    // `resource_adv` на проводе раскладывается без остатка на
                    // «начали передачу» + «повторили объявление». Неудачные
                    // collision-заходы ADV не порождают и в разложение не идут.
                    if outbox_id.is_some() {
                        if let Some(sink) = events_tx {
                            sink.note_resource_tx_started();
                        }
                    }
                    adv = Some(a);
                    break;
                }
                Err(e) if attempt < 2 => {
                    warn!(error = %e, attempt, "PKT-F12-mtu-policy: start_send collision, retry")
                }
                Err(e) => warn!(error = %e, "PKT-F12-mtu-policy: start_send failed"),
            }
        }
        let Some((ctx, adv_payload)) = adv else {
            // `PKT-F9`: провал попытки — не приговор строке очереди.
            if let Some(id) = outbox_id {
                fail_upload_attempt(
                    &store,
                    events_tx,
                    id,
                    send_id,
                    "secure resource start_send failed",
                    "resource init failed",
                );
            } else {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: "secure resource start_send failed".into(),
                        },
                    },
                );
            }
            return (store, registry);
        };
        let pkt = DataPacket::new_for_link(link_id, adv_payload, ctx);
        transport.broadcast(pkt.to_bytes()).await;
        info!(
            send_id = %send_id,
            link_id = %hex::encode(link_id),
            body = lxmf_len,
            ct = plain.len(),
            "PKT-F12-mtu-policy: длинное тело → Resource поверх secure-Link"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Sending,
            },
        );
        return (store, registry);
    }
    let wire =
        crate::sender::build_ratchet_datapacket(&plain, &link_id, my_dir, wrapper_flags, &link_key);
    transport.broadcast(wire).await;
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Sending,
        },
    );
    (store, registry)
}

/// Диспатч входящей команды от caller'а. Stage-4 Phase 3b: PathTable hit →
/// собираем DataPacket и отправляем; PathTable miss → broadcast PathRequest,
/// заводим/дополняем `PendingResolve` в `pending_path` (Phase 3d: несколько
/// waiter'ов на один dest), ждём AnnounceReceived (resume) или исчерпание
/// retry'ев (Failed{NoPath}).
#[allow(clippy::too_many_arguments)]
async fn handle_command<T: Transport>(
    clock: Clock,
    cmd: NodeCommand,
    me: &PrivateIdentity,
    announce_app_data: &[u8],
    my_lxmf_dest: &Destination,
    announce_limiter: &mut AnnounceRateLimiter,
    path_table: &mut PathTable,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    pending_path: &mut HashMap<[u8; ADDRESS_LEN], PendingResolve>,
    pending_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingResourceLink>,
    pending_ratchet_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    pending_secure_establish: &mut HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    ratchet_registry: &mut RatchetRegistry,
    group_registry: &mut crate::group_session::GroupRegistry,
    pathfinder_cfg: &PathfinderConfig,
    pq_link_state: &mut crate::pq_link::PqLinkState,
    // ANNOUNCE-A5: очередь отправок, придержанных до подтяжки бандла.
    blocked_sends: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
) {
    match cmd {
        NodeCommand::SendLxmf {
            send_id,
            recipient_hash,
            title,
            content,
            ttl_secs,
            reply_quote,
            image,
            files,
            channel_id_hex,
            rel_from_hex,
        } => {
            let now_ms = clock.unix_ms_i64();
            let has_attach = image.is_some() || !files.is_empty();
            // MSGR-CHANNEL C-S1: channel-post — отдельный builder (без attach
            // поддержки в первом slice). Вариант attach+channel = carry.
            // G-S1: rel_from_hex обязателен в паре с channel_id_hex для
            // relay-постов.
            let is_channel_post = channel_id_hex.is_some() && !has_attach;

            // --- HIT: путь известен — отправляем сразу. ---
            if let Some(path_entry) = path_table.get(&recipient_hash) {
                let recipient_pub = path_entry.public_identity.clone();
                let timestamp = clock.unix_secs_f64();

                // MSGR-ATTACH/FILE R4b: вложение → build_with_attachments.
                // Малое (≤ SECURE_BODY_LXMF_MAX) едет через proven
                // opportunistic single-packet; большое → честный Failed
                // (Resource-over-Link протокол доказан 2-node e2e,
                // production node_loop-driving = carry R4b-integ; НЕ
                // молча шлём обрезанное). Без вложений — путь не тронут.
                let built = if is_channel_post {
                    // G-S1: rel_from-aware billder если задан.
                    let Some(cid) = channel_id_hex.as_deref() else {
                        tracing::warn!(
                            send_id = %send_id,
                            "is_channel_post set but channel_id_hex is None; dropping send"
                        );
                        return;
                    };
                    if let Some(rf) = rel_from_hex.as_deref() {
                        let lxmf_bytes = min_lxmf::build_channel_post_relayed(
                            me,
                            recipient_hash,
                            timestamp,
                            &content,
                            cid,
                            rf,
                        );
                        let envelope = min_crypto::encrypt(&recipient_pub, &lxmf_bytes);
                        let packet = min_packet::DataPacket::new(
                            recipient_hash,
                            envelope,
                            min_packet::CONTEXT_NONE,
                        );
                        let wire = packet.to_bytes();
                        match min_packet::compute_packet_hash(&wire) {
                            Some(h) => Ok((wire, h)),
                            None => Err(crate::sender::SenderError::ShortBuffer),
                        }
                    } else {
                        crate::sender::build_lxmf_channel_datapacket(
                            me,
                            &recipient_pub,
                            recipient_hash,
                            &content,
                            timestamp,
                            cid,
                        )
                    }
                } else if has_attach {
                    crate::sender::build_lxmf_datapacket_with_attachments(
                        me,
                        &recipient_pub,
                        recipient_hash,
                        &content,
                        timestamp,
                        ttl_secs,
                        reply_quote.as_deref(),
                        image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
                        &files,
                    )
                } else {
                    build_lxmf_datapacket(
                        me,
                        &recipient_pub,
                        recipient_hash,
                        &title,
                        &content,
                        timestamp,
                        ttl_secs,
                        reply_quote.as_deref(),
                    )
                };
                let (wire, packet_hash) = match built {
                    // Малое вложение / обычное сообщение — proven
                    // opportunistic single-packet (downstream нетронут).
                    Ok(t) => t,
                    // R4b-integ: вложение не влезло в opportunistic MDU →
                    // Resource-over-Link (протокол доказан 2-node e2e).
                    // HIT-only, и Link здесь всегда новый. Оба ограничения
                    // 1-1 больше не касаются: MISS переживает вложения
                    // (`PathWaiter` + `resume_pending_send`), а тело 1-1
                    // перехватывает P1b и шлёт Resource поверх УЖЕ поднятого
                    // secure-Link'а. Сюда доходит лишь channel-post с
                    // вложением — комбинация, которую UI не порождает.
                    Err(_) if has_attach => {
                        let lxmf_wire = min_lxmf::build_with_attachments(
                            me,
                            recipient_hash,
                            timestamp,
                            &content,
                            ttl_secs,
                            reply_quote.as_deref(),
                            image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
                            &files,
                        );
                        // MAX_EFFICIENT_SIZE checkpoint ДО handshake: иначе
                        // ResourceSender::new упал бы internal'ом не на
                        // красивой границе (advisor-флаг).
                        if lxmf_wire.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
                            warn!(
                                len = lxmf_wire.len(),
                                "attachment exceeds Resource MAX_EFFICIENT_SIZE"
                            );
                            emit(
                                events_tx,
                                NodeEvent::SendReceipt {
                                    send_id,
                                    status: SendStatus::Failed {
                                        reason: "attachment exceeds Resource \
                                             MAX_EFFICIENT_SIZE (1 MiB-1)"
                                            .to_string(),
                                    },
                                },
                            );
                            return;
                        }
                        // PROD-STORE-TX: атомарный insert исходящего + всех
                        // производных (ttl/reply/ts/вложение) одним INSERT'ом
                        // вместо insert+4 сеттера (краш между = частичная строка).
                        let f0 = files.first();
                        let outbox_id =
                            match store.outbox_insert_full(min_store::outbox::OutboxInsertFull {
                                send_id: &send_id,
                                dest_hash: recipient_hash,
                                payload: &lxmf_wire,
                                title: if title.is_empty() {
                                    None
                                } else {
                                    Some(&title[..])
                                },
                                content: &content,
                                now_ms,
                                expires_at_ms: ttl_deadline(now_ms, ttl_secs),
                                reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
                                lxmf_timestamp_f64: Some(timestamp),
                                image_bytes: image.as_ref().map(|(_, b)| b.as_slice()),
                                image_type: image.as_ref().map(|(t, _)| t.as_str()),
                                file_name: f0.map(|(n, _)| n.as_bytes()),
                                file_bytes: f0.map(|(_, b)| b.as_slice()),
                            }) {
                                Ok(id) => id,
                                Err(e) => {
                                    warn!(error = %e, send_id = %send_id,
                                    "outbox_insert (resource) failed");
                                    emit(
                                        events_tx,
                                        NodeEvent::SendReceipt {
                                            send_id,
                                            status: SendStatus::Failed {
                                                reason: format!("store: {e}"),
                                            },
                                        },
                                    );
                                    return;
                                }
                            };
                        // MSGR-REACT fresh-outbox-ts: сообщить UI Rust-exact ts.
                        emit(
                            events_tx,
                            NodeEvent::OutboxLxmfTimestampSet {
                                send_id: send_id.clone(),
                                ts_f64: timestamp,
                            },
                        );
                        match store.outbox_promote_to_in_flight(outbox_id) {
                            Ok(_) => {}
                            Err(e) => warn!(error = %e, outbox_id,
                                "promote_to_in_flight failed (resource)"),
                        }
                        let built_lr = crate::link_initiator::build_direct_link_request(
                            recipient_hash,
                            recipient_pub.to_bytes(),
                        );
                        let expected_link_id = built_lr.pending.expected_link_id;
                        transport.broadcast(built_lr.lr.to_bytes()).await;
                        pending_links.insert(
                            expected_link_id,
                            PendingResourceLink {
                                pending: built_lr.pending,
                                lxmf_wire,
                                send_id: send_id.clone(),
                                outbox_id,
                                created_at: tokio::time::Instant::now(),
                                lp_wait: crate::link_budget::link_proof_wait(
                                    RESOURCE_LINK_TTL_BASE,
                                    crate::link_budget::hops_to(
                                        &recipient_hash,
                                        Some(path_table),
                                        Some(store),
                                    ),
                                ),
                                // Link к самому адресату, не к ноде: отказ в
                                // заливке на нём смысла не имеет.
                                to_propagation_node: false,
                                identify_on_up: false,
                            },
                        );
                        info!(
                            send_id = %send_id,
                            dest = %hex::encode(recipient_hash),
                            link_id = %hex::encode(expected_link_id),
                            "R4b-integ: large attachment → direct-Link initiated"
                        );
                        emit(
                            events_tx,
                            NodeEvent::SendReceipt {
                                send_id,
                                status: SendStatus::Sending,
                            },
                        );
                        return;
                    }
                    Err(e) => {
                        warn!(error = %e, has_attach, "lxmf datapacket build failed");
                        emit(
                            events_tx,
                            NodeEvent::SendReceipt {
                                send_id,
                                status: SendStatus::Failed {
                                    reason: format!("build: {e}"),
                                },
                            },
                        );
                        return;
                    }
                };

                // PROD-STORE-TX: атомарный insert исходящего + производных
                // (ttl/reply/ts/вложение) одним INSERT вместо insert+4 сеттера.
                let f0 = files.first();
                let outbox_id = match store.outbox_insert_full(
                    min_store::outbox::OutboxInsertFull {
                        send_id: &send_id,
                        dest_hash: recipient_hash,
                        payload: &wire,
                        title: if title.is_empty() {
                            None
                        } else {
                            Some(&title[..])
                        },
                        content: &content,
                        now_ms,
                        expires_at_ms: ttl_deadline(now_ms, ttl_secs),
                        reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
                        lxmf_timestamp_f64: Some(timestamp),
                        image_bytes: image.as_ref().map(|(_, b)| b.as_slice()),
                        image_type: image.as_ref().map(|(t, _)| t.as_str()),
                        file_name: f0.map(|(n, _)| n.as_bytes()),
                        file_bytes: f0.map(|(_, b)| b.as_slice()),
                    },
                ) {
                    Ok(id) => id,
                    Err(e) => {
                        warn!(error = %e, send_id = %send_id, "outbox_insert_with_send_id failed");
                        emit(
                            events_tx,
                            NodeEvent::SendReceipt {
                                send_id,
                                status: SendStatus::Failed {
                                    reason: format!("store: {e}"),
                                },
                            },
                        );
                        return;
                    }
                };
                // MSGR-REACT fresh-outbox-ts: сообщить UI Rust-exact ts.
                emit(
                    events_tx,
                    NodeEvent::OutboxLxmfTimestampSet {
                        send_id: send_id.clone(),
                        ts_f64: timestamp,
                    },
                );

                match store.outbox_promote_to_in_flight(outbox_id) {
                    Ok(true) => {}
                    Ok(false) => warn!(
                        outbox_id,
                        "promote_to_in_flight: row was not in pending after insert"
                    ),
                    Err(e) => warn!(error = %e, outbox_id, "promote_to_in_flight failed"),
                }

                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id: send_id.clone(),
                        status: SendStatus::Queued,
                    },
                );

                send_lxmf_now(
                    send_id,
                    outbox_id,
                    recipient_hash,
                    wire,
                    packet_hash,
                    store,
                    transport,
                    events_tx,
                    now_ms,
                )
                .await;
                return;
            }

            // R4b-integ-MISS: вложения переживают MISS → resume. PathWaiter
            // несёт image/files; pathfinder резолвит path → resume строит
            // build_lxmf_datapacket_with_attachments и веткой по размеру:
            // малое → opportunistic single-packet; большое → direct-Link
            // initiator + Resource-over-Link (зеркало HIT-large-attach).
            // --- MISS: path неизвестен — поднимаем pathfinder state machine. ---
            // PROD-STORE-TX: атомарный insert (payload пуст — реальный wire
            // соберётся на resume; ts тоже ставится позже на path-resolve, поэтому
            // lxmf_timestamp_f64=None). Вложение персистим уже на MISS-insert
            // (sender-баббл с картинкой переживёт рестарт во время path-ожидания).
            let f0 = files.first();
            let outbox_id = match store.outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id: &send_id,
                dest_hash: recipient_hash,
                payload: &[],
                title: if title.is_empty() {
                    None
                } else {
                    Some(&title[..])
                },
                content: &content,
                now_ms,
                expires_at_ms: ttl_deadline(now_ms, ttl_secs),
                reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
                lxmf_timestamp_f64: None,
                image_bytes: image.as_ref().map(|(_, b)| b.as_slice()),
                image_type: image.as_ref().map(|(t, _)| t.as_str()),
                file_name: f0.map(|(n, _)| n.as_bytes()),
                file_bytes: f0.map(|(_, b)| b.as_slice()),
            }) {
                Ok(id) => id,
                Err(e) => {
                    warn!(error = %e, send_id = %send_id,
                        "outbox_insert_with_send_id (empty payload) failed");
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed {
                                reason: format!("store: {e}"),
                            },
                        },
                    );
                    return;
                }
            };
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id: send_id.clone(),
                    status: SendStatus::Queued,
                },
            );

            let waiter = PathWaiter {
                send_id: send_id.clone(),
                outbox_id,
                title,
                content,
                ttl_secs,
                reply_quote,
                image,
                files,
            };
            match pending_path.entry(recipient_hash) {
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    // Уже есть in-flight path-резолюция на этот dest —
                    // присоединяемся waiter'ом. НЕ ре-broadcast'им PR и НЕ
                    // трогаем attempt/phase: общий retry-clock дорешает путь.
                    e.get_mut().waiters.push(waiter);
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    broadcast_path_request(recipient_hash, transport).await;
                    let deadline = tokio::time::Instant::now()
                        + Duration::from_secs(pathfinder_cfg.request_timeout_secs);
                    e.insert(PendingResolve {
                        waiters: vec![waiter],
                        attempt: 0,
                        phase: PathPhase::AwaitingResponse { deadline },
                    });
                }
            }
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Resolving,
                },
            );
        }
        NodeCommand::SendEdit {
            send_id,
            recipient_hash,
            target_ts_f64,
            new_content,
        } => {
            handle_send_edit_or_delete(
                clock,
                send_id,
                recipient_hash,
                target_ts_f64,
                Some(new_content),
                me,
                path_table,
                store,
                transport,
                events_tx,
            )
            .await;
        }
        NodeCommand::SendDelete {
            send_id,
            recipient_hash,
            target_ts_f64,
        } => {
            handle_send_edit_or_delete(
                clock,
                send_id,
                recipient_hash,
                target_ts_f64,
                None,
                me,
                path_table,
                store,
                transport,
                events_tx,
            )
            .await;
        }
        NodeCommand::DekLock => {
            // SEC-9: APPLOCK lock — обнулить DEK в живом Store, чтобы
            // reactive путь не писал plaintext на диск (Err(Locked) → drop).
            store.lock();
            info!("SEC-9: Store locked — DEK обнулён, новые seal/open будут отклонены");
        }
        NodeCommand::DekUnlock { .. } => {
            // C1: перехватывается в node_loop до dispatch (owned-Store-move в
            // spawn_blocking для тяжёлого spool-drain'а — недостижимо через
            // &mut в god-сигнатуре handle_command). Сюда не доходит; арм только
            // для exhaustiveness (mirror SetBackgroundDelivery/SetProfileStatus).
            debug_assert!(false, "DekUnlock должен перехватываться в node_loop");
        }
        NodeCommand::SetBackgroundDelivery { .. } => {
            // FT-net4 bug-2/7 (M3): перехватывается в node_loop до dispatch
            // (мутирует loop-local). Сюда не доходит; арм только для
            // exhaustiveness. debug_assert ловит регресс в тестах, release
            // — тихий no-op (узел переживает).
            debug_assert!(
                false,
                "SetBackgroundDelivery должен перехватываться в node_loop"
            );
        }
        NodeCommand::SetBackgroundResend { .. } => {
            // MSGR-DELIVERY: тоже перехватывается в node_loop (mirror
            // SetBackgroundDelivery) — арм только для exhaustiveness.
            debug_assert!(
                false,
                "SetBackgroundResend должен перехватываться в node_loop"
            );
        }
        NodeCommand::ResendOutbox { .. } => {
            // MSGR-DELIVERY: перехватывается в node_loop (нужен owned Store).
            debug_assert!(false, "ResendOutbox должен перехватываться в node_loop");
        }
        NodeCommand::SetProfileStatus { .. } => {
            // MSGR-PROFILE: перехватывается в node_loop до dispatch (мутирует
            // loop-local profile_status/announce_app_data). Сюда не доходит;
            // арм только для exhaustiveness (mirror SetBackgroundDelivery).
            debug_assert!(false, "SetProfileStatus должен перехватываться в node_loop");
        }
        NodeCommand::ForgetContact { peer_hash } => {
            // Contact-delete S2: атомарный hard-wipe per-peer state'а
            // (Store + path_table + ratchet_registry). Поэтапно, не
            // транзакционно через все три (Store-tx гарантирует свою
            // атомарность; in-memory state наследует Store-итог);
            // partial failure (Locked Store) → in-memory cleanup всё
            // равно делаем, чтобы peer не «воскрес» через path-hit.
            let store_stats = match store.forget_contact(&peer_hash) {
                Ok(s) => Some(s),
                Err(e) => {
                    warn!(
                        peer = %hex::encode(peer_hash),
                        error = %e,
                        "ForgetContact: Store wipe failed (locked?); in-memory cleanup всё равно"
                    );
                    None
                }
            };
            let path_removed = path_table.remove(&peer_hash);
            let ratchet_removed = ratchet_registry.remove(&peer_hash);
            info!(
                peer = %hex::encode(peer_hash),
                inbox = ?store_stats.map(|s| s.inbox_deleted),
                outbox = ?store_stats.map(|s| s.outbox_deleted),
                known_dest = ?store_stats.map(|s| s.known_dest_deleted),
                path_removed,
                ratchet_removed,
                "Contact-delete S2: ForgetContact complete"
            );
        }
        NodeCommand::ResetRatchet { peer_credential_pk } => {
            // A-S1 S4a: User-инициированный сброс persisted MLS-state после
            // SessionDesyncDetected. Idempotent: нет строки → Ok(false), не
            // ошибка. Locked Store → silent log + drop (UI получит свежий
            // drift event при следующей попытке restore-LR).
            match store.mls_state_delete(&peer_credential_pk) {
                Ok(true) => info!(
                    cred = %hex::encode(&peer_credential_pk),
                    "A-S1 S4a: mls_state удалён (ResetRatchet); UI должен вызвать \
                     EstablishSecureSession для fresh handshake"
                ),
                Ok(false) => info!(
                    cred = %hex::encode(&peer_credential_pk),
                    "A-S1 S4a: ResetRatchet — нет persisted mls_state, idempotent ok"
                ),
                Err(e) => warn!(
                    cred = %hex::encode(&peer_credential_pk),
                    error = %e,
                    "A-S1 S4a: ResetRatchet failed (Store error)"
                ),
            }
        }
        NodeCommand::EstablishSecureSession { dest_hash } => {
            // A-S4c2: idempotent если уже Established.
            if ratchet_registry.is_established(&dest_hash) {
                info!(
                    dest = %hex::encode(dest_hash),
                    "EstablishSecureSession: уже Established, идемпотентный игнор"
                );
                return;
            }
            // A-S4c2-miss-resume: HIT → сразу direct-Link initiator; MISS →
            // PathRequest + pending_secure_establish, resume на AnnounceReceived
            // (mirror LXMF pathfinder-resume вместо прежнего Failed{no path}).
            // ANNOUNCE-A4: HIT без проверенной личности → сперва PQ-бандл.
            let started = begin_secure_establish(
                dest_hash,
                me,
                ratchet_registry,
                transport,
                pending_ratchet_links,
                bundle_pulls,
                events_tx,
                store,
                path_table,
                true,
            )
            .await;
            match started {
                SecureEstablishStart::Unknown => {
                    broadcast_path_request(dest_hash, transport).await;
                    pending_secure_establish.insert(dest_hash, tokio::time::Instant::now());
                    info!(
                        dest = %hex::encode(dest_hash),
                        "A-S4c2-miss-resume: no path — PathRequest broadcast, ждём resolve"
                    );
                }
                // ANNOUNCE-A5: подтяжка началась — ЗАПОМИНАЕМ, что handshake
                // ждут (правило и его цена — `keeps_request_pending`).
                other => {
                    if other.keeps_request_pending() {
                        pending_secure_establish.insert(dest_hash, tokio::time::Instant::now());
                    }
                }
            }
        }
        NodeCommand::RequestPqBundle { dest_hash } => {
            // ANNOUNCE-A3b: core-ключи пира нужны и для Link'а (verify LP), и
            // для проверки бандла. Берём из path-table (RAM) либо из
            // `known_destinations` (диск) — вторая ветка важна: после слима
            // (A5) запись о пире вполне может быть core-only и пережившей
            // рестарт. Пир, о котором не известно ничего, — честный отказ, а
            // не PathRequest: подтяжка бандла нужна тому, кого мы уже видели
            // (ленивый триггер по отправке — A4).
            let peer_pub = path_table
                .get(&dest_hash)
                .map(|e| e.public_identity.clone())
                .or_else(|| {
                    store
                        .known_dest_get(dest_hash)
                        .ok()
                        .flatten()
                        .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
                });
            match peer_pub {
                Some(p) => {
                    // Явная команда «дай мне ключи этого пира» = осознанное
                    // действие пользователя (QR/NFC/«добавить в контакты»,
                    // `meet_over_air` в сценах). Полный комплект, включая
                    // часть Б.
                    let noted = note_prekey_intent(store, dest_hash, PullIntent::ToSend);
                    initiate_bundle_pull(
                        dest_hash,
                        p,
                        PqBundleWant::Verify,
                        noted,
                        transport,
                        bundle_pulls,
                        events_tx,
                    )
                    .await
                }
                None => {
                    warn!(
                        dest = %hex::encode(dest_hash),
                        "A3b: RequestPqBundle для неизвестного пира — core-ключей нет"
                    );
                    emit(
                        events_tx,
                        NodeEvent::PqBundleFailed {
                            dest_hash,
                            reason: "peer identity unknown".to_string(),
                        },
                    );
                }
            }
        }
        NodeCommand::InitiatePqLink {
            dest_hash,
            responder_pub64,
            responder_mldsa_pub,
        } => {
            // S6-A4c: построить PQ-LR (X25519+ML-KEM-1024), нарезать на
            // framed-фрагменты под random hs_id, broadcast'нуть. Responder
            // реассемблит → respond_pq_link → шлёт LP-фрагменты обратно;
            // на их reassembly initiator finish'ит сессию (см. recv-arm).
            let hs_id: [u8; 16] = {
                use rand::RngCore;
                let mut h = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut h);
                h
            };
            let init = pq_link_state.initiate(
                dest_hash,
                responder_pub64,
                responder_mldsa_pub,
                hs_id,
                clock.now(),
            );
            for f in init.framed_fragments {
                transport.broadcast(f).await;
            }
            info!(
                dest = %hex::encode(dest_hash),
                link_id = %hex::encode(init.expected_link_id),
                "S6-A4c: PQ-Link initiated (suite 0x02, fragmented)"
            );
        }
        NodeCommand::ResolveContact { dest_hash } => {
            // FT-1: bootstrap identity-обмена при QR-add. (1) self-announce —
            // peer узнаёт наш pub-key (verify на входящем); (2) PathRequest —
            // мы узнаём path/identity peer'а (он ответит self-announce'ом через
            // own-dest PathRequest-handler). HIT уже есть → PathRequest не нужен
            // (path известен), но self-announce всё равно полезен, чтобы peer
            // нас выучил, если он ещё нет. Light-weight: НЕ поднимает Link.
            // Self-announce через общий `announce_limiter` (инвариант "rate-cap
            // общий", node.rs тик/propagation) — не плодим uncapped announce.
            let now_rc = clock.now();
            let raw = crate::handlers::announce_wire_observed(
                &build_self_announce(me, announce_app_data, my_lxmf_dest),
                "resolve-contact",
            );
            let bytes = raw.len() as u64;
            let n_ann = if announce_limiter.can_send(now_rc, bytes) {
                let n = transport.broadcast(raw).await;
                announce_limiter.record_sent(now_rc, bytes);
                n
            } else {
                tracing::debug!("ResolveContact self-announce skipped (announce rate-cap)");
                0
            };
            let had_path = path_table.get(&dest_hash).is_some();
            if !had_path {
                broadcast_path_request(dest_hash, transport).await;
            }
            // `BUNDLE-B-LAZY-PULL`: добавление в контакты — то самое осознанное
            // действие, ради которого офлайн пре-ключ и нужен. Отмечаем
            // намерение здесь; часть Б приедет либо сразу (личность уже
            // проверена ⇒ догон), либо прицепом к первой подтяжке бандла.
            // Кнопки «подтянуть ключ» в UI нет намеренно: смысл действия —
            // «это мой собеседник», а не «скачай 4963 байта».
            let noted = note_prekey_intent(store, dest_hash, PullIntent::ToSend);
            if let Some((bound_pub, noted)) =
                plan_prekey_top_up(dest_hash, store, path_table, noted)
            {
                initiate_bundle_pull(
                    dest_hash,
                    bound_pub,
                    PqBundleWant::Prekey,
                    noted,
                    transport,
                    bundle_pulls,
                    events_tx,
                )
                .await;
            }
            info!(
                dest = %hex::encode(dest_hash),
                announce_receivers = n_ann,
                had_path,
                "ResolveContact: self-announce + (MISS) PathRequest broadcast + prekey intent"
            );
        }
        NodeCommand::SendLxmfSecure { .. } => {
            // OPT-2-followup: перехватывается в node_loop до dispatch
            // (handle_send_secure — spawn_blocking требует owned Store/
            // RatchetRegistry, недостижимо через &mut этой сигнатуры).
            // Сюда не доходит; арм только для exhaustiveness. debug_assert
            // ловит регресс в тестах, release — тихий no-op.
            debug_assert!(false, "SendLxmfSecure должен перехватываться в node_loop");
        }
        NodeCommand::SendReadReceipt {
            peer_hash,
            read_to_f64,
        } => {
            // MSGR-READ: empty-content LXMF read-receipt. HIT-only (нет
            // path ⇒ silent drop; volatile cursor устаревает быстрее
            // propagation-доставки). НЕ инсёртим в outbox (meta-сообщение,
            // statusless — UI не видит) и НЕ ждём PROOF.
            let path_entry = match path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendReadReceipt: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_read_receipt(me, peer_hash, now_f64, read_to_f64);
            send_opportunistic(
                transport,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                blocked_sends,
                events_tx,
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                read_to_f64,
                "SendReadReceipt: sent opportunistic",
            );
        }
        NodeCommand::SendReaction {
            peer_hash,
            target_ts_f64,
            emoji,
        } => {
            // MSGR-REACT: (1) local-echo — применить к нашему store ДО
            // wire-отправки, UI обновляется мгновенно (advisor #2: REACT
            // отличается от READ-receipt'а — реактор видит свою реакцию
            // немедленно, не ждёт delivery-loop). (2) HIT-only opportunistic
            // wire-send (нет path ⇒ silent drop; в propagation не сваливаем —
            // реакция волатильна).
            //
            // Lookup-порядок для local-echo: inbox первым (более частый
            // сценарий — реагируем на peer'ово сообщение), outbox fallback
            // (self-react на собственное). Симметричен apply_incoming_reaction.
            let now = clock.unix_ms_i64();
            let mut applied = 0u64;
            match store.inbox_set_reaction(
                peer_hash,
                target_ts_f64,
                min_store::ReactionSide::Mine,
                &emoji,
                now,
            ) {
                Ok(n) if n > 0 => applied = n,
                Ok(_) => {
                    // Fallback: self-react на свой outbox.
                    match store.outbox_set_reaction(
                        peer_hash,
                        target_ts_f64,
                        min_store::ReactionSide::Mine,
                        &emoji,
                        now,
                    ) {
                        Ok(n) => applied = n,
                        Err(e) => {
                            warn!(error = %e, "outbox_set_reaction local-echo failed");
                        }
                    }
                }
                Err(e) => {
                    warn!(error = %e, "inbox_set_reaction local-echo failed");
                }
            }
            emit(
                events_tx,
                NodeEvent::ReactionApplied {
                    peer_hash,
                    target_ts_f64,
                    emoji: emoji.clone(),
                    side: min_store::ReactionSide::Mine,
                    count: applied,
                },
            );

            // Wire-отправка (HIT-only).
            let path_entry = match path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendReaction: no path — silent drop (local-echo OK)",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf =
                min_lxmf::build_reaction(me, peer_hash, now_f64, target_ts_f64, &emoji);
            send_opportunistic(
                transport,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                blocked_sends,
                events_tx,
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                target_ts_f64,
                "SendReaction: sent opportunistic",
            );
        }
        NodeCommand::SendTyping { peer_hash } => {
            // MSGR-TYPING: meta-LXMF опт-индикатор. Send-side debounce ≥5s
            // делается на UI-стороне; здесь HIT-only opportunistic — typing
            // волатильный, в propagation не сваливаем. НЕ инсёртим в outbox.
            let path_entry = match path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendTyping: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_typing(me, peer_hash, now_f64);
            send_opportunistic(
                transport,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                blocked_sends,
                events_tx,
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                "SendTyping: sent opportunistic",
            );
        }
        NodeCommand::SendScreenPolicy {
            peer_hash,
            no_screenshot,
        } => {
            // SCRSEC-2 A: meta-LXMF с текущей политикой A. HIT-only
            // opportunistic (volatile sync); path-miss → silent drop.
            let path_entry = match path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendScreenPolicy: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_screen_policy(me, peer_hash, now_f64, no_screenshot);
            send_opportunistic(
                transport,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                blocked_sends,
                events_tx,
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                no_screenshot,
                "SendScreenPolicy: sent opportunistic",
            );
        }
        NodeCommand::SendScreenshotTaken { peer_hash } => {
            // SCRSEC-2 уведомление: meta-LXMF «я сделал скриншот». HIT-only
            // opportunistic (mirror SendTyping); path-miss → silent drop.
            let path_entry = match path_table.get(&peer_hash) {
                Some(p) => p,
                None => {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "SendScreenshotTaken: no path — silent drop",
                    );
                    return;
                }
            };
            let recipient_pub = path_entry.public_identity.clone();
            let now_f64 = clock.unix_secs_f64();
            let signed_lxmf = min_lxmf::build_screenshot_taken(me, peer_hash, now_f64);
            send_opportunistic(
                transport,
                peer_hash,
                &recipient_pub,
                &signed_lxmf,
                blocked_sends,
                events_tx,
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(peer_hash),
                "SendScreenshotTaken: sent opportunistic",
            );
        }
        NodeCommand::SendRosterLeave {
            owner_hash,
            roster_id_hex,
        } => {
            // GROUP-leave-wire S2: HIT-only opportunistic; Android уже
            // выполнил roster_delete локально, здесь только wire-нотификация
            // owner'а. Path-miss → silent drop (volatile membership-sync).
            let Some(path_entry) = path_table.get(&owner_hash) else {
                tracing::debug!(
                    owner = %hex::encode(owner_hash),
                    roster = %roster_id_hex,
                    "SendRosterLeave: no path — silent drop",
                );
                return;
            };
            let recipient_pub = path_entry.public_identity.clone();
            let timestamp = clock.unix_secs_f64();
            match crate::sender::build_lxmf_roster_leave_datapacket(
                me,
                &recipient_pub,
                owner_hash,
                timestamp,
                &roster_id_hex,
            ) {
                Ok((wire, _)) => {
                    transport.broadcast(wire).await;
                    tracing::debug!(
                        owner = %hex::encode(owner_hash),
                        roster = %roster_id_hex,
                        "SendRosterLeave: sent opportunistic",
                    );
                }
                Err(e) => warn!(error = ?e, "SendRosterLeave builder failed"),
            }
        }
        NodeCommand::SendRosterRemove {
            member_hash,
            roster_id_hex,
            member_identity_hex,
        } => {
            // GROUP-remove-wire: owner уже снял члена локально
            // (`RosterViewScreen.kt` зовёт `rosterRemoveMember` до этой
            // команды), здесь — только wire. Нотификаций ДВЕ, и они
            // независимы:
            //   (1) исключённому — его UI закроет roster (RosterRemovedSelf);
            //   (2) fan-out остальным членам — иначе исключённый остаётся в
            //       ИХ копии roster'а до полного re-share
            //       (`ROSTER-REMOVE-NO-FANOUT`). До этой правки ветку
            //       `RosterMemberRemoved` приёмника не порождал никто.
            //
            // Обе идут через `send_opportunistic`, а не через собственный
            // `identity_encrypt`: только он держит fail-closed ANNOUNCE-A5.
            // Пир, известный лишь по слим-визитке (core-only, PQ-бандл ещё не
            // подтянут), НЕ адресуем физически — `min_crypto::encrypt` солит
            // HKDF хешем core-ключей, получатель солит своим настоящим, и
            // AEAD-тег не сходится. Свой шифр здесь клал в эфир заведомо
            // неоткрываемый пакет: замер на свежеподнятом узле дал
            // `is_pq_bound = false`, и нотификация исключённому не доезжала
            // ВООБЩЕ (`ROSTER-REMOVE-A5-UNBOUND`). `send_opportunistic`
            // вместо этого придержит её и повторит по `PqBundleBound`.
            let timestamp = clock.unix_secs_f64();

            // (1) Исключённого в roster'е уже нет ⇒ его публичный ключ берём
            //     из path_table (HIT-only, как и было). Path-miss = пропуск,
            //     а НЕ выход из обработчика: недоступность исключённого не
            //     должна лишать нотификации остальных.
            match path_table.get(&member_hash) {
                Some(path_entry) => {
                    let recipient_pub = path_entry.public_identity.clone();
                    let signed = min_lxmf::build_roster_remove(
                        me,
                        member_hash,
                        timestamp,
                        &roster_id_hex,
                        &member_identity_hex,
                    );
                    let sent = send_opportunistic(
                        transport,
                        member_hash,
                        &recipient_pub,
                        &signed,
                        blocked_sends,
                        events_tx,
                    )
                    .await;
                    tracing::debug!(
                        member = %hex::encode(member_hash),
                        roster = %roster_id_hex,
                        outcome = ?sent,
                        "SendRosterRemove: нотификация исключённому",
                    );
                }
                None => tracing::debug!(
                    member = %hex::encode(member_hash),
                    roster = %roster_id_hex,
                    "SendRosterRemove: no path to removed member — skip (fan-out продолжается)",
                ),
            }

            // (2) Fan-out остальным членам. Ключи берём из roster'а, а не из
            //     path_table: адресат нам известен по членству, и гейт по
            //     path'у здесь ничего не даёт — `broadcast` не требует пути,
            //     он нужен был только ради чужого публичного ключа. Зеркалит
            //     owner-relay канальных постов (`relay_channel_post`), тот
            //     тоже фанится по stored identity без path-гейта.
            let Some(roster_id) = parse_roster_id_hex_node(&roster_id_hex) else {
                warn!(
                    roster = %roster_id_hex,
                    "SendRosterRemove: невалидный roster_id — fan-out пропущен",
                );
                return;
            };
            let members = match store.roster_list_members(&roster_id) {
                Ok(m) => m,
                Err(e) => {
                    warn!(
                        error = %e,
                        "SendRosterRemove: roster_list_members failed — fan-out пропущен",
                    );
                    return;
                }
            };
            let me_identity = me.public().to_bytes();
            // Исключённый в списке уже отсутствует при штатном порядке; сверка
            // по core-64 страхует от caller'а, который дёрнул wire ДО
            // локального снятия, — иначе он получил бы пакет дважды.
            let removed_core = parse_member_identity_hex(&member_identity_hex);
            for member in members {
                if member.member_identity.get(..64) == Some(&me_identity[..]) {
                    continue;
                }
                if let Some(removed) = removed_core {
                    if member.member_identity.get(..64) == Some(&removed[..]) {
                        continue;
                    }
                }
                // S8c: member_identity = hybrid (2016B) ⇒ BOUND identity ⇒
                // dest = binding-адрес, на котором член реально слушает.
                let member_pub = match min_identity::PublicIdentity::from_hybrid_bytes(
                    &member.member_identity,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(error = %e, "SendRosterRemove fan-out: member identity invalid");
                        continue;
                    }
                };
                let dest = match min_identity::Destination::single_input(
                    &member_pub,
                    "lxmf",
                    &["delivery"],
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        warn!(error = %e, "SendRosterRemove fan-out: dest build failed");
                        continue;
                    }
                };
                let signed = min_lxmf::build_roster_remove(
                    me,
                    dest.hash,
                    timestamp,
                    &roster_id_hex,
                    &member_identity_hex,
                );
                let sent = send_opportunistic(
                    transport,
                    dest.hash,
                    &member_pub,
                    &signed,
                    blocked_sends,
                    events_tx,
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(dest.hash),
                    roster = %roster_id_hex,
                    outcome = ?sent,
                    "SendRosterRemove: fan-out члену roster'а",
                );
            }
        }
        NodeCommand::CreateGroup {
            name,
            initial_members,
        } => {
            // GROUP-FS F4: создаём MLS-группу + emit GroupCreated + шлём
            // kp_req к каждому initial_member opportunistic HIT-only (mirror
            // SendTyping). Pending-invite TTL (1h) регистрируется внутри
            // group_registry.create_group; tick-prune эмитит
            // GroupMemberInviteFailed на TTL expire.
            let _ = name; // F4-scope: name пока не персистится на wire-уровне
            let now_ms = clock.unix_ms_i64();
            let group_id = match group_registry.create_group(me, &initial_members, store, now_ms) {
                Ok(gid) => gid,
                Err(e) => {
                    warn!(error = ?e, "CreateGroup: registry.create_group failed");
                    return;
                }
            };
            // Save-before-emit: persist уже сделан внутри create_group.
            // owner на этот момент видит себя как единственного member'а;
            // приглашённые добавятся через GroupCreated-after-Welcome flow.
            // `F4-PREJOIN`: сама группа персистится внутри, а вот
            // pending-invites на её initial_members — нет; без них рестарт до
            // прихода kp_resp'ов оставил бы группу без единого приглашённого.
            group_registry.persist_prejoin(me, store);
            emit(
                events_tx,
                NodeEvent::GroupCreated {
                    group_id: group_id.clone(),
                    members: vec![my_lxmf_dest_hash(me)],
                    // Owner-path всегда fresh — create_group эмит новую entry.
                    previous_membership: false,
                },
            );
            // Opportunistic kp_req к каждому initial member.
            let now_f64 = clock.unix_secs_f64();
            for peer_hash in &initial_members {
                let Some(path_entry) = path_table.get(peer_hash) else {
                    tracing::debug!(
                        peer = %hex::encode(peer_hash),
                        "CreateGroup kp_req: no path — silent drop (pending TTL handles retry)",
                    );
                    continue;
                };
                let recipient_pub = path_entry.public_identity.clone();
                let signed_lxmf = min_lxmf::build_kp_request(me, *peer_hash, now_f64);
                send_opportunistic(
                    transport,
                    *peer_hash,
                    &recipient_pub,
                    &signed_lxmf,
                    blocked_sends,
                    events_tx,
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(peer_hash),
                    group = %hex::encode(&group_id),
                    "CreateGroup: kp_req sent opportunistic",
                );
            }
        }
        NodeCommand::SendGroupMessage {
            send_id,
            group_id,
            plaintext,
        } => {
            // GROUP-FS F5: MLS encrypt → fan-out HIT-only к known members.
            // Encrypt ОДИН раз (общий group key MLS); тот же ciphertext
            // едет каждому. Per-member ack (read-receipt aggregation) — F6.
            let Some(session) = group_registry.session_mut(&group_id) else {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: format!("group {} unknown", hex::encode(&group_id)),
                        },
                    },
                );
                return;
            };
            let ciphertext = match session.encrypt(&plaintext) {
                Ok(ct) => ct,
                Err(e) => {
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::Failed {
                                reason: format!("MLS encrypt: {e}"),
                            },
                        },
                    );
                    return;
                }
            };
            // GROUP-WIRE-NO-SIZE-GATE: `encode_payload` при превышении cap'а
            // МОЛЧА не выписывает поле `min:mls_app_msg` и отдаёт валидный
            // пустой meta-LXMF (`min-lxmf/src/lib.rs`, фильтр `app_msg`).
            // Получатель такой пакет игнорирует, а отправитель до этой правки
            // получал `Delivered`. Гарантированная потеря с враньём в UI ⇒
            // честный `Failed` ДО отправки и до записи в историю.
            if (ciphertext.len() as u64) > min_lxmf::MAX_GROUP_MSG_BYTES {
                warn!(
                    group = %hex::encode(&group_id),
                    ciphertext_len = ciphertext.len(),
                    cap = min_lxmf::MAX_GROUP_MSG_BYTES,
                    "GROUP-WIRE-NO-SIZE-GATE: групповое сообщение за cap'ом \
                     min:mls_app_msg — поле было бы вырезано молча, отправка отменена"
                );
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: format!(
                                "group message too large: {} B ciphertext > {} B cap",
                                ciphertext.len(),
                                min_lxmf::MAX_GROUP_MSG_BYTES
                            ),
                        },
                    },
                );
                return;
            }
            let recipients = session.other_members_credentials();
            if recipients.is_empty() {
                // Owner до Welcome: только мы в группе. Encrypt прошёл,
                // но fan-out некуда — UX-честный Failed.
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: "no known members yet (pending invites)".into(),
                        },
                    },
                );
                return;
            }
            let now_f64 = clock.unix_secs_f64();
            // Resolve member-credential (32B Ed25519 sign-pub из MLS) →
            // (lxmf_dest_hash, full_public_identity). credential НЕ
            // содержит X25519 enc-half, поэтому восстановить
            // PublicIdentity напрямую невозможно — берём из path_table
            // entries, где полная identity сохранена с announce'а
            // (mirror F4 source_resolved паттерн node.rs:200-205).
            let mut wire_sent: usize = 0;
            // ANNOUNCE-A5: сколько получателей ждут своего PQ-бандла. Их копии
            // придержаны и уедут на `PqBundleBound` — это «в очереди», а не
            // «доставлено» и не «не дошло».
            let mut held: usize = 0;
            // `QUEUE-1`: а вот эти копии НЕ уедут никогда — очередь придержанных
            // к получателю была полна. Считать их вместе с `held` значило бы
            // сказать пользователю «в очереди» про то, что уже уничтожено.
            let mut dropped: usize = 0;
            for cred in &recipients {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                            .then(|| (*d, entry.public_identity.clone()))
                    });
                let Some((dest_hash, recipient_pub)) = resolved else {
                    tracing::debug!(
                        cred = %hex::encode(cred),
                        group = %hex::encode(&group_id),
                        "SendGroupMessage: no path для member (announce ещё не дошёл) — silent drop",
                    );
                    continue;
                };
                let signed_lxmf =
                    min_lxmf::build_mls_app_msg(me, dest_hash, now_f64, &group_id, &ciphertext);
                match send_opportunistic(
                    transport,
                    dest_hash,
                    &recipient_pub,
                    &signed_lxmf,
                    blocked_sends,
                    events_tx,
                )
                .await
                {
                    OpportunisticSend::Sent => wire_sent += 1,
                    OpportunisticSend::Held => held += 1,
                    // `QUEUE-1`: до этой правки попадало в `held` и через него
                    // выставляло `SendStatus::Queued` — то есть выброшенная
                    // копия показывалась пользователю как «в очереди».
                    OpportunisticSend::Dropped => dropped += 1,
                }
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&group_id),
                    "GROUP-FS F5: app_msg sent opportunistic",
                );
            }
            let status = if wire_sent > 0 {
                SendStatus::Delivered {
                    kind: ProofKind::Packet,
                }
            } else if held > 0 {
                // A5: ни одна копия не ушла, но и не потеряна — все получатели
                // ждут подтяжки бандла. Сказать `Delivered` было бы враньём в
                // сторону UI, `Failed` — враньём в другую.
                //
                // `QUEUE-1`: `held > 0` проверяется РАНЬШЕ `dropped > 0`
                // намеренно. Если хоть одна копия реально придержана, сообщение
                // ещё поедет, и `Queued` — правда; частичную потерю показывает
                // `warn!` ниже. Ложью `Queued` был только случай, когда
                // придержанных нет вовсе, а `held` был раздут выброшенными.
                SendStatus::Queued
            } else if dropped > 0 {
                // Ни одной придержанной копии — все, кому не ушло, выброшены
                // переполнением. Раньше это давало `Queued`.
                SendStatus::Failed {
                    reason: format!(
                        "held-send queue full for all {dropped} reachable member(s) \
                         — message dropped, no retry exists for group fan-out"
                    ),
                }
            } else {
                SendStatus::Failed {
                    reason: "all members unreachable (no paths)".into(),
                }
            };
            if dropped > 0 {
                tracing::warn!(
                    group = %hex::encode(&group_id),
                    wire_sent,
                    held,
                    dropped,
                    "QUEUE-1: часть копий группового сообщения выброшена переполнением \
                     очереди придержанных"
                );
            }
            // F5-group-history-ffi: persist outgoing — даже если ни одного
            // получателя не дошло (wire_sent == 0), мы это сообщение
            // **отправляли** ⇒ UI должен показать в истории как mine.
            // ts = lxmf-timestamp (sec) × 1000 → ms.
            // Sender = my_lxmf_dest_hash(me) (наш LXMF dest для консистентности;
            // mine=true ⇒ UI рисует справа независимо от sender).
            let send_ts_ms = (now_f64 * 1000.0) as i64;
            if let Err(e) = store.group_inbox_insert(
                &group_id,
                my_lxmf_dest_hash(me),
                true,
                &plaintext,
                send_ts_ms,
            ) {
                tracing::warn!(error = %e, "F5 group_inbox_insert (outgoing) failed");
            }
            emit(events_tx, NodeEvent::SendReceipt { send_id, status });
        }
        NodeCommand::AddGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-FS F6 S2: добавить нового члена в существующую группу.
            // Регистрируем pending-invite (TTL 1h) и шлём kp_req к новому
            // члену opportunistic HIT-only (mirror CreateGroup invite path).
            // На kp_resp `handle_kp_response` сделает add_member → выдаст
            // (welcome к новому, commit к existing_members) — fan-out
            // commit'а живёт в `handle_incoming_group_meta` ниже.
            //
            // GROUP-FS F10 S2: admin-block reject. Если target ∈ blocked
            // в этой группе — отвергаем invite до register_pending_invite
            // + kp_req fan-out (без побочных эффектов на группу).
            if group_registry.is_blocked(&group_id, &member_dest_hash) {
                tracing::info!(
                    peer = %hex::encode(member_dest_hash),
                    group = %hex::encode(&group_id),
                    "GROUP-FS F10 S2: AddGroupMember reject — target is blocked",
                );
                emit(
                    events_tx,
                    NodeEvent::GroupMemberBlockedReject {
                        group_id,
                        member_dest_hash,
                    },
                );
                return;
            }
            let now_ms = clock.unix_ms_i64();
            if let Err(e) =
                group_registry.register_pending_invite(me, &group_id, member_dest_hash, now_ms)
            {
                warn!(error = ?e, "AddGroupMember: register_pending_invite failed");
                emit(
                    events_tx,
                    NodeEvent::GroupMemberInviteFailed {
                        group_id,
                        member_source_hash: member_dest_hash,
                        reason: format!("{e}"),
                    },
                );
                return;
            }
            let now_f64 = clock.unix_secs_f64();
            let Some(path_entry) = path_table.get(&member_dest_hash) else {
                tracing::debug!(
                    peer = %hex::encode(member_dest_hash),
                    group = %hex::encode(group_id),
                    "AddGroupMember kp_req: no path — pending TTL handles retry",
                );
                return;
            };
            let recipient_pub = path_entry.public_identity.clone();
            let signed_lxmf = min_lxmf::build_kp_request(me, member_dest_hash, now_f64);
            send_opportunistic(
                transport,
                member_dest_hash,
                &recipient_pub,
                &signed_lxmf,
                blocked_sends,
                events_tx,
            )
            .await;
            tracing::debug!(
                peer = %hex::encode(member_dest_hash),
                group = %hex::encode(group_id),
                "AddGroupMember: kp_req sent opportunistic",
            );
        }
        NodeCommand::RemoveGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-FS F8 S1: удалить члена. Commit fan-out HIT-only к
            // оставшимся (mirror F6 S2 add). Отказ (unknown group / dest_hash /
            // self / цель — владелец) уходит наверх событием: раньше здесь был
            // только `warn!`, и админ жал «удалить», не получая ни изменения,
            // ни объяснения — отказ существовал лишь в логе устройства.
            let outcome = match group_registry.remove_member(me, &group_id, member_dest_hash, store)
            {
                Ok(o) => o,
                Err(e) => {
                    warn!(
                        error = ?e,
                        group = %hex::encode(&group_id),
                        member = %hex::encode(member_dest_hash),
                        "RemoveGroupMember failed",
                    );
                    emit(
                        events_tx,
                        NodeEvent::GroupMemberRemoveFailed {
                            group_id,
                            member_dest_hash,
                            reason: e.to_string(),
                        },
                    );
                    return;
                }
            };

            let now_ms = clock.unix_ms_i64();
            let now_f64 = clock.unix_secs_f64();

            // Commit fan-out HIT-only к оставшимся членам. Path-miss =
            // silent drop (S3 retry лечит — outstanding queue ниже).
            for cred in &outcome.fanout_targets {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                            .then(|| (*d, entry.public_identity.clone()))
                    });
                let Some((dest_hash, member_pub)) = resolved else {
                    tracing::debug!(
                        cred = %hex::encode(cred),
                        group = %hex::encode(&group_id),
                        "F8 commit fan-out (remove): no path — silent drop (S3 retry)",
                    );
                    continue;
                };
                let signed_lxmf =
                    min_lxmf::build_mls_commit(me, dest_hash, now_f64, &outcome.commit_bytes);
                send_opportunistic(
                    transport,
                    dest_hash,
                    &member_pub,
                    &signed_lxmf,
                    blocked_sends,
                    events_tx,
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&group_id),
                    new_epoch = outcome.new_epoch,
                    "F8 commit fan-out (remove): sent opportunistic",
                );
            }

            // S3 retry queue: Commit к оставшимся, target_epoch = new_epoch.
            for cred in &outcome.fanout_targets {
                group_registry.record_outstanding(
                    group_id.clone(),
                    cred.clone(),
                    crate::group_session::FanoutKind::Commit(outcome.commit_bytes.clone()),
                    outcome.new_epoch,
                    now_ms,
                );
            }

            // GROUP-FS F9 S3: min:mls_kicked hint удалённому (best-effort
            // HIT-only opportunistic, mirror F8 mls_left fan-out). Receiver
            // mark'ает previous_membership=true + drop'ает local entry.
            // Сам по себе НЕ MLS-Commit; продвижение epoch'и происходит на
            // оставшихся через Commit выше. Удалённый узнаёт о факте через
            // (a) apply_commit (если он получит наш Commit — он его не
            // декриптит после remove) или (b) этот mls_kicked notif.
            let kicked_dest = outcome.removed_dest_hash;
            let kicked_pub = path_table
                .destinations()
                .find_map(|(d, entry)| (*d == kicked_dest).then(|| entry.public_identity.clone()));
            if let Some(target_pub) = kicked_pub {
                let signed_lxmf = min_lxmf::build_mls_kicked(me, kicked_dest, now_f64, &group_id);
                send_opportunistic(
                    transport,
                    kicked_dest,
                    &target_pub,
                    &signed_lxmf,
                    blocked_sends,
                    events_tx,
                )
                .await;
                tracing::debug!(
                    target = %hex::encode(kicked_dest),
                    group = %hex::encode(&group_id),
                    "F9 mls_kicked hint sent opportunistic",
                );
            } else {
                tracing::debug!(
                    target = %hex::encode(kicked_dest),
                    group = %hex::encode(&group_id),
                    "F9 mls_kicked: no path — silent drop (best-effort hint)",
                );
            }

            emit(
                events_tx,
                NodeEvent::GroupMemberRemoved {
                    group_id,
                    member_dest_hash: outcome.removed_dest_hash,
                    new_epoch: outcome.new_epoch,
                },
            );
        }
        NodeCommand::LeaveGroup { group_id } => {
            // GROUP-FS F8 S2: добровольный leave. Snapshot fanout-targets
            // ДО drop'а, broadcast min:mls_left hint, затем drop local +
            // delete row. Failure (unknown group / store-error) — silent
            // log + ничего не эмит (idempotent).
            let outcome = match group_registry.leave_group(&group_id, store) {
                Ok(o) => o,
                Err(e) => {
                    warn!(
                        error = ?e,
                        group = %hex::encode(&group_id),
                        "LeaveGroup failed",
                    );
                    return;
                }
            };
            let now_f64 = clock.unix_secs_f64();
            for cred in &outcome.fanout_targets {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                            .then(|| (*d, entry.public_identity.clone()))
                    });
                let Some((dest_hash, member_pub)) = resolved else {
                    tracing::debug!(
                        cred = %hex::encode(cred),
                        group = %hex::encode(&group_id),
                        "F8 mls_left fan-out: no path — silent drop (best-effort hint)",
                    );
                    continue;
                };
                let signed_lxmf = min_lxmf::build_mls_left(me, dest_hash, now_f64, &group_id);
                send_opportunistic(
                    transport,
                    dest_hash,
                    &member_pub,
                    &signed_lxmf,
                    blocked_sends,
                    events_tx,
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&group_id),
                    "F8 mls_left hint sent opportunistic",
                );
            }
            emit(events_tx, NodeEvent::GroupLeft { group_id });
        }
        NodeCommand::BlockGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-ROLES S6c: signed admin-block.
            dispatch_member_block(
                clock,
                group_id,
                member_dest_hash,
                /* blocked = */ true,
                me,
                group_registry,
                path_table,
                transport,
                store,
                events_tx,
                blocked_sends,
            )
            .await;
        }
        NodeCommand::UnblockGroupMember {
            group_id,
            member_dest_hash,
        } => {
            // GROUP-ROLES S6c: signed admin-unblock (зеркало).
            dispatch_member_block(
                clock,
                group_id,
                member_dest_hash,
                /* blocked = */ false,
                me,
                group_registry,
                path_table,
                transport,
                store,
                events_tx,
                blocked_sends,
            )
            .await;
        }
        NodeCommand::GenerateInviteToken { group_id } => {
            // GROUP-FS F10 S4: owner генерит 32-байт token + сохраняет в
            // pending-table (TTL=1h, mirror pending_invites). Эмитим
            // InviteTokenGenerated; UI собирает min://invite URL для QR.
            let now_ms = clock.unix_ms_i64();
            match group_registry.generate_invite_token(&group_id, now_ms) {
                Ok(token) => {
                    // `F4-PREJOIN`: токен уехал в QR, который уже показан на
                    // экране. Рестарт до скана делал бы этот QR мёртвым.
                    group_registry.persist_prejoin(me, store);
                    emit(
                        events_tx,
                        NodeEvent::InviteTokenGenerated { group_id, token },
                    )
                }
                Err(e) => {
                    warn!(
                        error = ?e,
                        group = %hex::encode(&group_id),
                        "GenerateInviteToken failed (unknown group?)",
                    );
                }
            }
        }
        NodeCommand::AcceptInviteByQr {
            inviter_dest_hash,
            token,
        } => {
            // GROUP-FS F10 S4: scanner-side. Отправляем к inviter LXMF
            // с `min:qr_invite=<token>`. Inviter валидирует token →
            // triggers AddGroupMember(self). Welcome придёт обычным
            // kp_req/kp_resp/Welcome flow; UI получит GroupCreated.
            let now_f64 = clock.unix_secs_f64();
            let Some(path_entry) = path_table.get(&inviter_dest_hash) else {
                tracing::debug!(
                    inviter = %hex::encode(inviter_dest_hash),
                    "AcceptInviteByQr: no path to inviter — UI retries when announce arrives",
                );
                return;
            };
            let recipient_pub = path_entry.public_identity.clone();
            let signed = min_lxmf::build_qr_invite(me, inviter_dest_hash, now_f64, &token);
            send_opportunistic(
                transport,
                inviter_dest_hash,
                &recipient_pub,
                &signed,
                blocked_sends,
                events_tx,
            )
            .await;
            // GROUP-ROLES S6b: TOFU-pin. Запоминаем inviter как доверенного
            // welcome-owner'а — входящий Welcome с self-certifying anchor
            // должен вывести owner_dest == этот inviter, иначе fail-closed drop
            // (член-relayer не подменит owner'а в нашей view). Сегодня
            // inviter == owner (add_member owner-only).
            group_registry.expect_welcome_owner(inviter_dest_hash, clock.unix_ms_i64());
            // `F4-PREJOIN`: пин обязан пережить рестарт, и это не удобство, а
            // security. `is_expected_welcome_owner` пропускает всё, когда карта
            // ПУСТА (нет QR-сессии ⇒ нечего сверять), поэтому потеря карты
            // читается как «ожиданий нет» — то есть fail-OPEN: приехавший после
            // рестарта Welcome перестал бы сверяться с отсканированным inviter'ом.
            group_registry.persist_prejoin(me, store);
            tracing::debug!(
                inviter = %hex::encode(inviter_dest_hash),
                "GROUP-FS F10 S4: qr_invite acceptance sent (S6b owner-pin armed)",
            );
        }
        NodeCommand::ChangeGroupRole {
            group_id,
            target_dest_hash,
            new_role,
        } => {
            // GROUP-ROLES S4: admin-действие смены роли. actor=self —
            // owner-pin покрывает owner (owner_dest_hash == наш LXMF dest),
            // иначе локальная RoleTable. apply_role_change enforce'ит
            // can()+иерархию+`new_role≤actor` и атомарно персистит blob V4;
            // на reject/unknown-group — silent warn (MVP без RoleChangeFailed).
            let actor_dest = lxmf_dest_hash_of(&me.public());
            let actor_identity = me.public().hash();
            // S6a: единый ts для self-apply и fan-out ⇒ все узлы сходятся к
            // идентичному `(role, ts)` (LWW). Подписывается внутри
            // build_role_change как LXMF-timestamp.
            let now_f64 = clock.unix_secs_f64();
            match group_registry.apply_role_change(
                &group_id,
                &actor_dest,
                &actor_identity,
                &target_dest_hash,
                new_role,
                now_f64,
                store,
            ) {
                Ok(Some(applied)) => {
                    // Self-view UI feedback сразу (как S3 receive-side).
                    emit(
                        events_tx,
                        NodeEvent::GroupRoleChanged {
                            group_id: group_id.clone(),
                            target_dest_hash,
                            new_role: applied.to_u8(),
                        },
                    );
                    // Fan-out signed min:role_change оставшимся членам
                    // (HIT-only opportunistic, mirror F8 mls_left). Path-miss
                    // = silent drop: S5 anchor / S6a-конвергенция лечат
                    // расхождение. `now_f64` (выше) = тот же ts, что в self-apply.
                    let role_byte = applied.to_u8();
                    for cred in group_registry.other_members_credentials(&group_id) {
                        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                            path_table.destinations().find_map(|(d, entry)| {
                                (entry.public_identity.sign_pub_bytes().as_slice()
                                    == cred.as_slice())
                                .then(|| (*d, entry.public_identity.clone()))
                            });
                        let Some((dest_hash, member_pub)) = resolved else {
                            tracing::debug!(
                                cred = %hex::encode(&cred),
                                group = %hex::encode(&group_id),
                                "GROUP-ROLES S4: role_change fan-out — no path, silent drop",
                            );
                            continue;
                        };
                        let signed_lxmf = min_lxmf::build_role_change(
                            me,
                            dest_hash,
                            now_f64,
                            &group_id,
                            &target_dest_hash,
                            role_byte,
                        );
                        send_opportunistic(
                            transport,
                            dest_hash,
                            &member_pub,
                            &signed_lxmf,
                            blocked_sends,
                            events_tx,
                        )
                        .await;
                        tracing::debug!(
                            peer = %hex::encode(dest_hash),
                            group = %hex::encode(&group_id),
                            target = %hex::encode(target_dest_hash),
                            new_role = role_byte,
                            "GROUP-ROLES S4: role_change fan-out sent opportunistic",
                        );
                    }
                }
                Ok(None) => {
                    tracing::debug!(
                        group = %hex::encode(&group_id),
                        target = %hex::encode(target_dest_hash),
                        "GROUP-ROLES S4: ChangeGroupRole no-op (target уже в этой роли)",
                    );
                }
                Err(reason) => {
                    warn!(
                        group = %hex::encode(&group_id),
                        target = %hex::encode(target_dest_hash),
                        new_role,
                        reason = ?reason,
                        "GROUP-ROLES S4: ChangeGroupRole rejected (fail-closed)",
                    );
                }
            }
        }
        NodeCommand::RequestGroupRoles { group_id, dests } => {
            // GROUP-ROLES S7: snapshot ролей для UI-гидрации. `role_of`
            // авторитетен (persisted RoleTable, переживает рестарт). Unknown
            // group ⇒ role_of=None для всех ⇒ пустой `members`. `openness_of`
            // даёт invite-policy Member (Open ⇒ можно). Command→event (без
            // oneshot: NodeCommand=Clone). Live-дельты — отдельным GroupRoleChanged.
            let members: Vec<([u8; ADDRESS_LEN], u8)> = dests
                .iter()
                .filter_map(|d| {
                    group_registry
                        .role_of(&group_id, d)
                        .map(|r| (*d, r.to_u8()))
                })
                .collect();
            let open = group_registry
                .openness_of(&group_id)
                .map(|o| matches!(o, crate::roles::Openness::Open))
                .unwrap_or(false);
            emit(
                events_tx,
                NodeEvent::GroupRolesSnapshot {
                    group_id,
                    members,
                    open,
                },
            );
        }
        // `PKT-F10d` G1: перехватывается в `node_loop` до диспатча (ему нужны
        // loop-local `config.propagation` и карта sync-Link'ов). Сюда команда
        // доходит только если перехват сняли — тогда синк молча перестал бы
        // работать, поэтому здесь не `{}`, а громкая строка.
        NodeCommand::SyncPropagation => {
            warn!("SyncPropagation дошла до handle_command — перехват в node_loop потерян");
        }
    }
}

/// GROUP-ROLES S6c: local admin-block/unblock как
/// signed действие. actor=self (owner-pin / локальная RoleTable);
/// `apply_member_block` enforce'ит `can(actor, Kick, target)`+иерархию и
/// атомарно персистит blob V6 (LWW по подписанному ts). При реальной смене
/// состояния — emit ack-event (`GroupMemberBlocked`/`GroupMemberUnblocked`,
/// `inserted`/`removed`=true) + opportunistic fan-out signed `min:member_block`
/// оставшимся членам (HIT-only, mirror role_change S4). На reject/unknown —
/// silent warn; no-op (уже в этом state / stale-ts) — ack без fan-out.
#[allow(clippy::too_many_arguments)]
async fn dispatch_member_block<T: Transport>(
    clock: Clock,
    group_id: Vec<u8>,
    member_dest_hash: [u8; ADDRESS_LEN],
    blocked: bool,
    me: &PrivateIdentity,
    group_registry: &mut crate::group_session::GroupRegistry,
    path_table: &PathTable,
    transport: &T,
    store: &mut min_store::Store,
    events_tx: &Option<EventSink>,
    // ANNOUNCE-A5: очередь отправок, придержанных до подтяжки бандла.
    blocked_sends: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
) {
    let actor_dest = lxmf_dest_hash_of(&me.public());
    let actor_identity = me.public().hash();
    // S6c: единый ts для self-apply и fan-out ⇒ узлы сходятся к идентичному
    // `(blocked, ts)` (LWW). Подписывается внутри build_member_block.
    let now_f64 = clock.unix_secs_f64();
    let applied = match group_registry.apply_member_block(
        &group_id,
        &actor_dest,
        &actor_identity,
        &member_dest_hash,
        blocked,
        now_f64,
        store,
    ) {
        Ok(a) => a,
        Err(reason) => {
            warn!(
                group = %hex::encode(&group_id),
                member = %hex::encode(member_dest_hash),
                blocked,
                reason = ?reason,
                "GROUP-ROLES S6c: member_block rejected (fail-closed)",
            );
            return;
        }
    };
    // Реальная смена состояния ⇒ ack с inserted/removed=true + fan-out;
    // no-op (Ok(None)) ⇒ ack с false, без fan-out.
    let changed = applied == Some(blocked);
    emit(
        events_tx,
        if blocked {
            NodeEvent::GroupMemberBlocked {
                group_id: group_id.clone(),
                member_dest_hash,
                inserted: changed,
            }
        } else {
            NodeEvent::GroupMemberUnblocked {
                group_id: group_id.clone(),
                member_dest_hash,
                removed: changed,
            }
        },
    );
    if !changed {
        return;
    }
    // Fan-out signed min:member_block оставшимся членам (HIT-only opportunistic,
    // mirror role_change S4). Path-miss = silent drop: конвергенция по ts лечит
    // расхождение при следующем действии.
    for cred in group_registry.other_members_credentials(&group_id) {
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
            path_table.destinations().find_map(|(d, entry)| {
                (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                    .then(|| (*d, entry.public_identity.clone()))
            });
        let Some((dest_hash, member_pub)) = resolved else {
            tracing::debug!(
                cred = %hex::encode(&cred),
                group = %hex::encode(&group_id),
                "GROUP-ROLES S6c: member_block fan-out — no path, silent drop",
            );
            continue;
        };
        let signed_lxmf = min_lxmf::build_member_block(
            me,
            dest_hash,
            now_f64,
            &group_id,
            &member_dest_hash,
            blocked,
        );
        send_opportunistic(
            transport,
            dest_hash,
            &member_pub,
            &signed_lxmf,
            blocked_sends,
            events_tx,
        )
        .await;
        tracing::debug!(
            peer = %hex::encode(dest_hash),
            group = %hex::encode(&group_id),
            target = %hex::encode(member_dest_hash),
            blocked,
            "GROUP-ROLES S6c: member_block fan-out sent opportunistic",
        );
    }
}

/// GROUP-FS F4: LXMF dest_hash нашей identity (helper для GroupCreated event).
fn my_lxmf_dest_hash(me: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    lxmf_dest_hash_of(&me.public())
}

/// LXMF delivery-destination hash произвольной public-identity. Совпадает с
/// тем, что теперь едет в `lxmf.source_hash` (см. `min_lxmf::lxmf_source_hash`)
/// и с announce-destination_hash этого узла. Используется при sender-проверке
/// channel-post/roster-leave (source_hash сравнивается с dest-hash, НЕ
/// identity-hash). Fail-closed: невалидный pubkey ⇒ нули (не матчит ничего).
fn lxmf_dest_hash_of(pub_id: &min_identity::PublicIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(pub_id, "lxmf", &["delivery"])
        .map(|d| d.hash)
        .unwrap_or([0u8; ADDRESS_LEN])
}

/// GROUP-ROLES S5: domain-separated сообщение для self-certifying owner-anchor
/// welcome-relay: `DOMAIN ‖ sha256(welcome_bytes)`. Owner подписывает его при
/// построении relay (`build_mls_welcome_relay_anchored`); receiver верифицирует
/// той же конструкцией. Привязка к hash'у welcome'а (НЕ group_id — он шифрован
/// внутри welcome'а и недоступен receiver'у до decrypt'а) достаточна: welcome
/// уникально определяет группу, а подпись доказывает «этот owner авторил
/// именно этот welcome». Domain-байты ASCII-литералом (без trailing-whitespace
/// — `feedback_byte_constants_not_string_literals`).
pub fn welcome_owner_anchor_msg(welcome_bytes: &[u8]) -> Vec<u8> {
    const DOMAIN: &[u8] = b"min-welcome-owner-anchor-v1";
    let mut msg = Vec::with_capacity(DOMAIN.len() + 32);
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(&min_identity::full_hash(welcome_bytes));
    msg
}

/// Отправить один PathRequest на `dest_hash` с свежим random_tag.
async fn broadcast_path_request<T: Transport>(dest_hash: [u8; ADDRESS_LEN], transport: &T) {
    let tag = random_tag();
    let pr = PathRequest::new(dest_hash, tag);
    let n = transport.broadcast(pr.to_bytes()).await;
    tracing::info!(
        target = %hex::encode(dest_hash),
        tag = %hex::encode(tag),
        receivers = n,
        "PathRequest broadcast"
    );
}

/// Прокрутить state-machine pending_path по тиковому пробуждению.
/// AwaitingResponse истёк → Grace (если remained retries) или удаление с Failed.
/// Grace истёк → следующая попытка PR, AwaitingResponse.
async fn drive_pending_path<T: Transport>(
    pending_path: &mut HashMap<[u8; ADDRESS_LEN], PendingResolve>,
    pathfinder_cfg: &PathfinderConfig,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
) {
    if pending_path.is_empty() {
        return;
    }
    let now = tokio::time::Instant::now();
    let mut to_broadcast: Vec<[u8; ADDRESS_LEN]> = Vec::new();
    let mut to_fail: Vec<[u8; ADDRESS_LEN]> = Vec::new();

    for (dest, wait) in pending_path.iter_mut() {
        match wait.phase {
            PathPhase::AwaitingResponse { deadline } if deadline <= now => {
                if wait.attempt < pathfinder_cfg.retries {
                    let jitter_ms = if pathfinder_cfg.retry_jitter_ms == 0 {
                        0
                    } else {
                        rand::thread_rng().gen_range(0..=pathfinder_cfg.retry_jitter_ms)
                    };
                    let grace = Duration::from_secs(pathfinder_cfg.retry_grace_secs)
                        + Duration::from_millis(jitter_ms);
                    wait.phase = PathPhase::Grace {
                        retry_at: now + grace,
                    };
                } else {
                    to_fail.push(*dest);
                }
            }
            PathPhase::Grace { retry_at } if retry_at <= now => {
                wait.attempt += 1;
                let new_deadline = now + Duration::from_secs(pathfinder_cfg.request_timeout_secs);
                wait.phase = PathPhase::AwaitingResponse {
                    deadline: new_deadline,
                };
                to_broadcast.push(*dest);
            }
            _ => {}
        }
    }

    for dest in to_broadcast {
        broadcast_path_request(dest, transport).await;
    }

    for dest in to_fail {
        if let Some(resolve) = pending_path.remove(&dest) {
            let attempt = resolve.attempt;
            // `PKT-F18`: здесь стоял classic-фолбэк на propagation-ноду
            // (конверт `ver=2`). Он снят, а не заменён: 1-1 сюда не доходит
            // вовсе (перехват в secure-MLS до pathfinder'а), а всё, что
            // доходило, было недоставляемо по построению — получатель
            // открывает только `ver=3` (delivery-Resource, P3-D), и он же
            // единственный, кого умеет запечатать живой офлайн-путь
            // `try_pq_offline_propagation`. Пути в офлайн отсюда больше нет —
            // и раньше его не было, только он об этом не говорил.
            for waiter in resolve.waiters {
                if let Err(e) = store.outbox_mark_dead(waiter.outbox_id, "NoPath exhausted") {
                    warn!(error = %e, outbox_id = waiter.outbox_id,
                        "outbox_mark_dead failed on pathfinder exhaustion");
                }
                info!(
                    send_id = %waiter.send_id,
                    dest = %hex::encode(dest),
                    attempts = attempt + 1,
                    "pathfinder exhausted — emitting Failed{{NoPath}}"
                );
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id: waiter.send_id,
                        status: SendStatus::Failed {
                            reason: "NoPath".to_string(),
                        },
                    },
                );
            }
        }
    }
}

/// Пререквизиты офлайн-плеча на уровне АДРЕСАТА (в отличие от [`OfflineBody`],
/// который про конкретное сообщение): куда заливать и чем запечатывать.
///
/// Собирается в одном месте, потому что вызывающих двое — истечение
/// `SECURE_SEND_ESTABLISH_TTL` у пира, с которым сессии не было, и delivery-тик
/// у пира, с которым сессия есть (`PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`).
/// Разойдясь, две копии дали бы «офлайн-плечо работает только с одной стороны»,
/// и различие пряталось бы в порядке фолбэков lookup'а.
#[derive(Debug)]
struct OfflineTarget {
    node_hash: [u8; ADDRESS_LEN],
    node_identity: PublicIdentity,
    recipient_pub: PublicIdentity,
    recipient_ek: [u8; min_ratchet::pqxdh::MLKEM1024_EK_LEN],
    /// `PKT-F10d` **G6**: цена штампа, ОБЪЯВЛЕННАЯ узлом в его визитке.
    /// `None` — узел о себе ничего не сказал (визитка без PN-полей), тогда
    /// платим по конфигу, как до G6.
    ///
    /// Раньше числа не было вовсе: клиент всегда брал `config.stamp_cost`, и
    /// узел, поднявший цену, молча отвергал всех, кто не поправил свой конфиг
    /// руками.
    node_stamp_cost: Option<u32>,
}

/// Почему офлайн-плечо не собралось.
///
/// До `BUNDLE-B-LAZY-PULL` все причины схлопывались в один `None`, и снаружи
/// они выглядели одинаково: сообщение осталось в очереди, в логе — `debug!` без
/// причины. Разложение понадобилось потому, что ленивая подтяжка части Б
/// добавила НОВУЮ причину ([`Self::NoPrekey`]), и её нельзя путать с
/// «нода не настроена»: первая — осознанная цена слайса, вторая — конфиг.
/// Нерасщеплённый счётчик не отвечает ни на один из двух вопросов
/// (`feedback_split_the_counter_before_reading_code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfflineDecline {
    /// Propagation-нода не настроена либо совпала с адресатом.
    NoNode,
    /// Нода настроена, но пути к ней сейчас нет.
    NodeUnreachable,
    /// `PKT-F10d` G6: нода объявила в визитке, что почту не хранит.
    NodeDeclines,
    /// Об адресате не известно даже X25519-ключа.
    RecipientUnknown,
    /// **Цена `BUNDLE-B-LAZY-PULL`, названная явно.** Личность адресата
    /// проверена, а офлайн пре-ключа нет: часть Б мы у него не просили (писать
    /// не собирались) либо не успели до его ухода. Запечатать нечем.
    ///
    /// Сообщение при этом НЕ теряется: строка остаётся в долговременной
    /// очереди и уедет прямым путём, когда адресат вернётся (`MSGR-DELIVERY`).
    /// Отложена именно доставка, а не выброшено письмо.
    NoPrekey,
}

impl OfflineDecline {
    /// Короткая причина для лога — стабильная строка, по которой отказ можно
    /// грепать, не разбирая структуру.
    fn as_str(self) -> &'static str {
        match self {
            Self::NoNode => "propagation-нода не настроена",
            Self::NodeUnreachable => "пути к propagation-ноде нет",
            Self::NodeDeclines => "нода объявила propagation выключенным",
            Self::RecipientUnknown => "об адресате не известно ключей",
            Self::NoPrekey => "офлайн пре-ключа адресата нет (часть Б не тянули)",
        }
    }
}

/// Собрать пререквизиты (mirror `drive_pending_path` lookup): `node_pub` из
/// `path_table`, `recipient_pub` из `path_table` ЛИБО `known_destinations`
/// (hybrid или core-only — classic-seal'у нужен лишь X25519 pub), пре-ключ из
/// `known_dest_prekey` (P3-C.1). `Err` = запечатать нечем либо заливать
/// некуда: caller обязан оставить сообщение на прямом пути, а не терять.
fn offline_target(
    dest: [u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
    propagation_cfg: &crate::config::PropagationConfig,
) -> Result<OfflineTarget, OfflineDecline> {
    // Нода, совпавшая с адресатом, — не нода: сообщение уехало бы само себе.
    let node_hash = propagation_cfg
        .node_dest()
        .filter(|h| *h != dest)
        .ok_or(OfflineDecline::NoNode)?;
    let node_entry = path_table
        .get(&node_hash)
        .ok_or(OfflineDecline::NodeUnreachable)?;
    let node_identity = node_entry.public_identity.clone();
    // `PKT-F10d` G6: узел мог объявить, что почту не хранит. Заливать в такой
    // — тратить и эфир, и секунды PoW на заведомый отказ.
    let node_pn = crate::pn_announce::decode(&node_entry.app_data);
    if let Some(pn) = &node_pn {
        if !pn.enabled {
            return Err(OfflineDecline::NodeDeclines);
        }
    }
    let recipient_pub = path_table
        .get(&dest)
        .map(|e| e.public_identity.clone())
        .or_else(|| {
            store.known_dest_load_all().ok().and_then(|entries| {
                entries
                    .into_iter()
                    .find(|kd| kd.dest_hash == dest)
                    .and_then(|kd| {
                        min_identity::PublicIdentity::from_stored_bytes(&kd.identity_pub).ok()
                    })
            })
        })
        .ok_or(OfflineDecline::RecipientUnknown)?;
    let recipient_ek = store
        .known_dest_prekey(dest)
        .ok()
        .flatten()
        .and_then(|v| <[u8; min_ratchet::pqxdh::MLKEM1024_EK_LEN]>::try_from(v.as_slice()).ok())
        .ok_or(OfflineDecline::NoPrekey)?;
    Ok(OfflineTarget {
        node_hash,
        node_identity,
        recipient_pub,
        recipient_ek,
        node_stamp_cost: node_pn.map(|pn| pn.stamp_cost),
    })
}

/// Что офлайн-плечу нужно от сообщения — **независимо от того, откуда оно
/// пришло**: из RAM-очереди `pending_secure_send` (пир, с которым сессии не
/// было) или из строки долговременной очереди (пир, с которым сессия есть, но
/// он ушёл — `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`). Заимствующее view, а не
/// копия: тело бывает под мегабайт, а `try_pq_offline_propagation` его только
/// читает.
struct OfflineBody<'a> {
    send_id: &'a str,
    outbox_id: i64,
    /// Зафиксированный на сообщение wire-timestamp — см. `build_with_attachments`
    /// ниже: именно он делает офлайн-копию байт-идентичной прямой.
    wire_ts: f64,
    content: &'a [u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&'a str>,
    image: Option<&'a (String, Vec<u8>)>,
    files: &'a [(String, Vec<u8>)],
}

impl PendingSecureSend {
    fn offline_body(&self) -> OfflineBody<'_> {
        OfflineBody {
            send_id: &self.send_id,
            outbox_id: self.outbox_id,
            wire_ts: self.wire_ts,
            content: &self.content,
            ttl_secs: self.ttl_secs,
            reply_quote: self.reply_quote.as_deref(),
            image: self.image.as_ref(),
            files: &self.files,
        }
    }
}

impl QueuedMessage {
    fn offline_body(&self) -> OfflineBody<'_> {
        OfflineBody {
            send_id: &self.send_id,
            outbox_id: self.outbox_id,
            wire_ts: self.wire_ts,
            content: &self.content,
            ttl_secs: self.ttl_secs,
            reply_quote: self.reply_quote.as_deref(),
            image: self.image.as_ref(),
            files: &self.files,
        }
    }
}

/// PQ-BODY-1 **P3-C.2**: secure-MLS establish тайм-аутнул (получатель офлайн),
/// но известен его статический ML-KEM пре-ключ (announce v2 → persisted P3-C.1)
/// и настроена propagation-нода. Вместо classic-opportunistic-leak (red-line)
/// или голого `Failed` — запечатываем 1-1 тело в **пост-квантовый** офлайн-
/// конверт (ver=3, hybrid X25519∧ML-KEM к статич. пре-ключу; нода прочитать НЕ
/// может) и заливаем на ноду через Link+Resource (тот же upload-транспорт, что
/// P2-A.1). Fail-closed сохранён: PQ-seal, classic-плеча больше нет (`PKT-F18`).
/// Возвращает `true` если конверт залит (outbox жив + `Sending`); `false` —
/// собрать не удалось (caller → honest `Failed` + `mark_dead`).
#[allow(clippy::too_many_arguments)]
async fn try_pq_offline_propagation<T: Transport>(
    item: OfflineBody<'_>,
    recipient: [u8; ADDRESS_LEN],
    node_dest: [u8; ADDRESS_LEN],
    node_pub: &PublicIdentity,
    recipient_pub: &PublicIdentity,
    recipient_mlkem_ek: &[u8; min_ratchet::pqxdh::MLKEM1024_EK_LEN],
    me: &PrivateIdentity,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    pending_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingResourceLink>,
    propagation_cfg: &crate::config::PropagationConfig,
    // `PKT-F10d` G6: цена, объявленная САМИМ узлом (`OfflineTarget::
    // node_stamp_cost`). `None` — узел о себе не сказал ⇒ платим по конфигу.
    node_stamp_cost: Option<u32>,
) -> bool {
    // Полный 1-1 wire (ttl/reply/вложения) — байт-симметрично secure-single-
    // packet (`handle_send_secure` строит тем же билдером). Подпись отправителя
    // внутри тела (sender-auth = не задача offline-seal слоя).
    //
    // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: timestamp берётся ЗАФИКСИРОВАННЫЙ
    // на сообщение, а не свежий. Здесь стоял `clock.unix_secs_f64()`, и из-за
    // этого офлайн-копия отличалась от прямой каждым байтом подписи: другой
    // `msg_hash` ⇒ дедуп у получателя её не узнаёт, а в чате она встаёт по
    // времени запечатывания вместо времени отправки. Пока офлайн-плечо
    // обслуживало только незнакомых пиров, разойтись было не с чем — теперь
    // обе копии одного сообщения могут доехать, и совпадение байтов и есть то,
    // на чём держится «покажем один раз».
    let lxmf_wire = min_lxmf::build_with_attachments(
        me,
        recipient,
        item.wire_ts,
        item.content,
        item.ttl_secs,
        item.reply_quote,
        item.image.map(|(t, b)| (t.as_str(), b.as_slice())),
        item.files,
    );

    // PQ офлайн-конверт: hybrid X25519∧ML-KEM к статич. пре-ключу получателя.
    // Нода видит только dest_hash (routing), token opaque.
    //
    // `PKT-F10b`: чем платим за право заливки — работой или именем.
    // `stamp` (дефолт) — конверт `ver=4` + PoW, мы для ноды анонимны;
    // `identify` — `ver=3` даром, но нода узнаёт наш ключ (`LINKIDENTIFY`
    // уходит по установленному Link'у, LP-ветка).
    let recipient_x25519_pub = recipient_pub.encryption_pub_bytes();
    let stamped_upload = propagation_cfg.upload_auth == crate::config::UploadAuth::Stamp;
    let sealed = if stamped_upload {
        min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
            &recipient,
            &recipient_x25519_pub,
            recipient_mlkem_ek,
            &lxmf_wire,
        )
    } else {
        min_ratchet::offline_envelope::seal_offline_envelope(
            &recipient,
            &recipient_x25519_pub,
            recipient_mlkem_ek,
            &lxmf_wire,
        )
    };
    let envelope = match sealed {
        Ok(e) => e,
        Err(e) => {
            warn!(send_id = %item.send_id, error = %e,
                "P3-C.2: seal_offline_envelope failed — honest Failed");
            return false;
        }
    };
    // PoW считается секундами и обязан уйти с рантайма: это ровно тот случай,
    // ради которого существует `spawn_blocking`. Конверт уже собран, поэтому
    // работа считается по его финальным байтам и хвост дописывается к ним.
    let envelope = if stamped_upload {
        // G6: цену определяет НОДА, а не наш конфиг. Конфиг остаётся
        // фолбэком для узлов, чья визитка PN-полей не несёт (старый узел
        // либо чужая реализация).
        let cost = node_stamp_cost.unwrap_or(propagation_cfg.stamp_cost);
        if node_stamp_cost.is_some_and(|c| c != propagation_cfg.stamp_cost) {
            info!(
                announced = cost,
                configured = propagation_cfg.stamp_cost,
                "PKT-F10d G6: платим объявленную узлом цену, не свою"
            );
        }
        let material = crate::stamp::envelope_stamp_material(&envelope);
        let stamp = match tokio::task::spawn_blocking(move || {
            crate::stamp::generate_envelope_stamp(&material, cost)
        })
        .await
        {
            Ok(s) => s,
            Err(e) => {
                warn!(send_id = %item.send_id, error = %e,
                        "P3-C.2: stamp generation join failed — honest Failed");
                return false;
            }
        };
        let mut stamped = envelope;
        stamped.extend_from_slice(&stamp);
        stamped
    } else {
        envelope
    };
    if envelope.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
        warn!(send_id = %item.send_id, len = envelope.len(),
            "P3-C.2: PQ envelope exceeds Resource MAX_EFFICIENT_SIZE — honest Failed");
        return false;
    }

    // Upload-плечо (mirror P2-A.1): outbox-payload = live PQ-конверт, promote
    // in_flight, direct-Link к node_dest; LP-handler (`pending_links`) шлёт
    // Resource ADV. TTL RESOURCE_LINK_TTL: нет LP → honest Failed (GC-tick),
    // НЕ classic-opportunistic leak.
    if let Err(e) = store.outbox_update_payload(item.outbox_id, &envelope) {
        warn!(error = %e, outbox_id = item.outbox_id,
            "P3-C.2: outbox_update_payload failed");
    }
    let _ = store.outbox_promote_to_in_flight(item.outbox_id);

    let built_lr = crate::link_initiator::build_direct_link_request(node_dest, node_pub.to_bytes());
    let expected_link_id = built_lr.pending.expected_link_id;
    transport.broadcast(built_lr.lr.to_bytes()).await;
    pending_links.insert(
        expected_link_id,
        PendingResourceLink {
            pending: built_lr.pending,
            lxmf_wire: envelope,
            send_id: item.send_id.to_string(),
            outbox_id: item.outbox_id,
            created_at: tokio::time::Instant::now(),
            // `PKT-F16`: Link идёт к propagation-НОДЕ, поэтому и расстояние
            // берём до неё, а не до получателя. RAM-таблицы тут нет — только
            // строка на диске, которую пишет тот же приём announce.
            lp_wait: crate::link_budget::link_proof_wait(
                RESOURCE_LINK_TTL_BASE,
                crate::link_budget::hops_to(&node_dest, None, Some(store)),
            ),
            // Не платили работой ⇒ платим именем, иначе нода нас отвергнет.
            identify_on_up: !stamped_upload,
            // Единственный сайт, где это `true`: только сюда нода вправе
            // ответить отказом в заливке.
            to_propagation_node: true,
        },
    );
    info!(
        send_id = %item.send_id,
        dest = %hex::encode(recipient),
        node = %hex::encode(node_dest),
        link_id = %hex::encode(expected_link_id),
        "P3-C.2: secure timeout → PQ offline envelope → propagation upload"
    );
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id: item.send_id.to_string(),
            status: SendStatus::Sending,
        },
    );
    true
}

/// Pathfinder resume: путь разрешён (получен Announce для нужного destination),
/// собираем wire, обновляем payload в outbox, отправляем, эмитим Sending.
///
/// R4b-integ-MISS: при `has_attach` решает 3 случая (зеркало HIT):
/// - вложений нет → обычный opportunistic `build_lxmf_datapacket`;
/// - малое вложение (fits MDU) → opportunistic `build_with_attachments`;
/// - крупное вложение → direct-Link initiator + Resource-over-Link
///   (build_lxmf_datapacket_with_attachments возвращает Err → fallback
///   на чистый `build_with_attachments` для Resource-транспорта).
#[allow(clippy::too_many_arguments)]
async fn resume_pending_send<T: Transport>(
    clock: Clock,
    waiter: PathWaiter,
    attempt: u32,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    me: &PrivateIdentity,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    pending_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingResourceLink>,
) {
    let timestamp = clock.unix_secs_f64();

    let has_attach = waiter.image.is_some() || !waiter.files.is_empty();

    // R4b-integ-MISS: зеркало HIT-логики (node.rs:947 onwards).
    let built = if has_attach {
        crate::sender::build_lxmf_datapacket_with_attachments(
            me,
            recipient_pub,
            dest_hash,
            &waiter.content,
            timestamp,
            waiter.ttl_secs,
            waiter.reply_quote.as_deref(),
            waiter
                .image
                .as_ref()
                .map(|(t, b)| (t.as_str(), b.as_slice())),
            &waiter.files,
        )
    } else {
        build_lxmf_datapacket(
            me,
            recipient_pub,
            dest_hash,
            &waiter.title,
            &waiter.content,
            timestamp,
            waiter.ttl_secs,
            waiter.reply_quote.as_deref(),
        )
    };

    let (wire, packet_hash) = match built {
        Ok(t) => t,
        // R4b-integ-MISS: крупное вложение — переключаемся на Link-initiator
        // (mirror HIT large-attach в node.rs:974-1061).
        Err(_) if has_attach => {
            let lxmf_wire = min_lxmf::build_with_attachments(
                me,
                dest_hash,
                timestamp,
                &waiter.content,
                waiter.ttl_secs,
                waiter.reply_quote.as_deref(),
                waiter
                    .image
                    .as_ref()
                    .map(|(t, b)| (t.as_str(), b.as_slice())),
                &waiter.files,
            );
            if lxmf_wire.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
                warn!(
                    len = lxmf_wire.len(),
                    "attachment exceeds Resource MAX_EFFICIENT_SIZE (MISS resume)"
                );
                let _ = store.outbox_mark_dead(
                    waiter.outbox_id,
                    "attachment exceeds Resource MAX_EFFICIENT_SIZE",
                );
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id: waiter.send_id,
                        status: SendStatus::Failed {
                            reason: "attachment exceeds Resource \
                                 MAX_EFFICIENT_SIZE (1 MiB-1)"
                                .to_string(),
                        },
                    },
                );
                return;
            }
            // Обновляем outbox payload финальным wire (был пустой при MISS-инсёрте).
            if let Err(e) = store.outbox_update_payload(waiter.outbox_id, &lxmf_wire) {
                warn!(error = %e, outbox_id = waiter.outbox_id,
                    "outbox_update_payload (resume large-attach) failed");
            }
            // MSGR-READ: тот же timestamp, что в build_with_attachments выше.
            if let Err(e) = store.outbox_set_lxmf_timestamp(waiter.outbox_id, timestamp) {
                warn!(error = %e, outbox_id = waiter.outbox_id,
                    "set_lxmf_timestamp (resume large-attach) failed");
            }
            // MSGR-REACT fresh-outbox-ts: сообщить UI Rust-exact ts.
            emit(
                events_tx,
                NodeEvent::OutboxLxmfTimestampSet {
                    send_id: waiter.send_id.clone(),
                    ts_f64: timestamp,
                },
            );
            if let Err(e) = store.outbox_promote_to_in_flight(waiter.outbox_id) {
                warn!(error = %e, outbox_id = waiter.outbox_id,
                    "promote_to_in_flight failed (resume large-attach)");
            }
            let built_lr = crate::link_initiator::build_direct_link_request(
                dest_hash,
                recipient_pub.to_bytes(),
            );
            let expected_link_id = built_lr.pending.expected_link_id;
            transport.broadcast(built_lr.lr.to_bytes()).await;
            pending_links.insert(
                expected_link_id,
                PendingResourceLink {
                    pending: built_lr.pending,
                    lxmf_wire,
                    send_id: waiter.send_id.clone(),
                    outbox_id: waiter.outbox_id,
                    created_at: tokio::time::Instant::now(),
                    // `PKT-F16`: путь только что резолвился path-request'ом —
                    // значит визитка адресата уже легла на диск вместе с `hops`.
                    lp_wait: crate::link_budget::link_proof_wait(
                        RESOURCE_LINK_TTL_BASE,
                        crate::link_budget::hops_to(&dest_hash, None, Some(store)),
                    ),
                    identify_on_up: false,
                    to_propagation_node: false,
                },
            );
            info!(
                send_id = %waiter.send_id,
                dest = %hex::encode(dest_hash),
                link_id = %hex::encode(expected_link_id),
                attempts = attempt + 1,
                "R4b-integ-MISS: pathfinder resolved → large attach → direct-Link initiated"
            );
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id: waiter.send_id,
                    status: SendStatus::Sending,
                },
            );
            return;
        }
        Err(e) => {
            warn!(error = %e, outbox_id = waiter.outbox_id, has_attach,
                "build_lxmf_datapacket failed on resume");
            let _ = store.outbox_mark_dead(waiter.outbox_id, "resume build failed");
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id: waiter.send_id,
                    status: SendStatus::Failed {
                        reason: format!("build: {e}"),
                    },
                },
            );
            return;
        }
    };

    let now_ms = clock.unix_ms_i64();
    if let Err(e) = store.outbox_update_payload(waiter.outbox_id, &wire) {
        warn!(error = %e, outbox_id = waiter.outbox_id, "outbox_update_payload failed");
    }
    // MSGR-READ: sender-set wire-timestamp (тот же, что в build выше).
    if let Err(e) = store.outbox_set_lxmf_timestamp(waiter.outbox_id, timestamp) {
        warn!(error = %e, outbox_id = waiter.outbox_id,
            "set_lxmf_timestamp on resume failed");
    }
    // MSGR-REACT fresh-outbox-ts: сообщить UI Rust-exact ts.
    emit(
        events_tx,
        NodeEvent::OutboxLxmfTimestampSet {
            send_id: waiter.send_id.clone(),
            ts_f64: timestamp,
        },
    );
    match store.outbox_promote_to_in_flight(waiter.outbox_id) {
        Ok(true) => {}
        Ok(false) => warn!(
            outbox_id = waiter.outbox_id,
            "promote_to_in_flight on resume: row not in pending"
        ),
        Err(e) => warn!(error = %e, outbox_id = waiter.outbox_id,
            "promote_to_in_flight failed on resume"),
    }

    info!(
        send_id = %waiter.send_id,
        dest = %hex::encode(dest_hash),
        attempts = attempt + 1,
        has_attach,
        "pathfinder resolved — resuming send"
    );

    send_lxmf_now(
        waiter.send_id,
        waiter.outbox_id,
        dest_hash,
        wire,
        packet_hash,
        store,
        transport,
        events_tx,
        now_ms,
    )
    .await;
}

/// Доставить очередённые propagation-сообщения получателю `dest_hash`
/// (вызывается при его Announce, если узел — propagation-нода).
///
/// **PQ-BODY-1 P2-A.2 (Link+Resource):** раньше конверт уходил одним
/// `DataPacket`-broadcast'ом + оптимистичный `propagation_delete` сразу. Это
/// (1) не проходило для PQ ver=3 конверта (ML-KEM CT 1568B > single-packet MDU)
/// и (2) теряло сообщение при потере одного пакета (delete до подтверждения).
/// Теперь для каждого конверта инициируем **direct-Link** к получателю (он
/// онлайн — прислал Announce) и регистрируем [`PendingDeliveryLink`]; по его
/// `LinkProof` (LP-handler) заливаем конверт через **Resource**
/// (`start_send_delivery`), а хранимую запись удаляем **только по Resource-proof
/// получателя** (delete-on-proof). Нода конверт прочитать НЕ может (opaque
/// `0xC0`). Дедуп: пропускаем `transient_id`, уже находящиеся в полёте
/// (`pending_delivery_links` или `resource_links`-delivery), чтобы повторный
/// Announce не плодил дубль-Link'и.
async fn deliver_propagation_queue<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &min_identity::PublicIdentity,
    store: &mut min_store::Store,
    transport: &T,
    pending_delivery_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingDeliveryLink>,
) {
    let queued = match store.propagation_list_for_dest(&dest_hash) {
        Ok(q) if !q.is_empty() => q,
        Ok(_) => return,
        Err(e) => {
            warn!(error = %e, "propagation_list_for_dest failed");
            return;
        }
    };
    info!(
        dest = %hex::encode(dest_hash),
        n = queued.len(),
        "propagation delivery: recipient online, initiating Link+Resource per envelope"
    );
    for entry in queued {
        // Дедуп: конверт уже в полёте (Link ждёт LP) → не плодим второй Link
        // на повторный Announce. resource_links-фаза не под этой картой, но
        // TTL коротка и повторный Announce редок относительно передачи.
        if pending_delivery_links
            .values()
            .any(|p| p.transient_id == entry.transient_id)
        {
            continue;
        }
        // Direct-Link к delivery-dest получателя (тот же инициатор, что
        // upload-плечо P2-A.1, но цель — получатель, а не propagation-нода).
        let built_lr =
            crate::link_initiator::build_direct_link_request(dest_hash, recipient_pub.to_bytes());
        let expected_link_id = built_lr.pending.expected_link_id;
        transport.broadcast(built_lr.lr.to_bytes()).await;
        pending_delivery_links.insert(
            expected_link_id,
            PendingDeliveryLink {
                pending: built_lr.pending,
                envelope: entry.payload.clone(),
                transient_id: entry.transient_id.clone(),
                dest_hash,
                created_at: tokio::time::Instant::now(),
                // `PKT-F16`: доставка идёт с ноды получателю — расстояние до
                // него нода знает из его же announce, который её и разбудил.
                lp_wait: crate::link_budget::link_proof_wait(
                    RESOURCE_LINK_TTL_BASE,
                    crate::link_budget::hops_to(&dest_hash, None, Some(store)),
                ),
            },
        );
        info!(
            dest = %hex::encode(dest_hash),
            tid = %hex::encode(&entry.transient_id),
            link_id = %hex::encode(expected_link_id),
            "P2-A.2: propagation delivery → direct-Link initiated (Resource, delete-on-proof)"
        );
    }
}

/// `PKT-F10d` **G6**: `app_data` для announce propagation-destination'а.
///
/// Раньше здесь ехал `profile::encode` — визитка ПОЛЬЗОВАТЕЛЯ (имя, статус,
/// ML-KEM пре-ключ). Для адреса, на который заливают чужую почту, это были не
/// те поля: клиент не знал ни цены штампа (брал своё число из конфига, и нода,
/// поднявшая цену, молча отвергала его заливки), ни того, хранит ли узел почту
/// вообще. Пре-ключ на propagation-адресе к тому же бессмыслен: запечатывают
/// не ноде, а получателю.
fn propagation_app_data(
    cfg: &crate::config::PropagationConfig,
    node_name: &str,
    clock: Clock,
) -> Vec<u8> {
    crate::pn_announce::encode(
        cfg.enabled,
        clock.unix_secs_f64().max(0.0) as u64,
        cfg.stamp_cost,
        node_name,
    )
}

// ─────────────────────── `PKT-F10d` G1: клиентский синк ───────────────────────

/// Клиентское плечо: поднять Link к propagation-ноде ради «забери мою почту».
///
/// Направление here — обратное пушу: **клиент** инициирует Link, поэтому ноде
/// не нужен путь до получателя. Ровно это и было ценой G1: получатель, до
/// которого нода дотянуться не может (её LR теряется, он за односторонним
/// каналом), не получал хранимое вообще, хотя залить туда мог бы.
async fn begin_propagation_sync<T: Transport>(
    my_dest: [u8; ADDRESS_LEN],
    propagation_cfg: &crate::config::PropagationConfig,
    path_table: &PathTable,
    // `&mut`, а не `&`: `Store` не `Sync`, и общая ссылка на него не `Send` —
    // фьючер `node_loop`'а с такой ссылкой внутри не встал бы в `tokio::spawn`.
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    pending_sync_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingSyncLink>,
) {
    let no_node = |reason: &str| {
        emit(
            events_tx,
            NodeEvent::PropagationSyncState {
                status: crate::events::PropagationSyncStatus::NoNode {
                    reason: reason.to_string(),
                },
            },
        );
    };
    let Some(node_dest) = propagation_cfg.node_dest() else {
        no_node("propagation.node_dest_hex не задан");
        return;
    };
    let Some(entry) = path_table.get(&node_dest) else {
        // Путь к ноде неизвестен: её визитки ещё не слышали. Path-request
        // отсюда НЕ шлём — у нас нет ни identity ноды (нужен для LR), ни
        // повода считать, что она вообще существует.
        no_node("путь к propagation-ноде неизвестен (нет её визитки)");
        return;
    };
    // G6: нода могла объявить, что почту больше не хранит. Ходить к ней в
    // таком случае — тратить эфир на заведомый отказ.
    if let Some(pn) = crate::pn_announce::decode(&entry.app_data) {
        if !pn.enabled {
            no_node("нода объявила, что почту не хранит (PN app_data enabled=false)");
            return;
        }
    }
    let node_pub = entry.public_identity.clone();
    let built_lr = crate::link_initiator::build_direct_link_request(node_dest, node_pub.to_bytes());
    let expected_link_id = built_lr.pending.expected_link_id;
    transport.broadcast(built_lr.lr.to_bytes()).await;
    pending_sync_links.insert(
        expected_link_id,
        PendingSyncLink {
            pending: built_lr.pending,
            my_dest,
            created_at: tokio::time::Instant::now(),
            lp_wait: crate::link_budget::link_proof_wait(
                RESOURCE_LINK_TTL_BASE,
                crate::link_budget::hops_to(&node_dest, None, Some(store)),
            ),
        },
    );
    info!(
        node = %hex::encode(node_dest),
        link_id = %hex::encode(expected_link_id),
        "PKT-F10d G1: sync-Link к propagation-ноде инициирован"
    );
    emit(
        events_tx,
        NodeEvent::PropagationSyncState {
            status: crate::events::PropagationSyncStatus::Linking,
        },
    );
}

/// Отправить `/get`-запрос по живому sync-Link'у и запомнить `request_id`.
/// Возвращает `false`, если Link'а уже нет (ключа не достать).
async fn send_sync_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    req: &crate::propagation_sync::SyncRequest,
    link_registry: &crate::link_state::LinkRegistry,
    transport: &T,
    clock: Clock,
    sync_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
) -> bool {
    let (Some(dk), Some(session)) = (
        link_registry.derived_key(&link_id),
        link_registry.get(&link_id),
    ) else {
        return false;
    };
    let (pkt, request_id) = crate::link_state::build_request_packet(
        link_id,
        &dk,
        session.role.tx_dir(),
        clock.unix_secs_f64(),
        crate::propagation_sync::sync_path_hash(),
        Some(req.encode()),
    );
    transport.broadcast(pkt.to_bytes()).await;
    if let Some(state) = sync_links.get_mut(&link_id) {
        state.awaiting = request_id;
        // `PKT-F10d-G1-SYNC-NO-TIMEOUT`: окно ожидания отсчитывается от ухода
        // запроса, а не от подъёма Link'а — иначе вторая фаза (тела) досталась
        // бы уже потраченным бюджетом первой.
        state.awaiting_since = tokio::time::Instant::now();
    }
    true
}

/// Нода: проверить, что заявленный адрес принадлежит тому, кто назвался по
/// `LINKIDENTIFY`.
///
/// Сам по себе `dest_hash` в запросе — **заявление**. Вывести адрес из
/// доказанных 64 байт (`X25519 ‖ Ed25519`) нельзя: адрес PQ-привязанной
/// identity считается ВМЕСТЕ с ML-DSA-ключом, которого в `LINKIDENTIFY` нет
/// (та же граница, что у `PropagationGate::for_uploader`). Поэтому связка
/// «адрес ↔ ядро ключей» берётся оттуда, где она подписана автором, — из его
/// визитки: живая запись `path_table` либо её снимок `known_dest`.
/// Это тот же `RNS.Identity.recall`, которым пользуется `message_get_request`
/// у LXMF, только у нас он ещё и обязателен из-за ширины адреса.
///
/// Цена записана честно: клиент, чьей визитки нода никогда не слышала,
/// получит [`SyncStatus::NotFound`] и должен сначала анонсироваться. Обратной
/// достижимости это не требует — визитка идёт от клиента наружу, в ту же
/// сторону, что и его Link.
fn authorize_sync_dest(
    claimed: [u8; ADDRESS_LEN],
    verified_identity: Option<[u8; 64]>,
    path_table: &PathTable,
    store: &min_store::Store,
) -> crate::propagation_sync::SyncStatus {
    use crate::propagation_sync::SyncStatus;
    let Some(proven) = verified_identity else {
        return SyncStatus::NoIdentity;
    };
    let known: Option<[u8; 64]> = path_table
        .get(&claimed)
        .map(|e| e.public_identity.to_bytes())
        .or_else(|| {
            store
                .known_dest_get(claimed)
                .ok()
                .flatten()
                .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
                .map(|id| id.to_bytes())
        });
    match known {
        None => SyncStatus::NotFound,
        Some(core) if core == proven => SyncStatus::Ok,
        Some(_) => SyncStatus::NoAccess,
    }
}

/// Нода: обслужить `/get`-запрос клиента.
///
/// Тела **не** едут в RESPONSE: конверт весит килобайты (ML-KEM ct), а ответ —
/// один пакет. Каждый запрошенный конверт уходит отдельным **Resource поверх
/// того же Link'а** через [`ResourceLinkContext::start_send_delivery`], а
/// хранимая запись удаляется по его proof'у — тем же delete-on-proof, что и у
/// пуша (`P2-A.2`). Отдельной фазы `haves` (LXMF `:1450-1463`) поэтому нет:
/// подтверждение уже есть на транспортном уровне.
#[allow(clippy::too_many_arguments)]
async fn serve_sync_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    req: &min_packet::request::Request,
    link_registry: &crate::link_state::LinkRegistry,
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    // `&mut` по той же причине, что у `begin_propagation_sync`: `&Store` не `Send`.
    store: &mut min_store::Store,
    path_table: &PathTable,
    transport: &T,
) {
    use crate::propagation_sync::{
        SyncEntry, SyncOp, SyncRequest, SyncResponse, SyncStatus, MAX_SYNC_IDS, TRANSIENT_ID_LEN,
    };

    let (Some(dk), Some(session)) = (
        link_registry.derived_key(&link_id),
        link_registry.get(&link_id),
    ) else {
        return;
    };
    let dir = session.role.tx_dir();
    let our_role = match session.role {
        crate::link_state::LinkRole::Initiator => crate::events::LinkRole::Initiator,
        crate::link_state::LinkRole::Responder => crate::events::LinkRole::Responder,
    };
    let payload = req.data.clone().unwrap_or_default();

    let respond = |resp: SyncResponse| {
        crate::link_state::build_response_packet(link_id, &dk, dir, request_id, Some(resp.encode()))
    };

    let parsed = match SyncRequest::decode(&payload) {
        Ok(p) => p,
        Err(e) => {
            warn!(link_id = %hex::encode(link_id), error = %e,
                "PKT-F10d G1: /get payload не разобран");
            let op = SyncRequest::peek_op(&payload).unwrap_or(SyncOp::List);
            transport
                .broadcast(respond(SyncResponse::error(op, SyncStatus::InvalidData)).to_bytes())
                .await;
            return;
        }
    };

    let auth = authorize_sync_dest(
        parsed.dest_hash,
        link_registry.verified_identity(&link_id),
        path_table,
        store,
    );
    if auth != SyncStatus::Ok {
        warn!(
            link_id = %hex::encode(link_id),
            dest = %hex::encode(parsed.dest_hash),
            status = ?auth,
            "PKT-F10d G1: /get отклонён — владение адресом не доказано"
        );
        transport
            .broadcast(respond(SyncResponse::error(parsed.op, auth)).to_bytes())
            .await;
        return;
    }

    match parsed.op {
        SyncOp::List => {
            // `PKT-F10d-G1-SYNC-CAP`: то, что уже летит по этому Link'у, в
            // следующую страницу не попадает. Строку сносит только proof, а
            // список отсортирован по размеру — без этого фильтра повторный
            // `List` вернул бы ТЕ ЖЕ 16 записей, и продолжение синка топталось
            // бы на первой странице.
            let in_flight: std::collections::HashSet<Vec<u8>> = resource_links
                .get(&link_id)
                .map(|rctx| rctx.delivery_in_flight_ids().map(|t| t.to_vec()).collect())
                .unwrap_or_default();
            // Просим на `in_flight` больше: отфильтровать могут только их, и
            // тогда полная страница всё равно наберётся, если очередь глубже.
            let fetch_limit = MAX_SYNC_IDS.saturating_add(in_flight.len());
            let index = match store.propagation_index_for_dest(
                &parsed.dest_hash,
                TRANSIENT_ID_LEN,
                fetch_limit,
            ) {
                Ok(i) => i,
                Err(e) => {
                    warn!(error = %e, "PKT-F10d G1: propagation_index_for_dest failed");
                    transport
                        .broadcast(
                            respond(SyncResponse::error(SyncOp::List, SyncStatus::InvalidData))
                                .to_bytes(),
                        )
                        .await;
                    return;
                }
            };
            if index.skipped_foreign_width > 0 {
                // После cutover'а `0026_propagation_transient_id_cutover` таких
                // строк быть не должно вовсе: ненулевое значение = появился
                // новый продюсер чужой ширины (`PROP-SYNC-LEGACY-TID`).
                warn!(
                    skipped = index.skipped_foreign_width,
                    "PKT-F10d G1: строки очереди с чужой шириной transient_id — синк их не адресует"
                );
            }
            let entries: Vec<SyncEntry> = index
                .entries
                .iter()
                .filter(|(tid, _)| !in_flight.contains(tid))
                .filter_map(|(tid, size)| {
                    Some(SyncEntry {
                        transient_id: <[u8; TRANSIENT_ID_LEN]>::try_from(tid.as_slice()).ok()?,
                        size: (*size).clamp(0, u32::MAX as i64) as u32,
                    })
                })
                .take(MAX_SYNC_IDS)
                .collect();
            info!(
                link_id = %hex::encode(link_id),
                dest = %hex::encode(parsed.dest_hash),
                n = entries.len(),
                in_flight = in_flight.len(),
                "PKT-F10d G1: /get список отдан клиенту"
            );
            transport
                .broadcast(respond(SyncResponse::list(entries)).to_bytes())
                .await;
        }
        SyncOp::Want => {
            let mut to_send: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for tid in &parsed.want {
                match store.propagation_get_for_dest(tid, &parsed.dest_hash) {
                    Ok(Some(envelope)) => to_send.push((tid.to_vec(), envelope)),
                    Ok(None) => tracing::debug!(
                        tid = %hex::encode(tid),
                        "PKT-F10d G1: запрошенного конверта нет (или он чужой)"
                    ),
                    Err(e) => warn!(error = %e, "PKT-F10d G1: propagation_get_for_dest failed"),
                }
            }
            // Ответ уходит ДО тел: клиенту нужно знать, сколько ждать, а
            // Resource-ADV'ы после него — уже сама передача.
            transport
                .broadcast(respond(SyncResponse::accepted(to_send.len() as u16)).to_bytes())
                .await;

            let rctx = resource_links
                .entry(link_id)
                .or_insert_with(|| ResourceLinkContext::new(dk, link_id, our_role));
            rctx.set_rtt(link_registry.rtt(&link_id));
            for (tid, envelope) in to_send {
                match rctx.start_send_delivery(&envelope, &random4(), &random4(), tid.clone()) {
                    Ok((ctx, adv)) => {
                        let pkt = DataPacket::new_for_link(link_id, adv, ctx);
                        transport.broadcast(pkt.to_bytes()).await;
                        info!(
                            link_id = %hex::encode(link_id),
                            tid = %hex::encode(&tid),
                            "PKT-F10d G1: конверт отдан по клиентскому запросу (Resource, delete-on-proof)"
                        );
                    }
                    Err(e) => warn!(error = %e, tid = %hex::encode(&tid),
                        "PKT-F10d G1: start_send_delivery на sync-Link'е не собрался"),
                }
            }
        }
    }
}

/// Клиент: продвинуть синк по пришедшему RESPONSE.
async fn advance_sync_response<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    resp: &min_packet::request::Response,
    sync_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
    link_registry: &crate::link_state::LinkRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    clock: Clock,
) {
    use crate::events::PropagationSyncStatus;
    use crate::propagation_sync::{
        SyncOp, SyncRequest, SyncResponse, SyncStatus, MAX_SYNC_IDS, MAX_SYNC_ROUNDS,
    };

    let Some(state) = sync_links.get(&link_id) else {
        return;
    };
    if resp.request_id != state.awaiting {
        // Поздний ответ на прошлую фазу: без этой сверки он перезапустил бы
        // синк с начала (и так по кругу).
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "PKT-F10d G1: RESPONSE с чужим request_id — drop"
        );
        return;
    }
    let my_dest = state.my_dest;
    let fail = |reason: String| NodeEvent::PropagationSyncState {
        status: PropagationSyncStatus::Failed { reason },
    };

    let decoded = resp
        .response
        .as_deref()
        .ok_or_else(|| "нода ответила пустым телом".to_string())
        .and_then(|b| SyncResponse::decode(b).map_err(|e| e.to_string()));
    let parsed = match decoded {
        Ok(p) => p,
        Err(reason) => {
            sync_links.remove(&link_id);
            emit(events_tx, fail(reason));
            return;
        }
    };
    if parsed.status != SyncStatus::Ok {
        // `PKT-F10d-G1-NOTFOUND`: наружу уходит ДЕЙСТВИЕ, а не имя варианта.
        // `NotFound` в UI читался как «отказ без причины», хотя причина
        // известна точно и лечится анонсом. Машинное имя остаётся в логе.
        warn!(
            link_id = %hex::encode(link_id),
            status = ?parsed.status,
            "PKT-F10d G1: нода отказала в синке"
        );
        sync_links.remove(&link_id);
        emit(events_tx, fail(parsed.status.reason().to_string()));
        return;
    }

    match parsed.op {
        SyncOp::List => {
            let available = parsed.entries.len() as u32;
            // ПОЛНАЯ страница — единственный сигнал «возможно, есть ещё»:
            // поля «сколько осталось» на проводе нет (см. `MAX_SYNC_ROUNDS`).
            let page_was_full = parsed.entries.len() >= MAX_SYNC_IDS;
            let (want, is_continuation): (Vec<_>, bool) = {
                let Some(state) = sync_links.get(&link_id) else {
                    return;
                };
                (
                    parsed
                        .entries
                        .iter()
                        .map(|e| e.transient_id)
                        .filter(|tid| !state.requested.contains(tid))
                        .take(MAX_SYNC_IDS)
                        .collect(),
                    state.list_rounds > 0,
                )
            };
            if want.is_empty() {
                // Либо очередь пуста, либо нода повторила уже запрошенную
                // страницу (старая нода не исключает летящее) — в обоих
                // случаях просить нечего, и синк на этом закончен.
                sync_links.remove(&link_id);
                // Пустая страница-ПРОДОЛЖЕНИЕ — артефакт протокола, а не
                // новость: она приходит ровно тогда, когда глубина очереди
                // кратна потолку страницы, и «доступно 0» показалось бы в UI
                // сразу после успешно забранной почты. У ПЕРВОЙ страницы тот
                // же ноль — настоящая новость («для вас ничего нет»).
                if is_continuation && available == 0 {
                    return;
                }
                emit(
                    events_tx,
                    NodeEvent::PropagationSyncState {
                        status: PropagationSyncStatus::Offered {
                            available,
                            wanted: 0,
                        },
                    },
                );
                return;
            }
            let wanted = want.len() as u32;
            let req = SyncRequest::want(my_dest, want);
            if !send_sync_request(link_id, &req, link_registry, transport, clock, sync_links).await
            {
                sync_links.remove(&link_id);
                emit(events_tx, fail("Link исчез до запроса тел".into()));
                return;
            }
            if let Some(state) = sync_links.get_mut(&link_id) {
                // Запоминаем ровно то, что уехало на провод (`SyncRequest::want`
                // режет по своему потолку сам), иначе клиент считал бы
                // запрошенным то, чего не просил.
                //
                // Честная граница: если нода часть страницы отдать не смогла
                // (`start_send_delivery` не собрался, строку уже удалили), эти
                // id в ЭТОМ синке больше не запрашиваются. Какие именно —
                // сказать нечем: в ответе на `want` только счётчик
                // (`accepted`), без списка. Слепой сброс всей страницы против
                // ноды, которая летящее не исключает, означал бы повторный
                // запрос уже едущих тел. Не отданное уедет следующим синком.
                state.requested.extend(req.want.iter().copied());
                state.more_expected = page_was_full;
            }
            info!(
                available,
                wanted, page_was_full, "PKT-F10d G1: список получен → запрошены тела"
            );
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Offered { available, wanted },
                },
            );
        }
        SyncOp::Want => {
            info!(
                accepted = parsed.accepted,
                "PKT-F10d G1: нода приняла запрос тел — ждём Resource"
            );
            // `PKT-F10d-G1-SYNC-CAP`: тела уже едут Resource'ами и станут
            // обычными `LxmfReceived`. Если прошлая страница была полной,
            // очередь на ноде на этом не кончилась — просим следующую по тому
            // же Link'у, а не оставляем остаток до следующего вызова синка.
            //
            // Честная граница: следующая страница запрашивается по ответу на
            // `want`, а НЕ по приезду тел — дождаться их нечем, у входящего
            // Resource'а `transient_id` не написан. Значит запрос страницы
            // делит Link с передачами предыдущей, и на медленном интерфейсе
            // задержанный RESPONSE упрётся в общее окно `response_wait` (то же,
            // что ждали LinkProof): синк скажет `Failed`, хотя уже приехавшие
            // тела останутся. Сколько именно передач может лететь
            // одновременно — ограничивает [`MAX_SYNC_ROUNDS`].
            let (more, rounds) = match sync_links.get(&link_id) {
                Some(state) => (state.more_expected, state.list_rounds),
                None => return,
            };
            if !more {
                sync_links.remove(&link_id);
                return;
            }
            if rounds >= MAX_SYNC_ROUNDS {
                warn!(
                    rounds,
                    cap = MAX_SYNC_ROUNDS,
                    "PKT-F10d G1: потолок страниц одного синка — остаток заберёт следующий вызов"
                );
                sync_links.remove(&link_id);
                return;
            }
            // Счёт страниц ведётся ЗДЕСЬ, где страница реально запрашивается, а
            // не в List-арме. Плечо выбирается по `op` из ОТВЕТА ноды, то есть
            // по полю, которое нода заполняет сама: нода, отвечающая `op=Want`
            // и на список тоже, держала бы клиента в этом плече со счётчиком,
            // навсегда застрявшим на нуле, — и продолжение стало бы вечным.
            if let Some(state) = sync_links.get_mut(&link_id) {
                state.list_rounds = state.list_rounds.saturating_add(1);
            }
            let req = SyncRequest::list(my_dest);
            if !send_sync_request(link_id, &req, link_registry, transport, clock, sync_links).await
            {
                sync_links.remove(&link_id);
                emit(
                    events_tx,
                    fail("Link исчез до запроса следующей страницы".into()),
                );
                return;
            }
            info!(
                rounds,
                "PKT-F10d G1: страница была полной → запрошена следующая"
            );
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Requested,
                },
            );
        }
    }
}

/// Финальный шаг отправки: записать в proof_index, broadcast'нуть, эмитить
/// `Sending`. Caller отвечает за upfront-эмит `Queued` и DB-bookkeeping.
#[allow(clippy::too_many_arguments)]
async fn send_lxmf_now<T: Transport>(
    send_id: String,
    outbox_id: i64,
    dest_hash: [u8; ADDRESS_LEN],
    wire: Vec<u8>,
    packet_hash: [u8; 16],
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
) {
    if let Err(e) = store.proof_record_outgoing(packet_hash, outbox_id, dest_hash, now_ms) {
        warn!(error = %e, outbox_id, "proof_record_outgoing failed");
    }
    let receivers = transport.broadcast(wire).await;
    tracing::info!(
        outbox_id,
        send_id = %send_id,
        receivers,
        packet_hash = %hex::encode(packet_hash),
        "LXMF send broadcast"
    );
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Sending,
        },
    );
}

/// `PKT-F12-mtu-policy`: общий хвост приёма расшифрованного 1-1 тела —
/// один и тот же для ОБОИХ secure-путей: single-packet (`DecryptedApp` на
/// `CONTEXT_RATCHET`) и Resource поверх того же secure-Link'а.
///
/// Вынесено не ради красоты. Пути различаются ровно транспортом; всё, что
/// идёт после расшифровки — подтверждение доставки, relay канала, групповая
/// мета, спул при запертом DEK — обязано совпадать. Вторая инлайн-копия
/// разошлась бы с первой на ближайшей правке, и разошлась бы молча.
///
/// `rhash_hex` = `Some` только у Resource-плеча (UI матчит прогресс-бар
/// приёма против `ResourceReceiveProgress`); у single-packet его нет.
///
/// ACK не шлётся здесь, а копится в `pending_acks`: `encrypt_app` требует
/// owned `store`/`registry`, а на обоих сайтах они заняты обходом actions.
#[allow(clippy::too_many_arguments)]
async fn ingest_secure_app_body<T: Transport>(
    clock: Clock,
    plaintext: &[u8],
    peer_dest: [u8; ADDRESS_LEN],
    rhash_hex: Option<String>,
    me: &PrivateIdentity,
    path_table: &PathTable,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    group_registry: &mut crate::group_session::GroupRegistry,
    blocked_sends: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    background_delivery: bool,
    pending_acks: &mut Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])>,
) {
    // MSGR-DELIVERY: хэш ровно того подписанного wire'а, который хэшировал
    // отправитель.
    let msg_hash = min_identity::truncated_hash(plaintext);
    let Some(lxmf) = crate::handlers::ingest_link_lxmf(
        clock,
        plaintext,
        path_table,
        Some(store),
        me,
        background_delivery,
        rhash_hex,
    ) else {
        return;
    };
    // MSGR-DELIVERY (SIM-FIND-8): сообщение легло на диск (inbox либо
    // sealed-спул при запертом DEK) ⇒ подтверждаем. Условия: тело непустое
    // (meta — read/react/typing — в очереди отправителя не лежат), подпись
    // проверена, и это не сам ACK (иначе петля подтверждений).
    let is_body = !(lxmf.content.is_empty() && lxmf.title.is_empty());
    if is_body && lxmf.verified && lxmf.delivery_ack.is_none() {
        pending_acks.push((peer_dest, msg_hash));
    }
    let relay_pkts = prepare_relay_packets(clock, &lxmf, store, me);
    let consumed = handle_incoming_group_meta(
        clock,
        events_tx,
        store,
        me,
        transport,
        path_table,
        group_registry,
        &lxmf,
        blocked_sends,
    )
    .await;
    if !consumed {
        // FT-net4 bug-2/7: спулилось (locked-DEK, фон) ⇒ нотиф вместо
        // LxmfReceived (drain эмитит на unlock).
        if let Some(src) = lxmf.spooled_sender {
            emit(
                events_tx,
                NodeEvent::BackgroundMessageSpooled { source_hash: src },
            );
        } else {
            emit_lxmf_or_apply_receipt(clock, events_tx, store, me, lxmf);
        }
    }
    broadcast_relay_packets(relay_pkts, transport).await;
}

/// MSGR-GROUP G-S1: если incoming channel-post содержит `rel_from`, и
/// мы — owner соответствующего roster'а — re-fan'им post на остальных
/// member'ов (кроме self и rel_from). Sender-verify уже сделан на стороне
/// `emit_lxmf_or_apply_receipt` (source==owner_identity); здесь — только
/// rel_from-membership check + transport.broadcast.
/// SYNC-фаза relay: подготовить список wire-bytes для broadcast. Store
/// `!Send`, поэтому всё, что требует ссылку на него, делается до .await.
#[allow(clippy::type_complexity)]
fn prepare_relay_packets(
    clock: Clock,
    lxmf: &crate::events::LxmfOutcome,
    store: &min_store::Store,
    me: &PrivateIdentity,
) -> Vec<Vec<u8>> {
    let Some(roster_id_hex) = lxmf.channel_id.as_deref() else {
        return Vec::new();
    };
    let Some(rel_from_hex) = lxmf.relayed_from.as_deref() else {
        return Vec::new();
    };
    if roster_id_hex.len() != 32 || rel_from_hex.len() != 64 {
        return Vec::new();
    }
    let mut rid = [0u8; 16];
    for i in 0..16 {
        match u8::from_str_radix(&roster_id_hex[i * 2..i * 2 + 2], 16) {
            Ok(b) => rid[i] = b,
            Err(_) => return Vec::new(),
        }
    }
    let me_identity = me.public().to_bytes();
    let row = match store.roster_get(&rid) {
        Ok(Some(r)) => r,
        _ => return Vec::new(),
    };
    // S8c: owner_identity хранится как 2016B hybrid; membership-match идёт по
    // core-префиксу [..64] (стабилен в 64B-core и 2016B-hybrid). Адресация —
    // отдельно, по полному hybrid (см. relay-loop ниже).
    if row.owner_identity.get(..64) != Some(&me_identity[..]) {
        return Vec::new();
    }
    // rel_from = 32B Ed25519 verifying-key автора (REL_FROM_HEX_LEN=64 hex,
    // guard выше). Membership-match идёт по Ed25519-половине member_identity
    // (core-layout = X25519[0..32] || Ed25519[32..64]); Ed25519-pub
    // однозначно идентифицирует члена.
    let mut rel_from_bytes = [0u8; 32];
    for i in 0..32 {
        match u8::from_str_radix(&rel_from_hex[i * 2..i * 2 + 2], 16) {
            Ok(b) => rel_from_bytes[i] = b,
            Err(_) => return Vec::new(),
        }
    }
    let members = match store.roster_list_members(&rid) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "relay: roster_list_members failed");
            return Vec::new();
        }
    };
    // rel_from обязан быть реальным member'ом (forge защита). Сверяем
    // 32B Ed25519 против Ed25519-половины member_identity ([32..64] core).
    if !members
        .iter()
        .any(|m| m.member_identity.get(32..64) == Some(&rel_from_bytes[..]))
    {
        warn!(roster = %roster_id_hex, "relay: rel_from ∉ members — drop");
        return Vec::new();
    }
    // A-S4-group-wire S3 (D4): owner-only модерация канала — если автор
    // заблокирован в этом roster, НЕ ретранслируем пост (block-check ДО
    // re-fan-out). Ошибка чтения block-таблицы ⇒ fail-closed drop (как и
    // прочие store-ошибки в этой функции).
    match store.roster_is_blocked(&rid, &rel_from_bytes) {
        Ok(true) => {
            warn!(roster = %roster_id_hex, "relay: автор заблокирован owner'ом — drop");
            return Vec::new();
        }
        Ok(false) => {}
        Err(e) => {
            warn!(error = %e, "relay: roster_is_blocked failed — drop");
            return Vec::new();
        }
    }
    let timestamp = clock.unix_secs_f64();

    let mut out = Vec::new();
    for member in members {
        // Пропускаем себя (owner, 64B core) и автора (rel_from, 32B Ed25519
        // против [32..64]) — им post не ретранслируем.
        if member.member_identity.get(..64) == Some(&me_identity[..])
            || member.member_identity.get(32..64) == Some(&rel_from_bytes[..])
        {
            continue;
        }
        // S8c: member_identity = hybrid (2016B) ⇒ BOUND ⇒ dest = binding-адрес,
        // на котором член реально слушает.
        let member_pub =
            match min_identity::PublicIdentity::from_hybrid_bytes(&member.member_identity) {
                Ok(p) => p,
                Err(e) => {
                    warn!(error = %e, "relay: member identity invalid");
                    continue;
                }
            };
        let dest = match min_identity::Destination::single_input(&member_pub, "lxmf", &["delivery"])
        {
            Ok(d) => d,
            Err(e) => {
                warn!(error = %e, "relay: dest build failed");
                continue;
            }
        };
        let lxmf_bytes = min_lxmf::build_channel_post_relayed(
            me,
            dest.hash,
            timestamp,
            &lxmf.content,
            roster_id_hex,
            rel_from_hex,
        );
        let envelope = min_crypto::encrypt(&member_pub, &lxmf_bytes);
        let packet = min_packet::DataPacket::new(dest.hash, envelope, min_packet::CONTEXT_NONE);
        out.push(packet.to_bytes());
    }
    out
}

/// ASYNC-фаза: broadcast подготовленных пакетов. Не держит ссылку на Store.
async fn broadcast_relay_packets<T: Transport>(packets: Vec<Vec<u8>>, transport: &T) {
    for p in packets {
        // Observability: relay-форвард к 0 пиров = dead-end. `QUEUE-2`: тот же
        // класс и тот же различитель, что у оппортунистического хинта —
        // «дальше некому» и «дальше не влезло» лечатся по-разному, а без
        // дельты дропов выглядели одинаково.
        let dropped_before = transport.dropped_frames();
        let sent = transport.broadcast(p).await;
        if sent == 0 {
            let delta = transport.dropped_frames().saturating_sub(dropped_before);
            tracing::debug!(
                dropped = delta,
                why = explain_zero_sent(delta),
                "relay forward reached 0 peers (dead-end)"
            );
        }
    }
}

/// MSGR-EDITDEL B4: общий обработчик SendEdit/SendDelete. `new_content=Some`
/// ⇒ edit, `None` ⇒ delete. HIT-only first cut: при path-miss эмитим
/// SendStatus::Failed(reason="no path"). Параллельно apply'им к нашему
/// outbox-row через `outbox_set_edit`/`outbox_set_deleted` — owner-side
/// зеркало того, что recipient получит через B3 dispatcher.
#[allow(clippy::too_many_arguments)]
async fn handle_send_edit_or_delete<T: Transport>(
    clock: Clock,
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    target_ts_f64: f64,
    new_content: Option<String>,
    me: &PrivateIdentity,
    path_table: &PathTable,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
) {
    let now_ms = clock.unix_ms_i64();
    // Self-apply к нашему outbox первым (UX: пользователь видит «(ред.)»
    // мгновенно, даже если path-miss — это его собственное намерение).
    if let Some(text) = new_content.as_deref() {
        if let Err(e) =
            store.outbox_set_edit(recipient_hash, target_ts_f64, text.as_bytes(), now_ms)
        {
            warn!(error = %e, "outbox_set_edit self-apply failed");
        }
    } else if let Err(e) = store.outbox_set_deleted(recipient_hash, target_ts_f64, now_ms) {
        warn!(error = %e, "outbox_set_deleted self-apply failed");
    }

    let Some(path_entry) = path_table.get(&recipient_hash) else {
        warn!(
            send_id = %send_id,
            dest = %hex::encode(recipient_hash),
            "edit/delete: no path — MISS resume = carry"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "no path".into(),
                },
            },
        );
        return;
    };
    let recipient_pub = path_entry.public_identity.clone();
    let timestamp = clock.unix_secs_f64();

    let built = if let Some(text) = new_content.as_deref() {
        crate::sender::build_lxmf_edit_datapacket(
            me,
            &recipient_pub,
            recipient_hash,
            timestamp,
            target_ts_f64,
            text,
        )
    } else {
        crate::sender::build_lxmf_delete_datapacket(
            me,
            &recipient_pub,
            recipient_hash,
            timestamp,
            target_ts_f64,
        )
    };

    let (wire, _packet_hash) = match built {
        Ok(t) => t,
        Err(e) => {
            warn!(error = ?e, "edit/delete builder failed");
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: format!("{e:?}"),
                    },
                },
            );
            return;
        }
    };
    let receivers = transport.broadcast(wire).await;
    tracing::info!(
        send_id = %send_id,
        receivers,
        kind = if new_content.is_some() { "edit" } else { "delete" },
        "edit/delete broadcast"
    );
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Sending,
        },
    );
}

/// R4b-integ: 4 случайных байта для `prefix_random`/`resource_random`
/// (`ResourceSender::new` — `RANDOM_HASH=4`/`MAPHASH=4`). Collision →
/// caller перегенерирует (retry≤2, advisor R4a-инвариант).
fn random4() -> [u8; 4] {
    use rand::RngCore;
    let mut r = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut r);
    r
}

/// Сгенерировать `send_id` для replay'нутой строки без зафиксированного
/// идентификатора (legacy schema v1 row). Префикс `snd-replay-` отличает
/// от FFI-сгенерированных `snd-` в Phase 3a — caller на Kotlin может
/// игнорировать receipt'ы, send_id которых он не клал в map отслеживания.
pub(crate) fn generate_replay_send_id() -> String {
    use rand::RngCore;
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut rnd = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut rnd);
    format!("snd-replay-{unix_ms}-{}", hex::encode(rnd))
}

/// Обработать одну outbox-строку: pустой payload (path-miss row после
/// рестарта — title+content не сохранены) → mark_dead + Failed; сырой
/// LXMF wire (resource-строка, transfer прерван рестартом —
/// R4b-integ-restart) → mark_dead + Failed; иначе
/// promote → proof_record_outgoing → broadcast → emit Sending.
async fn process_outbox_row<T: Transport>(
    clock: Clock,
    entry: min_store::outbox::OutboxEntry,
    send_id: String,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
) {
    if entry.payload.is_empty() {
        warn!(
            outbox_id = entry.id,
            send_id = %send_id,
            dest = %hex::encode(entry.dest_hash),
            "outbox replay: empty payload (path-miss row after restart) — marking dead"
        );
        if let Err(e) = store.outbox_mark_dead(entry.id, "payload lost after restart") {
            warn!(error = %e, outbox_id = entry.id, "mark_dead failed during replay");
        }
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "lost-during-resolution".to_string(),
                },
            },
        );
        return;
    }
    // R4b-integ-restart: resource-строка держит СЫРОЙ LXMF wire (payload
    // начинается с dest_hash — by construction `assemble_signed_wire`;
    // DataPacket wire несёт dest на [2..18]). Его нельзя replay'нуть
    // broadcast'ом: на wire уйдёт мусорный «пакет» с фиктивным
    // packet_hash, а строка зависнет in_flight навсегда. Fail-closed:
    // mark_dead + честный Failed (зеркало empty-payload MISS-строк).
    let is_raw_lxmf_row = entry.payload.get(..entry.dest_hash.len()) == Some(&entry.dest_hash[..]);
    // R4b-replay-gate-envelope: propagation-конверт (`0xC0||ver||dest_hash||…`
    // из `try_pq_offline_propagation`) тоже живёт
    // in_flight во время Resource-upload'а и точно так же не replay'ится
    // broadcast'ом. Дискриминатор by construction: header парсится И dest
    // совпадает со строкой (никаких магических смещений — parse_envelope_outer).
    let is_envelope_row = min_crypto::propagation::parse_envelope_outer(&entry.payload)
        .map(|outer| outer.dest_hash == entry.dest_hash)
        .unwrap_or(false);
    if is_raw_lxmf_row || is_envelope_row {
        warn!(
            outbox_id = entry.id,
            send_id = %send_id,
            len = entry.payload.len(),
            dest = %hex::encode(entry.dest_hash),
            kind = if is_raw_lxmf_row { "raw-LXMF" } else { "propagation-envelope" },
            "outbox replay: resource row (transfer interrupted by \
             restart) — marking dead"
        );
        if let Err(e) = store.outbox_mark_dead(entry.id, "resource transfer interrupted by restart")
        {
            warn!(error = %e, outbox_id = entry.id, "mark_dead failed during replay");
        }
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "resource-transfer-interrupted".to_string(),
                },
            },
        );
        return;
    }

    let packet_hash = match min_packet::compute_packet_hash(&entry.payload) {
        Some(h) => h,
        None => {
            warn!(
                outbox_id = entry.id,
                "outbox replay: compute_packet_hash failed — marking dead"
            );
            let _ = store.outbox_mark_dead(entry.id, "malformed payload");
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: "malformed-payload".to_string(),
                    },
                },
            );
            return;
        }
    };

    match store.outbox_promote_to_in_flight(entry.id) {
        Ok(true) => {}
        Ok(false) => {
            tracing::debug!(
                outbox_id = entry.id,
                "outbox replay: row не в pending — пропуск"
            );
            return;
        }
        Err(e) => {
            warn!(error = %e, outbox_id = entry.id,
                "outbox_promote_to_in_flight failed during replay");
            return;
        }
    }

    let now_ms = clock.unix_ms_i64();
    send_lxmf_now(
        send_id,
        entry.id,
        entry.dest_hash,
        entry.payload,
        packet_hash,
        store,
        transport,
        events_tx,
        now_ms,
    )
    .await;
}

/// Startup-replay: вызывается после `warm_up_path_table`, до главного
/// `select!`. Resurrect всех `in_flight` → `pending`, потом list первые
/// 256 pending+due строк и processing каждой. Эмитит `Queued` per row,
/// чтобы Kotlin-сторона увидела рестарт-замысел через `recv_event`.
async fn replay_outbox_at_startup<T: Transport>(
    clock: Clock,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
) {
    let now_ms = clock.unix_ms_i64();
    let resurrected = match store.outbox_resurrect_in_flight(now_ms) {
        Ok(n) => n,
        Err(e) => {
            warn!(error = %e, "outbox_resurrect_in_flight failed");
            0
        }
    };
    if resurrected > 0 {
        info!(
            resurrected,
            "outbox replay: reset in_flight rows to pending"
        );
    }

    let entries = match store.outbox_list_pending(now_ms, 256) {
        Ok(e) => e,
        Err(e) => {
            warn!(error = %e, "outbox_list_pending failed on startup");
            return;
        }
    };
    if entries.is_empty() {
        return;
    }
    info!(
        count = entries.len(),
        "outbox replay: processing pending rows"
    );

    for entry in entries {
        let send_id = match &entry.send_id {
            Some(s) => s.clone(),
            None => {
                // Schema v1 row (без send_id) — генерируем и persist'им.
                let s = generate_replay_send_id();
                let _ = store.outbox_set_send_id(entry.id, &s);
                s
            }
        };
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id: send_id.clone(),
                status: SendStatus::Queued,
            },
        );
        process_outbox_row(clock, entry, send_id, store, transport, events_tx).await;
    }
}

/// `A5-PULL-STARTS-ON-A-TIMER`: есть ли придержанный адресат, по которому
/// подтяжка ещё НЕ идёт.
///
/// Это условие включения быстрого двигателя ([`BLOCKED_SEND_PULL_KICK`]) и
/// одновременно его выключатель: как только по каждому придержанному пиру
/// подтяжка запущена, делать двигателю нечего, арм гаснет и повторных
/// `prekey_wanted_mark` в Store не случается. Возврат `true` после падения
/// подтяжки по `PQ_BUNDLE_PULL_TTL` — это не учащение эфира: ритм перезапусков
/// задаёт TTL (30 с), а не этот пол.
fn blocked_send_needs_pull(
    blocked: &HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    pulls: &HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
) -> bool {
    blocked
        .keys()
        .any(|peer| !pulls.values().any(|p| p.peer == *peer))
}

/// `ANNOUNCE-A5`: двигатель очереди придержанных отправок.
///
/// [`send_opportunistic`] умеет только придержать — карты подтяжек у неё нет;
/// если никто не тянет бандл, очередь лежит вечно (так и сломался QR-invite:
/// сканер держал токен владельцу, а повода подтянуть у него не было — он ещё
/// не член группы).
///
/// `A5-PULL-STARTS-ON-A-TIMER`: раньше этот код жил внутри арма
/// `kp_req_retry_tick` и потому стартовал не при постановке в очередь, а на
/// первом тике — через `KP_REQ_RETRY_INTERVAL`. Замер
/// (`docs/e2e-convergence.md`) показал, что на это уходило **86.7%** времени
/// сходимости многоузловых сцен, хотя сама подтяжка на loopback занимает
/// миллисекунды: в приложении столько же ждало каждое первое сообщение новому
/// собеседнику. Теперь двигатель свой и быстрый, а частота повтора `kp_req`
/// осталась прежней.
async fn drive_blocked_sends<T: Transport>(
    blocked_sends: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    path_table: &PathTable,
    // `&mut`, а не `&`: `Store` не `Sync` (см. `begin_propagation_sync`).
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
) {
    for peer in blocked_sends.keys().copied().collect::<Vec<_>>() {
        match pq_readiness(&peer, path_table, store) {
            PqReadiness::NeedsBundle(core_pub) => {
                // Придержанная очередь — это наши исходящие.
                let noted = note_prekey_intent(store, peer, PullIntent::ToSend);
                initiate_bundle_pull(
                    peer,
                    core_pub,
                    PqBundleWant::Verify,
                    noted,
                    transport,
                    bundle_pulls,
                    events_tx,
                )
                .await;
            }
            // Пир привязан по другому поводу, а очередь осталась — выпускаем её
            // здесь (арм `PqBundleBound` уже не сработает).
            PqReadiness::Bound(bound_pub) => {
                if let Some(queued) = blocked_sends.remove(&peer) {
                    for wire in queued {
                        send_opportunistic(
                            transport,
                            peer,
                            &bound_pub,
                            &wire,
                            blocked_sends,
                            events_tx,
                        )
                        .await;
                    }
                }
            }
            // Путь к пиру потерян — держать нечего.
            //
            // `QUEUE-1`, второй сайт класса: `remove` уничтожал очередь молча,
            // и «путь пропал, очередь была пуста» не отличалось от «путь
            // пропал, выбросили восемь приглашений». Считаем ДО удаления и
            // считаем отправки, а не пиров.
            PqReadiness::Unknown => {
                if let Some(queued) = blocked_sends.remove(&peer) {
                    if !queued.is_empty() {
                        if let Some(sink) = events_tx {
                            sink.note_opportunistic_dropped_no_path(queued.len());
                        }
                        tracing::warn!(
                            dest_hash = %hex::encode(peer),
                            dropped = queued.len(),
                            "QUEUE-1: путь к пиру потерян — придержанные отправки ПОТЕРЯНЫ"
                        );
                    }
                }
            }
        }
    }
}

/// REFACTOR-2: best-effort opportunistic LXMF hint send. Encrypts the already
/// signed LXMF bytes to `recipient_pub` (AES-256-CBC envelope via
/// `min_crypto::encrypt`), wraps in a `DataPacket{dest, CONTEXT_NONE}` and
/// hands it to the transport for broadcast. Per-site tracing stays at the
/// call-site so it can carry site-specific fields (group/peer/role/etc).
async fn send_opportunistic<T: Transport>(
    transport: &T,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    signed_lxmf: &[u8],
    blocked: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    events_tx: &Option<EventSink>,
) -> OpportunisticSend {
    // ANNOUNCE-A5, fail-closed: адресату, известному только по слим-визитке,
    // отправить нельзя ФИЗИЧЕСКИ, а не «нежелательно». `min_crypto::encrypt`
    // солит HKDF значением `recipient.hash()`, и у core-only identity это хеш
    // core-ключей, а не адрес: получатель солит своим настоящим хешем и
    // получает другой ключ ⇒ AEAD-тег не сходится. До A5 такого состояния не
    // существовало (ключи приезжали в визитке), поэтому проверки не было —
    // и без неё каждый такой вызов клал в эфир заведомо не открываемый пакет.
    // Кто может — тянет бандл и повторяет (см. тик повтора `kp_req`).
    if !recipient_pub.is_pq_bound() {
        // Придерживаем: у оппортунистических потоков (групповая мета,
        // app-сообщения группы, квитанции) повтора нет вообще, и «пропустить»
        // значило бы терять первое сообщение каждому новому собеседнику —
        // то есть приглашение в группу. Очередь разбирается на
        // `PqBundleBound`, когда шифровать станет чем.
        // `QUEUE-3`: глубина на пира была капнута с самого начала, а число
        // пиров — нет. Новому адресату отказываем, а не вытесняем старого:
        // у придержанных отправок durable-двойника НЕТ (в отличие от
        // `pending_secure_send`), поэтому вытеснение уничтожало бы уже
        // принятую в работу очередь ради ещё не принятой.
        if !blocked.contains_key(&dest_hash) && blocked.len() >= MAX_BLOCKED_SEND_PEERS {
            if let Some(sink) = events_tx {
                sink.note_opportunistic_dropped_overflow();
            }
            tracing::warn!(
                dest_hash = %hex::encode(dest_hash),
                peers = blocked.len(),
                cap = MAX_BLOCKED_SEND_PEERS,
                "QUEUE-3: очередь придержанных полна ПО ЧИСЛУ АДРЕСАТОВ — \
                 отправка ПОТЕРЯНА"
            );
            return OpportunisticSend::Dropped;
        }
        let q = blocked.entry(dest_hash).or_default();
        // `QUEUE-1`: раньше здесь стоял `if` БЕЗ `else`, и переполнение молча
        // роняло отправку — тот же `debug!` с тем же `held`, тот же `false`.
        // Кап осознан (`MAX_BLOCKED_SENDS_PER_PEER`), недостаёт различителя.
        if q.len() >= MAX_BLOCKED_SENDS_PER_PEER {
            if let Some(sink) = events_tx {
                sink.note_opportunistic_dropped_overflow();
            }
            tracing::warn!(
                dest_hash = %hex::encode(dest_hash),
                held = q.len(),
                cap = MAX_BLOCKED_SENDS_PER_PEER,
                "QUEUE-1: очередь придержанных к пиру полна — отправка ПОТЕРЯНА \
                 (повтора у этого потока нет)"
            );
            return OpportunisticSend::Dropped;
        }
        q.push(signed_lxmf.to_vec());
        tracing::debug!(
            dest_hash = %hex::encode(dest_hash),
            held = q.len(),
            "A5: адресат без PQ-бандла — отправка придержана до привязки"
        );
        return OpportunisticSend::Held;
    }
    let envelope = min_crypto::encrypt(recipient_pub, signed_lxmf);
    let pkt = DataPacket::new(dest_hash, envelope, min_packet::CONTEXT_NONE);
    let wire = pkt.to_bytes();
    // GROUP-WIRE-NO-SIZE-GATE: до этой правки opportunistic-путь звал
    // `to_bytes()` и НЕ проверял размерный бюджет ни разу — весь групповой
    // трафик (app-msg, Welcome, Commit, kp_resp) уезжал за MTU молча.
    // Замерено: короткий групповой текст («hello mesh») = 422 Б, потолок текста
    // в одном пакете — ровно 63 байта (`ORIGINATOR_WIRE_MAX` = 475), Welcome
    // 2-члена — 847 Б. Числа не заморожены комментарием: их пинит
    // `tests/group_wire_size_gate.rs` (`GROUP-WIRE-SIZE-GATE-STALE-432`).
    //
    // Почему warn, а не отказ: превышение здесь — не потеря. Наши транспорты
    // его переживают (TCP — HDLC-кадр любой длины; BLE — своя фрагментация,
    // `ble::fragment`, потолок сборки 64 КиБ), потерей оно становится только
    // на RNS-интерфейсе с жёстким MTU 500 (LoRa/RNode). Уронить отправку
    // значило бы отказать пользователю в обычном групповом сообщении — то же
    // решение и по той же причине, что `sender::pack_observed` на 1-1 пути.
    // Нарезка крупного группового трафика Resource'ом — отдельный слайс.
    if let Err(e) = min_packet::mtu::ensure_relayable(&wire) {
        tracing::warn!(
            dest_hash = %hex::encode(dest_hash),
            len = e.len,
            budget = e.max,
            "GROUP-WIRE-NO-SIZE-GATE: opportunistic-пакет за размерным бюджетом — \
             пройдёт по TCP/BLE, но не по RNS-интерфейсу с MTU 500"
        );
    }
    // Observability (silent-drop класс, ср. HDLC frame-loss): broadcast
    // возвращает число пиров, кому кадр удалось положить в очередь. `sent==0`
    // = best-effort хинт ушёл в никуда. Не ошибка (реальные сообщения идут
    // через reliable outbox), но ПОЧЕМУ именно ноль — вопрос с разными
    // лечениями, и до `QUEUE-2` он оставался без ответа.
    let dropped_before = transport.dropped_frames();
    let sent = transport.broadcast(wire).await;
    if sent == 0 {
        let delta = transport.dropped_frames().saturating_sub(dropped_before);
        tracing::debug!(
            dest_hash = %hex::encode(dest_hash),
            dropped = delta,
            why = explain_zero_sent(delta),
            "opportunistic hint reached 0 peers (best-effort, no reliable path used)"
        );
    }
    OpportunisticSend::Sent
}

/// `QUEUE-3`: удержать быструю очередь 1-1 в двух потолках перед вставкой
/// `recipient`. Возвращает, сколько сообщений вытеснено.
///
/// **Вытесняем, а не отказываем** — и это безопасно по замеру, а не по вкусу:
/// durable-строка outbox'а пишется РАНЬШЕ постановки в RAM (вместе с
/// `msg_hash`), поэтому вытесненное уедет медленным путём через `outbox_tick`.
/// Ровно то же и по той же цене уже делает `SECURE_SEND_ESTABLISH_TTL`-эвикт.
/// Свежая отправка при этом важнее старой: её пользователь делает прямо
/// сейчас.
///
/// Жертва выбирается по **самой ранней постановке в очередь**, а не по порядку
/// обхода `HashMap`: обход недетерминирован (`SIM-FIND-2`), и вытеснение по
/// нему было бы невоспроизводимо от прогона к прогону.
fn enforce_secure_send_caps(
    pending: &mut HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>>,
    recipient: [u8; ADDRESS_LEN],
) -> usize {
    let mut evicted = 0usize;
    if !pending.contains_key(&recipient) && pending.len() >= MAX_PENDING_SECURE_SEND_PEERS {
        let victim = pending
            .iter()
            .filter_map(|(d, q)| q.iter().map(|i| i.enqueued_at).min().map(|t| (*d, t)))
            .min_by_key(|(_, t)| *t)
            .map(|(d, _)| d);
        if let Some(v) = victim {
            let n = pending.remove(&v).map_or(0, |q| q.len());
            evicted += n;
            warn!(
                victim = %hex::encode(v),
                evicted = n,
                cap = MAX_PENDING_SECURE_SEND_PEERS,
                "QUEUE-3: быстрая очередь 1-1 переполнена по числу адресатов — \
                 самый старый вытеснен на durable-путь"
            );
        }
    }
    let queue = pending.entry(recipient).or_default();
    while queue.len() >= MAX_PENDING_SECURE_SEND_PER_PEER {
        queue.remove(0);
        evicted += 1;
        warn!(
            dest = %hex::encode(recipient),
            cap = MAX_PENDING_SECURE_SEND_PER_PEER,
            "QUEUE-3: быстрая очередь к адресату полна — самое старое сообщение \
             вытеснено на durable-путь"
        );
    }
    evicted
}

/// `QUEUE-2`: почему `broadcast` не дошёл ни до кого.
///
/// `sent == 0` само по себе не отвечает ни на что: «соседей нет», «очереди
/// всех линков полны» и «ifaces мертвы» выглядят одинаково, а лечатся
/// по-разному — первое ждёт announce, второе разгрузки, третье перезапуска
/// радио. Различитель берётся дельтой [`Transport::dropped_frames`] вокруг
/// самой отправки: транспорт, который что-то отбросил, только что об этом
/// сказал.
///
/// Прибор работает ровно настолько, насколько его реализуют транспорты —
/// поэтому BLE и получил свой счётчик в этом же слайсе, а `AutoInterface`
/// объявил свой ноль явно.
fn explain_zero_sent(dropped_delta: u64) -> &'static str {
    if dropped_delta > 0 {
        "очереди линков переполнены — кадр отброшен транспортом"
    } else {
        "ни одного живого соседа (транспорт ничего не отбрасывал)"
    }
}

/// `QUEUE-1`: исход оппортунистической отправки. Раньше был `bool`, и это
/// врало НЕ ТОЛЬКО в логе.
///
/// Групповой fan-out (`NodeCommand::SendGroupMessage`) считал `false` как
/// «придержано» и по ненулевому счётчику выставлял `SendStatus::Queued`,
/// который уезжает в UI. То есть выброшенная переполнением копия показывалась
/// пользователю как «в очереди» — отказ, неотличимый от успеха, доезжающий до
/// экрана. Три исхода вместо двух существуют ради этого различения, а не ради
/// красоты сигнатуры.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpportunisticSend {
    /// Кадр отдан транспорту (сколько пиров его приняли — отдельный вопрос,
    /// см. `sent == 0` выше).
    Sent,
    /// Придержан до подтяжки PQ-бандла; уедет на `PqBundleBound`.
    Held,
    /// Потерян. Повтора у оппортунистических потоков нет.
    Dropped,
}

/// `QUEUE-1`: очередь придержанных отправок теряла сообщения молча в ДВУХ
/// местах, и ни одно из них не исполнялось ни одним тестом — грепом по
/// `crates/min-node/tests/` покрытия `blocked_sends` не было вовсе. То есть
/// ноль потерь в отчётах означал «различить нечем», а не «потерь нет».
#[cfg(test)]
mod queue1_blocked_send_drops {
    use super::{
        drive_blocked_sends, send_opportunistic, EventSink, Metrics, OpportunisticSend,
        MAX_BLOCKED_SENDS_PER_PEER,
    };
    use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN};
    use min_path::PathTable;
    use min_transport::{Transport, TransportAddr, TransportEvent};
    use std::collections::HashMap;
    use std::sync::Arc;

    struct NullTransport;
    impl Transport for NullTransport {
        async fn broadcast(&self, _b: Vec<u8>) -> usize {
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
            1
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    /// Адресат, известный ТОЛЬКО по core-ключам: ровно то состояние, ради
    /// которого очередь придержанных и существует (`ANNOUNCE-A5`).
    fn core_only_peer() -> ([u8; ADDRESS_LEN], PublicIdentity) {
        let id = PrivateIdentity::generate();
        let core = id.public().to_bytes();
        let core_only = PublicIdentity::from_bytes(&core[..]).unwrap();
        assert!(
            !core_only.is_pq_bound(),
            "предусловие сцены: адресат обязан быть НЕ привязан, иначе ветка \
             придержки не исполняется вовсе"
        );
        (id.public().hash(), core_only)
    }

    fn sink_with_metrics() -> (Option<EventSink>, Arc<Metrics>) {
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let metrics = Arc::new(Metrics::default());
        (
            Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics))),
            metrics,
        )
    }

    /// Девятая отправка исчезала неотличимо от восьмой: тот же `debug!`, тот
    /// же `held`, тот же `false`. Контрольная рука здесь обязательна — без
    /// проверки, что ВОСЬМАЯ ещё `Held`, счётчик, считающий вообще всё, был бы
    /// неотличим от счётчика переполнения.
    #[tokio::test]
    async fn overflow_is_counted_and_the_last_fitting_send_is_still_held() {
        let (dest, peer) = core_only_peer();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let t = NullTransport;

        let mut held = 0usize;
        let mut dropped = 0usize;
        for i in 0..=MAX_BLOCKED_SENDS_PER_PEER {
            let outcome =
                send_opportunistic(&t, dest, &peer, &[i as u8; 32], &mut blocked, &events_tx).await;
            // Контрольная рука: пока кап не выбран, исход обязан быть `Held`.
            if i < MAX_BLOCKED_SENDS_PER_PEER {
                assert_eq!(
                    outcome,
                    OpportunisticSend::Held,
                    "отправка #{i} влезала в кап {MAX_BLOCKED_SENDS_PER_PEER}, \
                     но исход не `Held`"
                );
            }
            match outcome {
                OpportunisticSend::Held => held += 1,
                OpportunisticSend::Dropped => dropped += 1,
                OpportunisticSend::Sent => panic!("core-only адресат не может уехать в эфир"),
            }
        }

        assert_eq!((held, dropped), (MAX_BLOCKED_SENDS_PER_PEER, 1));
        let m = metrics.snapshot();
        assert_eq!(m.opportunistic_dropped_overflow, 1);
        assert_eq!(
            m.opportunistic_dropped_no_path, 0,
            "переполнение не должно попадать в счётчик потери пути — иначе две \
             причины, лечащиеся по-разному, снова сольются"
        );
        assert_eq!(
            blocked.get(&dest).map(Vec::len),
            Some(MAX_BLOCKED_SENDS_PER_PEER),
            "выброшенная отправка не должна оказаться в очереди"
        );
    }

    /// Второй сайт того же класса, этажом выше: путь к пиру пропал ⇒
    /// `drive_blocked_sends` уничтожал очередь `remove`'ом молча.
    #[tokio::test]
    async fn queue_death_by_lost_path_counts_sends_not_peers() {
        let (dest, peer) = core_only_peer();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let t = NullTransport;

        for i in 0..3u8 {
            send_opportunistic(&t, dest, &peer, &[i; 32], &mut blocked, &events_tx).await;
        }
        assert_eq!(blocked.get(&dest).map(Vec::len), Some(3));

        // Пустые таблица путей и store ⇒ `PqReadiness::Unknown`: о пире не
        // известно ничего, держать нечего.
        let path_table = PathTable::new();
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut bundle_pulls = HashMap::new();
        drive_blocked_sends(
            &mut blocked,
            &mut bundle_pulls,
            &path_table,
            &mut store,
            &t,
            &events_tx,
        )
        .await;

        assert!(blocked.is_empty(), "очередь обязана быть снята");
        let m = metrics.snapshot();
        assert_eq!(
            m.opportunistic_dropped_no_path, 3,
            "считать надо ОТПРАВКИ, а не пиров: иначе «потеряли одну» и \
             «потеряли три» неотличимы"
        );
        assert_eq!(m.opportunistic_dropped_overflow, 0);
    }

    /// `QUEUE-3`: глубина очереди на пира была капнута, а ЧИСЛО ПИРОВ — нет,
    /// то есть реальная граница карты была `8 × |адресатов| × кадр`.
    #[tokio::test]
    async fn blocked_sends_is_capped_by_peer_count_too() {
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let t = NullTransport;

        // Ровно кап разных адресатов — все обязаны пройти.
        for _ in 0..super::MAX_BLOCKED_SEND_PEERS {
            let (dest, peer) = core_only_peer();
            assert_eq!(
                send_opportunistic(&t, dest, &peer, b"x", &mut blocked, &events_tx).await,
                OpportunisticSend::Held
            );
        }
        assert_eq!(blocked.len(), super::MAX_BLOCKED_SEND_PEERS);
        assert_eq!(metrics.snapshot().opportunistic_dropped_overflow, 0);

        // Следующий НОВЫЙ адресат не влезает. Отказ, а не вытеснение: у
        // придержанных отправок durable-двойника нет, и вытеснение уничтожило
        // бы уже принятую очередь ради ещё не принятой.
        let (extra, extra_pub) = core_only_peer();
        assert_eq!(
            send_opportunistic(&t, extra, &extra_pub, b"x", &mut blocked, &events_tx).await,
            OpportunisticSend::Dropped
        );
        assert_eq!(blocked.len(), super::MAX_BLOCKED_SEND_PEERS);
        assert_eq!(metrics.snapshot().opportunistic_dropped_overflow, 1);

        // Контрольная рука: адресат, УЖЕ имеющий очередь, каптом по числу
        // пиров не задет — иначе кап заодно ломал бы штатный первый контакт.
        let existing = *blocked.keys().next().unwrap();
        let (_, some_pub) = core_only_peer();
        assert_eq!(
            send_opportunistic(&t, existing, &some_pub, b"y", &mut blocked, &events_tx).await,
            OpportunisticSend::Held
        );
    }

    /// Контрольная рука к предыдущему: путь пропал, но держать было нечего.
    /// Без неё счётчик, срабатывающий на каждый `Unknown`, прошёл бы тест.
    #[tokio::test]
    async fn lost_path_with_empty_queue_is_not_a_loss() {
        let (dest, _peer) = core_only_peer();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        blocked.insert(dest, Vec::new());

        let path_table = PathTable::new();
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut bundle_pulls = HashMap::new();
        drive_blocked_sends(
            &mut blocked,
            &mut bundle_pulls,
            &path_table,
            &mut store,
            &NullTransport,
            &events_tx,
        )
        .await;

        assert!(blocked.is_empty());
        assert_eq!(metrics.snapshot().opportunistic_dropped_no_path, 0);
    }

    // ---- `QUEUE-3`: потолки быстрой очереди 1-1 (единственная карта узла,
    // держащая plaintext-тела) ----

    use super::{
        enforce_secure_send_caps, PendingSecureSend, MAX_PENDING_SECURE_SEND_PEERS,
        MAX_PENDING_SECURE_SEND_PER_PEER,
    };

    fn queued(at: tokio::time::Instant) -> PendingSecureSend {
        PendingSecureSend {
            send_id: String::new(),
            outbox_id: 1,
            title: Vec::new(),
            content: Vec::new(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            enqueued_at: at,
            wire_ts: 0.0,
        }
    }

    /// Жертва — САМАЯ СТАРАЯ по постановке, а не первая попавшаяся в обходе
    /// `HashMap`: обход недетерминирован (`SIM-FIND-2`), и вытеснение по нему
    /// было бы невоспроизводимо от прогона к прогону.
    #[tokio::test(start_paused = true)]
    async fn secure_send_peer_cap_evicts_the_oldest_not_an_arbitrary_one() {
        let mut pending: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> = HashMap::new();
        let mut oldest = None;
        for i in 0..MAX_PENDING_SECURE_SEND_PEERS {
            let d = [i as u8; ADDRESS_LEN];
            if i == 0 {
                oldest = Some(d);
            }
            pending.insert(d, vec![queued(tokio::time::Instant::now())]);
            tokio::time::advance(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(pending.len(), MAX_PENDING_SECURE_SEND_PEERS);

        let newcomer = [0xFE; ADDRESS_LEN];
        let evicted = enforce_secure_send_caps(&mut pending, newcomer);

        assert_eq!(evicted, 1);
        assert!(
            !pending.contains_key(&oldest.unwrap()),
            "вытеснен должен быть САМЫЙ РАННИЙ по времени постановки"
        );
        assert_eq!(pending.len(), MAX_PENDING_SECURE_SEND_PEERS);
    }

    /// Контрольная рука: под капом не вытесняется ничего. Без неё кап,
    /// срабатывающий всегда, был бы неотличим от корректного.
    #[tokio::test(start_paused = true)]
    async fn secure_send_under_the_cap_evicts_nothing() {
        let mut pending: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> = HashMap::new();
        for i in 0..MAX_PENDING_SECURE_SEND_PEERS - 1 {
            pending.insert(
                [i as u8; ADDRESS_LEN],
                vec![queued(tokio::time::Instant::now())],
            );
        }
        let evicted = enforce_secure_send_caps(&mut pending, [0xFE; ADDRESS_LEN]);
        assert_eq!(evicted, 0);
        assert_eq!(pending.len(), MAX_PENDING_SECURE_SEND_PEERS);
    }

    /// Вторая ось того же капа — глубина на одного адресата.
    #[tokio::test(start_paused = true)]
    async fn secure_send_per_peer_cap_holds_the_newest() {
        let dest = [0x77; ADDRESS_LEN];
        let mut pending: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> = HashMap::new();
        let q = pending.entry(dest).or_default();
        for _ in 0..MAX_PENDING_SECURE_SEND_PER_PEER {
            q.push(queued(tokio::time::Instant::now()));
        }

        let evicted = enforce_secure_send_caps(&mut pending, dest);

        assert_eq!(evicted, 1);
        assert_eq!(
            pending[&dest].len(),
            MAX_PENDING_SECURE_SEND_PER_PEER - 1,
            "место под входящее сообщение обязано освободиться"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::ttl_deadline;
    use crate::clock::Clock;
    use min_identity::ADDRESS_LEN;

    #[test]
    fn ttl_deadline_none_never_expires() {
        assert_eq!(ttl_deadline(1_000, None), None);
    }

    #[test]
    fn ttl_deadline_some_is_now_plus_secs_in_ms() {
        // 3600s → +3_600_000ms (from-send, своя копия).
        assert_eq!(ttl_deadline(1_000, Some(3600)), Some(3_601_000));
    }

    #[test]
    fn ttl_deadline_zero_is_immediate() {
        // Some(0) = «сжечь сразу»: дедлайн == now → sweep (строгий `<`)
        // удалит на следующем тике после now. Граничный, но валидный.
        assert_eq!(ttl_deadline(5_000, Some(0)), Some(5_000));
    }

    // PROD-OBS-CRASH Part 2 — emit() считает rx/tx/dropped/spooled по варианту.
    #[test]
    fn emit_counts_metrics_by_variant() {
        use super::{emit, EventSink, Metrics};
        use crate::events::{NodeEvent, SendStatus};
        use std::sync::Arc;
        use tokio::sync::mpsc;

        // events-полоса capacity=1 ⇒ второй LxmfReceived переполнит (dropped).
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
        let (receipts_tx, _receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = Arc::new(Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

        let rx_event = || NodeEvent::LxmfReceived {
            source_hash: [0x33; ADDRESS_LEN],
            timestamp: 1.0,
            title: Vec::new(),
            content: b"hi".to_vec(),
            verified: true,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            resource_rhash_hex: None,
            via_relay: false,
        };

        // tx + spooled идут в reliable-полосу (unbounded) — не дропаются.
        emit(
            &sink,
            NodeEvent::SendReceipt {
                send_id: "s1".into(),
                status: SendStatus::Sending,
            },
        );
        emit(
            &sink,
            NodeEvent::BackgroundMessageSpooled {
                source_hash: [0x44; ADDRESS_LEN],
            },
        );
        // Не-Sending receipt не должен инкрементить tx.
        emit(
            &sink,
            NodeEvent::SendReceipt {
                send_id: "s1".into(),
                status: SendStatus::Queued,
            },
        );
        // Первый rx помещается, второй переполняет events-полосу.
        emit(&sink, rx_event());
        emit(&sink, rx_event());

        let m = metrics.snapshot();
        assert_eq!(m.rx, 2, "оба LxmfReceived считаются как rx (до try_send)");
        assert_eq!(m.tx, 1, "только SendStatus::Sending = tx");
        assert_eq!(m.spooled, 1, "BackgroundMessageSpooled = spooled");
        assert_eq!(m.dropped, 1, "второй rx переполнил bounded events-полосу");
    }

    // FT-net4 bug-2/7 — drain_inbound_spool (private, тесты в crate).
    #[test]
    fn drain_inbound_spool_moves_to_inbox_and_clears() {
        let me = min_identity::PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let rec = crate::spool::SpoolRecord {
            source_hash: [0x11; ADDRESS_LEN],
            title: Some(b"T".to_vec()),
            content: b"drained body".to_vec(),
            received_at: min_store::now_ms(),
            ttl_secs: None,
            reply_quote: Some(b"q".to_vec()),
            lxmf_timestamp: 1.5,
            // FT-net4 follow-up: запись с inline-картинкой дренится без ошибки.
            image: Some(("image/png".to_string(), vec![1, 2, 3])),
            file: None,
            msg_hash: Some([0xD1; 16]),
        };
        let sealed = crate::spool::seal_to_self(&me.public(), &rec);
        store.spool_append(&sealed, rec.received_at).unwrap();
        assert_eq!(store.spool_count().unwrap(), 1);

        let events = super::drain_inbound_spool_sync(&store, &me);
        assert_eq!(
            events.len(),
            1,
            "drain вернул событие для перенесённой строки"
        );

        let inbox = store.inbox_list(10).unwrap();
        assert_eq!(inbox.len(), 1, "drain перенёс запись в inbox");
        assert_eq!(inbox[0].content, b"drained body");
        assert_eq!(store.spool_count().unwrap(), 0, "spool опустошён");
    }

    #[test]
    fn drain_skips_corrupt_row_keeps_others() {
        let me = min_identity::PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        // Битая строка (не валидный sealed-blob) — drain должен её удалить,
        // не блокируя доставку валидной.
        store.spool_append(b"garbage-not-sealed", 1_000).unwrap();
        let rec = crate::spool::SpoolRecord {
            source_hash: [0x22; ADDRESS_LEN],
            title: None,
            content: b"good".to_vec(),
            received_at: 2_000,
            ttl_secs: None,
            reply_quote: None,
            lxmf_timestamp: 2.0,
            image: None,
            file: None,
            msg_hash: Some([0xD2; 16]),
        };
        let sealed = crate::spool::seal_to_self(&me.public(), &rec);
        store.spool_append(&sealed, rec.received_at).unwrap();
        assert_eq!(store.spool_count().unwrap(), 2);

        let events = super::drain_inbound_spool_sync(&store, &me);
        assert_eq!(events.len(), 1, "только валидная строка дала событие");

        assert_eq!(
            store.spool_count().unwrap(),
            0,
            "обе строки убраны из spool"
        );
        let inbox = store.inbox_list(10).unwrap();
        assert_eq!(inbox.len(), 1, "только валидная строка доставлена");
        assert_eq!(inbox[0].content, b"good");
    }

    // C1: drain большого спула не паникует и сохраняет порядок (FIFO по
    // spool-id). Это sync-часть, что уходит в spawn_blocking — тест гоняет её
    // напрямую (blocking-обёртку не проверяем: она — тонкий spawn_blocking +
    // emit, требует tokio-рантайма и ничего не меняет в семантике drain'а).
    #[test]
    fn drain_large_spool_preserves_order_no_panic() {
        let me = min_identity::PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let count = 64usize;
        for i in 0..count {
            let rec = crate::spool::SpoolRecord {
                source_hash: [0x33; ADDRESS_LEN],
                title: None,
                content: format!("msg-{i:03}").into_bytes(),
                received_at: 1_000 + i as i64,
                ttl_secs: None,
                reply_quote: None,
                lxmf_timestamp: i as f64,
                image: None,
                file: None,
                // Разный хэш на строку — иначе дедуп схлопнул бы их в одну.
                msg_hash: Some([i as u8; 16]),
            };
            let sealed = crate::spool::seal_to_self(&me.public(), &rec);
            store.spool_append(&sealed, rec.received_at).unwrap();
        }
        assert_eq!(store.spool_count().unwrap(), count as i64);

        let events = super::drain_inbound_spool_sync(&store, &me);

        assert_eq!(events.len(), count, "каждая строка дала ровно одно событие");
        for (i, ev) in events.iter().enumerate() {
            let super::NodeEvent::LxmfReceived { content, .. } = ev else {
                panic!("ожидался LxmfReceived, получено {ev:?}");
            };
            assert_eq!(
                content,
                format!("msg-{i:03}").as_bytes(),
                "порядок drain'а FIFO сохранён на позиции {i}"
            );
        }
        assert_eq!(store.spool_count().unwrap(), 0, "spool опустошён");
        assert_eq!(store.inbox_list(128).unwrap().len(), count);
    }

    // MSGR-CHANNEL C-S2 — channel-post dispatcher unit tests.
    // emit_lxmf_or_apply_receipt — private, поэтому тесты сидят рядом
    // (тот же crate). Тест прокачивает только sender-verify ветку
    // (drain rx — ChannelPostReceived должен прийти; forged sender →
    // ничего; unknown roster → ничего).

    use super::emit_lxmf_or_apply_receipt;
    use super::EventSink;
    use crate::events::LxmfOutcome;
    use crate::NodeEvent;
    use min_identity::PrivateIdentity;
    use min_store::roster::RosterPolicy;
    use tokio::sync::mpsc;

    /// MSGR-DELIVERY: meta-LXMF «доставлено» — пустые content/title,
    /// verified (SEC-5 обнулил бы ack на неверифицированном).
    fn fake_outcome_delivery_ack(
        source_hash: [u8; ADDRESS_LEN],
        msg_hash: [u8; min_lxmf::DELIVERY_ACK_LEN],
    ) -> LxmfOutcome {
        let mut o = fake_outcome_channel(source_hash, "", b"");
        o.channel_id = None;
        o.content = Vec::new();
        o.delivery_ack = Some(msg_hash);
        o
    }

    fn fake_outcome_channel(
        source_hash: [u8; ADDRESS_LEN],
        roster_id_hex: &str,
        content: &[u8],
    ) -> LxmfOutcome {
        LxmfOutcome {
            source_hash,
            timestamp: 1.0,
            title: Vec::new(),
            content: content.to_vec(),
            verified: true,
            reply_quote: None,
            delivery_ack: None,
            image: None,
            files: Vec::new(),
            read_to: None,
            reaction: None,
            channel_id: Some(roster_id_hex.to_string()),
            edit_ref: None,
            delete_target_ts: None,
            relayed_from: None,
            typing: false,
            roster_leave: None,
            roster_remove: None,
            kp_request: false,
            kp_response: None,
            mls_welcome: None,
            mls_welcome_owner_override: None,
            welcome_owner_sig: None,
            mls_commit: None,
            group_msg: None,
            welcome_relay: None,
            mls_left: None,
            mls_kicked: None,
            qr_invite_token: None,
            noss: None,
            ss_taken: false,
            role_change: None,
            member_block: None,
            resource_rhash_hex: None,
            via_relay: false,
            spooled_sender: None,
            duplicate: false,
        }
    }

    // A-S4-group-wire S2.5: channel-relay rel_from = 32B Ed25519 (64 hex).
    // Регрессионный пин против пред-существующего дефекта: rel_from слался
    // 2016B-hybrid hex (4032 char) → parse дропал → relay мёртв; а 64-char
    // rel_from вызывал бы slice-OOB panic в (старом) `for i in 0..64`.
    #[test]
    fn channel_relay_rel_from_32b_no_panic_and_attributes() {
        let owner = PrivateIdentity::generate();
        let author = PrivateIdentity::generate();
        let other1 = PrivateIdentity::generate();
        let other2 = PrivateIdentity::generate();

        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner.public_hybrid_bytes(), "ch", RosterPolicy::Channel, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);
        for (i, m) in [&author, &other1, &other2].iter().enumerate() {
            store
                .roster_add_member(
                    &rid,
                    &m.public_hybrid_bytes(),
                    min_store::roster::RosterRole::Member,
                    2 + i as i64,
                )
                .unwrap();
        }

        // rel_from = 32B Ed25519 автора (64 hex) — канон после фикса S2.5.
        let author_hex = hex::encode(author.public().sign_pub_bytes());
        let mut lxmf = fake_outcome_channel([7u8; ADDRESS_LEN], &rid_hex, b"relayed hello");
        lxmf.relayed_from = Some(author_hex.clone());

        // No panic + re-fanout на остальных members (КРОМЕ owner и author).
        let pkts = super::prepare_relay_packets(Clock::real(), &lxmf, &store, &owner);
        assert_eq!(
            pkts.len(),
            2,
            "owner re-fans на other1+other2 (исключая self+author)",
        );

        // Атрибуция доезжает: каждый пакет расшифровывается одним из other-
        // членов и несёт rel_from=author + content byte-exact + owner-подпись.
        let mut decoded = 0;
        for pkt_bytes in &pkts {
            let pkt = min_packet::DataPacket::from_bytes(pkt_bytes).expect("DataPacket");
            for recip in [&other1, &other2] {
                if let Ok(plain) = min_crypto::decrypt(recip, &pkt.encrypted_token) {
                    let parsed = min_lxmf::parse(&plain).expect("parse relayed");
                    assert_eq!(parsed.relayed_from.as_deref(), Some(author_hex.as_str()));
                    assert_eq!(parsed.channel_id.as_deref(), Some(rid_hex.as_str()));
                    assert_eq!(parsed.content, b"relayed hello");
                    min_lxmf::verify(&parsed, &owner.public(), &plain).expect("owner-signed");
                    decoded += 1;
                }
            }
        }
        assert_eq!(decoded, 2, "оба relay-пакета расшифрованы и атрибутированы");
    }

    #[test]
    fn channel_relay_forged_rel_from_not_member_dropped() {
        // forge-защита цела после S2.5: rel_from не-член → пустой relay.
        let owner = PrivateIdentity::generate();
        let member = PrivateIdentity::generate();
        let outsider = PrivateIdentity::generate();

        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner.public_hybrid_bytes(), "ch", RosterPolicy::Channel, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);
        store
            .roster_add_member(
                &rid,
                &member.public_hybrid_bytes(),
                min_store::roster::RosterRole::Member,
                2,
            )
            .unwrap();

        let mut lxmf = fake_outcome_channel([7u8; ADDRESS_LEN], &rid_hex, b"x");
        lxmf.relayed_from = Some(hex::encode(outsider.public().sign_pub_bytes()));
        assert!(
            super::prepare_relay_packets(Clock::real(), &lxmf, &store, &owner).is_empty(),
            "rel_from ∉ members ⇒ no relay (forge-protection)",
        );
    }

    #[test]
    fn channel_relay_blocked_author_not_refanned() {
        // A-S4-group-wire S3 (D4): owner блокирует автора → re-fanout пуст;
        // unblock возвращает ретрансляцию.
        let owner = PrivateIdentity::generate();
        let author = PrivateIdentity::generate();
        let other = PrivateIdentity::generate();

        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner.public_hybrid_bytes(), "ch", RosterPolicy::Channel, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);
        for (i, m) in [&author, &other].iter().enumerate() {
            store
                .roster_add_member(
                    &rid,
                    &m.public_hybrid_bytes(),
                    min_store::roster::RosterRole::Member,
                    2 + i as i64,
                )
                .unwrap();
        }

        let author_ed = author.public().sign_pub_bytes();
        let mut lxmf = fake_outcome_channel([7u8; ADDRESS_LEN], &rid_hex, b"blocked post");
        lxmf.relayed_from = Some(hex::encode(author_ed));

        // Sanity: до блока пост ретранслируется на `other`.
        assert_eq!(
            super::prepare_relay_packets(Clock::real(), &lxmf, &store, &owner).len(),
            1,
            "до блока — re-fanout на other",
        );

        // Owner блокирует автора → re-fanout пуст (block-check ДО fan-out).
        store.roster_block_author(&rid, &author_ed, 100).unwrap();
        assert!(
            super::prepare_relay_packets(Clock::real(), &lxmf, &store, &owner).is_empty(),
            "заблокированный автор не ретранслируется (S3 owner-модерация)",
        );

        // Unblock → ретрансляция восстановлена.
        store.roster_unblock_author(&rid, &author_ed).unwrap();
        assert_eq!(
            super::prepare_relay_packets(Clock::real(), &lxmf, &store, &owner).len(),
            1,
            "после unblock — re-fanout снова на other",
        );
    }

    /// GROUP-leave-wire S2: empty-meta outcome.
    fn fake_outcome_roster_leave(
        source_hash: [u8; ADDRESS_LEN],
        roster_id_hex: &str,
        verified: bool,
    ) -> LxmfOutcome {
        LxmfOutcome {
            source_hash,
            timestamp: 1.0,
            title: Vec::new(),
            content: Vec::new(),
            verified,
            reply_quote: None,
            delivery_ack: None,
            image: None,
            files: Vec::new(),
            read_to: None,
            reaction: None,
            channel_id: None,
            edit_ref: None,
            delete_target_ts: None,
            relayed_from: None,
            typing: false,
            roster_leave: Some(roster_id_hex.to_string()),
            roster_remove: None,
            kp_request: false,
            kp_response: None,
            mls_welcome: None,
            mls_welcome_owner_override: None,
            welcome_owner_sig: None,
            mls_commit: None,
            group_msg: None,
            welcome_relay: None,
            mls_left: None,
            mls_kicked: None,
            qr_invite_token: None,
            noss: None,
            ss_taken: false,
            role_change: None,
            member_block: None,
            resource_rhash_hex: None,
            via_relay: false,
            spooled_sender: None,
            duplicate: false,
        }
    }

    /// GROUP-remove-wire S2: empty-meta outcome.
    fn fake_outcome_roster_remove(
        source_hash: [u8; ADDRESS_LEN],
        roster_id_hex: &str,
        member_identity_hex: &str,
    ) -> LxmfOutcome {
        LxmfOutcome {
            source_hash,
            timestamp: 1.0,
            title: Vec::new(),
            content: Vec::new(),
            verified: true,
            reply_quote: None,
            delivery_ack: None,
            image: None,
            files: Vec::new(),
            read_to: None,
            reaction: None,
            channel_id: None,
            edit_ref: None,
            delete_target_ts: None,
            relayed_from: None,
            typing: false,
            roster_leave: None,
            roster_remove: Some(min_lxmf::RosterRemoveRef {
                roster_id_hex: roster_id_hex.to_string(),
                member_identity_hex: member_identity_hex.to_string(),
            }),
            kp_request: false,
            kp_response: None,
            mls_welcome: None,
            mls_welcome_owner_override: None,
            welcome_owner_sig: None,
            mls_commit: None,
            group_msg: None,
            welcome_relay: None,
            mls_left: None,
            mls_kicked: None,
            qr_invite_token: None,
            noss: None,
            ss_taken: false,
            role_change: None,
            member_block: None,
            resource_rhash_hex: None,
            via_relay: false,
            spooled_sender: None,
            duplicate: false,
        }
    }

    #[test]
    fn channel_post_with_valid_owner_sender_emits_event() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "test", RosterPolicy::Channel, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // source_hash = LXMF delivery-dest владельца (python-LXMF compat),
        // не identity-hash — owner-verify сверяет именно dest-hash.
        let owner_dest =
            min_identity::Destination::single_input(&owner.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash;
        let outcome = fake_outcome_channel(owner_dest, &rid_hex, b"hello");
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        let ev = rx.try_recv().expect("должно прийти событие");
        match ev {
            NodeEvent::ChannelPostReceived {
                roster_id_hex,
                source_hash,
                content,
                ..
            } => {
                assert_eq!(roster_id_hex, rid_hex);
                assert_eq!(source_hash, owner_dest);
                assert_eq!(content, b"hello");
            }
            other => panic!("ожидали ChannelPostReceived, получили {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "должно быть ровно одно событие");
    }

    /// MSGR-DELIVERY: очередь сдаётся ТОЛЬКО по TTL. Контракт
    /// `retry::next_backoff` (None после MAX_ATTEMPTS) здесь намеренно не
    /// применяется — иначе 7-дневная очередь умирала бы через ~5 часов.
    #[test]
    fn delivery_backoff_grows_and_never_gives_up() {
        let first = super::delivery_backoff_ms(1);
        let later = super::delivery_backoff_ms(4);
        assert!(
            first > 0 && later > first,
            "backoff растёт: {first} → {later}"
        );
        let cap = min_store::retry::MAX.as_millis() as i64;
        for attempts in [min_store::retry::MAX_ATTEMPTS, 1_000, u32::MAX] {
            let ms = super::delivery_backoff_ms(attempts);
            assert_eq!(
                ms, cap,
                "после исчерпания попыток идём потолочным интервалом, а не сдаёмся",
            );
        }
    }

    #[test]
    fn queue_ttl_boundary_is_inclusive() {
        let p = super::DeliveryPolicy::from_config(&crate::config::OutboxConfig {
            tick_interval_secs: 10,
            unacked_deadline_secs: 30,
            queue_ttl_secs: 60,
            offline_handoff_after_attempts: 1,
            redrive_on_announce: Default::default(),
        });
        assert_eq!(p.ack_deadline_at(1_000), 31_000);
        assert!(!p.queue_expired(0, 59_999));
        assert!(p.queue_expired(0, 60_000));
    }

    /// MSGR-DELIVERY (SIM-FIND-8): входящий ACK переводит строку очереди в
    /// «доставлено» и адресует событие нужному пузырю по `send_id`.
    /// Дубль ACK'а статус не меняет (идемпотентность класса SIM-FIND-4).
    #[test]
    fn delivery_ack_marks_row_delivered_and_is_idempotent() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = [0x42u8; ADDRESS_LEN];
        let msg_hash = [0x9Fu8; 16];
        let id = store
            .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id: "snd-1",
                dest_hash: peer,
                payload: &[],
                title: None,
                content: b"hi",
                now_ms: 1_000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: None,
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
            })
            .unwrap();
        store
            .outbox_set_retry_frame(id, b"ct", 2, &msg_hash)
            .unwrap();
        store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();

        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let sink = Some(EventSink::test(tx.clone()));
        let outcome = fake_outcome_delivery_ack(peer, msg_hash);
        emit_lxmf_or_apply_receipt(Clock::real(), &sink, &store, &me, outcome);

        match rx.try_recv().expect("должно прийти событие") {
            NodeEvent::SendReceipt { send_id, status } => {
                assert_eq!(send_id, "snd-1");
                assert!(matches!(status, crate::SendStatus::Delivered { .. }));
            }
            other => panic!("ожидали SendReceipt, получили {other:?}"),
        }
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            min_store::outbox::Status::DeliveredLxmf,
        );

        // Дубль: статус тот же, откатов нет.
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &sink,
            &store,
            &me,
            fake_outcome_delivery_ack(peer, msg_hash),
        );
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            min_store::outbox::Status::DeliveredLxmf,
        );
    }

    /// ACK на неизвестный хэш (строку вычистил retention / чужое подтверждение)
    /// — тихий no-op, без события и без паники.
    #[test]
    fn delivery_ack_for_unknown_hash_is_silent_noop() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            fake_outcome_delivery_ack([0x11u8; ADDRESS_LEN], [0xEEu8; min_lxmf::DELIVERY_ACK_LEN]),
        );
        assert!(rx.try_recv().is_err(), "события быть не должно");
    }

    #[test]
    fn channel_post_with_forged_sender_silently_dropped() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "t", RosterPolicy::Channel, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);
        let attacker = PrivateIdentity::generate();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // attacker.hash != owner.hash, но channel_id корректен — forge.
        let outcome = fake_outcome_channel(attacker.public().hash(), &rid_hex, b"evil");
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(
            rx.try_recv().is_err(),
            "forged sender ⇒ silent drop, НЕ ChannelPostReceived и НЕ LxmfReceived"
        );
    }

    #[test]
    fn channel_post_for_unknown_roster_silently_dropped() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // Roster в store нет.
        let outcome = fake_outcome_channel([7u8; ADDRESS_LEN], "00".repeat(16).as_str(), b"x");
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(rx.try_recv().is_err(), "неизвестный roster ⇒ silent drop");
    }

    #[test]
    fn channel_post_with_invalid_hex_silently_dropped() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome =
            fake_outcome_channel([7u8; ADDRESS_LEN], "not-hex-32-char-zzzzzzzzzzzzzzz", b"x");
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(rx.try_recv().is_err());
    }

    // ---------------- GROUP-leave-wire / GROUP-remove-wire S2 ----------------

    /// owner получает leave от member'а — member пропадает из roster_members.
    #[test]
    fn roster_leave_owner_removes_member_emits_left() {
        let owner = PrivateIdentity::generate();
        let member = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let member_id = member.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        store
            .roster_add_member(
                &rid,
                &member_id,
                min_store::roster::RosterRole::Member,
                1_000,
            )
            .unwrap();
        let rid_hex = hex::encode(rid);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // source_hash = delivery-dest члена (python-LXMF compat), не identity-hash —
        // roster_leave сверяет dest-hash против roster-members.
        let member_dest =
            min_identity::Destination::single_input(&member.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash;
        let outcome = fake_outcome_roster_leave(member_dest, &rid_hex, true);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &owner,
            outcome,
        );
        match rx.try_recv().expect("должно прийти событие") {
            NodeEvent::RosterMemberLeft {
                roster_id_hex,
                member_source_hash,
            } => {
                assert_eq!(roster_id_hex, rid_hex);
                assert_eq!(member_source_hash, member_dest);
            }
            other => panic!("ожидали RosterMemberLeft, получили {other:?}"),
        }
        let members = store.roster_list_members(&rid).unwrap();
        // Только owner остался (он автодобавлен в roster_create).
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].member_identity, owner_id);
    }

    /// SEC-5: from_parsed обнуляет roster_leave/roster_remove при !verified
    /// (атакер не может выгнать member'а из чужой группы / не может
    /// фальсифицировать remove от имени owner'а). Тест построен на реальном
    /// build_roster_leave/build_roster_remove → parse round-trip, чтобы не
    /// конструировать LxmfMessage руками (часть полей приватны).
    #[test]
    fn from_parsed_strips_roster_meta_on_unverified() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [0xAAu8; ADDRESS_LEN];
        let rid_hex = "aa".repeat(16);
        // roster_leave round-trip
        let wire = min_lxmf::build_roster_leave(&alice, bob_dest, 1.0, &rid_hex);
        let parsed = min_lxmf::parse(&wire).expect("parse roster_leave");
        let stripped = LxmfOutcome::from_parsed(parsed.clone(), false);
        assert!(
            stripped.roster_leave.is_none(),
            "SEC-5: roster_leave обнулён"
        );
        let kept = LxmfOutcome::from_parsed(parsed, true);
        assert_eq!(kept.roster_leave.as_deref(), Some(rid_hex.as_str()));
        // roster_remove round-trip
        let mid_hex = "cc".repeat(64);
        let wire2 = min_lxmf::build_roster_remove(&alice, bob_dest, 1.0, &rid_hex, &mid_hex);
        let parsed2 = min_lxmf::parse(&wire2).expect("parse roster_remove");
        let stripped2 = LxmfOutcome::from_parsed(parsed2.clone(), false);
        assert!(
            stripped2.roster_remove.is_none(),
            "SEC-5: roster_remove обнулён"
        );
        let kept2 = LxmfOutcome::from_parsed(parsed2, true);
        let rr = kept2.roster_remove.expect("verified ветка пробрасывает");
        assert_eq!(rr.roster_id_hex, rid_hex);
        assert_eq!(rr.member_identity_hex, mid_hex);
    }

    /// sender_hash не matches ни одного member → silent drop (forge-protection).
    #[test]
    fn roster_leave_forged_sender_not_member_silent_drop() {
        let owner = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // Тот же класс, что `ROSTER-REMOVE-RECV-IDHASH`: подделку надо
        // проверять ПРАВИЛЬНЫМ видом хеша. С identity-хешем дроп получался бы
        // от несовпадения видов, а не от «отправитель не член».
        let outcome = fake_outcome_roster_leave(sender_source_hash(&attacker), &rid_hex, true);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &owner,
            outcome,
        );
        assert!(rx.try_recv().is_err());
    }

    /// `ROSTER-REMOVE-RECV-IDHASH`: `source_hash` входящего LXMF — это
    /// **delivery-dest** отправителя (`min_lxmf::lxmf_source_hash`), а не его
    /// identity-hash. Считаем его здесь через `Destination::single_input`, а
    /// не через продуктовый `lxmf_dest_hash_of`, — иначе тест соглашался бы с
    /// кодом по построению и не поймал бы повторение той же подмены.
    fn sender_source_hash(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// member_identity == me → roster_delete + RosterRemovedSelf.
    #[test]
    fn roster_remove_self_emits_removed_self() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let me_id = me.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        store
            .roster_add_member(&rid, &me_id, min_store::roster::RosterRole::Member, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        // S8c: remove-wire несёт CORE 64B (self-check по core, prefix-match).
        let me_id_hex = hex::encode(&me_id[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome = fake_outcome_roster_remove(sender_source_hash(&owner), &rid_hex, &me_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        match rx.try_recv().expect("должно прийти событие") {
            NodeEvent::RosterRemovedSelf { roster_id_hex } => {
                assert_eq!(roster_id_hex, rid_hex);
            }
            other => panic!("ожидали RosterRemovedSelf, получили {other:?}"),
        }
        // Roster удалён локально (cascade snimet members через FK).
        assert!(store.roster_get(&rid).unwrap().is_none());
    }

    /// Другой member удалён → roster_remove_member + RosterMemberRemoved.
    #[test]
    fn roster_remove_other_emits_removed() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let me_id = me.public_hybrid_bytes();
        let bob_id = bob.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        store
            .roster_add_member(&rid, &me_id, min_store::roster::RosterRole::Member, 1_000)
            .unwrap();
        store
            .roster_add_member(&rid, &bob_id, min_store::roster::RosterRole::Member, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        // S8c: remove-wire несёт CORE 64B (prefix-match против 2016B storage).
        let bob_id_hex = hex::encode(&bob_id[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome = fake_outcome_roster_remove(sender_source_hash(&owner), &rid_hex, &bob_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        match rx.try_recv().expect("должно прийти событие") {
            NodeEvent::RosterMemberRemoved {
                roster_id_hex,
                member_identity_hex,
            } => {
                assert_eq!(roster_id_hex, rid_hex);
                assert_eq!(member_identity_hex, bob_id_hex);
            }
            other => panic!("ожидали RosterMemberRemoved, получили {other:?}"),
        }
        // Roster жив, но Bob убран; me + owner остались.
        let members = store.roster_list_members(&rid).unwrap();
        assert_eq!(members.len(), 2);
        assert!(members.iter().all(|m| m.member_identity != bob_id));
    }

    /// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: резолв credential'ов по
    /// announce-проверенному `path_table`.
    ///
    /// Это ровно та половина, ради которой был отвергнут дешёвый обход
    /// («учить пару у отправителя пакета»): здесь ключ, которым подписан
    /// announce, и ключ-credential — один и тот же, поэтому связь адреса с
    /// членом группы доказана, а не предположена.
    #[test]
    fn credentials_resolve_only_through_announce_verified_keys() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let stranger = PrivateIdentity::generate();
        let alice_dest = [0xa1u8; ADDRESS_LEN];
        let bob_dest = [0xb2u8; ADDRESS_LEN];

        let mut pt = min_path::PathTable::new();
        for (dest, who) in [(alice_dest, &alice), (bob_dest, &bob)] {
            pt.seed(
                dest,
                min_path::PathEntry {
                    public_identity: who.public(),
                    hops: 1,
                    transport_id: None,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
        }

        let creds = vec![
            alice.public().sign_pub_bytes().to_vec(),
            bob.public().sign_pub_bytes().to_vec(),
            // Этого в path_table нет — он и не должен резолвиться.
            stranger.public().sign_pub_bytes().to_vec(),
        ];
        let got = super::resolve_members_via_path_table(&pt, &creds);

        assert_eq!(
            got.len(),
            2,
            "резолвится ровно то, что подтверждено announce'ом"
        );
        assert!(got.iter().any(|(d, c)| *d == alice_dest && c == &creds[0]));
        assert!(got.iter().any(|(d, c)| *d == bob_dest && c == &creds[1]));
        assert!(
            !got.iter().any(|(d, _)| *d == [0u8; ADDRESS_LEN]),
            "неизвестный ключ не имеет права превратиться в адрес-заглушку"
        );
    }

    /// `ROSTER-ADMIN-REMOVE-DEAD`: сцена «владелец, админ, двое рядовых».
    /// Возвращает `(store, rid, rid_hex, me, admin, bob, owner)`.
    #[allow(clippy::type_complexity)]
    fn roster_with_an_admin() -> (
        min_store::Store,
        [u8; 16],
        String,
        PrivateIdentity,
        PrivateIdentity,
        PrivateIdentity,
        PrivateIdentity,
    ) {
        let owner = PrivateIdentity::generate();
        let admin = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(
                &owner.public_hybrid_bytes(),
                "g",
                RosterPolicy::Group,
                1_000,
            )
            .unwrap();
        store
            .roster_add_member(
                &rid,
                &admin.public_hybrid_bytes(),
                min_store::roster::RosterRole::Admin,
                1_000,
            )
            .unwrap();
        for who in [&me, &bob] {
            store
                .roster_add_member(
                    &rid,
                    &who.public_hybrid_bytes(),
                    min_store::roster::RosterRole::Member,
                    1_000,
                )
                .unwrap();
        }
        let rid_hex = hex::encode(rid);
        (store, rid, rid_hex, me, admin, bob, owner)
    }

    /// `ROSTER-ADMIN-REMOVE-DEAD`: роль `Admin` существовала в модели, в
    /// store и в FFI — и не значила на проводе ничего: приёмник сверял
    /// отправителя ТОЛЬКО с владельцем, поэтому admin-remove не применял ни
    /// один получатель. Теперь применяет.
    #[test]
    fn roster_admin_remove_is_honored() {
        let (store, rid, rid_hex, me, admin, bob, _owner) = roster_with_an_admin();
        let bob_id_hex = hex::encode(&bob.public_hybrid_bytes()[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome = fake_outcome_roster_remove(sender_source_hash(&admin), &rid_hex, &bob_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        match rx.try_recv().expect("admin-remove обязан применяться") {
            NodeEvent::RosterMemberRemoved {
                member_identity_hex,
                ..
            } => assert_eq!(member_identity_hex, bob_id_hex),
            other => panic!("ожидали RosterMemberRemoved, получили {other:?}"),
        }
        let members = store.roster_list_members(&rid).unwrap();
        assert!(members
            .iter()
            .all(|m| m.member_identity != bob.public_hybrid_bytes()));
    }

    /// Контрольная рука к предыдущему: «применилось» не должно означать
    /// «применяется от кого угодно». Рядовой член права `Kick` не имеет, и
    /// его remove по-прежнему молча дропается.
    #[test]
    fn roster_plain_member_remove_still_dropped() {
        let (store, rid, rid_hex, me, _admin, bob, _owner) = roster_with_an_admin();
        // Отправитель — сам Боб (рядовой член), цель — другой рядовой (me).
        let me_id_hex = hex::encode(&me.public_hybrid_bytes()[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome = fake_outcome_roster_remove(sender_source_hash(&bob), &rid_hex, &me_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(rx.try_recv().is_err(), "рядовой член не вправе исключать");
        assert!(store.roster_get(&rid).unwrap().is_some(), "roster на месте");
    }

    /// Иерархия та же, что у групп: `can(Admin, Kick, Owner)` = false.
    /// Без этого «оживление» роли отдало бы админу право снести владельца.
    #[test]
    fn roster_admin_cannot_remove_the_owner() {
        let (store, rid, rid_hex, me, admin, _bob, owner) = roster_with_an_admin();
        let owner_id_hex = hex::encode(&owner.public_hybrid_bytes()[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome =
            fake_outcome_roster_remove(sender_source_hash(&admin), &rid_hex, &owner_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(rx.try_recv().is_err(), "владельца админ не исключает");
        assert!(store
            .roster_list_members(&rid)
            .unwrap()
            .iter()
            .any(|m| m.member_identity == owner.public_hybrid_bytes()));
    }

    /// sender_hash ≠ hash(owner) → silent drop (forge).
    #[test]
    fn roster_remove_forged_owner_silent_drop() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let me_id = me.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        store
            .roster_add_member(&rid, &me_id, min_store::roster::RosterRole::Member, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        let me_id_hex = hex::encode(me_id);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // Подделка проверяется ПРАВИЛЬНЫМ видом хеша: чужой delivery-dest
        // против owner'ского. Раньше здесь стоял identity-hash, и «дроп»
        // получался бы от несовпадения ВИДОВ хеша, а не от чужого автора, —
        // то есть тест прошёл бы и на сломанной проверке.
        let outcome =
            fake_outcome_roster_remove(sender_source_hash(&attacker), &rid_hex, &me_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(rx.try_recv().is_err());
        // Roster и me целы.
        assert!(store.roster_get(&rid).unwrap().is_some());
        assert_eq!(store.roster_list_members(&rid).unwrap().len(), 2);
    }

    // PQ-BODY-1 P3-C.2: secure establish тайм-аут + известный статич. ML-KEM
    // пре-ключ получателя → `try_pq_offline_propagation` запечатывает PQ
    // офлайн-конверт и инициирует upload-Link к propagation-ноде. Проверяем:
    // (1) конверт адресован B и нода прочитать его НЕ может (red-line);
    // (2) B со своим статич. dk расшифровывает тело байт-в-байт;
    // (3) выставлен pending_links + broadcast LinkRequest + outbox promoted
    //     (row жив, НЕ mark_dead — fail-closed PQ, а не classic opportunistic).
    //
    // `PKT-F10b` добавил вторую ось — чем платим за заливку. Обе руки гоняются
    // одним телом (`run_pq_offline_propagation`), потому что расходятся они
    // ровно в двух местах: версия конверта и `identify_on_up`.
    #[tokio::test]
    async fn pq_offline_propagation_seals_stamped_ver4_by_default() {
        let (envelope, identify_on_up, broadcasts) = run_pq_offline_propagation(
            crate::config::PropagationConfig {
                // Дешёвая работа: тест про механизм, а не про цену перебора.
                stamp_cost: 4,
                ..Default::default()
            },
            None,
        )
        .await;

        assert_eq!(envelope[0], 0xC0, "0xC0 propagation prefix");
        assert_eq!(
            envelope[1],
            min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER_STAMPED,
            "дефолт = платим работой ⇒ ver=4"
        );
        assert!(
            crate::stamp::validate_envelope_stamp(&envelope, 4),
            "штамп сходится на той стоимости, за которую заплатили"
        );
        assert!(
            !identify_on_up,
            "заплатили работой ⇒ называться незачем (в этом вся анонимность)"
        );
        assert_eq!(broadcasts, 1, "один LinkRequest broadcast");
    }

    /// `PKT-F10b`, вторая рука: `upload_auth = "identify"` — конверт `ver=3`
    /// даром, но по поднявшемуся Link'у уйдёт `LINKIDENTIFY`. Флаг ставится
    /// здесь; отправка самого пакета живёт в LP-ветке `node_loop`.
    #[tokio::test]
    async fn pq_offline_propagation_identify_arm_seals_unstamped_ver3() {
        let (envelope, identify_on_up, _broadcasts) = run_pq_offline_propagation(
            crate::config::PropagationConfig {
                upload_auth: crate::config::UploadAuth::Identify,
                ..Default::default()
            },
            None,
        )
        .await;

        assert_eq!(
            envelope[1],
            min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER,
            "имя вместо работы ⇒ конверт без штампа"
        );
        assert!(
            identify_on_up,
            "не платили работой ⇒ обязаны назваться, иначе нода отвергнет"
        );
    }

    /// `PKT-F10d` **G1**: кому нода отдаёт почту.
    ///
    /// Адрес в запросе — заявление. Доказательство одно: `LINKIDENTIFY` плюс
    /// связка «адрес ↔ ядро ключей» из подписанной визитки. Четыре исхода
    /// проверяются вместе, потому что дыра здесь означает не «неудобно», а
    /// «чужую почту забирает кто угодно и удаляет её у владельца».
    #[test]
    fn sync_authorization_needs_both_a_name_and_a_binding() {
        use super::authorize_sync_dest;
        use crate::propagation_sync::SyncStatus;
        use min_identity::{Destination, PrivateIdentity};
        use min_path::PathTable;
        use min_store::known_dest::KnownDest;

        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let stranger = PrivateIdentity::generate();
        let path_table = PathTable::new();
        let store = min_store::Store::open_in_memory().unwrap();

        // (1) Не назвался — отказ раньше всех прочих проверок.
        assert_eq!(
            authorize_sync_dest(bob_dest, None, &path_table, &store),
            SyncStatus::NoIdentity
        );
        // (2) Назвался, но связки «адрес ↔ ключи» узел не знает: визитки не
        // слышал. Проверить владение нечем ⇒ NotFound, а не «ладно, верю».
        assert_eq!(
            authorize_sync_dest(bob_dest, Some(bob.public_bytes()), &path_table, &store),
            SyncStatus::NotFound
        );

        store
            .known_dest_upsert(&KnownDest {
                dest_hash: bob_dest,
                identity_pub: bob.public().hybrid_bytes().unwrap(),
                next_hop: None,
                hops: 0,
                last_seen_ms: 1_000,
                mlkem_prekey: None,
            })
            .unwrap();

        // (3) Связка есть и ядро ключей совпало — свой адрес.
        assert_eq!(
            authorize_sync_dest(bob_dest, Some(bob.public_bytes()), &path_table, &store),
            SyncStatus::Ok
        );
        // (4) Чужак доказал СВОЙ ключ, но просит почту Боба — отказ.
        assert_eq!(
            authorize_sync_dest(bob_dest, Some(stranger.public_bytes()), &path_table, &store),
            SyncStatus::NoAccess,
            "доказать свой ключ ≠ владеть чужим адресом"
        );
    }

    /// `PKT-F10d-G1-SYNC-CAP`: нода, которая на список отвечает НЕ списком, не
    /// может водить клиента по кругу.
    ///
    /// Плечо продолжения выбирается по `op` **из ответа ноды** — по полю,
    /// которое она заполняет сама. Нода, всегда отвечающая `op=Want`, держит
    /// клиента в want-плече; если счётчик страниц живёт в чужом (list) плече,
    /// он не двигается никогда, а `send_sync_request` каждый раз обновляет
    /// `awaiting_since`, так что и таймаут молчания не срабатывает. Тел при
    /// этом нет вообще: `accepted = 0`.
    ///
    /// Проверяется точное число раундов, а не «когда-нибудь остановится»:
    /// потолок — это и есть проверяемая величина.
    #[tokio::test]
    async fn a_node_that_never_answers_with_a_list_cannot_loop_the_client() {
        use super::{advance_sync_response, SyncLinkState};
        use crate::propagation_sync::{SyncResponse, MAX_SYNC_ROUNDS};
        use min_identity::{Destination, PrivateIdentity};
        use min_transport::{Transport, TransportAddr};
        use std::collections::{HashMap, HashSet};
        use std::time::Duration;
        use zeroize::Zeroizing;

        struct CountingTransport(std::sync::atomic::AtomicUsize);
        impl Transport for CountingTransport {
            async fn broadcast(&self, _b: Vec<u8>) -> usize {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                1
            }
            async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
                0
            }
            async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
                None
            }
        }

        let me = PrivateIdentity::generate();
        let my_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let link_id = [0x5Cu8; min_packet::LINK_ID_LEN];
        let now = tokio::time::Instant::now();

        let mut link_registry = crate::link_state::LinkRegistry::new();
        // `LINK-COUNT-UNCAPPED`: `insert` помечен `#[must_use]` именно затем,
        // чтобы вытеснение нельзя было проглотить молча. Здесь его не должно
        // быть по двум независимым причинам — реестр пуст и роль Initiator
        // вне капа, — поэтому утверждаем это, а не глушим `let _`.
        let evicted = link_registry.insert(crate::link_state::LinkSession {
            link_id,
            derived_key: Zeroizing::new([0x33u8; 64]),
            role: crate::link_state::LinkRole::Initiator,
            target_kind: crate::link_state::LinkTargetKind::Propagation,
            state: crate::link_state::LinkState::Active,
            activated_at: std::time::Instant::now(),
            last_inbound: std::time::Instant::now(),
            last_keepalive_sent: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
        });
        assert!(
            evicted.is_none(),
            "initiator-вставка в пустой реестр не должна никого вытеснять"
        );

        let mut sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState> = HashMap::new();
        sync_links.insert(
            link_id,
            SyncLinkState {
                my_dest,
                awaiting: [0u8; min_packet::request::TRUNCATED_HASH_LEN],
                awaiting_since: now,
                response_wait: Duration::from_secs(30),
                requested: HashSet::new(),
                // Как будто первая страница пришла полной — именно с этого
                // места клиент и начинает просить продолжение.
                list_rounds: 0,
                more_expected: true,
            },
        );

        let transport = CountingTransport(std::sync::atomic::AtomicUsize::new(0));
        let mut answers = 0usize;
        while let Some(state) = sync_links.get(&link_id) {
            let resp = min_packet::request::Response {
                request_id: state.awaiting,
                response: Some(SyncResponse::accepted(0).encode()),
            };
            advance_sync_response(
                link_id,
                &resp,
                &mut sync_links,
                &link_registry,
                &transport,
                &None,
                Clock::default(),
            )
            .await;
            answers += 1;
            assert!(
                answers <= MAX_SYNC_ROUNDS as usize + 1,
                "клиент не остановился за {} ответов — продолжение не ограничено",
                answers
            );
        }
        assert_eq!(
            answers,
            MAX_SYNC_ROUNDS as usize + 1,
            "ровно {MAX_SYNC_ROUNDS} продолжений, и следующий ответ снимает синк"
        );
        assert_eq!(
            transport.0.load(std::sync::atomic::Ordering::Relaxed),
            MAX_SYNC_ROUNDS as usize,
            "в эфир ушло ровно столько запросов списка, сколько разрешено раундов"
        );
    }

    /// `BUNDLE-B-LAZY-PULL`: решение «догонять ли часть Б перед отправкой».
    ///
    /// Три входа — три разных ответа, и их нельзя схлопывать: «ключ уже есть»
    /// и «личность ещё не проверена» оба дают `None`, но по противоположным
    /// причинам, и во втором случае намерение обязано остаться записанным —
    /// иначе обычная подтяжка приедет без части Б.
    #[test]
    fn top_up_is_planned_only_for_a_bound_peer_whose_prekey_is_missing() {
        use super::{note_prekey_intent, plan_prekey_top_up, PullIntent};
        use min_identity::{Destination, PrivateIdentity, PublicIdentity};
        use min_path::{PathEntry, PathTable};

        let peer = PrivateIdentity::generate();
        let peer_pub = peer.public();
        let dest = Destination::single_input(&peer_pub, "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let store = min_store::Store::open_in_memory().unwrap();
        let noted = |s: &min_store::Store| note_prekey_intent(s, dest, PullIntent::ToSend);

        // (1) Личность не проверена (core-only): часть Б просить нельзя —
        // `verify` вернул бы `PeerNotBound`. Но намерение записано, и его
        // подхватит подтяжка части А.
        let core = PublicIdentity::from_bytes(&peer_pub.to_bytes()).unwrap();
        assert!(!core.is_pq_bound());
        let mut core_only = PathTable::new();
        core_only.seed(
            dest,
            PathEntry {
                public_identity: core,
                hops: 0,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let n = noted(&store);
        assert!(plan_prekey_top_up(dest, &store, &core_only, n).is_none());
        assert!(
            store
                .prekey_wanted_is_set(dest, min_store::now_ms(), super::PREKEY_WANTED_TTL_MS)
                .unwrap(),
            "намерение обязано пережить отказ от догона — иначе часть Б не \
             приедет и с обычной подтяжкой"
        );

        // (2) Личность проверена, пре-ключа нет — ровно тот случай, ради
        // которого догон существует: нам написали первыми, бандл тянули
        // `ToVerify`, теперь отвечаем сами.
        let mut bound = PathTable::new();
        bound.seed(
            dest,
            PathEntry {
                public_identity: peer_pub.clone(),
                hops: 0,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let n = noted(&store);
        assert!(plan_prekey_top_up(dest, &store, &bound, n).is_some());

        // (3) Ключ уже есть — догонять нечего, второй Link не поднимаем.
        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: dest,
                identity_pub: peer_pub.stored_bytes(),
                next_hop: None,
                hops: 0,
                last_seen_ms: 0,
                mlkem_prekey: Some(vec![0x5Au8; min_ratchet::pqxdh::MLKEM1024_EK_LEN]),
            })
            .unwrap();
        let n = noted(&store);
        assert!(plan_prekey_top_up(dest, &store, &bound, n).is_none());
    }

    /// `PKT-F10d` **G6**: узел, объявивший «почту не храню», перестаёт быть
    /// офлайн-целью. До G6 сказать это было нечем, и клиент грузил бы в него
    /// до тайм-аута.
    #[test]
    fn node_that_announced_propagation_off_is_not_an_offline_target() {
        use super::{offline_target, OfflineDecline};
        use min_identity::{Destination, PrivateIdentity};
        use min_path::{PathEntry, PathTable};

        let node = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"])
            .unwrap()
            .hash;
        let peer_dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let store = min_store::Store::open_in_memory().unwrap();
        let cfg = crate::config::PropagationConfig {
            node_dest_hex: Some(hex::encode(node_prop)),
            ..Default::default()
        };

        let entry = |app_data: Vec<u8>| PathEntry {
            public_identity: node.public(),
            hops: 0,
            transport_id: None,
            app_data,
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        };

        let mut off = PathTable::new();
        off.seed(
            node_prop,
            entry(crate::pn_announce::encode(false, 1, 10, "c")),
        );
        assert_eq!(
            offline_target(peer_dest, &off, &store, &cfg).unwrap_err(),
            OfflineDecline::NodeDeclines,
            "узел сказал, что не пропагирует — заливать туда нечего"
        );

        // Контроль: тот же узел с `enabled = true` отваливается уже по
        // ДРУГОЙ причине (нет пре-ключа получателя), а не по этой, — то есть
        // предыдущий отказ дал именно флаг, а не общая недостача данных.
        // `BUNDLE-B-LAZY-PULL`: раньше обе ветки возвращали неразличимый
        // `None`, и «по другой причине» держалось на комментарии; теперь
        // различие проверяемо.
        let mut on = PathTable::new();
        on.seed(
            node_prop,
            entry(crate::pn_announce::encode(true, 1, 10, "c")),
        );
        // Адресата кладём в таблицу явно: иначе отказ наступил бы РАНЬШЕ, на
        // `RecipientUnknown`, и контроль доказывал бы не то. Прежний
        // комментарий «отваливается по другой причине (нет пре-ключа)» был
        // именно этой ошибкой — неразличимый `None` её и прятал.
        on.seed(
            peer_dest,
            PathEntry {
                public_identity: peer.public(),
                hops: 0,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        assert_eq!(
            offline_target(peer_dest, &on, &store, &cfg).unwrap_err(),
            OfflineDecline::NoPrekey
        );
    }

    /// `PKT-F10d` **G6**: цену штампа задаёт УЗЕЛ своей визиткой, а не наш
    /// конфиг.
    ///
    /// Различитель выбран так, чтобы одно число нельзя было принять за
    /// другое: конфиг говорит `8`, узел объявил `2`. Штамп за `2` при
    /// стоимости `8` не проходит и наоборот, поэтому «сошёлся на 2 и не
    /// сошёлся на 8» отвечает ровно на вопрос «чьё число мы взяли».
    /// До G6 клиент всегда платил своё, и узел, поднявший цену, молча
    /// отвергал заливки старых клиентов.
    #[tokio::test]
    async fn announced_stamp_cost_wins_over_local_config() {
        let (envelope, _identify_on_up, _b) = run_pq_offline_propagation(
            crate::config::PropagationConfig {
                stamp_cost: 8,
                ..Default::default()
            },
            Some(2),
        )
        .await;

        assert_eq!(
            envelope[1],
            min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER_STAMPED,
            "рука оплаты не менялась — по-прежнему работой"
        );
        assert!(
            crate::stamp::validate_envelope_stamp(&envelope, 2),
            "заплачено ровно столько, сколько попросил узел"
        );
        assert!(
            !crate::stamp::validate_envelope_stamp(&envelope, 8),
            "конфигурное число проигнорировано — иначе штамп сошёлся бы и на 8"
        );
    }

    /// Общее тело обеих рук: возвращает конверт, поставленный pending-Link и
    /// число broadcast'ов. Проверки, не зависящие от способа оплаты (адресат,
    /// расшифровка получателем, судьба outbox-строки), сделаны здесь — иначе
    /// они разъехались бы между руками.
    async fn run_pq_offline_propagation(
        propagation_cfg: crate::config::PropagationConfig,
        node_stamp_cost: Option<u32>,
    ) -> (Vec<u8>, bool, usize) {
        use super::{try_pq_offline_propagation, PendingResourceLink, PendingSecureSend};
        use min_identity::{Destination, PrivateIdentity};
        use min_ratchet::offline_envelope::open_offline_envelope;
        use min_ratchet::pqxdh::derive_static_mlkem_from_seed;
        use min_store::Store;
        use min_transport::{Transport, TransportAddr, TransportEvent};
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};

        struct CaptureTransport {
            sent: Arc<Mutex<Vec<Vec<u8>>>>,
        }
        impl Transport for CaptureTransport {
            async fn broadcast(&self, bytes: Vec<u8>) -> usize {
                self.sent.lock().unwrap().push(bytes);
                1
            }
            async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
                self.sent.lock().unwrap().push(bytes);
                1
            }
            async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Option<TransportEvent> {
                None
            }
        }

        let me = PrivateIdentity::generate(); // отправитель A
        let bob = PrivateIdentity::generate(); // получатель B (офлайн)
        let node = PrivateIdentity::generate(); // propagation-нода C

        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"])
            .unwrap()
            .hash;

        // B's статический ML-KEM пре-ключ — как его вычисляет node_loop на старте
        // (детерминированно из mlkem_derivation_seed).
        let (bob_dk, bob_ek) = derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());

        let mut store = Store::open_in_memory().unwrap();
        let outbox_id = store.outbox_insert(bob_dest, &[], 1_700_000).unwrap();

        let item = PendingSecureSend {
            send_id: "s-p3c2".to_string(),
            outbox_id,
            title: b"t".to_vec(),
            content: b"offline PQ body".to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            enqueued_at: tokio::time::Instant::now(),
            wire_ts: 1.0,
        };

        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = CaptureTransport {
            sent: Arc::clone(&sent),
        };
        let mut pending_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingResourceLink> =
            HashMap::new();

        let pushed = try_pq_offline_propagation(
            item.offline_body(),
            bob_dest,
            node_prop,
            &node.public(),
            &bob.public(),
            &bob_ek,
            &me,
            &mut store,
            &transport,
            &None,
            &mut pending_links,
            &propagation_cfg,
            node_stamp_cost,
        )
        .await;
        assert!(pushed, "helper вернул true (пре-ключ известен → PQ upload)");

        // Ровно один pending Resource-Link под upload.
        assert_eq!(pending_links.len(), 1, "один pending upload-Link");
        let pending_link = pending_links.values().next().unwrap();
        let envelope = pending_link.lxmf_wire.clone();
        let identify_on_up = pending_link.identify_on_up;
        // `PKT-F10b-UPLOAD-REJECT-SILENT`: пометка «Link идёт к ноде» — то
        // единственное, что отличает заливку от прямой отправки вложения
        // адресату по такой же карте. Снимут её — и отказ ноды станет
        // безадресным; поставят её прямой отправке — и любой пир сможет
        // похоронить доставленное вложение одним пакетом.
        assert!(
            pending_link.to_propagation_node,
            "заливка на propagation-ноду обязана быть помечена как таковая"
        );

        // Нода C прочитать НЕ может (нет B's dk) — структурно; B может.
        // Открывается и `ver=3`, и `ver=4`: штамп в AEAD-хвост не входит.
        let (got_dest, body) =
            open_offline_envelope(&bob, &bob_dk, &envelope).expect("B расшифровывает конверт");
        assert_eq!(got_dest, bob_dest, "конверт адресован B");
        let parsed = min_lxmf::parse(&body).expect("тело = валидный подписанный LXMF");
        assert_eq!(parsed.content, b"offline PQ body", "контент байт-в-байт");

        // Outbox-row промоутнут в in_flight (жив, НЕ mark_dead).
        let pending = store.outbox_list_pending(2_000_000_000_000, 10).unwrap();
        assert!(
            pending.iter().all(|e| e.id != outbox_id),
            "row ушёл из pending в in_flight (durability до LP)"
        );

        let broadcasts = sent.lock().unwrap().len();
        (envelope, identify_on_up, broadcasts)
    }

    /// PKT-F9, половина первая: **отказ upload-плеча не убивает строку
    /// долговременной очереди.** Точная последовательность прод-пути P3-C.2:
    /// строка secure-очереди → `try_pq_offline_propagation` (конверт залит на
    /// propagation-ноду) → `LinkProof` не пришёл за `RESOURCE_LINK_TTL` → GC.
    /// Раньше GC звал безусловный `outbox_mark_dead`, и сообщение умирало
    /// через 10 секунд — то есть настроенная нода делала доставку ХУЖЕ, чем
    /// её отсутствие (там строка ждёт возвращения адресата семь суток).
    ///
    /// Контрольная рука в том же тесте — одноразовая отправка (без метки
    /// очереди): для неё исход обязан остаться прежним, `dead` + `Failed`.
    /// Без неё правка «никого не хоронить» прошла бы тест и оставила бы UI
    /// висеть в «отправляется» навсегда.
    #[tokio::test]
    async fn upload_failure_spares_queue_row_but_still_kills_one_shot() {
        use super::{fail_upload_attempt, EventSink};
        use crate::events::{NodeEvent, SendStatus};
        use min_identity::{Destination, PrivateIdentity};
        use min_store::Store;
        use tokio::sync::mpsc;

        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;

        let store = Store::open_in_memory().unwrap();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(16);
        let events = Some(EventSink::test(tx));

        // Строка secure-очереди: метка `msg_hash` + in_flight с ACK-дедлайном —
        // ровно то, что делает `handle_send_lxmf_secure_routed`.
        let queued = store.outbox_insert(bob_dest, &[], 1_000).unwrap();
        store.outbox_set_msg_hash(queued, &[0x11; 16]).unwrap();
        store
            .outbox_promote_to_in_flight_until(queued, 31_000)
            .unwrap();
        // Одноразовая отправка: та же ветка кода, метки нет.
        let one_shot = store.outbox_insert(bob_dest, b"wire", 1_000).unwrap();

        fail_upload_attempt(
            &store,
            &events,
            queued,
            "s-queued".to_string(),
            "Resource-Link handshake timeout",
            "Resource-Link handshake timeout (no LinkProof)",
        );
        fail_upload_attempt(
            &store,
            &events,
            one_shot,
            "s-oneshot".to_string(),
            "Resource-Link handshake timeout",
            "Resource-Link handshake timeout (no LinkProof)",
        );

        // Строка очереди цела и по-прежнему принадлежит delivery-тику.
        let row = store.outbox_get(queued).unwrap().unwrap();
        assert_eq!(
            row.status,
            min_store::outbox::Status::InFlight,
            "строка очереди пережила отказ upload-плеча"
        );
        assert_eq!(
            store.outbox_due_unacked(31_000, 10).unwrap().len(),
            1,
            "и осталась ровно одна ждущая ACK — сама очередь"
        );
        // Одноразовая — мертва, как и раньше.
        assert_eq!(
            store.outbox_get(one_shot).unwrap().unwrap().status,
            min_store::outbox::Status::Dead,
            "одноразовая отправка хоронится честно"
        );

        // В UI ушёл РОВНО один Failed — про одноразовую. Строка очереди
        // остаётся «отправляется»: «не доставлено» вправе сказать только
        // delivery-тик по истечении TTL.
        let mut failed_ids = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed { .. },
            } = ev
            {
                failed_ids.push(send_id);
            }
        }
        assert_eq!(failed_ids, vec!["s-oneshot".to_string()]);
    }

    /// PKT-F9, половина вторая: **строка, поставленная в очередь до первой
    /// сессии, обязана быть видна триггеру возвращения адресата.**
    ///
    /// Метку принадлежности к очереди (`msg_hash`) ставил только
    /// `handle_send_secure`, то есть первое УСПЕШНОЕ шифрование. Сообщение к
    /// пиру, которого в сети ещё ни разу не было, до него не доходит: сессии
    /// нет, RAM-запись снимает `SECURE_SEND_ESTABLISH_TTL`, а строка остаётся
    /// без метки — и `outbox_has_unacked` (по нему announce вернувшегося
    /// адресата решает поднимать сессию) её не видит. Строка честно лежала в
    /// очереди все семь суток и молча умирала: пережить отказ upload-плеча ей
    /// было мало, оживить её было некому.
    ///
    /// Проверяем не наличие «какого-то» хэша, а то, что это ПРАВИЛЬНЫЙ ключ
    /// сопоставления: собираем wire тем же билдером и с тем же
    /// `lxmf_timestamp_f64`, что записан в строке (так его пересобирает
    /// `reencrypt_and_send_queued`), и ищем строку по хэшу через
    /// `outbox_by_msg_hash` — путь входящего delivery-ACK'а.
    #[tokio::test]
    async fn queued_before_first_session_row_is_visible_to_peer_return() {
        use super::{handle_send_lxmf_secure_routed, DeliveryPolicy, PendingSecureSend};
        use crate::clock::Clock;
        use crate::link_state::LinkRegistry;
        use crate::ratchet_session::RatchetRegistry;
        use min_identity::{Destination, PrivateIdentity};
        use min_path::PathTable;
        use min_store::Store;
        use min_transport::{Transport, TransportAddr, TransportEvent};
        use std::collections::HashMap;

        struct SilentTransport;
        impl Transport for SilentTransport {
            async fn broadcast(&self, _b: Vec<u8>) -> usize {
                1
            }
            async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
                1
            }
            async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Option<TransportEvent> {
                None
            }
        }

        let me = PrivateIdentity::generate();
        let alice_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;

        let store = Store::open_in_memory().unwrap();
        let registry = RatchetRegistry::new(alice_dest);
        let link_registry = LinkRegistry::new();
        // Пустая path-table ⇒ путь к B не известен: ветка «enqueue + PathRequest»,
        // то есть адресата в сети не было ни разу.
        let path_table = PathTable::new();
        let mut pending_secure_send: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> =
            HashMap::new();
        let mut pending_ratchet_links = HashMap::new();
        let mut bundle_pulls = HashMap::new();
        let mut pending_secure_establish = HashMap::new();
        let delivery = DeliveryPolicy::from_config(&crate::config::OutboxConfig::default());

        let content = b"pinned before the first session".to_vec();
        let (store, _registry) = handle_send_lxmf_secure_routed(
            Clock::real(),
            "s-queued".to_string(),
            bob_dest,
            Vec::new(),
            content.clone(),
            None,
            None,
            None,
            Vec::new(),
            &me,
            store,
            registry,
            &link_registry,
            &SilentTransport,
            &None,
            &mut pending_secure_send,
            &mut pending_ratchet_links,
            &mut bundle_pulls,
            &mut pending_secure_establish,
            &path_table,
            delivery,
            &mut HashMap::new(),
        )
        .await;

        assert_eq!(
            pending_secure_send.get(&bob_dest).map(|q| q.len()),
            Some(1),
            "сообщение встало в RAM-очередь (сессии нет)"
        );

        // Главное: announce вернувшегося B поднимет под эту строку сессию.
        assert!(
            store.outbox_has_unacked(bob_dest).unwrap(),
            "строка очереди видна триггеру возвращения адресата"
        );

        // И метка — тот самый ключ, который приедет во входящем delivery-ACK.
        let rows = store.outbox_list(10).unwrap();
        let row = rows.iter().find(|r| r.dest_hash == bob_dest).unwrap();
        let wire_ts = row
            .lxmf_timestamp_f64
            .expect("secure-строка несёт wire-timestamp");
        let wire = min_lxmf::build_with_attachments(
            &me,
            bob_dest,
            wire_ts,
            &content,
            None,
            None,
            None,
            &[],
        );
        let msg_hash = min_identity::truncated_hash(&wire);
        assert_eq!(
            store
                .outbox_by_msg_hash(&msg_hash)
                .unwrap()
                .map(|(id, _)| id),
            Some(row.id),
            "ACK по хэшу подписанного тела находит именно эту строку"
        );
    }
}

/// PROD-FFI-DROP-PATHS #2: reliable receipts-полоса `EventSink` не теряет
/// статус-события при переполнении droppable `events`-полосы.
#[cfg(test)]
mod receipt_lane_tests {
    use super::{emit, mpsc, EventSink};
    use crate::events::SendStatus;
    use crate::NodeEvent;
    use min_identity::ADDRESS_LEN;

    /// Главная гарантия: при ПОЛНОМ events-буфере reliable-события
    /// (`SendReceipt`/`BackgroundMessageSpooled`) всё равно доставляются
    /// через unbounded receipts-полосу.
    #[tokio::test]
    async fn reliable_event_bypasses_full_events_buffer() {
        let (etx, _erx) = mpsc::channel::<NodeEvent>(1);
        let (rtx, mut rrx) = mpsc::unbounded_channel::<NodeEvent>();
        // Забиваем events-полосу под завязку (cap=1) напрямую клоном sender'а.
        etx.try_send(NodeEvent::SendReceipt {
            send_id: "filler".into(),
            status: SendStatus::Queued,
        })
        .unwrap();
        let sink = Some(EventSink::new(etx, rtx));

        // events-буфер полон, но reliable-события уходят в receipts-полосу.
        emit(
            &sink,
            NodeEvent::SendReceipt {
                send_id: "s1".into(),
                status: SendStatus::Sending,
            },
        );
        emit(
            &sink,
            NodeEvent::BackgroundMessageSpooled {
                source_hash: [7u8; ADDRESS_LEN],
            },
        );

        match rrx.try_recv() {
            Ok(NodeEvent::SendReceipt { send_id, .. }) => assert_eq!(send_id, "s1"),
            other => panic!("ожидался SendReceipt в receipts-полосе, получено {other:?}"),
        }
        assert!(matches!(
            rrx.try_recv(),
            Ok(NodeEvent::BackgroundMessageSpooled { .. })
        ));
    }

    /// Fallback: `EventSink::test` (receipts == None) ⇒ reliable-события
    /// падают в events-полосу (существующие тесты наблюдают один канал).
    #[tokio::test]
    async fn test_sink_routes_reliable_into_events_lane() {
        let (etx, mut erx) = mpsc::channel::<NodeEvent>(4);
        let sink = Some(EventSink::test(etx));
        emit(
            &sink,
            NodeEvent::SendReceipt {
                send_id: "s1".into(),
                status: SendStatus::Sending,
            },
        );
        assert!(matches!(erx.try_recv(), Ok(NodeEvent::SendReceipt { .. })));
    }
}

/// R4b-integ-restart: startup-replay НЕ должен broadcast'ить resource-строку
/// (payload = сырой LXMF wire, НЕ DataPacket) как одиночный пакет — это
/// мусор на wire + вечный `in_flight` («Sending» навсегда). Ожидание:
/// mark_dead + честный `Failed` (fail-closed, зеркало empty-payload MISS-строк).
#[cfg(test)]
mod lr_retransmit_tests {

    use super::*;

    /// SIM-FIND-6: расписание backoff'а 1s/2s/4s, не больше MAX попыток.
    #[test]
    fn lr_retransmit_due_schedule() {
        let t0 = tokio::time::Instant::now();
        // Попытка 0: due через BASE (1s).
        assert!(!lr_retransmit_due(t0 + Duration::from_millis(999), t0, 0));
        assert!(lr_retransmit_due(t0 + Duration::from_secs(1), t0, 0));
        // Попытка 1: через 2×BASE; попытка 2: через 4×BASE.
        assert!(!lr_retransmit_due(t0 + Duration::from_millis(1999), t0, 1));
        assert!(lr_retransmit_due(t0 + Duration::from_secs(2), t0, 1));
        assert!(lr_retransmit_due(t0 + Duration::from_secs(4), t0, 2));
        // Исчерпано: попытка MAX не уходит никогда.
        assert!(!lr_retransmit_due(
            t0 + Duration::from_secs(3600),
            t0,
            RATCHET_LR_MAX_ATTEMPTS
        ));
    }

    /// SIM-FIND-10: зазор для копий на ТОМ ЖЕ расстоянии обязан быть строго
    /// меньше САМОГО КОРОТКОГО ретрансмита в системе.
    ///
    /// Ошибка, которую пинит этот тест (допущена и найдена 2026-07-26): окно
    /// было выставлено по дедлайну outbox-ACK (30s) и оказалось шире
    /// `HS_RETRANSMIT_BASE` (1s). Ретрансмит стадии handshake'а через
    /// relay-хаб съедался, участник группы не получал промежуточный commit и
    /// падал в `Wrong Epoch` — то есть амплификацию вылечили, а надёжность
    /// сломали. Сравнивать надо с МИНИМУМОМ по всем ретрансмитам, а не с тем,
    /// который первым попался.
    ///
    /// SIM-FIND-13 добавил в этот список `LR_ANNOUNCE_RESEND_MIN_GAP`: с
    /// переводом relay'а LR на критерий по хопам зазор стал общим для `Data`,
    /// announce и `LinkRequest`, а значит и сторожить его надо в одном месте.
    #[test]
    fn same_hops_gap_is_under_shortest_retransmit() {
        let shortest = [
            crate::ratchet_session::HS_RETRANSMIT_BASE,
            RATCHET_LR_RETRANSMIT_BASE,
            LR_ANNOUNCE_RESEND_MIN_GAP,
            Duration::from_secs(crate::config::DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS),
        ]
        .into_iter()
        .min()
        .expect("непустой список");
        assert!(
            crate::relay::SAME_HOPS_RELAY_GAP < shortest,
            "зазор {:?} должен быть < самого короткого ретрансмита {:?}",
            crate::relay::SAME_HOPS_RELAY_GAP,
            shortest
        );
    }

    /// SIM-FIND-10: обратный путь должен переживать окно ожидания ответа —
    /// иначе LP/Proof придут к релею с уже истёкшей записью и будут
    /// дропнуты вместо доставки.
    ///
    /// `PKT-F16`: сторожим не базис, а **максимум** окна — с масштабированием
    /// по хопам оно больше не одно число. Это же и есть вторая причина, по
    /// которой потолок [`crate::link_budget::LINK_PROOF_WAIT_MAX`] существует:
    /// ждать LP дольше, чем у релея живёт запись обратного пути, значит ждать
    /// пакет, который уже некуда вернуть.
    #[test]
    fn reverse_path_ttl_outlives_answer_windows() {
        assert!(crate::relay::REVERSE_PATH_TTL >= crate::link_budget::LINK_PROOF_WAIT_MAX);
        assert!(crate::relay::REVERSE_PATH_TTL >= RATCHET_LINK_TTL_BASE);
        assert!(
            crate::relay::REVERSE_PATH_TTL
                >= Duration::from_secs(crate::config::DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS)
        );
    }
}

#[cfg(test)]
mod outbox_replay_resource_tests {
    use super::{replay_outbox_at_startup, EventSink};
    use crate::clock::Clock;
    use crate::events::{NodeEvent, SendStatus};
    use min_identity::ADDRESS_LEN;
    use min_identity::{Destination, PrivateIdentity};
    use min_transport::{Transport, TransportAddr, TransportEvent};
    use std::sync::{Arc, Mutex};
    use tokio::sync::mpsc;

    struct CaptureTransport {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl Transport for CaptureTransport {
        async fn broadcast(&self, bytes: Vec<u8>) -> usize {
            self.sent.lock().unwrap().push(bytes);
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
            self.sent.lock().unwrap().push(bytes);
            1
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    /// Собрать реальную resource-строку: payload = сырой подписанный LXMF
    /// wire (начинается с dest_hash — дискриминатор by construction),
    /// как её кладёт большой-attach путь (node.rs `outbox_insert_full`
    /// c `payload: &lxmf_wire`).
    fn raw_lxmf_row(me: &PrivateIdentity, dest_hash: [u8; ADDRESS_LEN]) -> Vec<u8> {
        min_lxmf::build_with_attachments(
            me,
            dest_hash,
            1_700_000_000.0,
            b"attach body",
            None,
            None,
            Some(("image/png", &[0xAB; 4096])),
            &[],
        )
    }

    #[tokio::test]
    async fn replay_marks_resource_row_dead_without_broadcast() {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let mut store = min_store::Store::open_in_memory().unwrap();
        let lxmf_wire = raw_lxmf_row(&me, dest);
        assert_eq!(
            &lxmf_wire[..ADDRESS_LEN],
            &dest[..],
            "LXMF wire начинается с dest"
        );
        let outbox_id = store.outbox_insert(dest, &lxmf_wire, 1_000).unwrap();
        assert!(store.outbox_promote_to_in_flight(outbox_id).unwrap());

        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = CaptureTransport {
            sent: Arc::clone(&sent),
        };
        let (etx, mut erx) = mpsc::channel::<NodeEvent>(16);
        let sink = Some(EventSink::test(etx));

        replay_outbox_at_startup(Clock::real(), &mut store, &transport, &sink).await;

        assert!(
            sent.lock().unwrap().is_empty(),
            "сырой LXMF wire НЕ должен уходить в broadcast как пакет"
        );
        let mut saw_failed = false;
        while let Ok(ev) = erx.try_recv() {
            if let NodeEvent::SendReceipt {
                status: SendStatus::Failed { .. },
                ..
            } = ev
            {
                saw_failed = true;
            }
        }
        assert!(saw_failed, "ожидался честный Failed receipt");
        // Строка мертва — повторный replay её не подберёт.
        assert!(
            store.outbox_list_pending(i64::MAX, 10).unwrap().is_empty(),
            "resource-строка должна быть mark_dead, не pending"
        );
    }

    /// R4b-replay-gate-envelope: envelope-строка (`0xC0||ver=3||dest_hash||…`,
    /// как её кладёт `try_pq_offline_propagation` через `outbox_update_payload`
    /// + promote-to-in_flight) после рестарта так же mark_dead + Failed,
    /// НЕ broadcast мусорным пакетом.
    #[tokio::test]
    async fn replay_marks_envelope_row_dead_without_broadcast() {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let lxmf_raw =
            min_lxmf::build_with_fields(&me, dest, 1_700_000_000.0, b"offline body", None, None);
        let (_dk, peer_mlkem_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&peer.mlkem_derivation_seed());
        let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
            &dest,
            &peer.public().encryption_pub_bytes(),
            &peer_mlkem_ek,
            &lxmf_raw,
        )
        .expect("seal ver=3 envelope");
        assert_eq!(
            envelope[0],
            min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX,
            "envelope начинается с 0xC0-префикса"
        );
        let mut store = min_store::Store::open_in_memory().unwrap();
        let outbox_id = store.outbox_insert(dest, &envelope, 1_000).unwrap();
        assert!(store.outbox_promote_to_in_flight(outbox_id).unwrap());

        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = CaptureTransport {
            sent: Arc::clone(&sent),
        };
        let (etx, mut erx) = mpsc::channel::<NodeEvent>(16);
        let sink = Some(EventSink::test(etx));

        replay_outbox_at_startup(Clock::real(), &mut store, &transport, &sink).await;

        assert!(
            sent.lock().unwrap().is_empty(),
            "sealed envelope НЕ должен уходить в broadcast как пакет"
        );
        let mut saw_failed = false;
        while let Ok(ev) = erx.try_recv() {
            if let NodeEvent::SendReceipt {
                status: SendStatus::Failed { .. },
                ..
            } = ev
            {
                saw_failed = true;
            }
        }
        assert!(saw_failed, "ожидался честный Failed receipt");
        assert!(
            store.outbox_list_pending(i64::MAX, 10).unwrap().is_empty(),
            "envelope-строка должна быть mark_dead, не pending"
        );
    }

    /// Regression-guard: обычная opportunistic-строка (payload = DataPacket
    /// wire ≤ MDU) по-прежнему replay'ится broadcast'ом.
    #[tokio::test]
    async fn replay_still_broadcasts_datapacket_row() {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let (wire, _hash) = crate::sender::build_lxmf_datapacket(
            &me,
            &peer.public(),
            dest,
            b"",
            b"hi",
            1_700_000_000.0,
            None,
            None,
        )
        .unwrap();
        let mut store = min_store::Store::open_in_memory().unwrap();
        let outbox_id = store.outbox_insert(dest, &wire, 1_000).unwrap();
        assert!(store.outbox_promote_to_in_flight(outbox_id).unwrap());

        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = CaptureTransport {
            sent: Arc::clone(&sent),
        };
        let (etx, _erx) = mpsc::channel::<NodeEvent>(16);
        let sink = Some(EventSink::test(etx));

        replay_outbox_at_startup(Clock::real(), &mut store, &transport, &sink).await;

        assert_eq!(
            sent.lock().unwrap().len(),
            1,
            "DataPacket-строка должна replay'нуться одним broadcast'ом"
        );
    }
}

#[cfg(test)]
mod resource_watchdog_period_tests {
    use super::RESOURCE_WATCHDOG_PERIOD;
    use crate::link_state;

    /// PKT-F7: watchdog Resource'а обязан опрашивать `tick` не грубее самого
    /// КОРОТКОГО part-таймаута, который ему предстоит разрешить. Иначе окно
    /// округляется вверх до кратного периоду, и ARQ едет медленнее собственных
    /// констант (цена измерена в `min-resource`,
    /// `driver_period_coarser_than_timeout_inflates_the_retry_window`).
    #[test]
    fn resource_watchdog_period_resolves_the_shortest_part_timeout() {
        let period = RESOURCE_WATCHDOG_PERIOD.as_secs_f64();
        assert!(
            period > 0.0 && period <= min_resource::consts::MIN_PART_RTX_TIMEOUT,
            "период {period} с грубее самого короткого part-таймаута {} с — \
             окна ARQ округлятся вверх",
            min_resource::consts::MIN_PART_RTX_TIMEOUT
        );
    }

    /// PKT-F7: два watchdog'а RNS — это два РАЗНЫХ периода, а не один.
    /// Регрессия, которую тест ловит: Resource-цикл снова сажают на Link'овый
    /// таймер (так и было — одна `tokio::time::interval` на всё).
    #[test]
    fn resource_watchdog_is_finer_than_the_link_watchdog() {
        assert!(
            RESOURCE_WATCHDOG_PERIOD < link_state::WATCHDOG_MAX_SLEEP,
            "Resource.WATCHDOG_MAX_SLEEP ({RESOURCE_WATCHDOG_PERIOD:?}) обязан быть \
             строго меньше Link.WATCHDOG_MAX_SLEEP ({:?})",
            link_state::WATCHDOG_MAX_SLEEP
        );
    }
}

/// PKT-F19: `delivery_tick` обязан НАЗЫВАТЬ пира, у которого строка дошла до
/// дедлайна, а сессии нет. Пока он этого не делал, повторный establish зависел
/// от входящего announce адресата — и тот пропадал впустую, если заставал в
/// реестре мёртвый `Pending*`, ещё не собранный gc-тиком. В `line_conv_L8` при
/// 237 мс/хоп промах был 341 мс и стоил 11 сообщений из 12.
#[cfg(test)]
mod delivery_tick_establish_tests {
    use super::{delivery_tick, DeliveryPolicy, EventSink};
    use crate::clock::Clock;
    use crate::events::NodeEvent;
    use crate::link_state::LinkRegistry;
    use crate::ratchet_session::RatchetRegistry;
    use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
    use min_transport::{Transport, TransportAddr, TransportEvent};
    use tokio::sync::mpsc;

    struct SilentTransport;
    impl Transport for SilentTransport {
        async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
            0
        }
        async fn broadcast_except(&self, _e: TransportAddr, _bytes: Vec<u8>) -> usize {
            0
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    fn delivery_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        Destination::single_input(&id.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// `due` = дедлайн ACK'а в прошлом; `!due` = подтверждения ещё ждём.
    /// Сессии с пиром нет ни в том, ни в другом случае.
    async fn needs_establish_for(due: bool) -> Vec<[u8; ADDRESS_LEN]> {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let peer_dest = delivery_dest(&peer);
        let my_dest = delivery_dest(&me);

        let clock = Clock::real();
        let now_ms = clock.unix_ms_i64();
        let store = min_store::Store::open_in_memory().unwrap();
        let outbox_id = store.outbox_insert(peer_dest, b"body", now_ms).unwrap();
        let deadline = if due { now_ms - 1_000 } else { now_ms + 60_000 };
        assert!(store
            .outbox_promote_to_in_flight_until(outbox_id, deadline)
            .unwrap());

        let (etx, _erx) = mpsc::channel::<NodeEvent>(16);
        let (_store, _registry, needs) = delivery_tick(
            clock,
            DeliveryPolicy::from_config(&crate::config::OutboxConfig::default()),
            true,
            &me,
            store,
            RatchetRegistry::new(my_dest),
            &LinkRegistry::new(),
            &SilentTransport,
            &Some(EventSink::test(etx)),
            &mut std::collections::HashMap::new(),
            &min_path::PathTable::new(),
            &crate::config::PropagationConfig::default(),
            &mut std::collections::HashMap::new(),
        )
        .await;
        needs
    }

    #[tokio::test]
    async fn due_row_without_session_asks_for_establish() {
        assert_eq!(
            needs_establish_for(true).await.len(),
            1,
            "строка без сессии на дедлайне — заявка на establish, а не молчание"
        );
    }

    /// Анти-шторм: пока дедлайн строки не наступил, тик о ней не заявляет —
    /// иначе «пир офлайн неделю» превратился бы в LR каждые 10 с. Частоту
    /// повторов задаёт backoff строки (30 с → 60 с → … → час), а не тик.
    #[tokio::test]
    async fn row_not_yet_due_asks_for_nothing() {
        assert!(
            needs_establish_for(false).await.is_empty(),
            "строка до дедлайна не должна поднимать сессию"
        );
    }

    // ── PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER ────────────────────────────

    /// Прогнать delivery-тик над одной просроченной строкой, за которой ровно
    /// ОДНА безответная попытка, при заданном пороге передачи; вернуть число
    /// заведённых upload-Link'ов к propagation-ноде.
    ///
    /// Варьируется порог, а не число попыток: `attempts` у строки двигает
    /// только store (`promote` ставит 1, `reschedule` инкрементит), и
    /// подгонять его из теста значило бы дублировать эту арифметику здесь.
    async fn uploads_after_tick(handoff_after: u32) -> usize {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let node = PrivateIdentity::generate();
        let peer_dest = delivery_dest(&peer);
        let my_dest = delivery_dest(&me);
        let node_dest = Destination::single_input(&node.public(), "lxmf", &["propagation"])
            .unwrap()
            .hash;

        let clock = Clock::real();
        let now_ms = clock.unix_ms_i64();
        let store = min_store::Store::open_in_memory().unwrap();
        // Строка секьюрной очереди: тело в `content`, зафиксированный wire-ts,
        // метка принадлежности очереди (`msg_hash`) — как её кладёт
        // `handle_send_lxmf_secure_routed`.
        let outbox_id = store
            .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id: "s-handoff",
                dest_hash: peer_dest,
                payload: &[],
                title: None,
                content: b"written while you were away",
                now_ms,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(1_750_000_000.5),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
            })
            .unwrap();
        store.outbox_set_msg_hash(outbox_id, &[0xA7; 16]).unwrap();
        // `promote` засчитывает первую попытку ⇒ у строки `attempts = 1`.
        assert!(store
            .outbox_promote_to_in_flight_until(outbox_id, now_ms - 1_000)
            .unwrap());

        // Пререквизиты офлайн-плеча: нода в path_table, пре-ключ адресата
        // в known_destinations.
        let mut path_table = min_path::PathTable::new();
        path_table.record(
            &min_packet::AnnouncePacket {
                destination_hash: node_dest,
                public_key: node.public().to_bytes(),
                name_hash: [0u8; 10],
                random_hash: [0u8; 10],
                signature: [0u8; 64],
                app_data: Vec::new(),
                hops: 0,
                transport_id: None,
                is_path_response: false,
            },
            node.public(),
        );
        let (_peer_dk, peer_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&peer.mlkem_derivation_seed());
        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: peer_dest,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: now_ms,
                mlkem_prekey: Some(peer_ek.to_vec()),
            })
            .unwrap();

        let propagation_cfg = crate::config::PropagationConfig {
            node_dest_hex: Some(hex::encode(node_dest)),
            // Штамп в тесте не считаем: `stamp_cost` перебирает 2^cost хешей
            // в РЕАЛЬНОМ времени, а меряем мы здесь не процессор.
            stamp_cost: 0,
            ..Default::default()
        };

        let mut uploads: std::collections::HashMap<
            [u8; min_packet::LINK_ID_LEN],
            super::PendingResourceLink,
        > = std::collections::HashMap::new();
        let (etx, _erx) = mpsc::channel::<NodeEvent>(16);
        let (_store, _registry, _needs) = delivery_tick(
            clock,
            DeliveryPolicy::from_config(&crate::config::OutboxConfig {
                offline_handoff_after_attempts: handoff_after,
                ..Default::default()
            }),
            true,
            &me,
            store,
            RatchetRegistry::new(my_dest),
            &LinkRegistry::new(),
            &SilentTransport,
            &Some(EventSink::test(etx)),
            &mut std::collections::HashMap::new(),
            &path_table,
            &propagation_cfg,
            &mut uploads,
        )
        .await;
        uploads.len()
    }

    /// Молчание длиной в порог ⇒ сообщение дополнительно уезжает конвертом на
    /// propagation-ноду. Раньше этой ветки не было вовсе: единственный вызов
    /// `try_pq_offline_propagation` стоял на выселении из `pending_secure_send`,
    /// куда сообщение к УЖЕ знакомому пиру не попадает никогда.
    #[tokio::test]
    async fn silent_row_is_handed_to_propagation_node() {
        assert_eq!(
            uploads_after_tick(1).await,
            1,
            "порог достигнут ⇒ строка обязана уехать на ноду"
        );
    }

    /// Контрфакт: до порога плечо молчит. Без него тест выше проходил бы и при
    /// «отдаём ноде всё подряд с первой же секунды» — то есть не проверял бы
    /// ничего, кроме того, что код компилируется.
    #[tokio::test]
    async fn row_below_threshold_is_not_handed_off() {
        assert_eq!(
            uploads_after_tick(2).await,
            0,
            "порог не достигнут — рано платить эфиром за ноду"
        );
    }
}
