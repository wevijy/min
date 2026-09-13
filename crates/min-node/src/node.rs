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
    relay_link_proof, relay_link_request, AnnounceRelay, LinkProofRelay, LinkRequestRelay,
    LinkSide, LinkTransit, RelayState,
};
use crate::resource_session::{is_resource_context, ResourceLinkContext};
use crate::sender::build_lxmf_datapacket;
use min_packet::ProofKind;
use min_ratchet::pq_bundle::PqBundleWant;

mod command;
mod event_sink;
mod metrics;

use command::handle_command;
use event_sink::emit;
pub use event_sink::EventSink;
pub use metrics::{Metrics, MetricsSnapshot};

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
/// `NODE-HELPERS-TAKE-TOO-MANY-ARGUMENTS`: тело исходящего 1-1 сообщения в том
/// виде, в каком оно приходит из командного слоя. Восемь полей ехали россыпью
/// через три сигнатуры подряд и всегда вместе — здесь они один аргумент.
///
/// Это НЕ клон [`PendingSecureSend`], хотя множества полей пересекаются:
/// у той нет адресата (он ключ карты очереди), зато есть состояние очереди
/// (`outbox_id`, `enqueued_at`, `wire_ts`), которого у запроса ещё нет и быть
/// не может — строка очереди заводится позже самого запроса.
struct SendRequest {
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
}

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
    /// `SYNC-IDENTIFY-RETRY`: последний ушедший в эфир `SyncRequest` — нужен,
    /// чтобы при `SyncStatus::NoIdentity` повторить РОВНО ТОТ ЖЕ запрос, а не
    /// переиграть синк с начала. `None` до первого [`send_sync_request`].
    last_request: Option<crate::propagation_sync::SyncRequest>,
    /// `SYNC-IDENTIFY-RETRY`: LINKIDENTIFY уже переотправлялся один раз на
    /// этом Link'е. Бьёт по потере САМОГО identify-пакета (нода ничего не
    /// узнала), а не по повторному отказу уже узнавшей ноды — второй
    /// `NoIdentity` после retry завершает синк `Failed`, как раньше.
    identify_retried: bool,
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

/// ANNOUNCE-A5: сколько оппортунистических отправок держим на одного адресата,
/// пока тянется его бандл. Первый контакт — это единицы сообщений (kp_req,
/// Welcome, первое app-сообщение группы); потолок нужен, чтобы очередь не
/// росла, если бандл так и не приедет.
pub const MAX_BLOCKED_SENDS_PER_PEER: usize = 8;

/// `QUEUE-3`: скольких АДРЕСАТОВ одновременно держим в очереди придержанных.
///
/// Глубина на пира была ограничена с самого начала (`MAX_BLOCKED_SENDS_PER_PEER`),
/// а число пиров — нет, то есть реальная граница карты была
/// `8 × |адресатов| × размер кадра`. Тот же дефект, что `QUEUE-1`, этажом выше.
/// Сюда попадают адресаты нашего собственного fan-out'а (roster, группа),
/// поэтому 64 — это «две крупные группы разом», с запасом над замеренным
/// потолком Welcome'а (~32 члена, `GROUP-WIRE-RESOURCE-CUT`).
pub const MAX_BLOCKED_SEND_PEERS: usize = 64;

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: сколько ждём бандл адресата, прежде чем
/// признать придержанные ему отправки потерянными.
///
/// Потеря пути карту уже чистит (`PqReadiness::Unknown` в
/// [`drive_blocked_sends`]), а вот «путь есть, а бандла нет» не кончалось
/// никогда: подтяжка умирает по `PQ_BUNDLE_PULL_TTL` (30 с) и тут же
/// запускается снова — и так до конца процесса, за счёт эфира.
///
/// Величина взята у той работы, ради которой очередь и существует: первый
/// контакт живёт `PENDING_INVITE_TTL_MS` (1 ч), после чего приглашение
/// объявляется несостоявшимся. Очередь не должна переживать то, что она несёт.
/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: как часто двигатель придержанных ВХОДЯЩИХ
/// перепроверяет, не приехала ли визитка отправителя.
///
/// Не период тика, в котором он живёт (`PATH_RETRY_TICK_MS` = 500 мс), а свой
/// пол: каждый проход стоит `pq_readiness` на каждого придержанного, а ждём мы
/// событие с периодом 240 с. Привязка, которая УЖЕ случилась, разбирается не
/// здесь, а в арме `PqBundleBound` — мгновенно.
const HELD_INBOUND_DRIVE_INTERVAL: Duration = Duration::from_secs(2);

const BLOCKED_SEND_TTL: Duration =
    Duration::from_millis(crate::group_session::PENDING_INVITE_TTL_MS as u64);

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
/// **Почему функция, а не шесть инлайнов:** до этой правки LRRTT существовал
/// ровно в одном месте — на ветке PQ-Link'а (`PqDispatch::FinishAndEstablish`),
/// у которой нет production-входа (`PKT-F4`). То есть механизм был написан,
/// покрыт доками и НЕ РАБОТАЛ: `lrrtt` = 0 передач во всех 27 сценах
/// симулятора (`SIM-COVERAGE-MATRIX`), а RTT линка оставался неизвестен
/// ВСЕГДА, из-за чего Resource-ARQ всюду брал консервативную
/// `ASSUMED_RTT`-константу вместо `2·RTT`. Инициаторских сайтов establish'а
/// **шесть** (последний добавил `b1eaa8f`); вторая копия инлайна разошлась бы
/// с остальными молча, а шестая — молча и незаметно.
///
/// Responder сюда не заходит намеренно: он получает RTT из входящего LRRTT
/// (`handlers.rs`, арм `LRRTT_CONTEXT`), измерить его сам он не может.
async fn note_and_send_link_rtt<T: Transport>(
    transport: &T,
    link_id: [u8; 16],
    rtt_secs: f64,
    state: &mut NodeLoopState,
) {
    if !state.link_registry.note_rtt(&link_id, rtt_secs) {
        return;
    }
    let Some(dk) = state.link_registry.derived_key(&link_id) else {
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
/// лечение лежит в размере бандла (bundle split into verify/prekey parts,
/// `SIM-FIND-13-S4`), а не в этом пороге.
const SECURE_SEND_ESTABLISH_TTL: Duration = Duration::from_secs(30);

/// `PKT-F12-mtu-policy`: единственная формулировка отказа «тело не влезет и в
/// Resource». Одна константа на два сайта (ранний гейт `SendLxmf`-роутинга и
/// backstop в `handle_send_secure`) — иначе один и тот же отказ приходил бы к
/// пользователю двумя разными текстами в зависимости от того, какой путь его
/// поймал первым.
const SECURE_BODY_OVER_RESOURCE_CAP: &str = "body exceeds Resource MAX_EFFICIENT_SIZE (1 MiB-1)";

/// `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST`: долговременная очередь несёт
/// ОДНУ пару колонок под вложение-файл (`outbox.file_name`/`file_bytes`),
/// поэтому пересборка сообщения с ≥2 файлами даёт другой wire и другой
/// `msg_hash` — ACK первой попытки перестаёт находить строку
/// (`outbox_by_msg_hash`), повтор идёт до TTL очереди, а у получателя ложится
/// вторым пузырём с молча усечёнными вложениями. Замер расхождения хэшей —
/// `crates/min-node/tests/queue_rebuild_wire_depends_on_all_files.rs`.
///
/// Отказ **на входе**, а не усечение молча: сегодня список длиннее одного
/// приходит только по API (`min-ffi::send_lxmf` принимает `Vec<Attachment>`),
/// штатный Android-UI кладёт максимум один файл — то есть цена честного отказа
/// нулевая, а цена молчания — «не доставлено» у доставленного письма.
const SECURE_MULTI_FILE_UNSUPPORTED: &str =
    "long-term queue stores one file attachment: send them one per message";

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: refusal text of
/// `SendRosterInvite` when the caller is not the roster owner. The UI only
/// offers the action to the owner; this is the node-side gate behind it.
const ROSTER_INVITE_NOT_OWNER: &str = "only the roster owner can invite members";

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: refusal text of
/// `SendRosterInvite` when no live secure-MLS session to the target exists.
/// The invite carries the roster name and policy, so it is never sent over the
/// opportunistic envelope (`PQ-BODY-1`); the handler starts establishment
/// instead, and the same action succeeds once the session is up.
const ROSTER_INVITE_NO_SECURE_SESSION: &str =
    "no secure session with this contact yet: establishing it, retry shortly";

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: refusal text of
/// `SendRosterInvite` when the session is Established but its Link is gone.
/// Nothing is encrypted in that state, so no ratchet generation is burnt.
const ROSTER_INVITE_LINK_DOWN: &str =
    "secure link to this contact is down: retry when they are back online";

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
/// `GROUP-BURST-SORTS-RECIPIENTS`: половинки единого пакета повтора, общие для
/// всей группы — `(welcome_bytes, commit_bytes, адрес новичка)`. Собираются в
/// тике `F6 S3` из очереди outstanding'ов, а не из хранилища.
type RetryBurstParts = (Vec<u8>, Vec<u8>, [u8; ADDRESS_LEN]);

/// Приём Welcome'а: dedup → owner-anchor → TOFU-пин → join → `GroupCreated`.
///
/// Вынесено из арма (3) потому, что форм на проводе стало две, а приём
/// обязан остаться одним: обычный `min:mls_welcome` и залп add-member
/// (`GROUP-BURST-SORTS-RECIPIENTS`), где тот же Welcome едет полем
/// `min:mls_welcome_relay` с `target_dest_hash` = мы. Разойдись эти два
/// приёма — вторая форма стала бы дырой мимо anchor-проверки и TOFU-пина.
#[allow(clippy::too_many_arguments)]
fn accept_welcome(
    clock: &Clock,
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    path_table: &PathTable,
    group_registry: &mut crate::group_session::GroupRegistry,
    welcome_bytes: &[u8],
    anchor: Option<&min_lxmf::WelcomeOwnerAnchor>,
    source_hash: [u8; ADDRESS_LEN],
) {
    // `owner_dest_hash` этой записи — пин авторизации
    // (`apply_commit_for_group`): кто в нём, тот и распоряжается составом
    // группы. Задаётся он входящим Welcome'ом, поэтому здесь fail-closed.
    //
    // SEC-1-P1b, две дыры одного места:
    //  - **снятый якорь**: ветка `None ⇒ source_hash` писала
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
    let Some(anchor) = anchor else {
        warn!(
            source = %hex::encode(source_hash),
            "SEC-1-P1b: Welcome без owner-anchor — fail-closed drop \
             (снятый якорь записал бы отправителя владельцем группы)",
        );
        return;
    };
    let verified_owner = min_identity::PublicIdentity::from_hybrid_bytes(&anchor.owner_pubkey)
        .ok()
        .filter(|owner_pub| {
            owner_pub.verify(&welcome_owner_anchor_msg(welcome_bytes), &anchor.owner_sig)
        });
    let Some(owner_pub) = verified_owner else {
        warn!(
            source = %hex::encode(source_hash),
            "GROUP-ROLES S5: welcome owner-anchor подпись невалидна — \
             fail-closed drop (возможна подмена owner'а relayer'ом)",
        );
        return;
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
            source = %hex::encode(source_hash),
            claimed_owner = %hex::encode(owner_for_entry),
            "GROUP-ROLES S6b: welcome owner не совпал с TOFU-pinned inviter'ом — \
             fail-closed drop (возможна member-self-substitution подмена owner'а)",
        );
        return;
    }
    // GROUP-FS F6 S4: dedup — на mesh-релее тот же Welcome может
    // прийти 3-5 раз (direct от owner'а + relay-копии от member'ов).
    // Без дедупа join_from_welcome будет вторично провален с epoch-
    // mismatch + лишняя нагрузка. С дедупом — drop в первой же check.
    //
    // `WELCOME-DEDUP-MARKS-BEFORE-ANCHOR-CHECK`: отметка стоит ПОСЛЕ трёх
    // гейтов подлинности, а не перед ними. Раньше она метила голые байты
    // первой строкой функции, и член группы гасил подлинный Welcome
    // владельца на всё окно `WELCOME_DEDUP_TTL_MS`, просто прислав новичку
    // те же байты без якоря: его копию отбрасывал гейт `:726`, но байты уже
    // были помечены, и настоящая копия падала в этот `return`. То есть
    // защиту, писанную ровно против члена группы (SEC-1-P1b, комментарий
    // выше), обходили не сломав, а опередив.
    //
    // Смысл дедупа при переносе цел: он существует против 3-5 релей-копий
    // ОДНОГО подлинного Welcome'а, а всё, что стоит выше, — один verify.
    let now_ms = clock.unix_ms_i64();
    if group_registry.is_welcome_duplicate(welcome_bytes, now_ms) {
        tracing::debug!(
            source = %hex::encode(source_hash),
            "GROUP-FS F6 S4: Welcome dedup — already saw recently, silent drop",
        );
        return;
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
            let mut members = vec![source_hash, my_lxmf_dest_hash(me)];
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
                inviter = %hex::encode(source_hash),
                group = %hex::encode(&out.group_id),
                "GROUP-FS F4: joined group via Welcome",
            );
        }
        Err(e) => warn!(error = ?e, "handle_welcome failed"),
    }
}

/// Узкий срез `NodeLoopState`, которого хватает [`handle_incoming_group_meta_pushing`]
/// и [`dispatch_group_meta_fields`]. Не `NodeLoopState` целиком: их зовут ещё
/// и 17 прямых тестовых сайтов [`handle_incoming_group_meta`] — у них нет и не
/// может быть остальных ~30 полей `NodeLoopState` (`link_registry`,
/// `ratchet_registry`, `resource_links`, `relay`, ...), поэтому обёртка
/// собирает `GroupMetaCtx` из СВОИХ параметров, а `node_loop`-сайты — из
/// `state.X` тем же полe-дизъюнктным реборrow'ом, что уже несёт `MetaResourcePush`.
pub(crate) struct GroupMetaCtx<'a> {
    store: &'a mut min_store::Store,
    path_table: &'a PathTable,
    group_registry: &'a mut crate::group_session::GroupRegistry,
    blocked_sends: &'a mut std::collections::HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
}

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
///
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: тонкая обёртка над
/// [`dispatch_group_meta_fields`]. Один фрагмент нарезки (`min:
/// group_meta_frag`) поглощается здесь: [`GroupRegistry::record_fragment`]
/// либо ещё ждёт остальные чанки (`handled=true`, без побочных эффектов),
/// либо вернул собранный исходный signed-wire — тогда он заново проходит
/// `min_lxmf::parse`+`verify` (ТЕ ЖЕ проверки, что для нефрагментированного
/// пакета) и полученный `LxmfOutcome` уходит в [`dispatch_group_meta_fields`]
/// как обычно. Публичная сигнатура НЕ меняется — тесты, зовущие эту функцию
/// напрямую, не тронуты.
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
    let mut ctx = GroupMetaCtx {
        store,
        path_table,
        group_registry,
        blocked_sends,
    };
    handle_incoming_group_meta_pushing(clock, tx, me, transport, lxmf, &mut ctx, None).await
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` часть 2: тот же обработчик, но с
/// Resource-передатчиком под рукой. Публичная обёртка выше оставлена
/// байт-в-байт прежней намеренно: её зовут напрямую два десятка тестовых
/// сайтов, и у них Link'ов нет по построению — там `None` не «забыли», а
/// единственный истинный ответ.
pub(crate) async fn handle_incoming_group_meta_pushing<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    lxmf: &crate::events::LxmfOutcome,
    ctx: &mut GroupMetaCtx<'_>,
    mut push: Option<&mut MetaResourcePush<'_>>,
) -> bool {
    if let Some(frag) = lxmf.group_meta_frag.as_ref() {
        let Some(reassembled) = ctx.group_registry.record_fragment(lxmf.source_hash, frag) else {
            // Фрагмент учтён (либо отвергнут по DoS/рассинхрон-гейту в
            // `record_fragment`) — в обоих случаях нарезка не наш обычный
            // dispatcher, событие поглощено без побочных эффектов.
            return true;
        };
        let Ok(parsed) = min_lxmf::parse(&reassembled) else {
            tracing::warn!(
                source = %hex::encode(lxmf.source_hash),
                len = reassembled.len(),
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: собранная нарезка \
                 не парсится как LXMF — дроп"
            );
            return true;
        };
        let Some(sender_pub) = ctx
            .path_table
            .get(&lxmf.source_hash)
            .map(|e| e.public_identity.clone())
        else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: собранная нарезка, \
                 но no path к отправителю для verify — дроп"
            );
            return true;
        };
        if min_lxmf::verify(&parsed, &sender_pub, &reassembled).is_err() {
            tracing::warn!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: собранная нарезка \
                 не прошла verify — дроп (форж/повреждение фрагмента)"
            );
            return true;
        }
        let inner = crate::events::LxmfOutcome::from_parsed(parsed, true);
        return dispatch_group_meta_fields(
            clock,
            tx,
            me,
            transport,
            &inner,
            ctx,
            push.as_deref_mut(),
        )
        .await;
    }
    dispatch_group_meta_fields(clock, tx, me, transport, lxmf, ctx, push).await
}

/// Тело прежнего `handle_incoming_group_meta` — диспетчер по уже точно
/// НЕфрагментированному (либо только что пересобранному из фрагментов)
/// `LxmfOutcome`. См. вызывающую тонкую обёртку выше.
async fn dispatch_group_meta_fields<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    lxmf: &crate::events::LxmfOutcome,
    ctx: &mut GroupMetaCtx<'_>,
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` часть 2: см. `send_opportunistic`.
    mut push: Option<&mut MetaResourcePush<'_>>,
) -> bool {
    let store = &mut *ctx.store;
    let path_table = ctx.path_table;
    let group_registry = &mut *ctx.group_registry;
    let blocked_sends = &mut *ctx.blocked_sends;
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
                        me,
                        *recipient_dest,
                        recipient_pub,
                        &signed_lxmf,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push.as_deref_mut(),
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
        let Some((sender_dest, sender_pub)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F4: kp_resp incoming но no path для sender — silent drop"
            );
            return true;
        };
        // `KP-RESP-CREDENTIAL-NOT-BOUND-TO-SENDER`: `handle_kp_response`
        // вклеивает в группу ЛЮБОЙ присланный KeyPackage и привязывает его
        // credential к адресу приславшего. Сам KeyPackage самоподписан, то
        // есть подлинен, — но чей он, из него не следует: чужой добывается
        // одним `min:kp_req` к жертве. Итог без этого гейта: приглашённый
        // вклеивает лист третьего лица, fan-out резолвит его credential в
        // адрес, и непричастный человек получает шифротекст группы и знает
        // её `group_id`, ни в какую группу не вступая; настоящее приглашение
        // умирает молча.
        //
        // Сверяем credential внутри KeyPackage'а с announce-проверенным
        // Ed25519 отправителя — по конвенции `Identity::from_min_identity`
        // это одни и те же байты. Гейт стоит ДО `handle_kp_response`: после
        // `add_member` epoch уже провёрнута, и откатывать нечем.
        match min_ratchet::peek_keypackage_credential(kp_bytes) {
            Ok(cred) if cred.as_slice() == sender_pub.sign_pub_bytes().as_slice() => {}
            Ok(cred) => {
                warn!(
                    sender = %hex::encode(sender_dest),
                    credential = %hex::encode(&cred),
                    "GROUP-FS F4: kp_resp несёт чужой KeyPackage — отвергнут \
                     (credential не совпал с announce-проверенным ключом отправителя)",
                );
                return true;
            }
            Err(e) => {
                warn!(
                    sender = %hex::encode(sender_dest),
                    error = ?e,
                    "GROUP-FS F4: kp_resp с неразбираемым KeyPackage — отвергнут",
                );
                return true;
            }
        }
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
                // GROUP-FS F6 S2: адресаты залпа — existing-члены (snapshot ДО
                // add_member: без self и без нового). Path-miss для конкретного
                // члена ⇒ silent drop (он застрянет на старой epoch'е и не
                // decrypt'нет следующий app-msg — S3 retry лечит).
                // Mirror F5 SendGroupMessage resolution.
                let existing_targets: Vec<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = out
                    .existing_members_credentials
                    .iter()
                    .filter_map(|cred| {
                        let resolved = path_table.destinations().find_map(|(d, entry)| {
                            (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                                .then(|| (*d, entry.public_identity.clone()))
                        });
                        if resolved.is_none() {
                            tracing::debug!(
                                cred = %hex::encode(cred),
                                group = %hex::encode(&out.group_id),
                                "F6 fan-out: no path для existing-member — silent drop (S3 retry)",
                            );
                        }
                        resolved
                    })
                    .collect();
                if welcome_fits {
                    // GROUP-BURST-SORTS-RECIPIENTS: один и тот же пакет ВСЕМ
                    // получателям залпа. Раньше новичку уезжал `min:mls_welcome`,
                    // а каждому старому члену `min:mls_commit` + отдельный
                    // `min:mls_welcome_relay` — релей на пути читал роль адресата
                    // по числу пакетов (1 против 2) и по их длинам, не расшифровав
                    // ни байта. Теперь payload один: Welcome + Commit +
                    // relay-target в одном поле-тройке. Роль различает получатель
                    // (по `target_dest_hash`), а не наблюдатель.
                    //
                    // GROUP-ROLES S5: owner подписывает self-certifying anchor над
                    // welcome'ом ОДИН раз; relayer'ы перешлют его неизменным к
                    // новичку (закрывает `owner-sig-welcome-relay` — relayer без
                    // owner-ключа не подделает). Мы здесь = owner (только что
                    // отработал add_member).
                    let mut burst_targets: Vec<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                        Vec::with_capacity(existing_targets.len() + 1);
                    if let Some((recipient_dest, recipient_pub)) = source_resolved.as_ref() {
                        burst_targets.push((*recipient_dest, recipient_pub.clone()));
                    } else {
                        tracing::debug!(
                            source = %hex::encode(lxmf.source_hash),
                            "GROUP-FS F4: kp_resp processed но no path для welcome — drop",
                        );
                    }
                    burst_targets.extend(existing_targets.iter().cloned());
                    for (dest_hash, member_pub) in &burst_targets {
                        let signed_lxmf = min_lxmf::build_mls_add_burst_anchored(
                            me,
                            *dest_hash,
                            now_f64,
                            new_member_dest,
                            &out.welcome_bytes,
                            &out.group_id,
                            &out.commit_bytes,
                            &owner_pubkey,
                            &owner_sig,
                        );
                        send_opportunistic(
                            transport,
                            me,
                            *dest_hash,
                            member_pub,
                            &signed_lxmf,
                            blocked_sends,
                            tx,
                            store,
                            clock.unix_ms_i64(),
                            push.as_deref_mut(),
                        )
                        .await;
                        tracing::debug!(
                            peer = %hex::encode(dest_hash),
                            group = %hex::encode(&out.group_id),
                            new_epoch = out.new_epoch,
                            "F6 add-burst: один пакет залпа отправлен opportunistic",
                        );
                    }
                } else {
                    // Welcome за cap'ом: invite уже отменён выше
                    // (`GroupMemberInviteFailed`), слать его нечего. Но epoch
                    // add_member уже продвинул, поэтому Commit старым членам
                    // всё равно уходит — иначе owner уедет от всех сразу, а не
                    // только от новичка. Залпа тут нет: сортировать нечего.
                    for (dest_hash, member_pub) in &existing_targets {
                        let signed_lxmf =
                            min_lxmf::build_mls_commit(me, *dest_hash, now_f64, &out.commit_bytes);
                        send_opportunistic(
                            transport,
                            me,
                            *dest_hash,
                            member_pub,
                            &signed_lxmf,
                            blocked_sends,
                            tx,
                            store,
                            clock.unix_ms_i64(),
                            push.as_deref_mut(),
                        )
                        .await;
                        tracing::debug!(
                            peer = %hex::encode(dest_hash),
                            group = %hex::encode(&out.group_id),
                            new_epoch = out.new_epoch,
                            "F6 commit fan-out (welcome за cap'ом): sent opportunistic",
                        );
                    }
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

                // GROUP-FS F6 S4 (member-relay fan-out) отдельным пакетом
                // больше не идёт: `min:mls_welcome_relay` уехал ВНУТРИ пакета
                // залпа выше — тем же самым, что получил новичок. Смысл
                // сохранён (существующий член форварднёт Welcome к новичку,
                // если owner не знает его path), а второго пакета на члена
                // больше нет.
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
        accept_welcome(
            &clock,
            tx,
            store,
            me,
            path_table,
            group_registry,
            welcome_bytes,
            lxmf.welcome_owner_sig.as_ref(),
            lxmf.source_hash,
        );
        return true;
    }

    // (4) GROUP-FS F6 S2: incoming mls_commit. Pre-parse group_id из
    // commit-bytes (без provider state) внутри `apply_commit_for_group`
    // → lookup сессии → apply_commit → save_cas. Unknown group ⇒ silent
    // drop (либо stale, либо commit для группы где нас нет).
    // SEC-5 strip уже отбросил unverified-commit на уровне `from_parsed`.
    //
    // GROUP-BURST-SORTS-RECIPIENTS: залп add-member везёт commit и
    // welcome_relay ОДНИМ пакетом, одинаковым для всех получателей. Роль
    // получателя читается из `target_dest_hash`: он наш ⇒ мы новичок, и
    // commit не наш — его результат уже внутри Welcome'а, а сессии, к
    // которой его применять, у нас ещё нет.
    let burst_targets_me = lxmf
        .welcome_relay
        .as_ref()
        .is_some_and(|r| r.target_dest_hash == my_lxmf_dest_hash(me));
    if let Some(commit_bytes) = lxmf.mls_commit.as_deref().filter(|_| !burst_targets_me) {
        // HUNT-C2: actor = LXMF-отправитель commit'а. `owner_dest_hash` пишется
        // из `source_hash` welcome'а ⇒ owner-commit'ы напрямую пройдут owner-pin.
        match group_registry.apply_commit_for_group(
            me,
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
        // Один пакет залпа несёт оба поля: выйти здесь значило бы не
        // форварднуть Welcome новичку. Дальше — арм (4b).
        if lxmf.welcome_relay.is_none() {
            return true;
        }
    }

    // (4b) GROUP-FS F6 S4: incoming mls_welcome_relay. Forge-protection
    // 2-й уровень: peek group_id из welcome_bytes → check membership;
    // only current member может форварднуть. Forward = строим plain
    // `min:mls_welcome` к target_dest_hash (HIT-only). Failure'ы
    // (peek malformed / not member / no path к target) — silent drop.
    //
    // `[SEC-1-P1-welcome-relay-records-relayer]` закрыт: relayer переносит
    // **owner-anchor** (`welcome_owner_sig`) неизменным, и получатель
    // выводит владельца из подписанного pubkey'я, а не из отправителя.
    // Unsigned `mls_welcome_owner_override` источником доверия больше не
    // является — он едет подсказкой и на приёме для anchor-пути игнорируется.
    //
    // ⚠️ Прежний текст этого блока протух и снят целиком, а не поправлен
    // по частям: подпись владельца, стоявшая тут как `TODO P1` («v1 = proxy
    // без подписи»), легла в `GROUP-ROLES S5 / S8c`, а описанный рядом
    // «legacy fallback: нет override ⇒ receiver откатится на source_hash»
    // отменён в `SEC-1-P1b` — Welcome без anchor'а теперь отбрасывается
    // целиком (`accept_welcome`, fail-closed).
    //
    // Подмену anchor'а закрывает НЕ переносчик: `welcome_bytes` лежат у
    // любого relayer'а, и подписать их своим ключом может кто угодно.
    // Ловит её сверка pubkey'я с создателем группы (leaf 0) внутри
    // MLS-состояния — замер в `tests/welcome_anchor_substitution_by_member.rs`
    // (рядовой участник переподписывает якорь → новичок не вступает,
    // отказ приходит именно из сверки leaf 0).
    if let Some(ref relay) = lxmf.welcome_relay {
        let target = relay.target_dest_hash;
        // GROUP-BURST-SORTS-RECIPIENTS: target = мы ⇒ это НАШ Welcome, просто
        // приехавший в форме залпа (owner шлёт всем получателям один и тот же
        // пакет, чтобы релей не читал роли по числу и длине пакетов).
        // Форвардить его себе нечего — принимаем тем же `accept_welcome`, что
        // и обычный `min:mls_welcome`: anchor-проверка и TOFU-пин обязаны быть
        // ровно те же, иначе новая форма стала бы обходом старых проверок.
        if target == my_lxmf_dest_hash(me) {
            accept_welcome(
                &clock,
                tx,
                store,
                me,
                path_table,
                group_registry,
                &relay.welcome_bytes,
                lxmf.welcome_owner_sig.as_ref(),
                lxmf.source_hash,
            );
            return true;
        }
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
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` часть 3 закрыта решением
        // автора 2026-09-02: **пересылать чужой Welcome может любой участник**,
        // роль здесь не читается намеренно.
        //
        // Сужение до владельца/админов было написано и снято, а не «не дошли
        // руки». Оно не покупает авторизации: рядовой участник, переподписавший
        // owner-anchor своим ключом, новичка в группу НЕ вводит — подмену ловит
        // сверка pubkey'я с создателем группы (leaf 0), независимо от того, кто
        // был переносчиком (`tests/welcome_anchor_substitution_by_member.rs`).
        // Купило бы оно только метаданные (меньше узлов знает, что X зовут в
        // группу G), а стоило — до 0.444 вступлений на цепочке из 6 узлов при
        // 2% потерь на хоп (замер на `min-sim`, `examples/welcome_relay_cost.rs`).
        //
        // ⚠️ Не путать с ПРИГЛАСИТЬ: право добавить участника ролевое и живёт
        // не здесь, а у каждого получателя в `apply_commit_gated`
        // (`can(actor_role, Invite, ...)`). Переносчик Commit'а не создаёт.
        // Если сужение когда-нибудь вернут — это решение про метаданные, а не
        // про доступ, и цену ему мерить той же рукой.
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
            me,
            dest_hash,
            &target_pub,
            &signed_lxmf,
            blocked_sends,
            tx,
            store,
            clock.unix_ms_i64(),
            push.as_deref_mut(),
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
            // ROLE-LWW-TS-ATTACKER-CHOSEN: токен выбирает сам отправитель, и
            // без потолка `ts = 1e18` делал регистр неперебиваемым навсегда.
            crate::group_session::clamp_lww_ts(lxmf.timestamp, now_f64),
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
            // ROLE-LWW-TS-ATTACKER-CHOSEN: тот же потолок, что и у role_change
            // — иначе один блок с `ts = 1e18` не снимается никаким unblock'ом.
            crate::group_session::clamp_lww_ts(lxmf.timestamp, now_f64),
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
            me,
            scanner_dest,
            &recipient_pub,
            &signed,
            blocked_sends,
            tx,
            store,
            clock.unix_ms_i64(),
            push,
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
                    // FWD-POLICY: ключа нет (старый клиент) ⇒ «не просил».
                    no_forward: lxmf.nofwd.unwrap_or(false),
                },
            );
            return;
        }
        // FWD-POLICY (единица 15): пакет с ОДНИМ лишь `min:nofwd` (без
        // `min:noss`) событием не становится намеренно. Эмитить его пришлось
        // бы с `no_screenshot: false`, то есть молча СНЯТЬ у пира политику
        // скриншотов, которой он не касался. Наш отправитель всегда шлёт оба
        // флага одним пакетом; одиночный флаг — чужая реализация, и она
        // получает честный молчаливый дроп, а не побочный эффект. В inbox он
        // при этом не попадёт: `carries_meta_payload` знает про `nofwd`.
        // MSGR-PROFILE (единица 16): peer прислал микро-аватар (min:avatar).
        // Как и политика — не строка в inbox, а событие: фото контакта живёт
        // в его карточке, а не в переписке.
        if let Some(avatar) = lxmf.avatar.clone() {
            emit(
                tx,
                NodeEvent::AvatarReceived {
                    peer_hash: lxmf.source_hash,
                    avatar,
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
        // `ONBOARD-3` join-wire: вступивший по ссылке просит владельца
        // завести его членом. roster_id едет парной channel-меткой, и
        // одинокая подпись не выписывается вовсе (`encode_payload`), поэтому
        // без `channel_id` это чужая реализация — drop. Подделка / чужой
        // roster / не-owner / core-only отправитель → silent drop внутри
        // `apply_incoming_roster_join` (mirror rost_leave); SEC-5 обнулил
        // подпись у !verified до сюда. Ветка стоит ДО channel-post: у запроса
        // та же метка, и без неё он ушёл бы туда и молча дропнулся как
        // «невладельческий пост».
        if let Some(sig) = lxmf.roster_join_sig.as_ref() {
            if let Some(roster_id_hex) = lxmf.channel_id.as_deref() {
                if crate::roster_join::apply_incoming_roster_join(
                    store,
                    me,
                    lxmf.source_hash,
                    roster_id_hex,
                    sig,
                    clock.unix_ms_i64(),
                )
                .is_some()
                {
                    emit(
                        tx,
                        NodeEvent::RosterMemberJoined {
                            roster_id_hex: roster_id_hex.to_string(),
                            member_source_hash: lxmf.source_hash,
                        },
                    );
                }
            }
            return;
        }
        // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner pushed a signed
        // invite (min:rost_inv) straight to us. SEC-5 has already nulled the
        // field for an unverified sender (`LxmfOutcome::from_parsed`); the
        // rest of the gate is in `apply_incoming_roster_invite`. The store is
        // not mutated: consent comes from the UI via `NodeApi::roster_accept`.
        if let Some(blob) = lxmf.roster_invite_blob.as_ref() {
            apply_incoming_roster_invite(tx, store, lxmf.source_hash, blob);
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
/// `RATCHET-RX-SNAPSHOTS-PATH-TABLE-PRE-AUTH`: снимок pubkey-половин для
/// `on_link_message`, который замыкание `spawn_blocking` обязано нести
/// `'static`.
///
/// Раньше снимок строился по **всей** таблице путей на каждый входящий
/// `CONTEXT_RATCHET`-пакет — до всякой аутентификации, потолок
/// `MAX_KNOWN_DESTINATIONS` = 4096 (`min-path/src/lib.rs`). Комментарий на
/// месте оправдывал это тем, что «таблица мала», хотя малой её делает не cap,
/// а сцена: cap как раз и разрешает 4096.
///
/// Посылка, на которой стоит сужение до ОДНОЙ записи: `peer_pub_lookup`
/// спрашивают ровно в одном месте — `check_identity_binding`, и все три её
/// вызывающих (`RESPONSE_AND_KP`, `WELCOME`, `complete_rekey`
/// в `ratchet_session.rs`) берут `peer_dest` из `link_to_dest[link_id]`, то
/// есть из того же `dest_for_link`, что и здесь. Арм `BUNDLE_REQUEST`, который
/// эту связь только заводит, `peer_pub_lookup` не трогает вовсе.
///
/// Протухни посылка — lookup вернёт `None`, а `check_identity_binding` читает
/// `None` как «peer не анонсил identity» и валит сессию. Поэтому на сайте
/// стоит счётчик промахов с `warn!`: тихо это выродиться не может.
fn ratchet_peer_pub_snapshot(
    path_table: &PathTable,
    peer_dest: Option<[u8; ADDRESS_LEN]>,
) -> HashMap<[u8; ADDRESS_LEN], [u8; 32]> {
    peer_dest
        .and_then(|dest| {
            path_table
                .get(&dest)
                .map(|e| (dest, e.public_identity.sign_pub_bytes()))
        })
        .into_iter()
        .collect()
}

fn apply_incoming_delivery_ack(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer_hash: [u8; ADDRESS_LEN],
    msg_hash: [u8; 16],
) {
    let found = match store.outbox_by_msg_hash(&msg_hash, &peer_hash) {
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

/// Единый event-loop узла: announce-tick, watchdog, GC, relay, dispatch.
///
/// Generic над любым [`Transport`] — TCP, AutoInterface, BLE (Шаг 6).
/// Отрелеить входящий пакет: единственное место, где решается, что и куда
/// переслать дальше.
///
/// Раньше эти 295 строк жили внутри arm'а `select!` на 3150 строк, между
/// 63 локалями `node_loop`. Здесь у релея ровно то, что ему нужно:
/// [`RelayState`] плюс адресат и пакет — остальное окружение цикла ему
/// недоступно по сигнатуре, а не по договорённости.
///
/// Вызывается ТОЛЬКО при `transport.mode != Off` — гейт остался у
/// вызывающего, чтобы имя функции не врало про условие.
/// `RELAY-HOP-GATES-OBSERVED-THREE-WAYS`: какой тип кадра упёрся в потолок
/// хопов. Существует ради того, чтобы шесть мест наблюдения были ОДНИМ
/// вызовом с разным аргументом, а не шестью разными конструкциями.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayHopKind {
    Announce,
    Data,
    PathRequest,
    LinkRequest,
    LinkProof,
    Proof,
}

impl RelayHopKind {
    /// Имя типа для строки лога. Строкой, а не `Debug`: формат лога — контракт
    /// для оператора, и он не должен ехать за именем варианта.
    fn as_str(self) -> &'static str {
        match self {
            RelayHopKind::Announce => "announce",
            RelayHopKind::Data => "data",
            RelayHopKind::PathRequest => "path_request",
            RelayHopKind::LinkRequest => "link_request",
            RelayHopKind::LinkProof => "link_proof",
            RelayHopKind::Proof => "proof",
        }
    }
}

/// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: какой тип кадра оказался повтором.
/// Типов четыре, а не шесть: у `Proof` и `LinkProof` дедупа нет — они идут
/// unicast'ом по обратному пути, и повторяться там нечему.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayDupKind {
    Announce,
    Data,
    PathRequest,
    LinkRequest,
}

impl RelayDupKind {
    /// Имя типа для строки лога — строкой, а не `Debug` (см. [`RelayHopKind`]).
    fn as_str(self) -> &'static str {
        match self {
            RelayDupKind::Announce => "announce",
            RelayDupKind::Data => "data",
            RelayDupKind::PathRequest => "path_request",
            RelayDupKind::LinkRequest => "link_request",
        }
    }
}

/// Ключ дедупа, если у типа он есть и оператору его стоит видеть: сегодня это
/// только `PathRequest` — `(target_hash, tag)`. Больше этих байтов из
/// погашенного кадра не достать нигде, а повторы `PathRequest` это как раз
/// сценарий шторма, где «один адрес много раз» и «много адресов» — разные
/// диагнозы.
///
/// Единообразие от этого не страдает: способ наблюдения у всех четырёх один
/// (общий счётчик, общий вызов, общая строка), различается только полезная
/// нагрузка `trace!`. Пятый тип позовёт то же самое с `None` и просто не
/// принесёт лишних полей — невидимым он не останется.
type DupKey<'a> = Option<(&'a [u8], &'a [u8])>;

/// Единственное место наблюдения повтора в окне дедупа. Зеркало
/// [`note_relay_hop_limit`]: четыре одинаковых вызова, отличающихся аргументом.
///
/// `hex::encode` стоит внутри `trace!` — ровно там же, где стоял в прежней
/// строке `PathRequest`, — поэтому цена по сравнению с до-правочным кодом не
/// изменилась.
fn note_relay_duplicate(
    events_tx: &Option<EventSink>,
    from: TransportAddr,
    kind: RelayDupKind,
    key: DupKey<'_>,
) {
    match key {
        Some((target, tag)) => tracing::trace!(
            ?from,
            kind = kind.as_str(),
            target = %hex::encode(target),
            tag = %hex::encode(tag),
            "релей: повтор в окне дедупа, drop"
        ),
        None => tracing::trace!(
            ?from,
            kind = kind.as_str(),
            "релей: повтор в окне дедупа, drop"
        ),
    }
    if let Some(sink) = events_tx {
        sink.note_relay_duplicate(kind);
    }
}

/// Единственное место наблюдения потолка хопов. Все шесть гейтов
/// (`relay.rs:505/604/618/721/783/918`) зовут ровно это и отличаются одним
/// аргументом.
///
/// Почему здесь, а не внутри самих гейтов: гейты — чистые функции без
/// окружения, и протаскивать в них [`EventSink`] значило бы менять шесть
/// `pub`-сигнатур вместе со всеми их вызовами в `crates/*/tests`. Вызывающий
/// у всех шести один и тот же — [`relay_packet`], поэтому наблюдение
/// централизуется здесь бесплатно.
fn note_relay_hop_limit(events_tx: &Option<EventSink>, from: TransportAddr, kind: RelayHopKind) {
    tracing::trace!(
        ?from,
        kind = kind.as_str(),
        "релей: исчерпан счётчик хопов, drop"
    );
    if let Some(sink) = events_tx {
        sink.note_relay_hop_limit(kind);
    }
}

async fn relay_packet<T: Transport>(
    transport: &T,
    events_tx: &Option<EventSink>,
    from: TransportAddr,
    packet: &IncomingPacket,
    now: std::time::Instant,
    state: &mut NodeLoopState,
) {
    let relay = &mut state.relay;
    let path_table = &state.path_table;
    match packet {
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
            let known =
                crate::pq_bundle_session::bound_identity(&a.destination_hash, path_table, None);
            match relay_announce(
                a,
                relay.our_transport_id,
                known.as_ref().and_then(|id| id.mldsa_public()),
                &mut relay.announce_dedup,
                now,
            ) {
                AnnounceRelay::Send { wire, hops } => {
                    let n = transport.broadcast_except(from, wire).await;
                    tracing::debug!(?from, hops, recipients = n, "relayed Announce");
                    // P0: цена флуда — 1 релей × n получателей.
                    if let Some(sink) = &events_tx {
                        sink.note_announce_relayed(n as u64);
                    }
                }
                AnnounceRelay::Unverified(e) => tracing::debug!(?from, error = %e,
                    "A6: announce не прошёл verify — не ретранслируем"),
                AnnounceRelay::Duplicate => {
                    note_relay_duplicate(events_tx, from, RelayDupKind::Announce, None)
                }
                // `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: этот вариант
                // ЗАМЕРЕН недостижимым на боевом пути (корпус в
                // `tests/relay_dedup_causes_are_separable.rs`), поэтому у
                // него намеренно нет счётчика: счётчик, который никогда не
                // сдвинется, неотличим от отсутствующего. `warn!` стоит
                // здесь как сигнал, что замер устарел.
                AnnounceRelay::Unhashable => tracing::warn!(
                    ?from,
                    "релей: хеш визитки не посчитался — путь считался недостижимым"
                ),
                AnnounceRelay::HopLimit => {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::Announce)
                }
                AnnounceRelay::PathResponse => tracing::trace!(
                    ?from,
                    "PATH-RESPONSE: ответ на чужой path-request не ретранслируем"
                ),
            }
        }
        IncomingPacket::Data(d) => {
            // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: `None` у
            // `prepare_relayed_data` имеет РОВНО ОДНУ причину — `hops >=
            // MAX_HOPS` (`relay.rs:702`). Считаем здесь, а не внутри функции:
            // она чистая, и это её единственный боевой вызывающий (второй —
            // `#[test]` в `relay.rs`). Появится второй боевой — счётчик
            // придётся переносить внутрь, иначе он начнёт занижать.
            if let Some(r) = prepare_relayed_data(d, relay.our_transport_id) {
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
                //
                // `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: до этой правки
                // `None` здесь сливался с настоящим дублем в одну ветку и
                // один `trace!`. Сливать было нечего: корпус
                // (`tests/relay_dedup_causes_are_separable.rs`) не нашёл ни
                // одного боевого кадра, на котором хеш не считается, —
                // порог внутри `compute_packet_hash` ниже обязательного
                // AEAD-хвоста. Ветка разведена структурно, счётчика у неё
                // нет (сдвинуться нечему), остаётся `warn!` на случай, если
                // замер устареет.
                let Some(id) = min_packet::compute_packet_hash(&wire) else {
                    tracing::warn!(
                        ?from,
                        len = wire.len(),
                        "релей: хеш Data не посчитался — путь считался недостижимым"
                    );
                    return;
                };
                if relay.data_dedup.try_record(id, d.hops, now) {
                    // Обратный путь для будущего
                    // PROOF: он адресован
                    // packet_hash'ем и иначе
                    // маршрутизируется только флудом.
                    relay.reverse_table.record(id, from, now);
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
                        Some(link_id) => match relay.link_paths.next_hop(link_id, &from, now) {
                            Some(via) => match transport.send_to(via, wire).await {
                                Ok(()) => tracing::debug!(
                                    ?from,
                                    ?via,
                                    hops = r.hops,
                                    "relayed Data (link path)"
                                ),
                                Err(e) => tracing::debug!(?via, error = %e,
                                        "Data link-path send failed"),
                            },
                            None => tracing::trace!(?from,
                                    link_id = %hex::encode(link_id),
                                    "S2: пакет Link'а не на нашей цепочке, drop"),
                        },
                        // Адресованный destination'у Data
                        // маршрутизировать по-прежнему
                        // нечем (в path-table нет
                        // соседа) — флуд, как до S2.
                        None => {
                            let n = transport.broadcast_except(from, wire).await;
                            tracing::debug!(
                                ?from,
                                hops = r.hops,
                                recipients = n,
                                "relayed Data (flood, single)"
                            );
                        }
                    }
                } else {
                    note_relay_duplicate(events_tx, from, RelayDupKind::Data, None);
                }
            } else {
                note_relay_hop_limit(events_tx, from, RelayHopKind::Data)
            }
        }
        IncomingPacket::PathRequest(pr) => {
            if relay.tag_cache.try_record(pr.target_hash, pr.tag, now) {
                // `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: до этого гейта
                // уникальный `(target_hash, tag)` покупал у нас
                // безусловный `broadcast_except`, а `tag` — 16 байт,
                // выбирает отправитель, и подписи у `PathRequest` нет.
                // Замер `min-sim` (линия из 8 узлов, 5 seed'ов):
                // 8.00 ретрансляции на запрос, линейно по темпу
                // атакующего. Разбор порогов и почему это детектор
                // всплеска, а не квота — у
                // `relay::PathRequestRelayLimiter`.
                //
                // Гейт стоит ПОСЛЕ дедупа намеренно: копия, вернувшаяся
                // по петле, — не новая нагрузка от соседа, и заряжать её
                // значило бы считать степень узла темпом атакующего.
                if !relay.path_request_rl.should_relay(from, now) {
                    tracing::trace!(
                        ?from, target = %hex::encode(pr.target_hash),
                        "релей: всплеск path-request'ов от соседа, drop"
                    );
                } else if let Some(r) = prepare_relayed_path_request(pr, relay.our_transport_id) {
                    let n = transport.broadcast_except(from, r.to_bytes()).await;
                    tracing::debug!(
                        ?from, target = %hex::encode(pr.target_hash),
                        hops = r.hops, recipients = n,
                        "relayed PathRequest"
                    );
                } else {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::PathRequest)
                }
            } else {
                note_relay_duplicate(
                    events_tx,
                    from,
                    RelayDupKind::PathRequest,
                    Some((&pr.target_hash, &pr.tag)),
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
            match relay_link_request(lr, &mut relay.lr_dedup, now) {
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
                    relay.link_table.record(
                        link_id,
                        LinkTransit {
                            via: from,
                            dest_hash: lr.destination_hash,
                        },
                        now,
                    );
                    // S2: та же проходка — половина
                    // пути для всего трафика Link'а.
                    relay
                        .link_paths
                        .record(link_id, LinkSide::Initiator, from, now);
                    let n = transport.broadcast_except(from, r.to_bytes()).await;
                    tracing::debug!(?from, hops = r.hops, recipients = n, "relayed LinkRequest");
                }
                LinkRequestRelay::Duplicate => {
                    note_relay_duplicate(events_tx, from, RelayDupKind::LinkRequest, None)
                }
                LinkRequestRelay::HopLimit => {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::LinkRequest)
                }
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
            // одноразовая запись `relay.link_table` —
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
            let transit = relay.link_table.peek(&lp.link_id, now).cloned();
            let responder = transit.as_ref().and_then(|t| {
                path_table
                    .get(&t.dest_hash)
                    .map(|e| e.public_identity.clone())
            });
            match relay_link_proof(lp, transit.as_ref(), responder.as_ref()) {
                LinkProofRelay::Send { lp: r, via } => {
                    // Одноразовость записи — это
                    // подавление дублей ответа;
                    // потребляем её ровно теперь,
                    // когда LP доказан настоящим.
                    relay.link_table.take(&lp.link_id, now);
                    // S2: вторая половина пути
                    // Link'а — сосед, ОТ которого
                    // пришёл проверенный LP.
                    relay
                        .link_paths
                        .record(lp.link_id, LinkSide::Responder, from, now);
                    match transport.send_to(via, r.to_bytes()).await {
                        Ok(()) => tracing::debug!(
                            ?from,
                            ?via,
                            hops = r.hops,
                            "relayed LinkProof (reverse path)"
                        ),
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
                LinkProofRelay::HopLimit => {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::LinkProof)
                }
            }
        }
        IncomingPacket::Proof(proof) => match relay.reverse_table.take(&proof.packet_hash, now) {
            Some(via) => {
                if let Some(r) = prepare_relayed_proof(proof) {
                    match transport.send_to(via, r.to_bytes()).await {
                        Ok(()) => tracing::debug!(
                            ?from,
                            ?via,
                            hops = r.hops,
                            "relayed Proof (reverse path)"
                        ),
                        Err(e) => tracing::debug!(?via, error = %e,
                                "Proof reverse-path send failed"),
                    }
                } else {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::Proof)
                }
            }
            None => tracing::trace!(?from,
                    packet_hash = %hex::encode(proof.packet_hash),
                    "Proof без обратного пути, drop"),
        },
        // S6-A4c: pre-Link PQ-фрагменты НЕ релеим
        // (point-to-point pre-auth handshake).
        IncomingPacket::PreauthFragment(_) => {}
    }
}

/// `LP-FORGED-DROPS-PENDING-HANDSHAKE`: сходится ли `LinkProof` с той
/// pending-записью, которую он собирается снять.
///
/// [`min_packet::link::compute_link_id`] — чистый SHA-256 по полям
/// broadcast'нутого `LinkRequest`, поэтому `link_id` вычисляет любой, кто LR
/// слышал. Пять `remove`-сайтов арма [`IncomingPacket::LinkProof`] снимали
/// запись ДО проверки подписи, а ветка `None` её не возвращала ⇒ один пакет с
/// мусорной подписью сжигал чужой handshake и печатал пользователю ошибку от
/// имени пира. Гейт стоит ПЕРЕД всеми пятью и повторяет их порядок — иначе
/// ответ был бы про другую карту, чем та, из которой арм снимет запись.
///
/// `true` — записи нет ни в одной карте (пусть арм отработает штатный «LP без
/// match») либо подпись сошлась с первой найденной; `false` — запись есть, а
/// подпись не сошлась: трогать её нельзя. Честный исход в этом случае выдаст
/// TTL-подметание, у которого он и живёт.
fn lp_matches_pending_handshake(
    lp: &min_packet::link::LinkProof,
    pending_ratchet_links: &HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    pending_links: &HashMap<[u8; min_packet::LINK_ID_LEN], PendingResourceLink>,
    pending_delivery_links: &HashMap<[u8; min_packet::LINK_ID_LEN], PendingDeliveryLink>,
    pending_sync_links: &HashMap<[u8; min_packet::LINK_ID_LEN], PendingSyncLink>,
    bundle_pulls: &HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
) -> bool {
    let verifies = |pending: &crate::link_initiator::PendingLink| {
        crate::link_initiator::complete_initiated_link(pending, lp).is_some()
    };
    if let Some(prl) = pending_ratchet_links.get(&lp.link_id) {
        return verifies(&prl.pending);
    }
    if let Some(pl) = pending_links.get(&lp.link_id) {
        return verifies(&pl.pending);
    }
    if let Some(dl) = pending_delivery_links.get(&lp.link_id) {
        return verifies(&dl.pending);
    }
    if let Some(sl) = pending_sync_links.get(&lp.link_id) {
        return verifies(&sl.pending);
    }
    if let Some(pull) = bundle_pulls.get(&lp.link_id) {
        return match &pull.phase {
            BundlePullPhase::AwaitingLinkProof(pending) => verifies(pending),
            // Дубль LP на уже поднятом Link'е: pending потрачен первым LP,
            // сверять нечем. Арм обрабатывает такой LP идемпотентно
            // (SIM-FIND-4) — запись возвращается на место как есть.
            BundlePullPhase::AwaitingBundle { .. } => true,
        };
    }
    true
}

/// NODE-LOOP-IS-THE-ONLY-HUB, phase 1: mutable state that lives across every
/// `node_loop` iteration and is threaded into the helper functions below it.
/// Pure field-access consolidation (Stage 1) — no behavior change, no helper
/// signature changed yet (that is Stage 2). Excludes the ~13 `tokio::time::
/// Interval` timers and `commands` (each touched by exactly one `select!`
/// arm, no benefit to moving them).
struct NodeLoopState {
    path_table: PathTable,
    group_registry: crate::group_session::GroupRegistry,
    store: min_store::Store,
    link_registry: LinkRegistry,
    ratchet_registry: RatchetRegistry,
    resource_links: HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    pending_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingResourceLink>,
    pending_delivery_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingDeliveryLink>,
    pending_sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingSyncLink>,
    sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
    pending_ratchet_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    pq_link_state: crate::pq_link::PqLinkState,
    pending_path: HashMap<[u8; ADDRESS_LEN], PendingResolve>,
    pending_path_answers: HashMap<[u8; ADDRESS_LEN], std::time::Instant>,
    relay: RelayState<TransportAddr>,
    announce_limiter: AnnounceRateLimiter,
    announce_per_source_rl: IncomingPerSourceLimiter,
    path_answer_rl: IncomingPerSourceLimiter,
    resource_budget: crate::resource_budget::GlobalRxBudget,
    propagation_throttle: crate::propagation::PropagationThrottle,
    nonce_tracker: crate::nonce_cache::NonceTracker,
    tracked_uploads: HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
    bundle_pulls: HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    bundle_served: std::collections::HashSet<([u8; min_packet::LINK_ID_LEN], u8)>,
    awaiting_sender_bundle: crate::held_inbound::HeldInbound,
    held_driven_at: tokio::time::Instant,
    blocked_sends: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    blocked_since: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    delivery_backlog: std::collections::HashSet<[u8; ADDRESS_LEN]>,
    pending_secure_establish: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    pending_secure_send: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>>,
    background_delivery: bool,
    background_resend: bool,
    profile_status: String,
    announce_app_data: Vec<u8>,
    delivery_kick: bool,
}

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
    let (store, path_table, nonce_load, group_registry, group_restore) =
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

    let link_registry = LinkRegistry::new();

    // FT-net4 bug-2/7 (sealed inbound spool): фоновая доставка вкл./выкл.
    // ВКЛ ⇒ входящее при locked-DEK копится в sealed spool, доезжает на unlock.
    // Дефолт ON; M3: `NodeCommand::SetBackgroundDelivery` (Android Privacy-
    // toggle) перехватывается в `cmd`-арме ниже и мутирует этот loop-local
    // (читается только на receive-path, line ~2224 — не тянем &mut через
    // god-сигнатуру `handle_command`).
    let background_delivery = true;

    // MSGR-DELIVERY (SIM-FIND-8): зеркало `background_delivery` для ИСХОДЯЩИХ.
    // ВКЛ ⇒ delivery-тик досылает очередь и при свёрнутом приложении (запертом
    // DEK) — он пересылает сохранённый шифротекст, ключ ему не нужен. ВЫКЛ ⇒
    // повторы ждут возвращения в приложение. Отдельный тумблер (решение
    // 2026-07-25), дефолт ON; мутируется `NodeCommand::SetBackgroundResend`.
    let background_resend = true;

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
    let profile_status = String::new();
    let announce_app_data = crate::profile::encode(&identity_name, &profile_status, None);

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
    // `PROP-NO-ADMISSION-NO-THROTTLE` (throttle): счётчик отказов на доказанную
    // личность. `let mut`, живёт в node_loop рядом с бюджетом; по умолчанию
    // выключен (`throttle_after_rejects = 0`).
    let propagation_throttle =
        crate::propagation::PropagationThrottle::from_config(&config.propagation);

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

    // `ANNOUNCE-CAP-BANDWIDTH`: бюджет лимитера — процент от полосы, и полосу
    // теперь может назвать сам транспорт. Выбор именуем в логе: молчаливое
    // «взяли откуда-то» — ровно та непрозрачность, из-за которой лимитер
    // годами считал от подразумеваемого мегабита.
    let transport_capacity = transport.capacity_bps();
    let announce_capacity = crate::announce_rate::effective_capacity_bps(
        transport_capacity,
        config.announce.capacity_bps,
    );
    info!(
        from_transport = ?transport_capacity,
        from_config = config.announce.capacity_bps,
        effective = announce_capacity,
        cap_percent = config.announce.rate_cap_percent,
        "ANNOUNCE-CAP-BANDWIDTH: полоса для бюджета announce'ов"
    );
    let announce_limiter = AnnounceRateLimiter::new(
        announce_capacity,
        config.announce.rate_cap_percent,
        Duration::from_secs(config.announce.window_secs),
    );

    // SEC-10 carry: per-source incoming announce rate-limit. Срабатывает
    // ДО Ed25519-verify в `handle_incoming_announce` и ДО relay-broadcast —
    // иначе flood амплифицируется через verify-CPU и broadcast-IO.
    // Дефолты: 10/60s per source, до 4096 tracked sources (LRU-evict).
    let announce_per_source_rl = IncomingPerSourceLimiter::new();
    // `PATH-REQUEST-REPLY-EATS-ANNOUNCE-BUDGET`: у ответа на `PathRequest`
    // теперь СВОЁ ведро, отдельное от бюджета собственных визиток.
    //
    // Ответ на чужой запрос — единственная визитка, темп которой задаёт не
    // наш тик, а посторонний. Гейт у неё был ровно один и ОБЩИЙ —
    // `announce_limiter`, то есть наведённые ответы пили из того же окна, из
    // которого пьёт тик собственной визитки, визитка propagation-ноды и
    // ответы F15; выжав окно, узел молча переставал объявлять себя. Дедуп по
    // `relay.tag_cache` для этой цели отвергнут намеренно: `tag` — 16
    // случайных байт, выбирает отправитель, поэтому повторить запрос ничего
    // не стоит.
    //
    // ⚠️ Здесь стояло «Per-source ограничителя у `PathRequest` нет по
    // построению (`SEC-10`)» — с 2026-09-04 это НЕВЕРНО и снято вместе с
    // причиной: путь РЕТРАНСЛЯЦИИ path-request'а ограничен детектором
    // всплеска (`relay::PathRequestRelayLimiter`,
    // `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`). Ведро ниже — про ОТВЕТ на
    // запрос, это другой механизм и другой расход (наша подпись, не наш
    // эфир), поэтому лимитер релея его не заменяет.
    //
    // Ведро стоит ДО сборки ответа, и это вторая половина лечения: визитка
    // строилась и **подписывалась** до всякого гейта, то есть чужой пакет
    // покупал у нас гибридную подпись (Ed25519 ∧ ML-DSA-65) безусловно.
    // Ключи те же, что у входящего лимитера (`from` + адрес, о котором
    // спрашивают), поэтому и оси те же: сосед-ретранслятор не запирает
    // остальных, а суммарный темп ответов про один наш адрес ограничен
    // глобально.
    let path_answer_rl = IncomingPerSourceLimiter::new();

    let relay = RelayState::<TransportAddr>::new(our_transport_id);
    // SIM-FIND-13: подавление дублей relay'а LR — по хопам, как у Data и
    // announce. Прежнее окно 500 мс (SIM-FIND-4) петлю НЕ держало: копия
    // обходит меш дольше окна, и на замере `ble_sparse` r=30 394 оригинала LR
    // давали 530 тыс. ретрансляций (×1346, 72% эфира сцены).
    // SIM-FIND-10: подавление дублей relay'а Data. До этого Data релеился
    // вообще без dedup — единственным ограничителем был MAX_HOPS = 128, и в
    // топологии с циклами копия жила 128 ретрансляций (замер: 50% эфира).
    // ANNOUNCE-A6: то же подавление для визиток. Их relay-арм был ЕДИНСТВЕННЫМ
    // без dedup: ограничивал его только per-originator кап 10/60s, то есть
    // каждый узел ретранслировал до десяти копий каждого автора в минуту.
    // Замер `ble_sparse` r=60 (relay_all, 30 узлов): 187-байтовая визитка ела
    // 12.4% эфира при интервале 240 с и 28.2% при 60 с — это дублирование, а
    // не размер. Прежний отрицательный результат по этой же гипотезе
    // (SIM-FIND-10) снят по посылке: он мерился на 7-килобайтной визитке,
    // которая по SIM-FIND-11 не доживала до размножения.
    // SIM-FIND-10: обратные пути для ответов, у которых НЕТ destination_hash и
    // которые поэтому нельзя маршрутизировать по path-table:
    //   relay.link_table    — link_id пройденного LR → сосед, куда вернуть LinkProof;
    //   relay.reverse_table — packet_hash пройденного Data → сосед, куда вернуть Proof.
    // Раньше оба шли флудом; LinkProof один давал 48% эфира.
    // PKT-F14: в записи не только сосед, но и адрес отвечающего — им проверяется
    // подпись вернувшегося LinkProof (без проверки транзит правил маршруты по
    // пакету, который подделывал любой слышавший LR).
    // SIM-FIND-13 S2: путь Link'а под ВЕСЬ его трафик — отдельная таблица, а не
    // расширение `relay.link_table`. Причина — замер: `Data` = 96% эфира плотной
    // сцены, и 100% этого Data адресовано `link_id` (`DataTarget::Single` —
    // ноль передач), то есть по path-table такой пакет не маршрутизируется в
    // принципе, а путь уже проложен handshake'ом.
    //
    // Почему НЕ переиспользована `relay.link_table`: её запись ОДНОРАЗОВАЯ, и эта
    // одноразовость служит подавлением дублей ответа — первый LP забирает
    // запись, копии по петле дропаются. Трафику линка нужно ровно обратное:
    // запись обязана жить весь Link. Слив их в одну таблицу означал бы отдать
    // LP на амплификацию (у него своего дедупа нет), поэтому у LP поведение
    // осталось байт-в-байт прежним.
    if config.transport.mode != TransportMode::Off {
        info!(mode = ?config.transport.mode, "transport relay enabled — forwarding packets");
    }

    let pathfinder_cfg = config.pathfinder;
    let pending_path: HashMap<[u8; ADDRESS_LEN], PendingResolve> = HashMap::new();
    // R4b-integ: исходящие Resource-Link'и в ожидании LinkProof + живые
    // per-Link Resource-контексты (initiator и responder, keyed by link_id).
    let pending_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingResourceLink> = HashMap::new();
    // P2-A.2: link_id → отложенная propagation-доставка (envelope+transient_id),
    // ждём LP получателя. Отдельно от `pending_links` (delete-on-proof, не outbox).
    let pending_delivery_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingDeliveryLink> =
        HashMap::new();
    // `PROP-DELIVERY-FANOUT-UNCAPPED`: адресаты, у которых потолок придержал
    // остаток очереди. Двигатель добора — `path_retry_tick`, а не следующий
    // announce получателя: у announce'а продовый период 240 с
    // (`DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS`), и потолок, ждущий его, из
    // лечения превращается в регресс доставки — замерено, 12 конвертов из 50
    // против 50 из 50 без потолка на одном и том же окне.
    let delivery_backlog: std::collections::HashSet<[u8; ADDRESS_LEN]> =
        std::collections::HashSet::new();
    // `PKT-F10d` G1: клиентское плечо синка — Link'и к propagation-ноде,
    // поднятые ради «забери мою почту». Ждут LP; после него переезжают в
    // `sync_links` (реестр незакрытого запроса на этом Link'е).
    let pending_sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingSyncLink> =
        HashMap::new();
    let sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState> = HashMap::new();
    let resource_links: HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext> =
        HashMap::new();
    // `LINK-BUDGET-PRODUCT`: глобальный потолок объявленных байт входящих
    // Resource'ов, поверх per-Link. `let mut`, без `Arc`/атомиков — node_loop
    // однопоточен, а обёртка спрятала бы связь, которую слайс делает видимой.
    let resource_budget = crate::resource_budget::GlobalRxBudget::with_refill(
        config.resource.max_incoming_bytes_global,
        config.resource.max_incoming_bytes_per_sec,
    );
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
    let tracked_uploads: HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload> = HashMap::new();
    // ANNOUNCE-A3b: идущие подтяжки PQ-бандла, keyed by link_id. Одна карта на
    // обе фазы (ждём LP → ждём Resource): снаружи это одна операция «получить
    // PQ-ключи пира», и её исход тоже один.
    let bundle_pulls: HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull> = HashMap::new();
    // ANNOUNCE-A5: расшифрованные LXMF от отправителей, чью личность ещё нечем
    // проверить, — ждут их PQ-бандлов. Границы карты (глубина, число
    // отправителей, срок годности) названы и наблюдаемы — см.
    // `crate::held_inbound`.
    let mut awaiting_sender_bundle = crate::held_inbound::HeldInbound::default();
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: когда двигатель придержанных входящих
    // проходил в последний раз. `- INTERVAL`, чтобы первый же непустой тик
    // сработал сразу, а не через паузу.
    let held_driven_at = tokio::time::Instant::now() - HELD_INBOUND_DRIVE_INTERVAL;
    // ANNOUNCE-A5: оппортунистические отправки, придержанные до подтяжки
    // бандла адресата (шифровать нечем — ключ конверта солится адресом).
    // Разбирается на `PqBundleBound`.
    let mut blocked_sends: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: когда по каждому адресату впервые
    // придержали. Отдельная карта, а не поле в `blocked_sends`: тип очереди
    // проходит через полтора десятка сигнатур, и ради одной метки времени
    // трогать их все — цена без содержания. Ведёт её один
    // `drive_blocked_sends`, которому и без того видно всё множество ключей.
    let mut blocked_since: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant> = HashMap::new();

    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: поднимаем обе очереди из
    // долговечного зеркала (миграция 0027).
    //
    // Обе жили только в ОЗУ, и рестарт уносил их, не пройдя ни через один
    // счётчик потери: у выпуска инструмента не было вовсе, а все четыре
    // `dropped`-сайта молчали — «ничего не терялось» и «очередь исчезла
    // вместе с процессом» читались одинаково. Мобильному узлу это стоило
    // первого сообщения каждому новому собеседнику при каждом убийстве
    // процесса системой.
    //
    // Отметки времени восстанавливаем ВМЕСТЕ с очередями: срок годности обеих
    // отмеряется от `Instant`, которого после рестарта не существует, и без
    // переноса отметки восстановленное либо жило бы вечно (`blocked_sends`:
    // нет метки — `drive_blocked_sends` никогда не признает её протухшей),
    // либо получало бы полный срок заново (`HeldInbound`).
    let restore_now = tokio::time::Instant::now();
    let restore_now_ms = clock.unix_ms_i64();
    match store.blocked_send_load_all() {
        Ok(spooled) => {
            let mut wires = 0usize;
            let mut refused = 0usize;
            for mut q in spooled {
                // Потолки держатся и на подъёме — теми же числами, что на
                // приёме. Иначе зеркало обходило бы их: спул, накопленный за
                // несколько жизней процесса, поднимал бы в ОЗУ больше пиров и
                // больше отправок, чем `send_opportunistic` вообще допускает,
                // и `QUEUE-1`/`QUEUE-3` сторожили бы только один из двух
                // входов. Лишнее ОТБРАСЫВАЕМ (как на приёме), а не вытесняем.
                let want = q.wires.len();
                if blocked_sends.len() >= MAX_BLOCKED_SEND_PEERS {
                    q.wires.clear();
                } else {
                    q.wires.truncate(MAX_BLOCKED_SENDS_PER_PEER);
                }
                let got = q.wires.len();
                refused += want - got;
                // Зеркало и ОЗУ обязаны совпадать: показанное пользователю
                // `Queued` — это обещание, что копия ещё поедет, и после
                // рестарта оно верно ровно настолько, насколько содержимое БД
                // совпало с восстановленной очередью.
                //
                // Усекаем, а не снимаем очередь целиком: уцелевшие обратно НЕ
                // пишутся, и полное снятие теряло бы долговечность ровно у тех
                // очередей, ради которых зеркало и заведено. Дописывать их
                // заново тоже нельзя — `blocked_send_push` ставит отметку
                // `now_ms` и обнуляет возраст.
                if got < want {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_opportunistic_restore_refused(want - got);
                    }
                    if let Err(e) = store.blocked_send_trim_peer(&q.peer, got) {
                        warn!(source = %hex::encode(q.peer), error = %e,
                            "A5-HOLD: зеркало не усечено по потолку — ОЗУ и диск разошлись");
                    }
                }
                if got == 0 {
                    continue;
                }
                wires += got;
                blocked_since.insert(
                    q.peer,
                    wall_mark_as_instant(restore_now, restore_now_ms, q.since_ms),
                );
                blocked_sends.insert(q.peer, q.wires);
            }
            if wires > 0 || refused > 0 {
                info!(
                    peers = blocked_sends.len(),
                    wires, refused, "A5-HOLD: придержанные отправки пережили рестарт"
                );
            }
        }
        Err(e) => warn!(error = %e, "A5-HOLD: зеркало придержанных отправок не прочитано"),
    }
    match store.held_inbound_load_all() {
        Ok(spooled) => {
            let mut restored = 0usize;
            let mut refused = 0usize;
            for q in spooled {
                let want = q.wires.len();
                let got = awaiting_sender_bundle.restore(
                    q.peer,
                    q.wires,
                    wall_mark_as_instant(restore_now, restore_now_ms, q.since_ms),
                );
                restored += got;
                refused += want - got;
                // То же, что у исходящей: усечение до легшего префикса, а не
                // снятие целиком. `restore` для этого и останавливается на
                // первой не влезшей записи — оставленное обязано быть началом,
                // иначе усекать зеркало нечем.
                if got < want {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_held_inbound_restore_refused(want - got);
                    }
                    if let Err(e) = store.held_inbound_trim_sender(&q.peer, got) {
                        warn!(source = %hex::encode(q.peer), error = %e,
                            "A5-HOLD: зеркало входящих не усечено — ОЗУ и диск разошлись");
                    }
                }
            }
            if restored > 0 || refused > 0 {
                info!(
                    restored,
                    refused, "A5-HOLD: придержанные входящие пережили рестарт"
                );
            }
        }
        Err(e) => warn!(error = %e, "A5-HOLD: зеркало придержанных входящих не прочитано"),
    }
    // ANNOUNCE-A3b (сторона отвечающего): на каких Link'ах бандл уже отдан.
    // Повтор запроса на том же Link'е — идемпотентный no-op, а не вторая
    // передача 6.9 КБ: потерю чинит ARQ самого Resource'а, а не повторный
    // запрос (тот же урок, что SIM-FIND-4 про дубли LR/BUNDLE_REQUEST).
    // Живёт ровно столько же, сколько сам Link — чистится там же, где
    // `resource_links`.
    let bundle_served: std::collections::HashSet<([u8; min_packet::LINK_ID_LEN], u8)> =
        std::collections::HashSet::new();
    // A-S4c2: secure sessions (PQXDH→MLS) registry + outgoing-Link pre-state.
    let mut ratchet_registry = RatchetRegistry::new(my_lxmf_dest.hash);
    ratchet_registry.set_clock(clock);
    ratchet_registry.set_handshake_fail_fast(config.ratchet.handshake_fail_fast);
    ratchet_registry.set_handshake_stage_grace(std::time::Duration::from_secs(
        config.ratchet.handshake_stage_grace_secs,
    ));
    let pending_ratchet_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink> =
        HashMap::new();
    // S6-A4c: pre-Link PQ-handshake состояние (фрагментация + DoS-guard +
    // initiated-pending). Cookie-secret = свежий 32B на жизнь loop'а (ротация
    // = A4c-followup). Транспортный PQ-Link слой ортогонален ratchet/MLS
    // (in-tunnel PQXDH цел — advisor P1-B).
    let pq_link_state = {
        use rand::RngCore;
        let mut secret = [0u8; min_crypto::cookie::COOKIE_SECRET_LEN];
        rand::thread_rng().fill_bytes(&mut secret);
        crate::pq_link::PqLinkState::new(secret)
    };
    // A-S4c2-miss-resume: dest'ы с отложенным EstablishSecureSession, ждущие
    // path-resolution (MISS). Resume на AnnounceReceived; TTL-эвикт в тике.
    let pending_secure_establish: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant> = HashMap::new();
    // PQ-BODY-1 P1b: очередь 1-1 LXMF-сообщений, ждущих Established secure-MLS
    // сессии (флип дефолта: тело 1-1 = secure, fail-closed без opportunistic-
    // fallback). Ключ = dest_hash. Флашится в `secure_flush_tick` когда сессия
    // Established; establish-timeout → Failed. Каналы/группы сюда НЕ попадают
    // (перехват только при channel_id_hex==None).
    let pending_secure_send: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> = HashMap::new();
    // PKT-F19: сессия только что поднялась ⇒ прогнать delivery-тик, не дожидаясь
    // его периода. `pending_secure_send` — быстрый путь только для сообщений
    // МОЛОЖЕ `SECURE_SEND_ESTABLISH_TTL`; всё, что этот TTL уже выселил в
    // durable-очередь, до этого ждало 10-секундного `outbox_tick`, а с ростом
    // `attempts` — и вовсе backoff'а до часа. Первый контакт по длинному пути
    // как раз выходит за 30 с (две последовательные подтяжки PQ-бандла), то
    // есть выселяются ВСЕ сообщения первого контакта.
    let delivery_kick = false;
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
    let pending_path_answers: HashMap<[u8; ADDRESS_LEN], std::time::Instant> = HashMap::new();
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
    let store = store_back;
    match purge_res {
        Ok(n) if n > 0 => tracing::debug!(purged = n, "MSGR-EPHEMERAL on-open sweep"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "ephemeral on-open purge failed"),
    }

    let mut state = NodeLoopState {
        path_table,
        group_registry,
        store,
        link_registry,
        ratchet_registry,
        resource_links,
        pending_links,
        pending_delivery_links,
        pending_sync_links,
        sync_links,
        pending_ratchet_links,
        pq_link_state,
        pending_path,
        pending_path_answers,
        relay,
        announce_limiter,
        announce_per_source_rl,
        path_answer_rl,
        resource_budget,
        propagation_throttle,
        nonce_tracker,
        tracked_uploads,
        bundle_pulls,
        bundle_served,
        awaiting_sender_bundle,
        held_driven_at,
        blocked_sends,
        blocked_since,
        delivery_backlog,
        pending_secure_establish,
        pending_secure_send,
        background_delivery,
        background_resend,
        profile_status,
        announce_app_data,
        delivery_kick,
    };

    drain_awaiting_transport_at_startup(
        clock,
        &me,
        &my_lxmf_dest,
        &transport,
        &events_tx,
        &pathfinder_cfg,
        delivery_policy,
        &mut state,
    )
    .await;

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
                &build_self_announce(&me, &state.announce_app_data, &my_lxmf_dest),
                "self-tick",
            );
            let bytes = raw.len() as u64;
            let now = clock.now();
            if !state.announce_limiter.can_send(now, bytes) {
                // `ANNOUNCE-CAP-HIT-NOT-COUNTED`: до этого срабатывание жило
                // только в `warn!`, то есть в метриках механизма не было.
                if let Some(sink) = &events_tx {
                    sink.note_announce_tx_capped();
                }
                tracing::warn!(
                    bytes_in_window = state.announce_limiter.bytes_in_window(now),
                    "announce rate-cap hit, skipping self-announce"
                );
            } else {
                let n = transport.broadcast(raw).await;
                if n > 0 {
                    state.announce_limiter.record_sent(now, bytes);
                    tracing::debug!(receivers = n, "self-announce broadcast");
                } else {
                    tracing::trace!("self-announce: no peers connected");
                }
            }
            // 2b-3d: propagation-нода также анонсит свой `lxmf.propagation`
            // dest — иначе клиенты не узнают её destination-hash для
            // `node_dest_hex`. Тот же rate-cap (state.announce_limiter общий).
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
                if !state.announce_limiter.can_send(pnow, pbytes) {
                    if let Some(sink) = &events_tx {
                        sink.note_announce_tx_capped();
                    }
                    tracing::warn!(
                        "announce rate-cap hit, skipping propagation self-announce"
                    );
                } else {
                    let pn = transport.broadcast(praw).await;
                    if pn > 0 {
                        state.announce_limiter.record_sent(pnow, pbytes);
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
                    state.background_delivery = enabled;
                    info!(enabled, "FT-net4: state.background_delivery toggle применён");
                    continue;
                }
                // MSGR-DELIVERY: тумблер досылки исходящих в фоне
                // (mirror SetBackgroundDelivery — loop-local, читается
                // только delivery-тиком).
                if let NodeCommand::SetBackgroundResend { enabled } = command {
                    state.background_resend = enabled;
                    info!(enabled, "MSGR-DELIVERY: state.background_resend toggle применён");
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
                        &transport,
                        &events_tx,
                        &mut state,
                    )
                    .await;
                    continue;
                }
                // MSGR-DELIVERY: ручной повтор — воскрешаем строку
                // очереди; отправит ближайший delivery-тик тем же
                // путём, что и оригинал (без понижения транспорта).
                if let NodeCommand::ResendOutbox { send_id } = command {
                    let now_ms = clock.unix_ms_i64();
                    match state.store.outbox_revive_for_resend(&send_id, now_ms) {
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
                // state.announce_app_data (mirror SetBackgroundDelivery: loop-local,
                // перехват до god-сигнатуры handle_command). Следующий
                // announce-тик несёт новый статус.
                if let NodeCommand::SetProfileStatus { status } = command {
                    state.profile_status = status;
                    state.announce_app_data = crate::profile::encode(
                        &identity_name,
                        &state.profile_status,
                        None,
                    );
                    info!(
                        status_len = state.profile_status.len(),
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
                        SendRequest {
                            send_id,
                            recipient_hash,
                            title,
                            content,
                            ttl_secs,
                            reply_quote,
                            image,
                            files,
                        },
                        &me,
                        std::mem::take(&mut state.store),
                        std::mem::take(&mut state.ratchet_registry),
                        &transport,
                        &events_tx,
                        // Explicit P1a-путь outbox-строки не заводит
                        // ⇒ ни истории, ни повтора (UI на него больше
                        // не ходит — шлёт через SendLxmf).
                        None,
                        None,
                        delivery_policy,
                        &mut state,
                    )
                    .await;
                    state.store = st;
                    state.ratchet_registry = reg;
                    continue;
                }
                // C1: DekUnlock — drain spool'а после unlock тяжёлый
                // (blocking-IO на каждую строку) ⇒ уносится в spawn_blocking
                // с owned-Store-move (недостижимо через &mut в god-сигнатуре
                // handle_command). Перехват до dispatch (mirror
                // SendLxmfSecure), владение Store возвращается из хелпера.
                if let NodeCommand::DekUnlock { dek } = command {
                    state.store = handle_dek_unlock(dek, Arc::clone(&me), state.store, &events_tx).await;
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
                        SendRequest {
                            send_id,
                            recipient_hash,
                            title,
                            content,
                            ttl_secs,
                            reply_quote,
                            image,
                            files,
                        },
                        &me,
                        std::mem::take(&mut state.store),
                        std::mem::take(&mut state.ratchet_registry),
                        &transport,
                        &events_tx,
                        delivery_policy,
                        &mut state,
                    )
                    .await;
                    state.store = st;
                    state.ratchet_registry = reg;
                    continue;
                }
                handle_command(
                    clock,
                    command,
                    &me,
                    &my_lxmf_dest,
                    &transport,
                    &events_tx,
                    &pathfinder_cfg,
                    &mut state,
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
            let due = state.group_registry.pending_invites_due(
                now_ms,
                KP_REQ_RETRY_INTERVAL.as_millis() as i64,
            );
            let now_f64 = clock.unix_secs_f64();
            for (peer_hash, group_id) in due {
                let Some(entry) = state.path_table.get(&peer_hash) else {
                    continue;
                };
                let recipient_pub = entry.public_identity.clone();
                // A5: без бандла адресата конверт не откроется —
                // сперва подтяжка, kp_req уйдёт следующим тиком.
                if !recipient_pub.is_pq_bound() {
                    if let PqReadiness::NeedsBundle(core_pub) =
                        pq_readiness(&peer_hash, &state.path_table, &state.store)
                    {
                        // Мы его приглашаем — значит будем ему писать.
                        let noted = note_prekey_intent(
                            &state.store, peer_hash, PullIntent::ToSend,
                        );
                        initiate_bundle_pull(
                            peer_hash, core_pub,
                            PqBundleWant::Verify, noted,
                            &transport,
                            &mut state.bundle_pulls, &events_tx,
                        )
                        .await;
                    }
                    continue;
                }
                let signed_lxmf =
                    min_lxmf::build_kp_request(&me, peer_hash, now_f64);
                send_opportunistic(
                    &transport, &me, peer_hash, &recipient_pub, &signed_lxmf, &mut state.blocked_sends,
                    &events_tx,
                    &mut state.store,
                    clock.unix_ms_i64(),
                    Some(&mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resource_links,
                )),
                )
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
            for cred in state.group_registry.all_other_member_credentials() {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    state.path_table.destinations().find_map(|(d, entry)| {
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
                    pq_readiness(&dest_hash, &state.path_table, &state.store)
                {
                    // Fan-out member_block — наше исходящее.
                    let noted = note_prekey_intent(
                        &state.store, dest_hash, PullIntent::ToSend,
                    );
                    initiate_bundle_pull(
                        dest_hash, core_pub,
                        PqBundleWant::Verify, noted,
                        &transport,
                        &mut state.bundle_pulls, &events_tx,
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
            if blocked_send_needs_pull(&state.blocked_sends, &state.bundle_pulls) => {
            drive_blocked_sends(
                &me,
                &transport,
                &events_tx,
                clock.unix_ms_i64(),
                tokio::time::Instant::now(),
                &mut state,
            )
            .await;
        }

        _ = group_pending_tick.tick() => {
            // GROUP-FS F4: prune expired pending-invites (TTL=1h).
            // На каждый expired эмитим GroupMemberInviteFailed —
            // UI рисует «не удалось пригласить X».
            let now_ms = clock.unix_ms_i64();
            let expired = state.group_registry.gc_expired_pending(now_ms);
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
            // ≥60s назад — lookup target_cred → state.path_table → fan-out
            // повтор (mirror F6 S2 send-path). Expire: outstanding
            // старше 1h → GroupMemberInviteFailed{reason=ack-timeout}.
            let (retries, expired_fanouts) =
                state.group_registry.tick_outstanding(now_ms);
            // GROUP-BURST-SORTS-RECIPIENTS, второй сайт того же класса.
            // Повтор слал новичку Welcome, а старым членам Commit: пакет на
            // адресата один, но длины разные — релей снова читал роль, только
            // по второму различителю вместо первого. Собираем повтор ТЕМ ЖЕ
            // единым пакетом, что и первичный залп.
            //
            // Хранилище при этом не меняется: welcome, commit и адрес новичка
            // берутся из очереди повторов. `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`:
            // ключ — `(group_id, target_epoch)`, а не group_id. В очереди одной
            // группы лежат приглашения РАЗНЫХ epoch'ей, пока никто не ack'нул;
            // по group_id из них выживал последний Welcome, и с ним уезжали все
            // повторы группы — первому новичку чужой Welcome, старому члену
            // Commit другой epoch'и. Один `add_member` даёт один Welcome и один
            // Commit на epoch, поэтому пара по epoch'е однозначна. Нет пары —
            // сортировать нечего: остались либо одни Commit'ы (новичок уже
            // ack'нул, или это Remove), либо один Welcome (старых членов нет).
            let retry_burst: std::collections::HashMap<(Vec<u8>, u64), RetryBurstParts> = retries
                .iter()
                .filter_map(|r| {
                    let crate::group_session::FanoutKind::Welcome(w) = &r.kind else {
                        return None;
                    };
                    let newcomer_dest = state.path_table.destinations().find_map(|(d, entry)| {
                        (entry.public_identity.sign_pub_bytes().as_slice()
                            == r.target_cred.as_slice())
                        .then_some(*d)
                    })?;
                    let commit = retries.iter().find_map(|o| match &o.kind {
                        crate::group_session::FanoutKind::Commit(c)
                            if o.group_id == r.group_id && o.target_epoch == r.target_epoch =>
                        {
                            Some(c.clone())
                        }
                        _ => None,
                    })?;
                    // Cap'ы обеих половин: единый пакет без одной из них —
                    // это снова два разных пакета, а не один.
                    if (w.len() as u64) > min_lxmf::MAX_WELCOME_BYTES
                        || (commit.len() as u64) > min_lxmf::MAX_COMMIT_BYTES
                    {
                        return None;
                    }
                    Some((
                        (r.group_id.clone(), r.target_epoch),
                        (w.clone(), commit, newcomer_dest),
                    ))
                })
                .collect();
            for retry in retries {
                let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    state.path_table.destinations().find_map(|(d, entry)| {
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
                // `ROLE-CHANGE-FANOUT-NO-RESYNC`: смену роли от приглашения ключ
                // burst'а отличает только через сторож её epoch'и — без этого
                // фильтра повтор роли держался бы на выборе того сторожа.
                let burst_parts = retry
                    .kind
                    .rides_the_add_burst()
                    .then(|| retry_burst.get(&(retry.group_id.clone(), retry.target_epoch)))
                    .flatten();
                let signed_lxmf = if let Some((w, c, target)) = burst_parts {
                    min_lxmf::build_mls_add_burst_anchored(
                        &me,
                        dest_hash,
                        clock.unix_ms_i64() as f64 / 1000.0,
                        target,
                        w,
                        &retry.group_id,
                        c,
                        &me.public_hybrid_bytes(),
                        &me.sign(&welcome_owner_anchor_msg(w)),
                    )
                } else {
                    match &retry.kind {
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
                    // `ROLE-CHANGE-FANOUT-NO-RESYNC`: время повтора здесь НЕ
                    // берётся у часов. `apply_role_change` — LWW-регистр по
                    // подписанному LXMF-timestamp'у, и свежий ts у повтора
                    // затирал бы более позднее решение другого админа.
                    crate::group_session::FanoutKind::RoleChange {
                        target_dest,
                        new_role,
                        ts,
                    } => min_lxmf::build_role_change(
                        &me,
                        dest_hash,
                        *ts,
                        &retry.group_id,
                        target_dest,
                        *new_role,
                    ),
                    }
                };
                send_opportunistic(
                    &transport,
                    &me,
                    dest_hash,
                    &member_pub,
                    &signed_lxmf,
                    &mut state.blocked_sends,
                    &events_tx,
                    &mut state.store,
                    clock.unix_ms_i64(),
                    Some(&mut MetaResourcePush::new(
                        &state.ratchet_registry,
                        &state.link_registry,
                        &mut state.resource_links,
                    )),
                )
                .await;
                tracing::debug!(
                    peer = %hex::encode(dest_hash),
                    group = %hex::encode(&retry.group_id),
                    kind = match retry.kind {
                        crate::group_session::FanoutKind::Welcome(_) => "welcome",
                        crate::group_session::FanoutKind::Commit(_) => "commit",
                        crate::group_session::FanoutKind::RoleChange { .. } => "role_change",
                    },
                    "F6 S3 retry: fan-out повтор",
                );
            }
            for expired in expired_fanouts {
                // `ROLE-CHANGE-FANOUT-NO-RESYNC`: истёкшая смена роли — не
                // провалившееся ПРИГЛАШЕНИЕ. `GroupMemberInviteFailed` здесь
                // соврал бы UI по разу на каждого члена группы.
                if let crate::group_session::FanoutKind::RoleChange {
                    target_dest,
                    new_role,
                    ..
                } = &expired.kind
                {
                    tracing::debug!(
                        group = %hex::encode(&expired.group_id),
                        target = %hex::encode(target_dest),
                        new_role,
                        "GROUP-ROLES: повтор смены роли истёк по TTL, до члена \
                         она так и не доехала",
                    );
                    continue;
                }
                // target_cred хранит sign_pub новых членов — для UI
                // mapping'а на dest_hash используем state.path_table. Если
                // path пропал → шлём всё-нули dest (UI отрисует как
                // «неизвестно», что честно: мы не знаем кого именно).
                let member_source_hash: [u8; ADDRESS_LEN] = state.path_table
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
            let dropped = state.group_registry.gc_expired_buffered(now_ms);
            if dropped > 0 {
                tracing::debug!(
                    dropped,
                    "GROUP-FS F6 S3: gc_expired_buffered дропнул stale ct'ы",
                );
            }
            // `WELCOME-DEDUP-GC-NEVER-CALLED`: чистильщик дедуп-окна
            // Welcome'ов существовал, но из продакшна не звался ни разу —
            // карта росла на всё время жизни процесса и целиком уезжала
            // в sealed-blob `group_prejoin` на каждом write-through.
            let dedup_dropped = state.group_registry.gc_expired_welcome_dedup(now_ms);
            if dedup_dropped > 0 {
                tracing::debug!(
                    dropped = dedup_dropped,
                    "GROUP-FS F6 S4: gc_expired_welcome_dedup дропнул stale-записи",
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
                &pathfinder_cfg,
                &transport,
                &events_tx,
                &mut state,
            ).await;

            // PKT-F15: подошедшие по grace ответы на чужие
            // path-request'ы. Ответ строится ЗДЕСЬ, а не при
            // приёме запроса: за время паузы таблица могла
            // обновиться, и отдавать надо свежее, что есть.
            // Эфир ограничен тем же `state.announce_limiter`, что и
            // собственные визитки: ответ — такая же визитка на
            // проводе, и отдельного бюджета у неё быть не должно.
            let now_pa = clock.now();
            let due: Vec<[u8; ADDRESS_LEN]> = state.pending_path_answers
                .iter()
                .filter(|(_, at)| now_pa >= **at)
                .map(|(t, _)| *t)
                .collect();
            for target in due {
                state.pending_path_answers.remove(&target);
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
                    state.path_table.get(&target),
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
                if !state.announce_limiter.can_send(now_pa, bytes) {
                    if let Some(sink) = &events_tx {
                        sink.note_announce_tx_capped();
                    }
                    tracing::debug!(
                        target = %hex::encode(target),
                        "F15: ответ на path-request скушан rate-cap'ом",
                    );
                    continue;
                }
                let n = transport.broadcast(wire).await;
                state.announce_limiter.record_sent(now_pa, bytes);
                tracing::debug!(
                    target = %hex::encode(target),
                    receivers = n,
                    "F15: ответили на чужой path-request из своей таблицы",
                );
            }

            // R4b-integ: state.pending_links TTL — LP не пришёл за
            // `lp_wait` → honest Failed (НЕ висим вечно;
            // урок G1/G2 live_links). PKT-F16: окно своё у
            // каждой записи, по расстоянию до адресата.
            let now = tokio::time::Instant::now();
            let expired: Vec<[u8; min_packet::LINK_ID_LEN]> = state.pending_links
                .iter()
                .filter(|(_, pl)| {
                    now.duration_since(pl.created_at) > pl.lp_wait
                })
                .map(|(k, _)| *k)
                .collect();
            for link_id in expired {
                if let Some(pl) = state.pending_links.remove(&link_id) {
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
                        &state.store,
                        &events_tx,
                        pl.outbox_id,
                        pl.send_id,
                        "Resource-Link handshake timeout",
                        "Resource-Link handshake timeout (no LinkProof)",
                    );
                }
            }
            // P2-A.2: state.pending_delivery_links TTL — получатель не
            // прислал LP за `lp_wait` → дропаем Link. Конверт
            // ОСТАЁТСЯ в propagation-state.store (ретрай на след. announce);
            // нет outbox — нет Failed-эмита (мы relay, не sender).
            let expired_dl: Vec<[u8; min_packet::LINK_ID_LEN]> = state.pending_delivery_links
                .iter()
                .filter(|(_, dl)| {
                    now.duration_since(dl.created_at) > dl.lp_wait
                })
                .map(|(k, _)| *k)
                .collect();
            for link_id in expired_dl {
                if let Some(dl) = state.pending_delivery_links.remove(&link_id) {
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
            // `PROP-DELIVERY-FANOUT-UNCAPPED`: добор придержанного потолком
            // остатка. Стоит СРАЗУ за подметанием просроченных Link'ов —
            // это и есть второе место, где слот освобождается (первое —
            // proof получателя, снимающий строку очереди).
            //
            // Двигатель обязан быть свой: без него остаток ждал бы следующего
            // announce адресата, и потолок оказался бы не лечением, а
            // регрессом (замер `prop_fanout_cap.rs`: при продовой каденции
            // announce 240 с доставка 12/50 против 50/50 без потолка).
            if config.propagation.enabled && !state.delivery_backlog.is_empty() {
                let cap = config.propagation.max_concurrent_deliveries;
                let busy = delivery_in_flight_transient_ids(
                    &state.pending_delivery_links, &state.resource_links,
                )
                .len();
                if cap == 0 || busy < cap {
                    let dests: Vec<[u8; ADDRESS_LEN]> =
                        state.delivery_backlog.iter().copied().collect();
                    for dest in dests {
                        // Путь к адресату мог протухнуть, пока очередь ждала:
                        // тогда конверту некуда ехать, а строка цела — вернётся
                        // на его следующем announce.
                        let Some(recipient_pub) = state.path_table
                            .get(&dest)
                            .map(|e| e.public_identity.clone())
                        else {
                            // `DELIVERY-BACKLOG-ENTRY-NEVER-REMOVED`: строка
                            // уходит вместе с путём. Она не теряется — арм
                            // announce того же адресата вернёт её обратно;
                            // а без снятия множество росло бы на каждого, кто
                            // ушёл с непустой очередью, и не убывало никогда.
                            state.delivery_backlog.remove(&dest);
                            continue;
                        };
                        let in_flight = delivery_in_flight_transient_ids(
                            &state.pending_delivery_links, &state.resource_links,
                        );
                        let more = deliver_propagation_queue(
                            dest,
                            &recipient_pub,
                            &transport,
                            in_flight,
                            &config.propagation,
                            &events_tx,
                            &mut state,
                        )
                        .await;
                        if !more {
                            state.delivery_backlog.remove(&dest);
                        }
                    }
                }
            }
            // `PKT-F10d` G1: sync-Link не поднялся за `lp_wait`.
            // Хоронить нечего — почта осталась на ноде; но
            // молчать нельзя, иначе UI ждёт вечно.
            let expired_sync: Vec<[u8; min_packet::LINK_ID_LEN]> = state.pending_sync_links
                .iter()
                .filter(|(_, sl)| {
                    now.duration_since(sl.created_at) > sl.lp_wait
                })
                .map(|(k, _)| *k)
                .collect();
            for link_id in expired_sync {
                if let Some(sl) = state.pending_sync_links.remove(&link_id) {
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
            let expired_sync_req: Vec<[u8; min_packet::LINK_ID_LEN]> = state.sync_links
                .iter()
                .filter(|(_, st)| {
                    now.duration_since(st.awaiting_since) > st.response_wait
                })
                .map(|(k, _)| *k)
                .collect();
            for link_id in expired_sync_req {
                if let Some(st) = state.sync_links.remove(&link_id) {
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
            let expired_bp: Vec<[u8; min_packet::LINK_ID_LEN]> = state.bundle_pulls
                .iter()
                .filter(|(_, p)| p.expired(now))
                .map(|(k, _)| *k)
                .collect();
            for link_id in expired_bp {
                if let Some(p) = state.bundle_pulls.remove(&link_id) {
                    // SIM-FIND-13-S3: чем именно кончилась
                    // смерть — Link не поднялся ЛИБО бандл не
                    // доехал, и во втором случае сколько
                    // part'ов выброшено. Посылка «почти
                    // собранные 7 КБ» проверяема только так.
                    let discarded = match p.phase {
                        BundlePullPhase::AwaitingLinkProof(_) => None,
                        BundlePullPhase::AwaitingBundle { .. } => Some(
                            state.resource_links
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
            // `A5-OPPORTUNISTIC-HOLD-LIMITS`: двигатель
            // придержанных ВХОДЯЩИХ. Живёт в этом же тике, а не
            // в своём: он догоняет чужую привязку и ждёт чужую
            // визитку — обе приходят по эфиру, и полсекунды
            // задержки против них ничего не значат. Своего
            // арма не завожу намеренно: в покое карта пуста, а
            // лишний таймер будит узел.
            //
            // Реже, чем сам тик: каждый проход стоит
            // `pq_readiness` (чтение `known_dest`) на КАЖДОГО
            // придержанного отправителя, а ждём мы визитку с
            // периодом 240 с — полусекундная точность тут не
            // покупает ничего. Срочный случай (привязка уже
            // случилась) идёт не сюда, а в арм `PqBundleBound`,
            // и он мгновенный.
            if !state.awaiting_sender_bundle.is_empty()
                && now.saturating_duration_since(state.held_driven_at)
                    >= HELD_INBOUND_DRIVE_INTERVAL
            {
                state.held_driven_at = now;
                let background_delivery = state.background_delivery;
                drive_held_inbound(
                    clock,
                    &me,
                    &transport,
                    &events_tx,
                    background_delivery,
                    now,
                    &mut state,
                )
                .await;
            }
            // SIM-FIND-13-S3: повтор ЗАПРОСА бандла с тем же
            // backoff'ом, что у LR. Запрос — 26 Б в одном
            // Link-пакете, и он был одноразовым: замер дал
            // 23% ушедших запросов, не дошедших до пира, а
            // цена каждого — целое окно молчания и подтяжка
            // заново. Повтор безопасен по конструкции:
            // отвечающий отдаёт бандл один раз на Link
            // (`state.bundle_served`), поэтому дубль запроса — no-op
            // (SIM-FIND-4), а не второй Resource на 6.9 КБ.
            // Повторяем ТОЛЬКО пока не пришёл ADV: как только
            // передача началась, дыры лечит ARQ Resource'а.
            for (link_id, bp) in state.bundle_pulls.iter_mut() {
                let BundlePullPhase::AwaitingBundle {
                    req_wire,
                    last_req_sent,
                    attempts,
                } = &mut bp.phase
                else {
                    continue;
                };
                let adv_arrived = state.resource_links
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
            for prl in state.pending_ratchet_links.values_mut() {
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
            for act in state.ratchet_registry.tick_retransmits(clock.now()) {
                let RatchetAction::SendOnLink {
                    link_id,
                    wrapper_flags,
                    plain,
                } = act
                else {
                    continue;
                };
                let (Some(link_key), Some(dir)) = (
                    state.link_registry.derived_key(&link_id),
                    state.link_registry.get(&link_id).map(|s| s.role.tx_dir()),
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
            // A-S4c2: state.pending_ratchet_links TTL — LP не пришёл
            // → SecureSessionFailed.
            let expired_rl: Vec<[u8; min_packet::LINK_ID_LEN]> = state.pending_ratchet_links
                .iter()
                .filter(|(_, prl)| {
                    now.duration_since(prl.created_at) > prl.lp_wait
                })
                .map(|(k, _)| *k)
                .collect();
            for link_id in expired_rl {
                if let Some(prl) = state.pending_ratchet_links.remove(&link_id) {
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
                                    Some(&state.path_table),
                                    Some(&state.store),
                                );
                                initiate_ratchet_link(
                                    prl.peer_dest_hash,
                                    recipient_pub,
                                    &me,
                                    &mut state.ratchet_registry,
                                    &transport,
                                    &mut state.pending_ratchet_links,
                                    &events_tx,
                                    &mut state.store,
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
            let expired_se: Vec<[u8; ADDRESS_LEN]> = state.pending_secure_establish
                .iter()
                .filter(|(_, started)| {
                    now.duration_since(**started) > RATCHET_ESTABLISH_PATH_TTL
                })
                .map(|(k, _)| *k)
                .collect();
            for dest_hash in expired_se {
                state.pending_secure_establish.remove(&dest_hash);
                emit(&events_tx, NodeEvent::SecureSessionFailed {
                    dest_hash,
                    reason: "no path к peer (PathRequest timeout)".into(),
                });
            }
            // A-S4c2: gc_expired эвиктит Pending* старше RATCHET_PENDING_TTL
            // ЛИБО исчерпавшие ретрансмиты стадии
            // (`COLD-START-STALL-UNDER-LOSS`).
            let now_std = clock.now();
            let expired_sessions = state.ratchet_registry.gc_expired(now_std);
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
                    state.ratchet_registry.hs_exhausted(),
                );
            }
        }

        _ = watchdog_tick.tick() => {
            let actions = state.link_registry.tick(clock.now());
            for action in actions {
                match action {
                    link_state::TickAction::SendKeepalive { link_id } => {
                        // RNS-2: initiator-side keepalive probe (0xFF).
                        // Peer-responder ответит echo 0xFE → наш
                        // last_inbound освежится; мёртвый peer промолчит
                        // → STALE → teardown. Mirror Link.py:846-851.
                        let Some(key) = state.link_registry.derived_key(&link_id)
                        else { continue };
                        match link_state::build_keepalive_packet(link_id, &key) {
                            Ok(pkt) => {
                                let _ = transport.broadcast(pkt.to_bytes()).await;
                                state.link_registry.note_keepalive_sent(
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
                        // `state.resource_links`, и это была утечка,
                        // которую уже некому подобрать.
                        forget_link_satellites(
                            &link_id,
                            &mut state.resource_links,
                            &mut state.resource_budget,
                            &mut state.bundle_served,
                            &mut state.sync_links,
                            &mut state.tracked_uploads,
                            &mut state.ratchet_registry,
                            &state.store,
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
            // LINK-BUDGET-PRODUCT: `watchdog_tick` — единственное место, где узел
            // видит ВСЕ Link'и разом. Здесь и только здесь считаем фактическую
            // сумму объявленных байт и сверяем с инкрементальным `level`
            // бюджета: расхождение растит `drift`, и его ноль на замере есть
            // доказательство, что поле не соврало.
            let mut declared_all = 0usize;
            for (link_id, rctx) in state.resource_links.iter_mut() {
                // RNS-C2-S3b: освежить link-RTT (LRRTT мог прийти после
                // создания контекста) ⇒ новые transfer'ы возьмут адаптивный
                // part-rtx-таймаут вместо консервативного ASSUMED_RTT.
                rctx.set_rtt(state.link_registry.rtt(link_id));
                // PKT-F1: политика стуков по proof'у — из конфига узла
                // (тем же путём, что RTT: единственные две точки, где
                // драйвер вообще говорит с Resource-сессией).
                rctx.set_proof_knocks(config.resource.proof_knocks);
                // `tick` освобождает приёмники (RxTick::Failed) — учитываем
                // дельтой, иначе `reconcile` счёл бы штатное освобождение за
                // расхождение и `drift` перестал бы быть сигналом бага.
                let declared_before = rctx.incoming_declared_bytes();
                let rt = rctx.tick(res_now);
                let declared_after = rctx.incoming_declared_bytes();
                state.resource_budget
                    .apply_delta(declared_after as i64 - declared_before as i64);
                declared_all += declared_after;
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
                        &state.store,
                        &events_tx,
                        oid,
                        sid,
                        "Resource retry timeout (peer silent)",
                        "Resource transfer timed out (no proof)",
                    );
                }
            }
            // Сверка «вместо надежды»: `level` бюджета против фактической
            // суммы. Расходится ⇒ `drift += 1` и коррекция к факту.
            state.resource_budget.reconcile(declared_all);
            if let Some(sink) = &events_tx {
                sink.note_resource_budget_drift(state.resource_budget.drift());
            }
        }

        _ = path_gc_tick.tick() => {
            let evicted = state.path_table.gc(clock.now(), path_ttl);
            if evicted > 0 {
                info!(evicted, remaining = state.path_table.len(),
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
            match state.store.outbox_list_pending(now_ms, 64) {
                Ok(entries) => {
                    for entry in entries {
                        if state.pending_path.contains_key(&entry.dest_hash) {
                            // BUG-1: строка в активной path-резолюции —
                            // её жизненным циклом владеет drive_pending_path
                            // (resume на Announce / NoPath на исчерпании).
                            // Убийство empty-payload здесь = ложный
                            // Failed{lost-during-resolution}. Skip — startup
                            // replay (state.pending_path пуст) не затронут.
                            continue;
                        }
                        let send_id = entry.send_id.clone()
                            .unwrap_or_else(generate_replay_send_id);
                        process_outbox_row(
                            clock,
                            entry, send_id, &mut state.store, &transport, &events_tx,
                        ).await;
                    }
                }
                Err(e) => warn!(error = %e, "outbox_list_pending failed on tick"),
            }
            // MSGR-DELIVERY (SIM-FIND-8): очередь secure 1-1 живёт в
            // `in_flight` (её строки opportunistic-путь трогать не
            // должен) ⇒ отдельный проход по неподтверждённым.
            let (st, reg, needs_establish) = delivery_tick(
                clock, delivery_policy, state.background_resend, &me,
                std::mem::take(&mut state.store),
                std::mem::take(&mut state.ratchet_registry),
                &transport, &events_tx, &config.propagation, &mut state,
            )
            .await;
            state.store = st;
            state.ratchet_registry = reg;
            // PKT-F19: строка ждёт, сессии нет — поднять её ЗДЕСЬ.
            // Раньше повторный establish запускал только входящий
            // announce адресата, и он пропадал впустую, если
            // заставал в реестре ещё не собранный gc-тиком мёртвый
            // `Pending*` (`start_initiator` → `AlreadyInFlight`).
            // Условие — то же, что на announce-пути, чтобы не
            // заводить второй handshake к тому же пиру.
            for dest in needs_establish {
                let in_flight = state.pending_secure_establish
                    .contains_key(&dest)
                    || state.pending_ratchet_links.values().any(|p| {
                        p.peer_dest_hash == dest
                    });
                if in_flight
                    || state.ratchet_registry.is_established(&dest)
                {
                    continue;
                }
                begin_secure_establish(
                    dest,
                    &me,
                    &mut state.ratchet_registry,
                    &transport,
                    &mut state.pending_ratchet_links,
                    &mut state.bundle_pulls,
                    &events_tx,
                    &mut state.store,
                    &state.path_table,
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
            if !state.pending_secure_send.is_empty() {
                let ready: Vec<[u8; ADDRESS_LEN]> = state.pending_secure_send
                    .keys()
                    .filter(|d| state.ratchet_registry.is_established(d))
                    .copied()
                    .collect();
                for dest in ready {
                    let Some(queue) = state.pending_secure_send.remove(&dest) else {
                        continue;
                    };
                    for item in queue {
                        let (st, reg) = handle_send_secure(
                            clock,
                            SendRequest {
                                send_id: item.send_id,
                                recipient_hash: dest,
                                title: item.title,
                                content: item.content,
                                ttl_secs: item.ttl_secs,
                                reply_quote: item.reply_quote,
                                image: item.image,
                                files: item.files,
                            },
                            &me,
                            std::mem::take(&mut state.store),
                            std::mem::take(&mut state.ratchet_registry),
                            &transport,
                            &events_tx,
                            Some(item.outbox_id),
                            Some(item.wire_ts),
                            delivery_policy,
                            &mut state,
                        )
                        .await;
                        state.store = st;
                        state.ratchet_registry = reg;
                    }
                }
                let now = tokio::time::Instant::now();
                let expired: Vec<[u8; ADDRESS_LEN]> = state.pending_secure_send
                    .iter()
                    .filter(|(d, q)| {
                        !state.ratchet_registry.is_established(d)
                            && q.iter().any(|i| {
                                now.duration_since(i.enqueued_at)
                                    > SECURE_SEND_ESTABLISH_TTL
                            })
                    })
                    .map(|(d, _)| *d)
                    .collect();
                for dest in expired {
                    let Some(queue) = state.pending_secure_send.remove(&dest) else {
                        continue;
                    };
                    // P3-C.2: получатель офлайн (secure establish timeout).
                    // Известен статич. ML-KEM пре-ключ + настроена propagation-
                    // нода? → PQ офлайн-конверт на ноду (fail-closed PQ, НЕ
                    // classic opportunistic).
                    let target =
                        offline_target(dest, &state.path_table, &state.store, &config.propagation, &events_tx);
                    // `BUNDLE-B-LAZY-PULL`: отказ офлайн-плеча теперь
                    // НАЗВАН. Раньше все причины схлопывались в `None`
                    // и наружу выходил один `debug!` «establish не
                    // успел» — по нему нельзя было отличить «ноды нет»
                    // от «пре-ключа нет», а лечения у них разные.
                    if let Err(why) = target.as_ref() {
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
                                &mut state.store,
                                &transport,
                                &events_tx,
                                &mut state.pending_links,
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
            if state.delivery_kick {
                state.delivery_kick = false;
                let (st, reg, _needs) = delivery_tick(
                    clock, delivery_policy, state.background_resend, &me,
                    std::mem::take(&mut state.store),
                    std::mem::take(&mut state.ratchet_registry),
                    &transport, &events_tx, &config.propagation, &mut state,
                )
                .await;
                state.store = st;
                state.ratchet_registry = reg;
            }
        }

        _ = ephemeral_tick.tick() => {
            match state.store.purge_expired(clock.unix_ms_i64()) {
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
            let pending = state.nonce_tracker.drain_pending();
            if !pending.is_empty() {
                if let Err(e) = state.store.nonce_journal_append_batch(&pending) {
                    warn!(error = %e, "nonce_journal append_batch failed");
                }
            }
            state.nonce_tracker.evict_expired(now);
            if let Err(e) = state.store
                .nonce_journal_purge_expired(now, crate::nonce_cache::DEFAULT_TTL_MS)
            {
                warn!(error = %e, "nonce_journal purge_expired failed");
            }
        }

        _ = proof_gc_tick.tick() => {
            let now = clock.unix_ms_i64();
            match state.store.proof_gc(now) {
                Ok(n) if n > 0 => tracing::debug!(removed = n, "proof_index GC"),
                Ok(_) => {}
                Err(e) => warn!(error = %e, "proof_gc failed"),
            }
            if config.propagation.enabled {
                // LXMF MESSAGE_EXPIRY = 30 дней.
                const PROP_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
                match state.store.propagation_gc(now, PROP_TTL_MS) {
                    Ok(n) if n > 0 => {
                        tracing::debug!(removed = n, "propagation_queue GC")
                    }
                    Ok(_) => {}
                    Err(e) => warn!(error = %e, "propagation_gc failed"),
                }
                // `PROP-NODE-STATS-ABSENT`: у оператора ноды не было ни
                // одного способа ответить «сколько лежит». Снимок идёт тем
                // же тиком, что и GC, — то есть после уборки, а не до неё:
                // число «лежит» иначе включало бы уже протухшее.
                //
                // «Кто заливает» здесь нет и не будет: см. док
                // `min_store::propagation::PropagationStats` — колонки
                // загружающего в очереди не существует намеренно.
                match state.store.propagation_stats() {
                    Ok(st) => info!(
                        rows = st.rows,
                        bytes = st.bytes,
                        dests = st.dests,
                        oldest_received_at_ms = ?st.oldest_received_at_ms,
                        "propagation queue"
                    ),
                    Err(e) => warn!(error = %e, "propagation_stats failed"),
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
            match state.store.prekey_wanted_gc(min_store::now_ms(), PREKEY_WANTED_TTL_MS) {
                Ok(n) if n > 0 => tracing::debug!(removed = n, "prekey_wanted GC"),
                Ok(_) => {}
                Err(e) => warn!(error = %e, "prekey_wanted_gc failed"),
            }
            // PROD-STORE-RETENTION: growth-cap на таблицы сообщений (gc-fns
            // были реализованы ранее, но не вызывались — tick-wiring).
            for (table, res) in [
                ("inbox", state.store.inbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
                ("outbox", state.store.outbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
                ("group_inbox", state.store.group_inbox_gc(MESSAGE_RETENTION_KEEP_LAST)),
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
                    // защиты (proof_index, LinkRegistry, а у path-request'а
                    // с 2026-09-04 `relay.tag_cache` ПЛЮС детектор всплеска
                    // `relay::PathRequestRelayLimiter` внутри `relay_packet`).
                    if let IncomingPacket::Announce(a) = &*packet {
                        // P0: считаем ДО лимитера — базис доли служебного трафика.
                        if let Some(sink) = &events_tx {
                            sink.note_announce_rx();
                        }
                        // `SELF-ANNOUNCE-RECORDED-AND-RELAYED`: визитка о
                        // НАШЕМ собственном адресе — вернувшаяся по петле
                        // копия нашей же, либо чужой ответ на path-request о
                        // нас. Ни писать её в таблицу, ни ретранслировать
                        // нельзя: запись занимает слот и кладёт на диск
                        // строку с ЧУЖИМ `next_hop` (путь «к себе через
                        // соседа»), а ретрансляция — лишний эфир.
                        //
                        // У RNS это два независимых гейта (`Transport.py:
                        // 1695-1700` на релее и `:1736-1738` на записи);
                        // здесь один, стоящий ДО обоих потребителей —
                        // `relay_packet` ниже и `handle_incoming_announce` в
                        // арме. Ответ на path-request о нашем адресе этим не
                        // задет: он живёт в арме `PathRequest`, а не здесь
                        // (проверено рукой `path_request_answer_2node`).
                        let ours = a.destination_hash == my_lxmf_dest.hash
                            || my_propagation_dest
                                .as_ref()
                                .is_some_and(|d| d.hash == a.destination_hash);
                        if ours {
                            tracing::debug!(
                                ?from,
                                destination = %hex::encode(a.destination_hash),
                                "визитка о нашем адресе — не пишем и не ретранслируем"
                            );
                            continue;
                        }
                        // SIM-FIND-5: гибрид per-neighbor + per-originator
                        // (destination_hash парсится pre-verify бесплатно).
                        if !state.announce_per_source_rl.allow(
                            from,
                            a.destination_hash,
                            clock.now(),
                        ) {
                            tracing::trace!(?from, "SEC-10: announce rate-limited per-source");
                            if let Some(sink) = &events_tx {
                                sink.note_announce_rx_rate_limited();
                            }
                            continue;
                        }
                    }
                    if config.transport.mode != TransportMode::Off {
                        relay_packet(
                            &transport,
                            &events_tx,
                            from,
                            &packet,
                            clock.now(),
                            &mut state,
                        )
                        .await;
                    }

                    match *packet {
                        IncomingPacket::Announce(announce) => {
                            tracing::debug!(?from, "announce from peer");
                            // `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: read
                            // BEFORE `handle_incoming_announce` records this
                            // announce. Auto-sync fires only when this announce
                            // gives us a live path to our propagation node:
                            // none in the table (never heard, or evicted by
                            // path GC), or one only loaded from disk at start
                            // (`announce_wire == None`, see `PathEntry`). Every
                            // later announce of the node is a refresh, and
                            // syncing on it would be the periodic sync the
                            // user rejected (`PKT-F10d-G1-AUTOSYNC`).
                            let opens_node_path = config.propagation.node_dest()
                                == Some(announce.destination_hash)
                                && !state
                                    .path_table
                                    .get(&announce.destination_hash)
                                    .is_some_and(|entry| entry.announce_wire.is_some());
                            if let Some(outcome) = handle_incoming_announce(
                                clock,
                                &announce, &mut state.path_table, Some(&state.store),
                            ) {
                                // PKT-F15: визитка этого адресата уже в эфире
                                // — ответил сосед либо объявился он сам. Наш
                                // отложенный ответ теперь лишний.
                                //
                                // `PATH-ANSWER-CANCELLED-BY-UNVERIFIED-ANNOUNCE`:
                                // снимаем ПОСЛЕ `verify()`, который живёт
                                // внутри `handle_incoming_announce`. Прежний
                                // комментарий оправдывал снятие до проверки
                                // тем, что «факт „в эфире уже летает ответ“
                                // верен и для битой визитки», — для подделки
                                // эта посылка ложна: такую визитку не примет
                                // как ответ ни один другой узел, а наш
                                // настоящий ответ уже снят. Класс тот же, что
                                // у `LP-FORGED-DROPS-PENDING-HANDSHAKE` ниже.
                                state.pending_path_answers.remove(&outcome.destination_hash);
                                // `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`:
                                // визитка зачитывается автору ЗДЕСЬ, после
                                // `verify()` внутри `handle_incoming_announce`,
                                // а не на допуске выше. До проверки подписи
                                // `destination_hash` — заявление отправителя, и
                                // зачёт по нему отдавал атакующему рычаг: 30
                                // подделок с чужим адресом, поданных с
                                // меняющихся источников, выжигали бюджет
                                // жертвы, и её настоящая визитка дропалась
                                // 60 с. Эталон считает так же
                                // (`Transport.py:1676-1679`).
                                state.announce_per_source_rl
                                    .charge_originator(outcome.destination_hash, clock.now());
                                // P0: announce — единственный путь роста таблицы,
                                // значит и единственный источник cap-вытеснений.
                                // Синхронизируем сразу здесь (а не по gc-тику раз
                                // в 60s), иначе короткий прогон теряет хвост.
                                if let Some(sink) = &events_tx {
                                    sink.note_path_evictions(state.path_table.evictions());
                                }
                                // Pathfinder resume: если state.pending_path ждёт
                                // этот destination — поднимаем pub_id из verify()
                                // и отправляем отложенный LXMF.
                                if let Some(resolve) =
                                    state.pending_path.remove(&outcome.destination_hash)
                                {
                                    if let Some(entry) =
                                        state.path_table.get(&outcome.destination_hash)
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
                                                &transport,
                                                &events_tx,
                                                &mut state,
                                            ).await;
                                        }
                                    }
                                }
                                // A-S4c2-miss-resume: отложенный
                                // EstablishSecureSession ждал path к этому
                                // dest — теперь резолвлен, поднимаем Link.
                                if state.pending_secure_establish
                                    .remove(&outcome.destination_hash)
                                    .is_some()
                                {
                                    let started = begin_secure_establish(
                                        outcome.destination_hash,
                                        &me,
                                        &mut state.ratchet_registry,
                                        &transport,
                                        &mut state.pending_ratchet_links,
                                        &mut state.bundle_pulls,
                                        &events_tx,
                                        &mut state.store,
                                        &state.path_table,
                                        true,
                                    )
                                    .await;
                                    // BUG-ESTABLISH-LOST-ON-PULL: правило — в
                                    // `keeps_request_pending`; здесь важно, что
                                    // исход больше НЕ отбрасывается.
                                    if started.keeps_request_pending() {
                                        state.pending_secure_establish.insert(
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
                                    &state.store,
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
                                    for prl in state.pending_ratchet_links.values_mut() {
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
                                    for bp in state.bundle_pulls.values_mut() {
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
                                    let has_queue = state.pending_secure_send
                                        .get(&outcome.destination_hash)
                                        .is_some_and(|q| !q.is_empty())
                                        || state.store
                                            .outbox_has_unacked(
                                                outcome.destination_hash,
                                            )
                                            .unwrap_or(false);
                                    let in_flight = state.pending_secure_establish
                                        .contains_key(&outcome.destination_hash)
                                        || state.pending_ratchet_links.values().any(|p| {
                                            p.peer_dest_hash == outcome.destination_hash
                                        });
                                    if has_queue
                                        && !in_flight
                                        && !state.ratchet_registry
                                            .is_established(&outcome.destination_hash)
                                    {
                                        begin_secure_establish(
                                            outcome.destination_hash,
                                            &me,
                                            &mut state.ratchet_registry,
                                            &transport,
                                            &mut state.pending_ratchet_links,
                                            &mut state.bundle_pulls,
                                            &events_tx,
                                            &mut state.store,
                                            &state.path_table,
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
                                        state.path_table.get(&outcome.destination_hash)
                                    {
                                        let recipient_pub =
                                            entry.public_identity.clone();
                                        let in_flight =
                                            delivery_in_flight_transient_ids(
                                                &state.pending_delivery_links,
                                                &state.resource_links,
                                            );
                                        let more = deliver_propagation_queue(
                                            outcome.destination_hash,
                                            &recipient_pub,
                                            &transport,
                                            in_flight,
                                            &config.propagation,
                                            &events_tx,
                                            &mut state,
                                        )
                                        .await;
                                        if more {
                                            state.delivery_backlog
                                                .insert(outcome.destination_hash);
                                        } else {
                                            state.delivery_backlog
                                                .remove(&outcome.destination_hash);
                                        }
                                    }
                                }
                                // `PROPAGATION-SYNC-UNREACHABLE-FROM-APP`:
                                // клиент при Announce СВОЕЙ сконфигурированной
                                // propagation-ноды сам подтягивает отложенную
                                // почту — раньше `sync_propagation` не звал
                                // никто (FFI-путь мёртв, из Kotlin не вызван,
                                // таймера нет). Триггер = AnnounceReceived, не
                                // LinkEstablished из записи 2026-09-04:
                                // `begin_propagation_sync` сам поднимает Link
                                // и гейтится на `state.path_table`, которую
                                // заполняет именно Announce — ждать
                                // LinkEstablished для звонка функции, которая
                                // САМА его поднимает, было бы циклично
                                // (решение автора 2026-09-08, подтверждено
                                // после разбора цикличности).
                                // Анти-дубль-гейт (не второй Link, пока один
                                // уже в процессе) живёт ВНУТРИ
                                // `begin_propagation_sync` — единый для этого
                                // и для ручного `NodeCommand::SyncPropagation`
                                // вызова, а не продублирован здесь.
                                // Which announce qualifies: `opens_node_path`
                                // at the top of this arm (not every one).
                                if opens_node_path {
                                    begin_propagation_sync(
                                        my_lxmf_dest.hash,
                                        &config.propagation,
                                        &transport,
                                        &events_tx,
                                        &mut state,
                                    )
                                    .await;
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
                                        state.link_registry.derived_key(&link_id)
                                    {
                                        // OPT-2-followup: on_link_message выполняет sync MLS
                                        // decrypt + sync rusqlite save (persist_after_op →
                                        // mls_state_save_cas) — уносим в spawn_blocking
                                        // (block_in_place пинил worker и паниковал бы на
                                        // current_thread runtime). Store/registry move-and-
                                        // return через blocking-task; await инлайн сохраняет
                                        // save-before-send порядок (A-S1-persist S3).
                                        // peer_lookup не может ссылаться на state.path_table из
                                        // 'static-замыкания — нужен снимок.
                                        // `RATCHET-RX-SNAPSHOTS-PATH-TABLE-PRE-AUTH`:
                                        // снимок теперь ОДНОЙ записи, а не всей
                                        // таблицы, см. `ratchet_peer_pub_snapshot`.
                                        let peer_pubs = ratchet_peer_pub_snapshot(
                                            &state.path_table,
                                            state.ratchet_registry.dest_for_link(&link_id),
                                        );
                                        // Трипвайр к посылке снимка: чужой адрес
                                        // в lookup'е означает, что посылка
                                        // протухла, и молчать об этом нельзя —
                                        // `check_identity_binding` прочитает
                                        // `None` как MITM.
                                        let peer_pub_misses =
                                            Arc::new(std::sync::atomic::AtomicU64::new(0));
                                        let misses_bg = Arc::clone(&peer_pub_misses);
                                        // S4: роль Link-сессии → dir AAD
                                        // (anti-reflection). peer_dir для open
                                        // входящего, my_dir для seal ответов.
                                        let Some(link_role) = state.link_registry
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
                                        let mut st = state.store;
                                        let mut reg = state.ratchet_registry;
                                        let (res, st_back, reg_back) =
                                            tokio::task::spawn_blocking(move || {
                                                // `RATCHET-RX-JOINERROR-KILLS-NODE-LOOP`:
                                                // байты внутри токена выбирает
                                                // пир, разбирает их openmls, и
                                                // паника там уносила бы весь
                                                // `node_loop` через `JoinError`
                                                // ниже. Щит на том же уровне,
                                                // что и в `min-ratchet`
                                                // (`apply_commit_gated` /
                                                // `decrypt`): паника → `Err`,
                                                // Store и реестр возвращаются
                                                // владельцу целыми.
                                                // ⚠️ Живёт только при
                                                // `panic = "unwind"`; в
                                                // поставляемой сборке профиль
                                                // `abort` делает его инертным —
                                                // см. `RELEASE-ABORT-MAKES-
                                                // CATCH-UNWIND-INERT`.
                                                let r = match std::panic::catch_unwind(
                                                    std::panic::AssertUnwindSafe(|| {
                                                        reg.on_link_message(
                                                            link_id,
                                                            dk,
                                                            peer_dir,
                                                            &token,
                                                            &me_bg,
                                                            |dh| {
                                                                let got = peer_pubs
                                                                    .get(dh)
                                                                    .copied();
                                                                if got.is_none() {
                                                                    misses_bg.fetch_add(
                                                                        1,
                                                                        Ordering::Relaxed,
                                                                    );
                                                                }
                                                                got
                                                            },
                                                            &mut st,
                                                        )
                                                    }),
                                                ) {
                                                    Ok(r) => r,
                                                    Err(_) => Err(
                                                        crate::ratchet_session::RatchetSessionError::Ratchet(
                                                            "паника при разборе входящего \
                                                             RATCHET-пакета перехвачена".into(),
                                                        ),
                                                    ),
                                                };
                                                (r, st, reg)
                                            })
                                            .await
                                            // Недостижимо, пока щит выше жив:
                                            // паника внутри таска в него и
                                            // упирается. Остаётся отмена таска,
                                            // которой у `spawn_blocking` нет.
                                            .expect("ratchet RX blocking task panicked");
                                        state.store = st_back;
                                        state.ratchet_registry = reg_back;
                                        let misses =
                                            peer_pub_misses.load(Ordering::Relaxed);
                                        if misses > 0 {
                                            tracing::warn!(
                                                link = %hex::encode(link_id),
                                                misses,
                                                "RATCHET-RX: identity-binding спросил адрес \
                                                 вне снимка — посылка снимка протухла"
                                            );
                                        }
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
                                            state.ratchet_registry.dest_for_link(&link_id)
                                        {
                                            if let PqReadiness::NeedsBundle(core) =
                                                pq_readiness(&peer, &state.path_table, &state.store)
                                            {
                                                if state.ratchet_registry
                                                    .drop_pending_responder(&peer)
                                                {
                                                    info!(
                                                        peer = %hex::encode(peer),
                                                        "A4: handshake от непроверенной личности — сперва её PQ-бандл"
                                                    );
                                                    // Пир жив и только что писал —
                                                    // Link не должен протухнуть из-за
                                                    // того, что мы отложили ответ.
                                                    state.link_registry.note_inbound(
                                                        &link_id, clock.now(),
                                                    );
                                                    // Нам ПИШУТ. Нужна только
                                                    // личность — сверить
                                                    // подпись; его офлайн
                                                    // пре-ключ здесь не
                                                    // участвует.
                                                    let noted = note_prekey_intent(
                                                        &state.store, peer,
                                                        PullIntent::ToVerify,
                                                    );
                                                    initiate_bundle_pull(
                                                        peer, core,
                                                        PqBundleWant::Verify,
                                                        noted, &transport,
                                                        &mut state.bundle_pulls,
                                                        &events_tx,
                                                    )
                                                    .await;
                                                    continue;
                                                }
                                            }
                                        }
                                        match res {
                                            Ok(actions) => {
                                                state.link_registry.note_inbound(
                                                    &link_id, clock.now(),
                                                );
                                                // MSGR-DELIVERY: подтверждения,
                                                // накопленные за разбор пачки
                                                // (peer_dest, msg_hash). Шлём ПОСЛЕ
                                                // цикла — encrypt_app требует
                                                // owned state.store/registry, а внутри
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
                                                            if let Err(e) = state.store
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
                                                                &state.store, dest_hash,
                                                                clock.unix_ms_i64(),
                                                            );
                                                            state.delivery_kick = true;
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
                                                                &transport,
                                                                &events_tx,
                                                                &mut pending_acks,
                                                                &mut state,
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
                                                        pending_acks, clock, &me, state.store,
                                                        state.ratchet_registry, &state.link_registry,
                                                        &transport,
                                                    )
                                                    .await;
                                                    state.store = st;
                                                    state.ratchet_registry = reg;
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
                                    && state.resource_links.contains_key(&link_id)
                                {
                                    // ANNOUNCE-A5: признак снимаем ДО
                                    // разбора — завершающая часть
                                    // бандла удаляет запись
                                    // `state.bundle_pulls` ниже, и проверка
                                    // после неё выпустила бы наружу
                                    // ровно один progress = 1.0, то
                                    // есть мигающий прогресс-бар
                                    // вместо ни одного.
                                    let is_bundle_link =
                                        state.bundle_pulls.contains_key(&link_id);
                                    let rctx =
                                        state.resource_links.get_mut(&link_id).unwrap();
                                    // RNS-C2-S3b: освежить link-RTT до route'а —
                                    // входящий ADV создаёт receiver с адаптивным
                                    // part-rtx-таймаутом (если LRRTT уже пришёл).
                                    rctx.set_rtt(state.link_registry.rtt(&link_id));
                                    // PKT-F1: та же политика стуков, что в tick'е —
                                    // здесь она решает, оставлять ли TIME_WAIT-след
                                    // после сборки.
                                    rctx.set_proof_knocks(
                                        config.resource.proof_knocks,
                                    );
                                    let r = rctx.on_link_packet_budgeted(
                                        data.context,
                                        &data.encrypted_token,
                                        clock.unix_secs_f64(),
                                        &mut state.resource_budget,
                                    );
                                    // LINK-BUDGET-PRODUCT: пик разметки/тел
                                    // снимаем ЗДЕСЬ, за O(1) по `level`
                                    // бюджета, — не обходом карты. Обход на
                                    // каждый пакет был бы заменой памяти-DoS на
                                    // процессорный; `watchdog_tick` его делает
                                    // раз в секунду ради сверки, не чаще.
                                    if let Some(sink) = &events_tx {
                                        let lvl = state.resource_budget.level();
                                        sink.note_resource_rx_footprint(
                                            crate::resource_session::markup_bytes_for(
                                                lvl,
                                                min_resource::consts::SDU,
                                            ),
                                            lvl,
                                        );
                                    }
                                    if r.proof_echo {
                                        if let Some(sink) = &events_tx {
                                            sink.note_resource_proof_echo();
                                        }
                                    }
                                    // RES-INCOMING-UNCAPPED: отказы принять
                                    // входящий Resource. Считаются ЗДЕСЬ, а не
                                    // в самом потолке: `ResourceLinkState` —
                                    // sans-io и метрик не знает, а без
                                    // проводки до снапшота потолок был бы
                                    // виден только по отсутствию передачи.
                                    if let Some(sink) = &events_tx {
                                        sink.note_resource_rx_refused(
                                            r.refused_oversize,
                                            r.refused_sessions,
                                            r.refused_bytes,
                                            r.refused_global,
                                        );
                                        // LINK-BUDGET-PRODUCT: приёмная пара
                                        // к отказам. Ноль отказов сам по себе
                                        // не отличает «потолок не сработал» от
                                        // «никто не дошёл».
                                        sink.note_resource_rx_accepted(r.accepted);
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
                                    state.link_registry.note_inbound(
                                        &link_id, clock.now(),
                                    );
                                    // SIM-FIND-13-S3: по этой подтяжке приехали
                                    // байты (ADV либо part) ⇒ передача жива, и
                                    // тишину отсчитываем заново. Именно здесь, а
                                    // не в арме собранного бандла: смысл правки —
                                    // не убивать ИДУЩУЮ передачу.
                                    if is_bundle_link {
                                        if let Some(bp) =
                                            state.bundle_pulls.get_mut(&link_id)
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
                                            &state.store,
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
                                        let awaited_peer = state.bundle_pulls
                                            .get(&link_id)
                                            .map(|p| p.peer)
                                            .filter(|_| is_part_a || is_part_b);
                                        if let Some(peer) = awaited_peer {
                                            if is_part_b {
                                                // Пре-ключ — последнее, что нам
                                                // от пира нужно.
                                                state.bundle_pulls.remove(&link_id);
                                            }
                                            let bind_result = if is_part_a {
                                                bind_verified_part_a(
                                                    &raw, peer,
                                                    &mut state.path_table, &state.store,
                                                    clock.unix_ms_i64(),
                                                )
                                            } else {
                                                bind_verified_part_b(
                                                    &raw, peer,
                                                    &state.path_table, &state.store,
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
                                                        &transport,
                                                        &events_tx,
                                                        &mut state,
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
                                                    // `SIM-AB-SPLIT-NO-CONFIG-LEVER`:
                                                    // `pq_bundle_eager_prekey`
                                                    // — рука A/B-замера,
                                                    // тянущая часть Б сразу,
                                                    // минуя
                                                    // `prekey_wanted_is_set`.
                                                    // Дефолт `false` не меняет
                                                    // поведение выше.
                                                    let prekey_wanted = is_part_a
                                                        && (config.ratchet.pq_bundle_eager_prekey
                                                            || state.store
                                                                .prekey_wanted_is_set(
                                                                    peer,
                                                                    min_store::now_ms(),
                                                                    PREKEY_WANTED_TTL_MS,
                                                                )
                                                                .unwrap_or(false));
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
                                                        state.bundle_pulls.remove(&link_id);
                                                        debug!(
                                                            peer = %hex::encode(peer),
                                                            "BUNDLE-B-LAZY-PULL: часть Б не запрошена — писать этому пиру мы не собираемся",
                                                        );
                                                    }
                                                    if prekey_wanted {
                                                        if let Some(dk) =
                                                            state.link_registry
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
                                                            state.bundle_pulls.insert(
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
                                                            state.bundle_pulls.remove(&link_id);
                                                        }
                                                    }
                                                    // ANNOUNCE-A5: шифровать
                                                    // теперь есть чем — выпускаем
                                                    // придержанные отправки
                                                    // этому адресату (kp_req,
                                                    // Welcome, app-сообщения
                                                    // группы). Порядок сохранён.
                                                    //
                                                    // Ключ спрашиваем ДО того,
                                                    // как очередь уйдёт из ОЗУ и
                                                    // из зеркала. Порядок был
                                                    // обратный, и ветка «ключа
                                                    // нет» уничтожала очередь в
                                                    // обоих местах, не сказав
                                                    // НИЧЕГО: ни отправки, ни
                                                    // счётчика, ни лога — тот же
                                                    // молчаливый `remove`, что
                                                    // дважды чинился на соседних
                                                    // сайтах. Здесь он дороже:
                                                    // сайт стоит на пути
                                                    // различителя, и нулевой
                                                    // `opportunistic_released`
                                                    // читался бы как «очередь не
                                                    // пережила рестарт» у
                                                    // исправного механизма.
                                                    if state.blocked_sends.contains_key(&peer) {
                                                        // Берём проверенную
                                                        // identity ОТКУДА УГОДНО
                                                        // (RAM либо диск): у пира
                                                        // без прежней записи в
                                                        // path-table привязка
                                                        // легла только в state.store, и
                                                        // чтение из RAM молча
                                                        // выбросило бы очередь.
                                                        match crate::pq_bundle_session::bound_identity(
                                                            &peer, &state.path_table, Some(&state.store),
                                                        ) {
                                                        Some(bp) => {
                                                            let queued = state.blocked_sends
                                                                .remove(&peer)
                                                                .unwrap_or_default();
                                                            // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`:
                                                            // очередь ушла из ОЗУ —
                                                            // снимаем и зеркало,
                                                            // иначе рестарт
                                                            // воскресит уже
                                                            // отправленное.
                                                            if let Err(e) = state.store.blocked_send_clear_peer(&peer) {
                                                                tracing::warn!(
                                                                    dest_hash = %hex::encode(peer),
                                                                    error = %e,
                                                                    "A5-HOLD: зеркало придержанных не снято — рестарт воскресит очередь"
                                                                );
                                                            }
                                                            let n = queued.len();
                                                            for wire in queued {
                                                                send_opportunistic(
                                                                    &transport, &me, peer, &bp,
                                                                    &wire,
                                                                    &mut state.blocked_sends,
                                                                    &events_tx,
                                                                    &mut state.store,
                                                                    clock.unix_ms_i64(),
                                                                    Some(&mut MetaResourcePush::new(
                                                                        &state.ratchet_registry,
                                                                        &state.link_registry,
                                                                        &mut state.resource_links,
                                                                    )),
                                                                )
                                                                .await;
                                                            }
                                                            if let Some(sink) =
                                                                events_tx.as_ref()
                                                            {
                                                                sink.note_opportunistic_released(n);
                                                            }
                                                            info!(
                                                                peer = %hex::encode(peer),
                                                                count = n,
                                                                "A5: придержанные отправки выпущены после привязки"
                                                            );
                                                        }
                                                        None => {
                                                            // Привязка только что
                                                            // прошла, а bound-identity
                                                            // не собралась ни в RAM,
                                                            // ни на диске. Очередь
                                                            // ОСТАВЛЯЕМ на месте — и
                                                            // в ОЗУ, и в зеркале: её
                                                            // подберёт
                                                            // `drive_blocked_sends`,
                                                            // который умеет все три
                                                            // исхода `pq_readiness`.
                                                            // Достижимость НЕ
                                                            // доказана; счётчик стоит
                                                            // именно поэтому — если
                                                            // ветка мертва, он это и
                                                            // покажет нулём, а не
                                                            // молчанием.
                                                            let n = state.blocked_sends
                                                                .get(&peer)
                                                                .map(Vec::len)
                                                                .unwrap_or(0);
                                                            if let Some(sink) =
                                                                events_tx.as_ref()
                                                            {
                                                                sink.note_opportunistic_release_deferred(n);
                                                            }
                                                            warn!(
                                                                peer = %hex::encode(peer),
                                                                count = n,
                                                                "A5: привязка прошла, а bound-identity не собралась — \
                                                                 выпуск отложен до двигателя (очередь цела)"
                                                            );
                                                        }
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
                                                    let wires =
                                                        state.awaiting_sender_bundle.take(&peer);
                                                    let background_delivery =
                                                        state.background_delivery;
                                                    replay_held_inbound(
                                                        clock,
                                                        peer,
                                                        wires,
                                                        &me,
                                                        &transport,
                                                        &events_tx,
                                                        background_delivery,
                                                        &mut state,
                                                    )
                                                    .await;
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
                                                        match state.store.known_dest_forget_unverified(peer) {
                                                            Ok(true) => {
                                                                state.path_table.remove(&peer);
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
                                            && state.link_registry
                                                .get(&link_id)
                                                .map(|s| s.target_kind)
                                                == Some(link_state::LinkTargetKind::Propagation)
                                        {
                                            let vi = state.link_registry.verified_identity(&link_id);
                                            let now_s = clock.unix_secs_f64();
                                            // `PROP-NO-ADMISSION-NO-THROTTLE`:
                                            // затроттленная личность получает `0xF6`
                                            // ДО ingest'а — конверт не разбираем и не
                                            // считаем PoW, отказ дешёв.
                                            if state.propagation_throttle.is_throttled(vi, now_s) {
                                                send_upload_verdict(
                                                    &state.link_registry, &transport, link_id,
                                                    crate::propagation::UploadVerdict::Rejected(
                                                        crate::propagation::UploadReject::Throttled,
                                                    ),
                                                )
                                                .await;
                                            } else {
                                            let policy = propagation_gate.for_uploader(vi);
                                            let ingest = crate::propagation::ingest_propagation_envelope(
                                                &state.store, &raw, clock.unix_ms_i64(), policy,
                                                &mut propagation_gate.stamp_work(),
                                            );
                                            tracing::info!(
                                                outcome = ?ingest,
                                                "P2-A: propagation envelope via Resource ingested (opaque)"
                                            );
                                            // `PROP-NO-ADMISSION-NO-THROTTLE`: отказ
                                            // кормит счётчик троттла (по доказанной
                                            // личности; аноним — no-op).
                                            if ingest.reject().is_some() {
                                                state.propagation_throttle.record_reject(vi, now_s);
                                            }
                                            // `PKT-F10b-UPLOAD-REJECT-SILENT`: живой
                                            // прод-путь заливки. Resource-proof выше
                                            // честен (байты приняты), но он про
                                            // транспорт; принял ли конверт ПРИКЛАДНОЙ
                                            // слой — отдельный ответ, и до этой правки
                                            // его не было вовсе.
                                            if let Some(verdict) = ingest.verdict() {
                                                send_upload_verdict(
                                                    &state.link_registry, &transport,
                                                    link_id, verdict,
                                                )
                                                .await;
                                            }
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
                                        else if state.ratchet_registry
                                            .dest_for_link(&link_id)
                                            .is_some()
                                            && crate::ratchet_session::unwrap_secure_resource(&raw)
                                                .is_some()
                                        {
                                            let ct = crate::ratchet_session::unwrap_secure_resource(&raw)
                                                .expect("проверено условием ветки");
                                            let rhash_hex =
                                                r.completed_rhash_hex.clone();
                                            let res = state.ratchet_registry
                                                .on_resource_app_message(
                                                    link_id, ct, &mut state.store,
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
                                                                &transport,
                                                                &events_tx,
                                                                &mut pending_acks,
                                                                &mut state,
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
                                                                state.store,
                                                                state.ratchet_registry,
                                                                &state.link_registry,
                                                                &transport,
                                                            )
                                                            .await;
                                                        state.store = st;
                                                        state.ratchet_registry = reg;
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
                                                &lxmf_bytes, &state.path_table, Some(&state.store),
                                                &me, state.background_delivery,
                                                rhash_hex,
                                            )
                                        {
                                            // `A5-OPPORTUNISTIC-HOLD-LIMITS`:
                                            // отправителя нечем проверить —
                                            // придерживаем ровно так же, как
                                            // одиночный пакет. Наверх этот
                                            // исход не отдаём: тело у него
                                            // срезано SEC-5, и пользователь
                                            // увидел бы пустой пузырь.
                                            if lxmf.needs_bundle {
                                                // `HELD-INBOUND-KEYED-ON-
                                                // UNVERIFIED-SOURCE`: ключ
                                                // карты выбирает отправитель,
                                                // поэтому доля потолков зависит
                                                // от того, слышали ли мы его
                                                // визитку. Путь спрашиваем
                                                // здесь, а не тащим флагом
                                                // через handlers: таблица тут
                                                // и есть, а лишний булев
                                                // аргумент перепутать легче,
                                                // чем сделать запрос.
                                                let known = sender_knowledge(
                                                    &state.path_table,
                                                    &lxmf.source_hash,
                                                );
                                                let held = state.awaiting_sender_bundle.hold(
                                                    lxmf.source_hash,
                                                    lxmf_bytes.clone(),
                                                    tokio::time::Instant::now(),
                                                    known,
                                                );
                                                if held == crate::held_inbound::HoldOutcome::Held {
                                                    mirror_held_inbound(
                                                        &state.store,
                                                        &lxmf.source_hash,
                                                        &lxmf_bytes,
                                                        clock.unix_ms_i64(),
                                                    );
                                                }
                                                if held != crate::held_inbound::HoldOutcome::Held {
                                                    if let Some(sink) = &events_tx {
                                                        sink.note_held_inbound_refused(held);
                                                    }
                                                    warn!(
                                                        source = %hex::encode(lxmf.source_hash),
                                                        ?held,
                                                        "A5-HOLD: Resource-over-Link НЕ придержан — \
                                                         сообщение ПОТЕРЯНО"
                                                    );
                                                }
                                            } else {
                                            let relay_pkts =
                                                prepare_relay_packets(clock, &lxmf, &state.store, &me);
                                            let consumed = handle_incoming_group_meta_pushing(
                                                clock,
                                                &events_tx,
                                                &me,
                                                &transport,
                                                &lxmf,
                                                &mut GroupMetaCtx {
                                                    store: &mut state.store,
                                                    path_table: &state.path_table,
                                                    group_registry: &mut state.group_registry,
                                                    blocked_sends: &mut state.blocked_sends,
                                                },
                                                Some(&mut MetaResourcePush::new(
                                                    &state.ratchet_registry,
                                                    &state.link_registry,
                                                    &mut state.resource_links,
                                                )),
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
                                                        &events_tx, &state.store, &me, lxmf,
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
                                        // Различитель — `state.tracked_uploads`, куда
                                        // строка попадает ТОЛЬКО при
                                        // `pl.to_propagation_node`.
                                        // `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`:
                                        // тот же различитель отмечает, что байты
                                        // у ноды ЕСТЬ. Раньше этого вердикта
                                        // `Accepted` от неё — ложь по построению.
                                        let is_upload_to_node = match state.tracked_uploads
                                            .get_mut(&link_id)
                                        {
                                            Some(t) => {
                                                t.bytes_delivered = true;
                                                true
                                            }
                                            None => false,
                                        };
                                        // `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT`:
                                        // proof закрывает ОДНУ передачу, а не
                                        // Link. Голый `remove` уносил вместе с
                                        // ней остальные исходящие этого Link'а
                                        // (их отправители исчезали, и тело ехало
                                        // заново с нуля вышестоящим повтором
                                        // очереди — замер `two_attachments_one_link`:
                                        // 3 старта вместо 2, 11.0 с против 2.8),
                                        // приёмную половину — её
                                        // part'ы перестают проходить гейт
                                        // `state.resource_links.contains_key` — и
                                        // занятый ею глобальный байт-бюджет.
                                        // `forget_link_satellites` сюда НЕ
                                        // годится, хотя уборку и делает: он
                                        // сносит `state.tracked_uploads`, куда строкой
                                        // выше записан `bytes_delivered = true`
                                        // (его ждёт вердикт ноды), и эмитит
                                        // sync-`Failed` — на успешном proof'е
                                        // это ложь. Здесь нужен не teardown
                                        // Link'а, а вопрос «осталось ли что-
                                        // нибудь».
                                        if link_resource_context_is_idle(
                                            &state.resource_links, &link_id,
                                        ) {
                                            state.resource_links.remove(&link_id);
                                        }
                                        if is_upload_to_node {
                                            debug!(
                                                send_id = %sid,
                                                outbox_id = oid,
                                                link_id = %hex::encode(link_id),
                                                "заливка доехала до ноды транспортно; исход ждём вердиктом"
                                            );
                                        } else {
                                            if let Err(e) = state.store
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
                                        match state.store.propagation_delete(&tid) {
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
                                        // `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT`:
                                        // гейт был, но спрашивал только
                                        // исходящую половину — клиент, который
                                        // на том же Link'е ЗАЛИВАЕТ свою почту
                                        // и тут же её ЗАБИРАЕТ, терял заливку по
                                        // первому же proof'у синка.
                                        if link_resource_context_is_idle(
                                            &state.resource_links, &link_id,
                                        ) {
                                            state.resource_links.remove(&link_id);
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
                                        &data, &mut state.link_registry,
                                        Some(&state.store), &mut state.nonce_tracker,
                                        clock.unix_ms_i64(),
                                        &propagation_gate,
                                    );
                                    // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`:
                                    // гейт `handlers.rs` «нет live link».
                                    if ld_outcome.no_live_link {
                                        if let Some(sink) = &events_tx {
                                            sink.note_link_data_dropped_no_session();
                                        }
                                    }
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
                                    // правки арм чистил `state.bundle_served`,
                                    // `state.sync_links` и ratchet, но НЕ
                                    // `state.resource_links` — а сессию
                                    // `registry.close` уже снёс. Значит
                                    // Resource-контекст оставался висеть
                                    // навсегда: watchdog ходит по
                                    // `state.link_registry`, и выселенного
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
                                            &mut state.resource_links,
                                            &mut state.resource_budget,
                                            &mut state.bundle_served,
                                            &mut state.sync_links,
                                            &mut state.tracked_uploads,
                                            &mut state.ratchet_registry,
                                            &state.store,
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
                                        } else if !state.bundle_served
                            .insert((link_id, want.to_wire()))
                        {
                                            tracing::debug!(
                                                link_id = %hex::encode(link_id),
                                                "A3b: бандл на этом Link'е уже отдан, дубль игнорируем"
                                            );
                                        } else if let Some(rctx) =
                                            state.resource_links.get_mut(&link_id)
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
                                                state.link_registry.rtt(&link_id),
                                            );
                                            // Collision-retry ≤2 с новым
                                            // resource_random — как у остальных
                                            // start_send-сайтов.
                                            let mut adv: Option<(u8, Vec<u8>)> = None;
                                            for attempt in 0..3 {
                                                match rctx.start_send_untracked(
                                                    &wire, &random4(), &random4(),
                                                ) {
                                                    Ok(Some(a)) => {
                                                        adv = Some(a);
                                                        break;
                                                    }
                                                    // RES-OUTGOING-NOT-SERIALIZED
                                                    // измерение: под
                                                    // serialize_outgoing —
                                                    // поставлено в очередь на
                                                    // этом Link'е, не ошибка.
                                                    Ok(None) => break,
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
                                                    state.bundle_served.remove(&(
                                                        link_id,
                                                        want.to_wire(),
                                                    ));
                                                }
                                            }
                                        } else {
                                            state.bundle_served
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
                                        if let Some(key) = state.link_registry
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
                                        let is_prop_link = state.link_registry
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
                                                &transport,
                                                &propagation_gate,
                                                clock.unix_secs_f64(),
                                                &mut state,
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
                                            *link_id, resp, &transport,
                                            &events_tx, clock, &me, &mut state,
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
                                            &state.link_registry, &transport,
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
                                            &state.store, &events_tx,
                                            &mut state.tracked_uploads,
                                            link_id, verdict,
                                        );
                                    }
                                }
                            } else {
                                let outcome = handle_incoming_data(
                                    clock,
                                    &data, &me, &my_lxmf_dest.hash,
                                    my_propagation_dest.as_ref().map(|d| &d.hash),
                                    &state.path_table, Some(&state.store),
                                    state.background_delivery,
                                    &propagation_gate,
                                    &mut state.nonce_tracker,
                                );
                                // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`:
                                // адресный гейт `handlers.rs` — пакет не нам.
                                if outcome.not_our_destination {
                                    if let Some(sink) = &events_tx {
                                        sink.note_data_dropped_not_our_dest();
                                    }
                                }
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
                                // ждёт его визитки. Дождаться её и запустить
                                // подтяжку — работа `drive_held_inbound`:
                                // здесь попытка ОДНА, и для незнакомца она
                                // заведомо пустая.
                                if let Some((src, wire)) = outcome.needs_bundle {
                                    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`:
                                    // нарезка — ОДНО сообщение, и слот
                                    // очереди ей положен один. См.
                                    // `absorb_frag_before_hold`.
                                    let to_hold =
                                        absorb_frag_before_hold(&mut state.group_registry, src, wire);
                                    if let Some(wire) = to_hold {
                                    // Копия — цена того, что `hold` забирает
                                    // тело себе, а решение «легло ли» приходит
                                    // после. Она ограничена `MAX_HELD_WIRE`
                                    // (8 КБ) и делается только на пути
                                    // удержания, а не на приёме вообще.
                                    let mirror = wire.clone();
                                    // `HELD-INBOUND-KEYED-ON-UNVERIFIED-
                                    // SOURCE`: см. второй сайт удержания.
                                    let known = sender_knowledge(&state.path_table, &src);
                                    let held = state.awaiting_sender_bundle.hold(
                                        src, wire,
                                        tokio::time::Instant::now(),
                                        known,
                                    );
                                    if held == crate::held_inbound::HoldOutcome::Held {
                                        mirror_held_inbound(
                                            &state.store, &src, &mirror,
                                            clock.unix_ms_i64(),
                                        );
                                    }
                                    if held != crate::held_inbound::HoldOutcome::Held {
                                        if let Some(sink) = &events_tx {
                                            sink.note_held_inbound_refused(held);
                                        }
                                        warn!(
                                            source = %hex::encode(src),
                                            ?held,
                                            senders = state.awaiting_sender_bundle.len(),
                                            "A5-HOLD: входящее НЕ придержано — \
                                             сообщение ПОТЕРЯНО (повтора у этого \
                                             потока нет)"
                                        );
                                    }
                                    }
                                    if let PqReadiness::NeedsBundle(core_pub) =
                                        pq_readiness(&src, &state.path_table, &state.store)
                                    {
                                        // Входящее письмо от непроверенного
                                        // отправителя: нужна его подпись, не
                                        // его пре-ключ.
                                        let noted = note_prekey_intent(
                                            &state.store, src,
                                            PullIntent::ToVerify,
                                        );
                                        initiate_bundle_pull(
                                            src, core_pub,
                                            PqBundleWant::Verify, noted,
                                            &transport,
                                            &mut state.bundle_pulls, &events_tx,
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
                                        prepare_relay_packets(clock, &lxmf, &state.store, &me);
                                    let consumed = handle_incoming_group_meta_pushing(
                                        clock,
                                        &events_tx,
                                        &me,
                                        &transport,
                                        &lxmf,
                                        &mut GroupMetaCtx {
                                            store: &mut state.store,
                                            path_table: &state.path_table,
                                            group_registry: &mut state.group_registry,
                                            blocked_sends: &mut state.blocked_sends,
                                        },
                                        Some(&mut MetaResourcePush::new(
                                            &state.ratchet_registry,
                                            &state.link_registry,
                                            &mut state.resource_links,
                                        )),
                                    )
                                    .await;
                                    if !consumed {
                                        emit_lxmf_or_apply_receipt(
                                            clock,
                                            &events_tx, &state.store, &me, lxmf,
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
                                    resolve_restore_marker(&marker, &state.store);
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
                                            &transport, from, &mut state.link_registry,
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
                                                &mut state.resource_links,
                                                &mut state.resource_budget,
                                                &mut state.bundle_served,
                                                &mut state.sync_links,
                                                &mut state.tracked_uploads,
                                                &mut state.ratchet_registry,
                                                &state.store,
                                                &events_tx,
                                                "responder cap eviction",
                                            );
                                        }
                                        if let Some(dk) = state.link_registry
                                            .derived_key(&outcome.link_id)
                                        {
                                            // R4b-integ symmetry: пир может
                                            // слать Resource поверх Link'а.
                                            state.resource_links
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
                                            match state.store
                                                .mls_state_load(&peer_dest)
                                            {
                                                Ok(Some(row)) => {
                                                    match state.ratchet_registry
                                                        .restore_established(
                                                            peer_dest,
                                                            &row.blob,
                                                            outcome.link_id,
                                                            crate::events::
                                                                LinkRole::Responder,
                                                            row.version,
                                                        )
                                                    {
                                                        Ok(()) => {
                                                            // PKT-F19: см. Established
                                                            // на пути инициатора.
                                                            redrive_after_session_up(
                                                                &state.store, peer_dest,
                                                                clock.unix_ms_i64(),
                                                            );
                                                            state.delivery_kick = true;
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
                                &mut state.link_registry,
                            ).await {
                                // `LINK-COUNT-UNCAPPED`: кап реестра
                                // выселил чужую сессию ради этой —
                                // снять её спутников ЗДЕСЬ. Иначе кап
                                // не давал бы ничего: `state.link_registry`
                                // держался бы в потолке, а
                                // `state.resource_links` рос бы дальше.
                                if let Some(ev) = outcome.evicted_link_id {
                                    if let Some(sink) = events_tx.as_ref() {
                                        sink.note_responder_link_evicted();
                                    }
                                    forget_link_satellites(
                                        &ev,
                                        &mut state.resource_links,
                                        &mut state.resource_budget,
                                        &mut state.bundle_served,
                                        &mut state.sync_links,
                                        &mut state.tracked_uploads,
                                        &mut state.ratchet_registry,
                                        &state.store,
                                        &events_tx,
                                        "responder cap eviction",
                                    );
                                }
                                // R4b-integ: responder готов принять
                                // Resource ADV поверх этого Link (тот
                                // же router, что у initiator'а).
                                if let Some(dk) =
                                    state.link_registry.derived_key(&outcome.link_id)
                                {
                                    state.resource_links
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
                            // = общий `state.announce_limiter` rate-cap (relay.tag_cache
                            // тут НЕ использовать — relay-блок выше уже мог
                            // consume'нуть тот же (target,tag) при mode≠Off).
                            let now_pr = clock.now();
                            let for_delivery = pr.target_hash == my_lxmf_dest.hash;
                            let for_propagation = my_propagation_dest
                                .as_ref()
                                .is_some_and(|d| pr.target_hash == d.hash);
                            // `PATH-REQUEST-REPLY-EATS-ANNOUNCE-BUDGET`:
                            // ведро ответов спрашиваем ДО сборки визитки —
                            // подпись это самая дорогая часть ответа, и
                            // раньше её покупал любой, кто прислал пакет.
                            let answer_budget_ok = (for_delivery || for_propagation)
                                && state.path_answer_rl.allow(from, pr.target_hash, now_pr);
                            if (for_delivery || for_propagation) && !answer_budget_ok {
                                tracing::debug!(
                                    ?from,
                                    target = %hex::encode(pr.target_hash),
                                    "PathRequest answer skipped (per-source answer cap)",
                                );
                            }
                            if answer_budget_ok {
                                // У path-request'а подписи нет вовсе, значит
                                // ждать нечего: допуск и ЕСТЬ событие, и автор
                                // зачитывается сразу. Расщепление
                                // допуск/зачёт заведено ради визиток, где
                                // проверка существует; здесь оно оставляет
                                // поведение этой оси ровно прежним.
                                state.path_answer_rl.charge_originator(pr.target_hash, now_pr);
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
                                    state.announce_app_data.clone()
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
                                if state.announce_limiter.can_send(now_pr, bytes) {
                                    let n = transport.broadcast(raw).await;
                                    state.announce_limiter.record_sent(now_pr, bytes);
                                    tracing::info!(
                                        ?from,
                                        target = %hex::encode(pr.target_hash),
                                        receivers = n,
                                        "PathRequest for own dest → self-announce reply",
                                    );
                                } else {
                                    if let Some(sink) = &events_tx {
                                        sink.note_announce_tx_capped();
                                    }
                                    tracing::debug!(
                                        target = %hex::encode(pr.target_hash),
                                        "PathRequest answer skipped (announce rate-cap)",
                                    );
                                }
            } else if !for_delivery && !for_propagation {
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
                                    state.path_table.get(&pr.target_hash),
                                    our_transport_id,
                                ) {
                                    crate::relay::PathAnswer::Send(_) => {
                                        if state.pending_path_answers.len()
                                            < PATH_ANSWER_MAX_PENDING
                                        {
                                            state.pending_path_answers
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
                            // `LP-FORGED-DROPS-PENDING-HANDSHAKE`: verify ДО
                            // снятия записи. `link_id` считает любой, кто
                            // слышал broadcast'нутый LR, поэтому пять
                            // `remove`-сайтов ниже сжигали чужой handshake
                            // одним пакетом с мусорной подписью.
                            if !lp_matches_pending_handshake(
                                &lp,
                                &state.pending_ratchet_links,
                                &state.pending_links,
                                &state.pending_delivery_links,
                                &state.pending_sync_links,
                                &state.bundle_pulls,
                            ) {
                                if let Some(sink) = events_tx.as_ref() {
                                    sink.note_link_proof_verify_rejected();
                                }
                                tracing::debug!(?from,
                                    link_id = %hex::encode(lp.link_id),
                                    "LP не сошёлся с pending-записью — игнор, запись сохранена");
                            // A-S4c2: ratchet-Link LP — отдельная map от
                            // state.pending_links (post-LP-action разный).
                            } else if let Some(prl) = state.pending_ratchet_links.remove(&lp.link_id) {
                                match crate::link_initiator::complete_initiated_link(
                                    &prl.pending, &lp,
                                ) {
                                    Some(dk) => {
                                        let link_id = prl.pending.expected_link_id;
                                        let now = clock.now();
                                        let _ = state.link_registry.insert(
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
                                                source: None,
                                            },
                                        );
                                        // `PKT-F6b`: RTT меряем от ПОСЛЕДНЕГО
                                        // ушедшего LR, а не от `created_at`:
                                        // у ratchet-Link'а есть backoff-
                                        // ретрансмит (SIM-FIND-6), и от
                                        // создания записи вышло бы окно
                                        // ожидания, а не RTT.
                                        note_and_send_link_rtt(
                                            &transport,
                                            link_id,
                                            handshake_rtt_secs(prl.last_lr_sent),
                                            &mut state,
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
                                        // `state.resource_links`.
                                        state.resource_links.entry(link_id)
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
                                            match state.ratchet_registry
                                                .restore_established(
                                                    prl.peer_dest_hash,
                                                    &rp.blob,
                                                    link_id,
                                                    crate::events::LinkRole::Initiator,
                                                    rp.version,
                                                )
                                            {
                                                Ok(()) => {
                                                    // PKT-F19: см. Established на
                                                    // пути инициатора.
                                                    redrive_after_session_up(
                                                        &state.store, prl.peer_dest_hash,
                                                        clock.unix_ms_i64(),
                                                    );
                                                    state.delivery_kick = true;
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
                                        match state.ratchet_registry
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
                            } else if let Some(pl) = state.pending_links.remove(&lp.link_id) {
                                match crate::link_initiator::complete_initiated_link(
                                    &pl.pending, &lp,
                                ) {
                                    Some(dk) => {
                                        let link_id = pl.pending.expected_link_id;
                                        let now = clock.now();
                                        // Initiator LinkSession — watchdog/
                                        // keepalive + handle_incoming_link_data
                                        // decrypt (keepalive/linkclose).
                                        let _ = state.link_registry.insert(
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
                                                source: None,
                                            },
                                        );
                                        // `PKT-F6b`: у Resource-Link'а
                                        // LR-ретрансмита нет, поэтому
                                        // `created_at` (момент постановки
                                        // записи, он же момент отправки LR)
                                        // и есть начало handshake'а.
                                        note_and_send_link_rtt(
                                            &transport,
                                            link_id,
                                            handshake_rtt_secs(pl.created_at),
                                            &mut state,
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
                                        rctx.set_rtt(state.link_registry.rtt(&link_id));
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
                                                Ok(Some(a)) => {
                                                    adv = Some(a);
                                                    break;
                                                }
                                                // Свежий rctx: `outgoing`
                                                // пуст, гейт serialize_outgoing
                                                // сюда не проваливается — ветка
                                                // для exhaustiveness.
                                                Ok(None) => break,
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
                                                state.resource_links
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
                                                    state.tracked_uploads.insert(
                                                        link_id,
                                                        TrackedUpload {
                                                            send_id: pl
                                                                .send_id
                                                                .clone(),
                                                            outbox_id: pl
                                                                .outbox_id,
                                                            // ADV ещё не ушёл
                                                            // строкой ниже —
                                                            // байтов у ноды нет.
                                                            bytes_delivered:
                                                                false,
                                                        },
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
                                                    &state.store,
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
                                            &state.store,
                                            &events_tx,
                                            pl.outbox_id,
                                            pl.send_id,
                                            "LP rejected",
                                            "Link handshake rejected",
                                        );
                                    }
                                }
                            } else if let Some(dl) =
                                state.pending_delivery_links.remove(&lp.link_id)
                            {
                                // P2-A.2: LP получателя на delivery-Link →
                                // заливаем хранимый конверт Resource'ом.
                                // Delete-on-proof: НЕ удаляем state.store-запись
                                // здесь; удалим только по Resource-proof
                                // (`delivered_delivery`). LP-fail / start_send-
                                // fail → конверт остаётся (ретрай на announce).
                                match crate::link_initiator::complete_initiated_link(
                                    &dl.pending, &lp,
                                ) {
                                    Some(dk) => {
                                        let link_id = dl.pending.expected_link_id;
                                        let now = clock.now();
                                        let _ = state.link_registry.insert(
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
                                                source: None,
                                            },
                                        );
                                        // `PKT-F6b`: delivery-Link ноды —
                                        // ретрансмита LR нет, начало
                                        // handshake'а = `created_at`.
                                        note_and_send_link_rtt(
                                            &transport,
                                            link_id,
                                            handshake_rtt_secs(dl.created_at),
                                            &mut state,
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
                                        rctx.set_rtt(state.link_registry.rtt(&link_id));
                                        let mut adv: Option<(u8, Vec<u8>)> = None;
                                        for attempt in 0..3 {
                                            match rctx.start_send_delivery(
                                                &dl.envelope,
                                                &random4(),
                                                &random4(),
                                                dl.transient_id.clone(),
                                            ) {
                                                Ok(Some(a)) => {
                                                    adv = Some(a);
                                                    break;
                                                }
                                                // Свежий rctx: `outgoing`
                                                // пуст, гейт serialize_outgoing
                                                // сюда не проваливается — ветка
                                                // для exhaustiveness.
                                                Ok(None) => break,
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
                                                state.resource_links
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
                                state.pending_sync_links.remove(&lp.link_id)
                            {
                                // `PKT-F10d` G1: Link к propagation-ноде под
                                // «забери мою почту» поднялся.
                                match crate::link_initiator::complete_initiated_link(
                                    &sl.pending, &lp,
                                ) {
                                    Some(dk) => {
                                        let link_id = sl.pending.expected_link_id;
                                        let now = clock.now();
                                        let _ = state.link_registry.insert(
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
                                                source: None,
                                            },
                                        );
                                        note_and_send_link_rtt(
                                            &transport,
                                            link_id,
                                            handshake_rtt_secs(sl.created_at),
                                            &mut state,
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
                                        state.resource_links.entry(link_id)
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
                                        state.sync_links.insert(link_id, SyncLinkState {
                                            my_dest: sl.my_dest,
                                            awaiting: [0u8; min_packet::request::TRUNCATED_HASH_LEN],
                                            awaiting_since: tokio::time::Instant::now(),
                                            response_wait: sl.lp_wait,
                                            requested: HashSet::new(),
                                            list_rounds: 0,
                                            more_expected: false,
                                            last_request: None,
                                            identify_retried: false,
                                        });
                                        let req = crate::propagation_sync::SyncRequest::list(sl.my_dest);
                                        if send_sync_request(
                                            link_id, &req, &transport, clock, &mut state,
                                        ).await {
                                            info!(
                                                link_id = %hex::encode(link_id),
                                                "PKT-F10d G1: sync-Link up → запрошен список почты"
                                            );
                                            emit(&events_tx, NodeEvent::PropagationSyncState {
                                                status: crate::events::PropagationSyncStatus::Requested,
                                            });
                                        } else {
                                            state.sync_links.remove(&link_id);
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
                                state.bundle_pulls.remove(&lp.link_id)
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
                                    state.bundle_pulls.insert(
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
                                        let _ = state.link_registry.insert(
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
                                                source: None,
                                            },
                                        );
                                        // `PKT-F6b`: у подтяжки бандла LR
                                        // ре-шлётся по announce пира (A5),
                                        // поэтому от `created_at` вышло бы
                                        // время ожидания, а не RTT.
                                        note_and_send_link_rtt(
                                            &transport,
                                            link_id,
                                            handshake_rtt_secs(last_lr_sent),
                                            &mut state,
                                        )
                                        .await;
                                        emit(&events_tx,
                                            NodeEvent::LinkEstablished {
                                                link_id,
                                                role: crate::events::LinkRole::Initiator,
                                            });
                                        // Ответ приедет Resource'ом ⇒ контекст
                                        // нужен ДО отправки запроса.
                                        state.resource_links.entry(link_id).or_insert_with(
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
                                        state.bundle_pulls.insert(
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
                                    "LP без state.pending_links match, игнор");
                            }
                        }
                        IncomingPacket::Proof(proof) => {
                            if let Some(outcome) =
                                handle_incoming_proof(&proof, &state.store, &state.path_table)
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
                            let dispatch = state.pq_link_state.on_fragment(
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
                                    let pq_evicted = state.link_registry.insert(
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
                                        // `LINK-CAP-PER-SOURCE`: единственная
                                        // responder-конструкция в node.rs —
                                        // отсюда и берётся `source`, который
                                        // потребляет `responder_victim`.
                                        source: Some(from),
                                    });
                                    // `LINK-COUNT-UNCAPPED`: PQ-preauth —
                                    // ВТОРАЯ дверь к непрошеной responder-
                                    // сессии, и она тоже неаутентифицирована.
                                    // Пропустить уборку здесь значило бы
                                    // оставить ровно ту же утечку
                                    // `state.resource_links`, что чинит слайс:
                                    // реестр стоял бы в потолке, а карта
                                    // росла бы дальше.
                                    if let Some(ev) = pq_evicted {
                                        if let Some(sink) = events_tx.as_ref() {
                                            sink.note_responder_link_evicted();
                                        }
                                        forget_link_satellites(
                                            &ev.link_id,
                                            &mut state.resource_links,
                                            &mut state.resource_budget,
                                            &mut state.bundle_served,
                                            &mut state.sync_links,
                                            &mut state.tracked_uploads,
                                            &mut state.ratchet_registry,
                                            &state.store,
                                            &events_tx,
                                            "responder cap eviction",
                                        );
                                    }
                                    // R4b-integ symmetry: пир может слать
                                    // Resource поверх этого PQ-Link'а.
                                    if let Some(dk) =
                                        state.link_registry.derived_key(&link_id)
                                    {
                                        state.resource_links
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
                                    let _ = state.link_registry.insert(link_state::LinkSession {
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
                                        source: None,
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
                                            &transport,
                                            link_id,
                                            rtt,
                                            &mut state,
                                        )
                                        .await;
                                    }
                                    if let Some(dk) =
                                        state.link_registry.derived_key(&link_id)
                                    {
                                        state.resource_links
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
                                crate::pq_link::PqDispatch::RespondBudgetExhausted => {
                                    // `PQLINK-RESPOND-AMPLIFIES-TO-
                                    // UNAUTHENTICATED-SOURCE`: LR к нашему
                                    // destination'у собран, но PQ-ответ за
                                    // него в этом окне уже не платим.
                                    if let Some(sink) = &events_tx {
                                        sink.note_pq_respond_budget_exhausted();
                                    }
                                }
                                crate::pq_link::PqDispatch::GuardRejected => {
                                    // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`:
                                    // поведение то же, что у `Pending`
                                    // (no-op), считается только факт отказа.
                                    if let Some(sink) = &events_tx {
                                        sink.note_preauth_fragment_dropped_guard();
                                    }
                                }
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
/// `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT`: пусто ли на Link'е настолько,
/// что per-Link Resource-контекст можно снести.
///
/// Спрашивается на proof'е ОДНОЙ передачи — там, где раньше стоял безусловный
/// `remove`. Обе половины называются явно:
///
/// · исходящие — [`ResourceLinkContext::has_pending_transfers`];
/// · входящие — [`ResourceLinkContext::incoming_count`], **положительный**
///   различитель: число живых приёмников, а не «отказа не было».
///
/// ⚠️ Предсказание автора этой функции — «расширят первый предикат, и второй
/// станет избыточным, но не ложным» — **сбылось в тот же день**:
/// `HAS-PENDING-TRANSFERS-BLIND-TO-INBOUND` закрыта, и
/// `has_pending_transfers` теперь сам спрашивает `incoming_count() > 0`.
/// Второе слагаемое отсюда не убрано намеренно: оно осталось единственным
/// местом, где условие названо ЧИСЛОМ живых приёмников, а не булевым ответом
/// чужого предиката, и краснеет, если тот предикат снова сузят. Прежняя
/// редакция этого докблока утверждала, что `has_pending_transfers` «про
/// входящие не знает вовсе» — с закрытием той строки утверждение стало
/// ложным и снято.
///
/// Возврат `true` для отсутствующего контекста — не «пусто по умолчанию», а
/// «сносить уже нечего»: вызывающий сразу за этим зовёт `remove`.
///
/// Побочно закрывается и бюджет: снос возможен только при
/// `incoming_count() == 0`, а `incoming_declared_bytes()` — сумма по той же
/// карте приёмников, значит на этом пути она ноль и возвращать нечего. Возврат
/// живого бюджета остаётся у `forget_link_satellites`, где Link умирает.
fn link_resource_context_is_idle(
    resource_links: &HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    link_id: &[u8; min_packet::LINK_ID_LEN],
) -> bool {
    resource_links
        .get(link_id)
        .map(|c| !c.has_pending_transfers() && c.incoming_count() == 0)
        .unwrap_or(true)
}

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
    resource_budget: &mut crate::resource_budget::GlobalRxBudget,
    bundle_served: &mut std::collections::HashSet<([u8; min_packet::LINK_ID_LEN], u8)>,
    sync_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
    tracked_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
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
        // `LINK-BUDGET-PRODUCT`: вернуть глобальный бюджет, занятый входящими
        // этого Link'а. САМОЕ опасное место слайса: без этого возврата
        // атакующий 256 раз занимает бюджет, 256 раз даёт себя вытеснить, и
        // узел навсегда остаётся с исчерпанным глобальным бюджетом при пустой
        // карте — новый потолок превратился бы в постоянный отказ ценой
        // 256 пакетов по 94 Б. Возврат — здесь, а не в `route`: вытеснение
        // сносит весь контекст мимо sans-io пути. Сторож —
        // `GlobalRxBudget::reconcile` на тике: пропущенный возврат покраснеет
        // как `drift`.
        resource_budget.release(rctx.incoming_declared_bytes());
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
/// на X25519+Ed25519, ML-DSA на этом пути не нужен.
/// Именно поэтому бандл можно тянуть у пира, о котором известны ТОЛЬКО
/// core-ключи.
/// `BUNDLE-B-LAZY-PULL`: доказательство, что намерение по этому пиру уже
/// записано в Store. Сконструировать его умеет только [`note_prekey_intent`],
/// поэтому новый сайт подтяжки физически не может «забыть» ответить на вопрос
/// «а зачем мы тянем» — тип не даст скомпилироваться.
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
/// Bridgefy; закрывает её подтяжка бандла,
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
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // Ждущим считается и явная команда `EstablishSecureSession` (A5): у неё
    // нет ни сообщения в RAM-очереди, ни строки в outbox'е, но сессию просили
    // поднять — и просьба переживает подтяжку бандла.
    let explicit = state.pending_secure_establish.remove(&peer).is_some();
    let waiting = explicit
        || state
            .pending_secure_send
            .get(&peer)
            .is_some_and(|q| !q.is_empty())
        || state.store.outbox_has_unacked(peer).unwrap_or(false);
    if !waiting {
        return;
    }
    if state.ratchet_registry.is_established(&peer)
        || state
            .pending_ratchet_links
            .values()
            .any(|p| p.peer_dest_hash == peer)
    {
        return;
    }
    let now = tokio::time::Instant::now();
    if let Some(queue) = state.pending_secure_send.get_mut(&peer) {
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
        &mut state.ratchet_registry,
        transport,
        &mut state.pending_ratchet_links,
        &mut state.bundle_pulls,
        events_tx,
        &mut state.store,
        &state.path_table,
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
    req: SendRequest,
    me: &PrivateIdentity,
    // `store`/`registry` остаются owned-параметрами (не полем `state`):
    // spawn_blocking внутри требует owned-значения (Store не Sync), и вызывающий
    // всегда достаёт их через `mem::take(&mut state.X)` перед вызовом — тот же
    // OPT-2-followup идиом, что и раньше, просто источник теперь struct-поле.
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    delivery: DeliveryPolicy,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    // `link_registry`/`resource_links` тут не читаются: единственная цепочка,
    // которой они были нужны (`handle_send_secure`), теперь принимает `state`
    // целиком и достаёт их сама.
    let pending_secure_send = &mut state.pending_secure_send;
    let pending_ratchet_links = &mut state.pending_ratchet_links;
    let bundle_pulls = &mut state.bundle_pulls;
    let pending_secure_establish = &mut state.pending_secure_establish;
    let path_table = &state.path_table;
    let SendRequest {
        send_id,
        recipient_hash,
        title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
    } = req;
    // `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST`: отказ ДО строки очереди —
    // иначе она бы легла с молча усечённым списком, и об усечении не узнал бы
    // никто (`SECURE_MULTI_FILE_UNSUPPORTED`).
    if files.len() > 1 {
        warn!(
            files = files.len(),
            send_id = %send_id,
            "QUEUE-REBUILD: список вложений длиннее одного — очередь его не переживёт"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: SECURE_MULTI_FILE_UNSUPPORTED.into(),
                },
            },
        );
        return (store, registry);
    }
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
        payload_kind: min_store::outbox::PayloadKind::Empty,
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
            SendRequest {
                send_id,
                recipient_hash,
                title,
                content,
                ttl_secs,
                reply_quote,
                image,
                files,
            },
            me,
            store,
            registry,
            transport,
            events_tx,
            Some(outbox_id),
            Some(wire_ts),
            delivery,
            state,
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
    transport: &T,
    events_tx: &Option<EventSink>,
    propagation_cfg: &crate::config::PropagationConfig,
    state: &mut NodeLoopState,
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
        // Переснимаются на КАЖДОЙ итерации, а не один раз до цикла: заём,
        // взятый до цикла и живущий дольше одной итерации, конфликтовал бы с
        // передачей `state` целиком ниже (`reencrypt_and_send_queued`) —
        // NLL считает такой заём живым по всему циклу через обратное ребро.
        let link_registry = &state.link_registry;
        let resource_links = &mut state.resource_links;
        let path_table = &state.path_table;
        // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: всё, что нужно офлайн-плечу.
        // `pending_uploads` тут не только приёмник новой заливки, но и признак
        // «заливка по этой строке уже в полёте» — отдельного флага заводить не
        // пришлось, состояние и так живёт ровно в этой карте.
        let pending_uploads = &mut state.pending_links;
        // `PROP-UPLOAD-REPEATS-STORED-ENVELOPE`: заливки, чей транспорт уже
        // закончился, а прикладной вердикт ноды ещё не пришёл. Третье состояние
        // «передача идёт», и единственная карта, которая его помнит.
        let tracked_uploads = &state.tracked_uploads;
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
        // `PROP-UPLOAD-REPEATS-STORED-ENVELOPE`: состояний у заливки ТРИ, а
        // гейт знал два. Третье начинается там, где заканчивается Resource:
        // на proof'е привязка уходит из `resource_links`
        // (`resource_session.rs:365,764`), а прикладной вердикт ноды придёт
        // отдельным пакетом и сколь угодно позже. В этом окне строка ещё
        // `in_flight` (в `stored_on_node` её переводит только вердикт), уже
        // просрочена — и ничем не прикрыта: следующий тик заливал тот же
        // конверт заново.
        //
        // Своего срока жизни у `tracked_uploads` нет, но и утечки нет:
        // `forget_link_satellites` снимает запись на смерти Link'а, то есть
        // «вердикт не придёт никогда» автоматически открывает гейт обратно.
        let awaiting_upload_verdict = tracked_uploads.values().any(|u| u.outbox_id == row.id);
        let upload_in_flight = resource_in_flight
            || pending_uploads.values().any(|p| p.outbox_id == row.id)
            || awaiting_upload_verdict;
        if row.attempts >= delivery.offline_handoff_after_attempts
            && !upload_in_flight
            && !store.is_locked()
        {
            // Читаем всё до `.await` (Store не `Sync`); обе функции отдают
            // owned-данные.
            let target = offline_target(
                row.dest_hash,
                path_table,
                &store,
                propagation_cfg,
                events_tx,
            );
            if let Err(why) = &target {
                // `BUNDLE-B-LAZY-PULL`: тот же различитель, что и на
                // establish-таймауте. `debug!`, а не `info!`: сюда мы попадаем
                // на КАЖДОМ delivery-тике, пока строка жива.
                tracing::debug!(
                    outbox_id = row.id,
                    peer = %hex::encode(row.dest_hash),
                    reason = why.as_str(),
                    "hand-off на propagation-ноду не собран — строка остаётся в очереди",
                );
                // `PREKEY-NO-USER-SURFACE`: то же самое — наружу. До этой
                // строки состояние «письмо ждёт адресата» жило только в
                // `debug!` и в счётчике, а последним событием оставался
                // `Queued`, выданный при постановке в очередь.
                //
                // Эмитим на КАЖДОМ отказе, а не однократно: события
                // транзиентны, историю чата UI поднимает из БД, где ждущая
                // строка неотличима от отправляемой (обе `in_flight`).
                // Повтор — то, что чинит пузырь после перезапуска приложения,
                // и цена его мала: отказ случается раз в попытку
                // офлайн-плеча (замер — 3 за 45 с), а не раз в тик.
                if let Some(send_id) = row.send_id.clone() {
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::WaitingForPeer,
                        },
                    );
                }
                // `OFFLINE-WAIT-NOT-DURABLE`: и то же самое — в БД.
                //
                // Повтор события выше чинит пузырь, пока процесс жив; рестарт
                // он не переживает, потому что переживать нечему — историю UI
                // поднимает из строк, а там ждущая неотличима от отправляемой
                // (обе `in_flight`). Между рестартом и следующей попыткой
                // лежит остаток backoff'а, до 3600 с у отлежавшейся строки, и
                // всё это время пузырь показывает «отправляется».
                //
                // Отметка идемпотентна: сюда мы попадаем на КАЖДОМ отказе, а
                // «ждём с» обязано остаться моментом ПЕРВОГО.
                if let Err(e) = store.outbox_mark_waiting_peer(row.id, clock.unix_ms_i64()) {
                    warn!(outbox_id = row.id, error = %e,
                        "OFFLINE-WAIT: отметка ожидания не легла — пузырь соврёт после рестарта");
                }
            } else {
                // Обратный переход, и он единственный, который обязан снять
                // отметку на месте: hand-off теперь собирается, строка
                // остаётся нетерминальной, а оставленная отметка продолжила бы
                // говорить «ждём адресата» у письма, которое уже поехало.
                // Остальные выходы терминальны — их отсекает чтение по паре
                // (статус + отметка).
                if let Err(e) = store.outbox_clear_waiting_peer(row.id) {
                    warn!(outbox_id = row.id, error = %e,
                        "OFFLINE-WAIT: отметка ожидания не снята — пузырь застрянет на ожидании");
                }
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
                clock, delivery, row.id, me, store, registry, transport, events_tx, state,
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
///
/// `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST`: у обещания выше есть вторая
/// посылка, и раньше она была ложной — очередь несёт ОДНУ пару колонок под
/// файл, а список вложений принимался любой длины, поэтому пересборка
/// сообщения с ≥2 файлами давала другой wire и другой `msg_hash`. Держит
/// посылку гейт на входе (`SECURE_MULTI_FILE_UNSUPPORTED`), а не эта функция:
/// расхождение хэшей замерено в
/// `crates/min-node/tests/queue_rebuild_wire_depends_on_all_files.rs`.
#[allow(clippy::too_many_arguments)]
async fn reencrypt_and_send_queued<T: Transport>(
    clock: Clock,
    delivery: DeliveryPolicy,
    outbox_id: i64,
    me: &PrivateIdentity,
    store: min_store::Store,
    registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    let Some(msg) = load_queued_message(&store, outbox_id) else {
        return (store, registry);
    };
    handle_send_secure(
        clock,
        SendRequest {
            send_id: msg.send_id,
            recipient_hash: msg.dest_hash,
            title: msg.title,
            content: msg.content,
            ttl_secs: msg.ttl_secs,
            reply_quote: msg.reply_quote,
            image: msg.image,
            files: msg.files,
        },
        me,
        store,
        registry,
        transport,
        events_tx,
        Some(outbox_id),
        Some(msg.wire_ts),
        delivery,
        state,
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

/// Заливка на propagation-ноду, за которой мы следим до её прикладного
/// вердикта (`PKT-F10b-UPLOAD-REJECT-SILENT`).
///
/// `bytes_delivered` — единственное, что отличает «нода могла принять» от
/// «нода могла только сказать». Запись заводится ДО broadcast'а Resource-ADV
/// (`to_propagation_node`-ветка), а флаг ставит уже Resource-proof ноды, то
/// есть доказательство, что байты конверта у неё физически есть.
/// `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`: без него `Accepted` был
/// вердиктом о ещё не отправленном конверте.
struct TrackedUpload {
    send_id: String,
    outbox_id: i64,
    bytes_delivered: bool,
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
    tracked_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
    link_id: [u8; min_packet::LINK_ID_LEN],
    verdict: crate::propagation::UploadVerdict,
) {
    // `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`: приём смотрим ДО того, как
    // снять запись. Запись снимает только вердикт, который мы приняли, —
    // преждевременный `Accepted` обязан остаться без последствий и не съесть
    // право честного вердикта прийти позже.
    let Some(tracked) = tracked_uploads.get(&link_id) else {
        debug!(
            link_id = %hex::encode(link_id),
            "PKT-F10b: вердикт на Link'е без нашей заливки — относить не к чему"
        );
        return;
    };
    // Нода не может хранить то, чего не получила. `bytes_delivered` ставит
    // Resource-proof ноды, а запись в карту заводится ещё ДО broadcast'а ADV —
    // то есть без этой проверки `Accepted` принимался с момента объявления
    // передачи, и один Link-пакет уносил строку из `in_flight` в
    // `stored_on_node`, откуда её не берёт ни один из шести двигателей
    // очереди. Прямая доставка адресату кончалась вместе с перезаливкой:
    // `Delivered` не пришёл бы никогда, `Failed` — тоже.
    if verdict == crate::propagation::UploadVerdict::Accepted && !tracked.bytes_delivered {
        warn!(
            link_id = %hex::encode(link_id),
            outbox_id = tracked.outbox_id,
            "PKT-F10b: `Accepted` раньше Resource-proof'а заливки — байты ноде \
             ещё не отданы, строка очереди остаётся в расписании"
        );
        return;
    }
    let TrackedUpload {
        send_id, outbox_id, ..
    } = tracked_uploads
        .remove(&link_id)
        .expect("запись только что читалась по этому же ключу");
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
    req: SendRequest,
    me: &PrivateIdentity,
    store: min_store::Store,
    registry: RatchetRegistry,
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
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    let SendRequest {
        send_id,
        recipient_hash,
        title: _title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
    } = req;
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
    transmit_secure_lxmf(
        clock,
        send_id,
        recipient_hash,
        lxmf_wire,
        image.is_some() || !files.is_empty(),
        store,
        registry,
        transport,
        events_tx,
        outbox_id.map(|id| (id, delivery)),
        state,
    )
    .await
}

/// Encrypts an already signed LXMF wire for an Established peer and puts it on
/// the secure Link: one packet up to [`crate::sender::SECURE_BODY_LXMF_MAX`],
/// a Resource over the same Link above it (same MLS ciphertext either way).
///
/// Shared tail of [`handle_send_secure`] and of meta pushes that must never go
/// opportunistic (`NodeCommand::SendRosterInvite`, PQ-BODY-1). The caller has
/// already checked `is_established`. `outbox` is the queue row this send serves
/// together with its delivery policy; `None` means an untracked send, whose
/// outcome is final and reported only through `SendReceipt`.
#[allow(clippy::too_many_arguments)]
async fn transmit_secure_lxmf<T: Transport>(
    clock: Clock,
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    lxmf_wire: Vec<u8>,
    has_attach: bool,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    outbox: Option<(i64, DeliveryPolicy)>,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    let link_registry = &state.link_registry;
    let resource_links = &mut state.resource_links;
    let outbox_id = outbox.map(|(id, _)| id);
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
            has_attach, "PKT-F12-mtu-policy: тело больше Resource MAX_EFFICIENT_SIZE"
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
    if let Some((id, delivery)) = outbox {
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
    // веткой — её уже сделал этот guard.
    let link_alive = link_registry.derived_key(&link_id).zip(
        link_registry
            .get(&link_id)
            .map(|s| (s.role.tx_dir(), s.role)),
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
        // RES-OUTGOING-NOT-SERIALIZED измерение: под serialize_outgoing
        // `start_send_*` может вернуть `Ok(None)` — Link занят другой
        // исходящей передачей, эта встала в очередь у `rctx` и стартует
        // сама следующим тиком. Это не провал и не коллизия: строку
        // очереди/receipt нельзя отправлять в fail_upload_attempt.
        let mut queued = false;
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
                Ok(Some(a)) => {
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
                Ok(None) => {
                    queued = true;
                    break;
                }
                Err(e) if attempt < 2 => {
                    warn!(error = %e, attempt, "PKT-F12-mtu-policy: start_send collision, retry")
                }
                Err(e) => warn!(error = %e, "PKT-F12-mtu-policy: start_send failed"),
            }
        }
        if queued {
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Sending,
                },
            );
            return (store, registry);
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

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: turns a pushed invite into a
/// `RosterInviteReceived` prompt, or drops it without a trace for the UI.
///
/// Three drops, each closing its own hole:
/// - the blob does not parse or its owner signature fails (`parse_invite`
///   verifies it) — a forgery;
/// - the LXMF sender is not the owner named inside the blob — a valid invite
///   a member or a relayer forwards is not the owner's push, and the owner-only
///   rule of v1 would be void if anyone holding a blob could prompt anyone;
/// - the roster is already held locally — a repeated push must not prompt
///   again for something already joined.
fn apply_incoming_roster_invite(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    source_hash: [u8; ADDRESS_LEN],
    blob: &[u8],
) {
    let invite = match min_store::roster_invite::parse_invite(blob) {
        Ok(invite) => invite,
        Err(err) => {
            warn!(error = %err, "roster invite: parse_invite failed (drop)");
            return;
        }
    };
    // `parse_invite` has verified the signature against this identity, so a
    // blob whose identity bytes do not decode never reaches this point.
    let Ok(owner_pub) = min_identity::PublicIdentity::from_hybrid_bytes(&invite.owner_identity)
    else {
        warn!("roster invite: owner identity does not decode (drop)");
        return;
    };
    if lxmf_dest_hash_of(&owner_pub) != source_hash {
        warn!(
            sender = %hex::encode(source_hash),
            "roster invite: sender is not the roster owner (drop)"
        );
        return;
    }
    match store.roster_get(&invite.roster_id) {
        Ok(None) => {}
        Ok(Some(_)) => {
            debug!(
                roster = %hex::encode(invite.roster_id),
                "roster invite: roster already held, no prompt"
            );
            return;
        }
        Err(e) => {
            warn!(error = %e, "roster invite: roster_get failed (drop)");
            return;
        }
    }
    emit(
        tx,
        NodeEvent::RosterInviteReceived {
            roster_id_hex: hex::encode(invite.roster_id),
            name: invite.name,
            policy: invite.policy,
            invite_bytes: blob.to_vec(),
        },
    );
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
/// — хвостовой пробел строкового литерала искажался при записи).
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
    pathfinder_cfg: &PathfinderConfig,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let pending_path = &mut state.pending_path;
    let store = &mut state.store;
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
/// Нерасщеплённый счётчик не отвечает ни на один из двух вопросов.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OfflineDecline {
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
    events_tx: &Option<EventSink>,
) -> Result<OfflineTarget, OfflineDecline> {
    let out = offline_target_inner(dest, path_table, store, propagation_cfg);
    // `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: считаем ЗДЕСЬ, а не у
    // вызывающих. Причина ровно та же, по которой сам подбор пререквизитов
    // живёт в одной функции (см. док выше): вызывающих двое, и счёт,
    // расставленный по ним, забывается на третьем. Так «каждый отказ
    // посчитан» — свойство конструкции, а не соглашения.
    if let Err(why) = &out {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_offline_decline(*why);
        }
    }
    out
}

fn offline_target_inner(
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
            // `OFFLINE-TARGET-SCANS-ALL-KNOWN-DESTS`: точечный запрос вместо
            // загрузки ВСЕЙ таблицы в память ради одной визитки — тот же
            // `known_dest_get`, каким ищет её соседняя `authorize_sync_dest`
            // этой же рамки. В строке лежат `identity_pub` (до 2016 Б) и
            // `mlkem_prekey` (1568 Б), и платить за них весь раз на каждое
            // офлайн-сообщение не за что.
            store.known_dest_get(dest).ok().flatten().and_then(|kd| {
                min_identity::PublicIdentity::from_stored_bytes(&kd.identity_pub).ok()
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
        // `OFFLINE-STAMP-COST-FROM-NODE-UNBOUNDED`: цену объявляет ЧУЖОЙ узел
        // (`pn_announce::decode` берёт `u32` как есть), и до этой проверки её
        // не ограничивало ничто. Выше 256 штамп не существует вовсе
        // (`stamp::stamp_valid` ложен безусловно), а `generate_envelope_stamp`
        // — `loop` без предела итераций: поток пула жёг бы ядро навсегда, и
        // `node_loop` встал бы на его `.await`. Отменить `spawn_blocking`
        // нельзя, поэтому лечится вход, а не вызов: выше потолка мы просто не
        // заливаем, и caller скажет пользователю честный `Failed`.
        if cost > crate::config::MAX_ACCEPTED_STAMP_COST {
            warn!(
                send_id = %item.send_id,
                announced = cost,
                max = crate::config::MAX_ACCEPTED_STAMP_COST,
                "PKT-F10d G6: узел просит цену выше потолка — заливка не делается"
            );
            return false;
        }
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
    if let Err(e) = store.outbox_update_payload(
        item.outbox_id,
        &envelope,
        min_store::outbox::PayloadKind::PropagationEnvelope,
    ) {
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
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let store = &mut state.store;
    let pending_links = &mut state.pending_links;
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
            if let Err(e) = store.outbox_update_payload(
                waiter.outbox_id,
                &lxmf_wire,
                min_store::outbox::PayloadKind::RawLxmf,
            ) {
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
    if let Err(e) = store.outbox_update_payload(
        waiter.outbox_id,
        &wire,
        min_store::outbox::PayloadKind::DataPacket,
    ) {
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

/// `PROP-DELIVERY-FANOUT-UNCAPPED`: `transient_id` конвертов, которые нода
/// ведёт прямо сейчас, — ОБЕ фазы: Link, ждущий `LinkProof`, и начатый по нему
/// Resource.
///
/// Обе, а не первая: хранимую строку сносит только proof получателя, поэтому
/// конверт, уже едущий Resource'ом, всё ещё стоит в очереди — и по одной лишь
/// первой фазе выглядел бы неначатым.
fn delivery_in_flight_transient_ids(
    pending_delivery_links: &HashMap<[u8; min_packet::LINK_ID_LEN], PendingDeliveryLink>,
    resource_links: &HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
) -> std::collections::HashSet<Vec<u8>> {
    pending_delivery_links
        .values()
        .map(|p| p.transient_id.clone())
        .chain(
            resource_links
                .values()
                .flat_map(|r| r.delivery_in_flight_ids().map(|t| t.to_vec())),
        )
        .collect()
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
///
/// `PROP-DELIVERY-FANOUT-UNCAPPED`: за раз начинается не вся очередь, а
/// столько, сколько разрешает `propagation.max_concurrent_deliveries`.
/// Возвращает **есть ли придержанный остаток** — вызывающий держит по этому
/// признаку `delivery_backlog` и добирает остаток тиком, не дожидаясь
/// следующего announce адресата. Отсюда и второй вызывающий, кроме
/// announce-арма.
async fn deliver_propagation_queue<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &min_identity::PublicIdentity,
    transport: &T,
    // Снимок обеих фаз, снятый ВЫЗЫВАЮЩИМ. Ссылку на `resource_links` сюда
    // передать нельзя: `ResourceLinkContext` не `Sync` (`Cell` внутри
    // `ProofEcho`), и удержанная через `.await` она делает весь `node_loop`
    // не-`Send`. Снимок ничего не теряет: пополняет множество только этот
    // цикл, и он же его и ведёт.
    mut in_flight: std::collections::HashSet<Vec<u8>>,
    propagation_cfg: &crate::config::PropagationConfig,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let store = &mut state.store;
    let pending_delivery_links = &mut state.pending_delivery_links;
    let cap = propagation_cfg.max_concurrent_deliveries;
    // `PROP-BACKLOG-TICK-REREADS-WHOLE-QUEUE`: читаем не всю очередь, а
    // столько строк, сколько эта итерация вообще способна использовать:
    // уже летящие (их снимет дедуп ниже) + свободные слоты потолка + ОДНА
    // сверх — по ней и виден придержанный остаток, ради которого функция
    // возвращает `bool`. Без ограничения тик добора (500 мс) поднимал в
    // память и расшифровывал тела ВСЕЙ очереди адресата, а брал не больше
    // `max_concurrent_deliveries` = 4.
    //
    // `cap == 0` — потолка нет, взять придётся всё: ограничивать нечем.
    let fetch_limit = if cap == 0 {
        0
    } else {
        in_flight.len().saturating_add(cap).saturating_add(1)
    };
    let queued = match store.propagation_list_for_dest_limited(&dest_hash, fetch_limit) {
        Ok(q) if !q.is_empty() => q,
        Ok(_) => return false,
        Err(e) => {
            warn!(error = %e, "propagation_list_for_dest_limited failed");
            return false;
        }
    };
    info!(
        dest = %hex::encode(dest_hash),
        n = queued.len(),
        limit = fetch_limit,
        "propagation delivery: recipient online, initiating Link+Resource per envelope"
    );
    // `PROP-DELIVERY-FANOUT-UNCAPPED`: одно множество на дедуп и на потолок.
    //
    // Обе фазы конверта, а не только ждущий `LinkProof` Link. Прежний дедуп
    // смотрел лишь `pending_delivery_links`, и это была не осторожность, а
    // дыра: хранимую строку сносит только proof, поэтому конверт, уже едущий
    // Resource'ом, всё ещё стоит в `propagation_list_for_dest` — следующий
    // announce поднимал бы ему ВТОРОЙ Link. С потолком это стало бы вдвойне
    // дорого: дубль занимал бы слот, которого ждёт неотправленный конверт.
    let mut deferred = 0u64;
    for entry in queued {
        if in_flight.contains(&entry.transient_id) {
            continue;
        }
        // `0` = потолка нет (поведение до строки). Иначе — конверт ждёт
        // освободившегося слота; строка очереди при этом цела (её сносит
        // только proof), а добор идёт своим тиком, см. `delivery_backlog`.
        if cap > 0 && in_flight.len() >= cap {
            deferred += 1;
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
        in_flight.insert(entry.transient_id.clone());
        // `PROP-DELIVERY-FANOUT-UNCAPPED`: пик снимается ВНУТРИ цикла, а не
        // после него. Снаружи он совпал бы с пиком только пока в карте нет
        // чужих записей, — а она общая на все адресаты, и такое совпадение
        // было бы свойством сцены, не кода.
        //
        // Две величины, а не одна: `links` отвечает на вопрос строки («сколько
        // LinkRequest'ов ушло разом»), `inflight` — на вопрос потолка («сколько
        // конвертов узел ведёт»). Слитые в одно число они не отвечают ни на
        // один: LinkProof возвращается быстрее, чем едет Resource, и фаза-1
        // пустеет, пока фаза-2 растёт.
        if let Some(sink) = events_tx.as_ref() {
            sink.note_prop_delivery_inflight(pending_delivery_links.len(), in_flight.len());
        }
        info!(
            dest = %hex::encode(dest_hash),
            tid = %hex::encode(&entry.transient_id),
            link_id = %hex::encode(expected_link_id),
            "P2-A.2: propagation delivery → direct-Link initiated (Resource, delete-on-proof)"
        );
    }
    if deferred > 0 {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_prop_delivery_deferred(deferred);
        }
        info!(
            dest = %hex::encode(dest_hash),
            deferred,
            cap,
            "PROP-DELIVERY-FANOUT-UNCAPPED: очередь глубже потолка — остаток ждёт слота"
        );
    }
    deferred > 0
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
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // `PROPAGATION-SYNC-UNREACHABLE-FROM-APP`: гейт живёт ЗДЕСЬ, а не только
    // у вызывающего — теперь у функции два вызывающих (ручная
    // `NodeCommand::SyncPropagation` и авто-триггер на `AnnounceReceived`), и
    // сама функция гейта не имела: `pending_sync_links.insert` безусловен.
    // Regression, пойманный прогоном `propagation_pull_e2e.rs` при переносе
    // гейта только на новый call-site: авто-триггер поднимал первый Link по
    // Announce, а следом ручная команда того же теста поднимала ВТОРОЙ — тест
    // `a_queue_deeper_than_one_response_is_drained_by_a_single_sync` увидел
    // `[(16,16),(16,16),(2,2),(2,2)]` вместо `[(16,16),(2,2)]` (два
    // независимых sync-раунда вместо одного). Единственный настроенный
    // `node_dest()` на конфиг ⇒ непустая любая из карт уже значит «синк в
    // процессе», доп. матч по dest_hash не нужен.
    if !state.pending_sync_links.is_empty() || !state.sync_links.is_empty() {
        debug!("PKT-F10d G1: sync к propagation-ноде уже идёт, второй не поднимаем");
        return;
    }
    let path_table = &state.path_table;
    // `&mut`, а не `&`: `Store` не `Sync`, и общая ссылка на него не `Send` —
    // фьючер `node_loop`'а с такой ссылкой внутри не встал бы в `tokio::spawn`.
    let store = &mut state.store;
    let pending_sync_links = &mut state.pending_sync_links;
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
    transport: &T,
    clock: Clock,
    state: &mut NodeLoopState,
) -> bool {
    let (Some(dk), Some(session)) = (
        state.link_registry.derived_key(&link_id),
        state.link_registry.get(&link_id),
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
    if let Some(sync_state) = state.sync_links.get_mut(&link_id) {
        sync_state.awaiting = request_id;
        // `PKT-F10d-G1-SYNC-NO-TIMEOUT`: окно ожидания отсчитывается от ухода
        // запроса, а не от подъёма Link'а — иначе вторая фаза (тела) досталась
        // бы уже потраченным бюджетом первой.
        sync_state.awaiting_since = tokio::time::Instant::now();
        // `SYNC-IDENTIFY-RETRY`: запоминаем ушедший запрос — если ответом
        // будет `NoIdentity`, повторить нужно ЕГО, а не список/тела заново.
        sync_state.last_request = Some(req.clone());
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
    gate: &crate::propagation::PropagationGate,
) -> crate::propagation_sync::SyncStatus {
    use crate::propagation_sync::SyncStatus;
    let Some(proven) = verified_identity else {
        return SyncStatus::NoIdentity;
    };
    // `PROP-NO-ADMISSION-NO-THROTTLE`: приватная нода отдаёт почту только
    // допущенным. Проверяется до владения адресом: «сюда не пускают» —
    // отдельная причина от «этот адрес не ваш», лечится списком, не анонсом.
    if !gate.admits_sync(verified_identity) {
        return SyncStatus::NoAccess;
    }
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
async fn serve_sync_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    req: &min_packet::request::Request,
    transport: &T,
    gate: &crate::propagation::PropagationGate,
    now: f64,
    state: &mut NodeLoopState,
) {
    let link_registry = &state.link_registry;
    let resource_links = &mut state.resource_links;
    // `&mut` по той же причине, что у `begin_propagation_sync`: `&Store` не `Send`.
    let store = &mut state.store;
    let path_table = &state.path_table;
    // `SYNC-REJECTS-DO-NOT-FEED-THROTTLE`: `&mut`, потому что это плечо
    // счётчик не только читает, но и кормит — иначе единственный рычаг
    // частоты у оператора на `/get` не действует вовсе.
    let throttle = &mut state.propagation_throttle;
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
    let our_role = session.role;
    let payload = req.data.clone().unwrap_or_default();
    // Личность нужна раньше разбора: неразбираемый payload — тоже отказ, и
    // счётчик обязан увидеть его наравне с остальными.
    let vi = link_registry.verified_identity(&link_id);

    let respond = |resp: SyncResponse| {
        crate::link_state::build_response_packet(link_id, &dk, dir, request_id, Some(resp.encode()))
    };

    let parsed = match SyncRequest::decode(&payload) {
        Ok(p) => p,
        Err(e) => {
            warn!(link_id = %hex::encode(link_id), error = %e,
                "PKT-F10d G1: /get payload не разобран");
            throttle.record_reject(vi, now);
            let op = SyncRequest::peek_op(&payload).unwrap_or(SyncOp::List);
            transport
                .broadcast(respond(SyncResponse::error(op, SyncStatus::InvalidData)).to_bytes())
                .await;
            return;
        }
    };

    // `PROP-NO-ADMISSION-NO-THROTTLE`: затроттленной личности синк тоже
    // отвечает `0xF6` (тем же счётчиком, что кормят отказы заливки).
    // Сам отказ `Throttled` счётчик НЕ кормит: он не про новую попытку
    // достучаться, а про уже вынесенный вердикт.
    if throttle.is_throttled(vi, now) {
        warn!(
            link_id = %hex::encode(link_id),
            "PROP throttle: /get отклонён — личность временно ограничена"
        );
        transport
            .broadcast(respond(SyncResponse::error(parsed.op, SyncStatus::Throttled)).to_bytes())
            .await;
        return;
    }

    let auth = authorize_sync_dest(parsed.dest_hash, vi, path_table, store, gate);
    if auth != SyncStatus::Ok {
        warn!(
            link_id = %hex::encode(link_id),
            dest = %hex::encode(parsed.dest_hash),
            status = ?auth,
            "PKT-F10d G1: /get отклонён — владение адресом не доказано"
        );
        throttle.record_reject(vi, now);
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
            // `PROP-SYNC-WANT-RESTARTS-BODIES`: зеркало фильтра из арма `List`,
            // которого здесь не было. Хранимую строку сносит только proof, то
            // есть конверт доступен неограниченно, а каждый повторный `want` на
            // тот же `transient_id` заводил ЕЩЁ ОДНУ передачу под новым `rhash`:
            // копия конверта и его bz2-поток в `self.outgoing` (капа там нет)
            // живут до `TxTick::Failed`, то есть целый retry-цикл. Запрос на 16
            // id весит ~92 Б и поднимал до 16 передач по ~1 МиБ.
            let in_flight: std::collections::HashSet<Vec<u8>> = resource_links
                .get(&link_id)
                .map(|rctx| rctx.delivery_in_flight_ids().map(|t| t.to_vec()).collect())
                .unwrap_or_default();
            let mut to_send: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for tid in &parsed.want {
                if in_flight.contains(tid.as_slice()) {
                    tracing::debug!(
                        tid = %hex::encode(tid),
                        "PKT-F10d G1: конверт уже летит по этому Link'у — повтор не заводим"
                    );
                    continue;
                }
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
                    Ok(Some((ctx, adv))) => {
                        let pkt = DataPacket::new_for_link(link_id, adv, ctx);
                        transport.broadcast(pkt.to_bytes()).await;
                        info!(
                            link_id = %hex::encode(link_id),
                            tid = %hex::encode(&tid),
                            "PKT-F10d G1: конверт отдан по клиентскому запросу (Resource, delete-on-proof)"
                        );
                    }
                    // RES-OUTGOING-NOT-SERIALIZED измерение: Link занят,
                    // конверт встал в очередь у rctx — стартует сам
                    // следующим тиком, не провал.
                    Ok(None) => tracing::debug!(
                        tid = %hex::encode(&tid),
                        "PKT-F10d G1: start_send_delivery отложен (serialize_outgoing, Link занят)"
                    ),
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
    transport: &T,
    events_tx: &Option<EventSink>,
    clock: Clock,
    me: &PrivateIdentity,
    state: &mut NodeLoopState,
) {
    use crate::events::PropagationSyncStatus;
    use crate::propagation_sync::{
        SyncOp, SyncRequest, SyncResponse, SyncStatus, MAX_SYNC_IDS, MAX_SYNC_ROUNDS,
    };

    let Some(sync_state) = state.sync_links.get(&link_id) else {
        return;
    };
    if resp.request_id != sync_state.awaiting {
        // Поздний ответ на прошлую фазу: без этой сверки он перезапустил бы
        // синк с начала (и так по кругу).
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "PKT-F10d G1: RESPONSE с чужим request_id — drop"
        );
        return;
    }
    let my_dest = sync_state.my_dest;
    // `SYNC-IDENTIFY-RETRY`: снимаем ДО любых `&mut state` ниже — тот же
    // идиом, что и у `my_dest` выше.
    let identify_retried = sync_state.identify_retried;
    let last_request = sync_state.last_request.clone();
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
            state.sync_links.remove(&link_id);
            emit(events_tx, fail(reason));
            return;
        }
    };
    if parsed.status != SyncStatus::Ok {
        // `SYNC-IDENTIFY-RETRY`: `NoIdentity` — не отказ ноды, а потеря
        // НАШЕГО ЖЕ LINKIDENTIFY на проводе (нода не может проверить владение
        // адресом, потому что ничего о нас не узнала). Узкое лечение —
        // идемпотентная переотправка: identify по тому же Link'у + повтор
        // ТОГО ЖЕ `SyncRequest`, а не переигровка синка с начала. Ровно один
        // раз: второй `NoIdentity` подряд — уже не потеря пакета (identify
        // ушёл, нода честно не признала), и там остаётся обычный `Failed`.
        if parsed.status == SyncStatus::NoIdentity && !identify_retried {
            if let (Some(dk), Some(req)) = (state.link_registry.derived_key(&link_id), last_request)
            {
                match crate::link_state::build_identify_packet(link_id, &dk, me) {
                    Ok(pkt) => {
                        transport.broadcast(pkt.to_bytes()).await;
                        if let Some(sync_state) = state.sync_links.get_mut(&link_id) {
                            sync_state.identify_retried = true;
                        }
                        if send_sync_request(link_id, &req, transport, clock, state).await {
                            info!(
                                link_id = %hex::encode(link_id),
                                "SYNC-IDENTIFY-RETRY: LINKIDENTIFY потерян, переотправлен, синк повторён"
                            );
                            return;
                        }
                        state.sync_links.remove(&link_id);
                        emit(events_tx, fail("Link исчез до повторного запроса".into()));
                        return;
                    }
                    Err(e) => warn!(error = %e,
                        "SYNC-IDENTIFY-RETRY: build_identify_packet failed — честный Failed"),
                }
            }
        }
        // `PKT-F10d-G1-NOTFOUND`: наружу уходит ДЕЙСТВИЕ, а не имя варианта.
        // `NotFound` в UI читался как «отказ без причины», хотя причина
        // известна точно и лечится анонсом. Машинное имя остаётся в логе.
        warn!(
            link_id = %hex::encode(link_id),
            status = ?parsed.status,
            "PKT-F10d G1: нода отказала в синке"
        );
        state.sync_links.remove(&link_id);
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
                let Some(sync_state) = state.sync_links.get(&link_id) else {
                    return;
                };
                (
                    parsed
                        .entries
                        .iter()
                        .map(|e| e.transient_id)
                        .filter(|tid| !sync_state.requested.contains(tid))
                        .take(MAX_SYNC_IDS)
                        .collect(),
                    sync_state.list_rounds > 0,
                )
            };
            if want.is_empty() {
                // Либо очередь пуста, либо нода повторила уже запрошенную
                // страницу (старая нода не исключает летящее) — в обоих
                // случаях просить нечего, и синк на этом закончен.
                state.sync_links.remove(&link_id);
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
            if !send_sync_request(link_id, &req, transport, clock, state).await {
                state.sync_links.remove(&link_id);
                emit(events_tx, fail("Link исчез до запроса тел".into()));
                return;
            }
            if let Some(sync_state) = state.sync_links.get_mut(&link_id) {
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
                sync_state.requested.extend(req.want.iter().copied());
                sync_state.more_expected = page_was_full;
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
            let (more, rounds) = match state.sync_links.get(&link_id) {
                Some(sync_state) => (sync_state.more_expected, sync_state.list_rounds),
                None => return,
            };
            if !more {
                state.sync_links.remove(&link_id);
                return;
            }
            if rounds >= MAX_SYNC_ROUNDS {
                warn!(
                    rounds,
                    cap = MAX_SYNC_ROUNDS,
                    "PKT-F10d G1: потолок страниц одного синка — остаток заберёт следующий вызов"
                );
                state.sync_links.remove(&link_id);
                return;
            }
            // Счёт страниц ведётся ЗДЕСЬ, где страница реально запрашивается, а
            // не в List-арме. Плечо выбирается по `op` из ОТВЕТА ноды, то есть
            // по полю, которое нода заполняет сама: нода, отвечающая `op=Want`
            // и на список тоже, держала бы клиента в этом плече со счётчиком,
            // навсегда застрявшим на нуле, — и продолжение стало бы вечным.
            if let Some(sync_state) = state.sync_links.get_mut(&link_id) {
                sync_state.list_rounds = sync_state.list_rounds.saturating_add(1);
            }
            let req = SyncRequest::list(my_dest);
            if !send_sync_request(link_id, &req, transport, clock, state).await {
                state.sync_links.remove(&link_id);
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
    transport: &T,
    events_tx: &Option<EventSink>,
    pending_acks: &mut Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])>,
    state: &mut NodeLoopState,
) {
    let path_table = &state.path_table;
    let store = &mut state.store;
    let group_registry = &mut state.group_registry;
    let blocked_sends = &mut state.blocked_sends;
    let background_delivery = state.background_delivery;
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
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: на secure-пути этого быть не должно —
    // сессия поднимается только после привязки пира (A4), — но «не должно»
    // и «не бывает» это разные утверждения. Наверх непроверяемый исход не
    // отдаём (пустой пузырь), и молча не роняем: если сюда дошло, сломан
    // инвариант, а не сообщение.
    if lxmf.needs_bundle {
        warn!(
            peer = %hex::encode(peer_dest),
            "A5-HOLD: secure-путь отдал непроверяемого отправителя — \
             инвариант A4 нарушен, сообщение НЕ принято"
        );
        return;
    }
    // MSGR-DELIVERY (SIM-FIND-8): сообщение легло на диск (inbox либо
    // sealed-спул при запертом DEK) ⇒ подтверждаем. Условия: тело непустое
    // (meta — read/react/typing — в очереди отправителя не лежат), подпись
    // проверена, и это не сам ACK (иначе петля подтверждений).
    let is_body = !(lxmf.content.is_empty() && lxmf.title.is_empty());
    if is_body && lxmf.verified && lxmf.delivery_ack.is_none() {
        pending_acks.push((peer_dest, msg_hash));
    }
    let relay_pkts = prepare_relay_packets(clock, &lxmf, store, me);
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resource_links,
    );
    let consumed = handle_incoming_group_meta_pushing(
        clock,
        events_tx,
        me,
        transport,
        &lxmf,
        &mut GroupMetaCtx {
            store: &mut *store,
            path_table,
            group_registry: &mut *group_registry,
            blocked_sends: &mut *blocked_sends,
        },
        Some(&mut push),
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
/// member'ов (кроме self и rel_from).
///
/// `CHANNEL-RELAY-TRUSTS-CLAIMED-AUTHOR`: прежняя редакция этой шапки
/// утверждала, что sender-verify уже сделан выше и здесь остаётся только
/// membership-проверка. Первая половина неверна: наверх приходит `source_hash`
/// подписавшего, а `rel_from` отправитель ставит сам
/// (`min-lxmf/src/build.rs`), и функция их не сверяла — счёт `source_hash` в
/// её теле был **0**. Сверка теперь здесь, и стоит она ДО fan-out'а.
/// SYNC-фаза relay: подготовить список wire-bytes для broadcast. Store
/// `!Send`, поэтому всё, что требует ссылку на него, делается до .await.
#[allow(clippy::type_complexity)]
fn prepare_relay_packets(
    clock: Clock,
    lxmf: &crate::events::LxmfOutcome,
    store: &min_store::Store,
    me: &PrivateIdentity,
) -> Vec<Vec<u8>> {
    // Посылка сверки автора ниже: `source_hash` доказан подписью. У
    // непроверенного исхода `LxmfOutcome::from_parsed` обнуляет и
    // `channel_id`, и `relayed_from` (SEC-5), то есть сюда он сегодня не
    // доходит вовсе, — но инвариант, на котором стоит атрибуция, называется
    // здесь, а не в комментарии к соседнему модулю.
    if !lxmf.verified {
        return Vec::new();
    }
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
    let Some(author_member) = members
        .iter()
        .find(|m| m.member_identity.get(32..64) == Some(&rel_from_bytes[..]))
    else {
        warn!(roster = %roster_id_hex, "relay: rel_from ∉ members — drop");
        return Vec::new();
    };
    // `CHANNEL-RELAY-TRUSTS-CLAIMED-AUTHOR`: проверка выше отвечает на вопрос
    // «существует ли такой автор», а не «он ли это прислал» — и второй никто
    // не задавал. Автора называет само сообщение, а подписал его тот, чей
    // `source_hash` в wire'е; владелец же пересобирал пост СВОЕЙ подписью
    // (`build_channel_post_relayed`) с чужой атрибуцией и рассылал всем
    // членам. Значит любой член выдавал себя за любого другого, а модерация
    // (`roster_is_blocked`) обходилась сменой заявленного автора.
    //
    // Адрес автора выводится из той же `member_identity`, по которой ниже
    // строится адресация fan-out'а, — ни path_table, ни Store для сверки не
    // нужны.
    let author_delivery =
        min_identity::PublicIdentity::from_hybrid_bytes(&author_member.member_identity)
            .ok()
            .and_then(|p| min_identity::Destination::single_input(&p, "lxmf", &["delivery"]).ok())
            .map(|d| d.hash);
    if author_delivery != Some(lxmf.source_hash) {
        warn!(
            roster = %roster_id_hex,
            source = %hex::encode(lxmf.source_hash),
            "relay: заявленный автор не подписывал это сообщение — drop"
        );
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
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let path_table = &state.path_table;
    let store = &mut state.store;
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

/// Обработать одну outbox-строку по её `payload_kind` (`OUTBOX-PAYLOAD-KIND`):
/// `Empty` (path-miss row после рестарта — title+content не сохранены) →
/// mark_dead + Failed; `RawLxmf`/`PropagationEnvelope` (Resource-строка,
/// transfer прерван рестартом — R4b-integ-restart) → mark_dead + Failed;
/// `DataPacket` → promote → proof_record_outgoing → broadcast → emit Sending.
async fn process_outbox_row<T: Transport>(
    clock: Clock,
    entry: min_store::outbox::OutboxEntry,
    send_id: String,
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
) {
    use min_store::outbox::PayloadKind;
    // `OUTBOX-PAYLOAD-KIND`: решает вид, записанный автором строки, а не
    // байты. Прежний сниффер (`payload[..ADDRESS_LEN] == dest_hash`,
    // `parse_envelope_outer`) чинился дважды (`7c652fc`, `f6e318a`) — оба раза
    // после того, как незнакомая ему форма ушла в broadcast мусорным пакетом.
    // Match исчерпывающий намеренно: новый вид не соберётся, пока его не
    // разведут здесь.
    let dead = match entry.payload_kind {
        PayloadKind::DataPacket => None,
        PayloadKind::Empty => Some(("payload lost after restart", "lost-during-resolution")),
        // Сырой LXMF wire и propagation-конверт живут in_flight во время
        // Resource-передачи. Replay broadcast'ом отправил бы мусорный «пакет» с
        // фиктивным packet_hash, а строка зависла бы in_flight навсегда.
        // Fail-closed: mark_dead + честный Failed (зеркало Empty-строк).
        PayloadKind::RawLxmf | PayloadKind::PropagationEnvelope => Some((
            "resource transfer interrupted by restart",
            "resource-transfer-interrupted",
        )),
    };
    if let Some((last_error, reason)) = dead {
        warn!(
            outbox_id = entry.id,
            send_id = %send_id,
            len = entry.payload.len(),
            dest = %hex::encode(entry.dest_hash),
            kind = ?entry.payload_kind,
            "outbox replay: row has no replayable wire — marking dead"
        );
        if let Err(e) = store.outbox_mark_dead(entry.id, last_error) {
            warn!(error = %e, outbox_id = entry.id, "mark_dead failed during replay");
        }
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: reason.to_string(),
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

/// `AWAITING-TRANSPORT-DRAIN-CAP-64`: разобрать очередь `SEND-WITHOUT-
/// TRANSPORT-NOT-PERSISTED` (написано при выключенных транспортах) ВНУТРИ
/// `node_loop`, а не проталкивая её в канал команд (`COMMANDS_BUFFER` = 64).
/// До этой правки разбор шёл в `min-ffi::finalize_start` ДО спавна
/// `node_loop`, канал был не читан никем, и `try_send` отбрасывал всё после
/// 64-й строки — молча до следующего рестарта. Здесь потребитель (диспетчер)
/// уже есть, и предел исчезает: батчами, пока `outbox_list_awaiting_transport`
/// не вернёт пусто. Порядок вызова — сразу после конструирования `state`, до
/// главного `select!`, тем же местом, что и `replay_outbox_at_startup` выше.
///
/// **Диспетч — НЕ голый [`handle_command`].** Строки этой очереди — всегда
/// 1-1 (`channel_id_hex: None`), а P1b (см. [`handle_send_lxmf_secure_routed`])
/// перехватывает именно такие `SendLxmf` ДО `handle_command`, в `select!`-арме
/// команд, и роутит их через secure-MLS вместо opportunistic-пути. Голый
/// `handle_command` этот перехват не знает — первая версия этой функции звала
/// его напрямую, и тело 1-1 уходило неверным (opportunistic) путём: сцена
/// собиралась, `Queued`/`Sending` эмитились, а получатель `LxmfReceived` не
/// видел вовсе (замер: `offline_queue::queued_message_is_delivered_after_
/// the_transport_comes_back`, красный без этой ветки, зелёный с ней).
/// Копия решения «`channel_id_hex==None` ⇒ secure» здесь неизбежна (P1b
/// живёт в другом месте — inline в `select!`), но повторяет ЕГО условие
/// буквально: расхождение с `select!`-веткой ищи по этому же условию там.
#[allow(clippy::too_many_arguments)]
async fn drain_awaiting_transport_at_startup<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    pathfinder_cfg: &PathfinderConfig,
    delivery_policy: DeliveryPolicy,
    state: &mut NodeLoopState,
) {
    const BATCH: usize = 256;
    let mut total = 0usize;
    loop {
        let entries = match state.store.outbox_list_awaiting_transport(BATCH) {
            Ok(e) if !e.is_empty() => e,
            Ok(_) => break,
            Err(e) => {
                tracing::warn!(error = %e, "не удалось прочитать очередь ожидания транспорта");
                break;
            }
        };
        let batch_len = entries.len();
        for entry in entries {
            let Some(send_id) = entry.send_id.clone() else {
                // Через публичный API такой строки не завести (`send_id`
                // обязателен на вставке), а снять её нечем — гейт DELETE'а
                // идёт по `send_id`. Жалуемся громко.
                tracing::warn!(
                    outbox_id = entry.id,
                    "строка ожидания без send_id — пропуск"
                );
                continue;
            };
            match state.store.outbox_drop_awaiting_transport(&send_id) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    tracing::warn!(error = %e, %send_id, "снять строку с ожидания не удалось");
                    continue;
                }
            }
            // TTL пользователь задавал относительным, а в БД он лежит
            // абсолютным дедлайном от момента НАПИСАНИЯ. Send-путь посчитает
            // дедлайн заново от «сейчас», поэтому вычитаем время, проведённое
            // в ожидании: иначе пролежавшее неделю сообщение получило бы у
            // адресата свежий срок.
            let now_ms = clock.unix_ms_i64();
            let ttl_secs = entry
                .expires_at_ms
                .and_then(|deadline| u32::try_from((deadline - now_ms).max(0) / 1000).ok());
            let cmd = NodeCommand::SendLxmf {
                send_id,
                recipient_hash: entry.dest_hash,
                title: entry.title.unwrap_or_default(),
                content: entry.content.unwrap_or_default(),
                ttl_secs,
                reply_quote: entry
                    .reply_quote
                    .map(|q| String::from_utf8_lossy(&q).into_owned()),
                image: match (entry.image_type, entry.image_bytes) {
                    (Some(t), Some(b)) => Some((t, b)),
                    _ => None,
                },
                files: match (entry.file_name, entry.file_bytes) {
                    (Some(n), Some(b)) => vec![(String::from_utf8_lossy(&n).into_owned(), b)],
                    _ => Vec::new(),
                },
                channel_id_hex: None,
                rel_from_hex: None,
            };
            // P1b mirror (см. докстринг выше) — то же условие, что и
            // `select!`-арм команд, буквально.
            if let NodeCommand::SendLxmf {
                channel_id_hex: None,
                ..
            } = &cmd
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
                } = cmd
                else {
                    unreachable!("подтверждено паттерном выше")
                };
                let (st, reg) = handle_send_lxmf_secure_routed(
                    clock,
                    SendRequest {
                        send_id,
                        recipient_hash,
                        title,
                        content,
                        ttl_secs,
                        reply_quote,
                        image,
                        files,
                    },
                    me,
                    std::mem::take(&mut state.store),
                    std::mem::take(&mut state.ratchet_registry),
                    transport,
                    events_tx,
                    delivery_policy,
                    state,
                )
                .await;
                state.store = st;
                state.ratchet_registry = reg;
            } else {
                handle_command(
                    clock,
                    cmd,
                    me,
                    my_lxmf_dest,
                    transport,
                    events_tx,
                    pathfinder_cfg,
                    state,
                )
                .await;
            }
            total += 1;
        }
        if batch_len < BATCH {
            break;
        }
    }
    if total > 0 {
        tracing::info!(total, "разобрана очередь ожидания транспорта (без предела)");
    }
}

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: разобрать заново всё, что придерживалось до
/// привязки `peer`.
///
/// Хвост разбора тот же, что у обычного приёма, и он вынесен ровно по той же
/// причине, что и [`ingest_secure_app_body`]: вторая инлайн-копия разошлась бы
/// с первой на ближайшей правке, и разошлась бы молча. Вызывающих двое —
/// привязка по событию и двигатель, который догоняет привязку, случившуюся
/// без него.
#[allow(clippy::too_many_arguments)]
async fn replay_held_inbound<T: Transport>(
    clock: Clock,
    peer: [u8; ADDRESS_LEN],
    wires: Vec<Vec<u8>>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    background_delivery: bool,
    state: &mut NodeLoopState,
) {
    let path_table = &state.path_table;
    let store = &mut state.store;
    let group_registry = &mut state.group_registry;
    let blocked_sends = &mut state.blocked_sends;
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` часть 2: см. `send_opportunistic`.
    // Собран здесь, а не принят параметром: `MetaResourcePush` — чистое view
    // без своего состояния (три `&`/`&mut` в `state`), и сборка из ТЕХ ЖЕ
    // полей `state` конфликтует с `&mut state` на вызывающей стороне
    // (E0502), тогда как поле-дизъюнктный реборрow внутри функции — нет.
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resource_links,
    );
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: очередь забрана из ОЗУ — снимаем и
    // зеркало. Здесь, а не у двух вызывающих: `take` и снятие зеркала обязаны
    // ходить парой, а сайтов `take` два.
    if let Err(e) = store.held_inbound_clear_sender(&peer) {
        warn!(
            source = %hex::encode(peer),
            error = %e,
            "A5-HOLD: зеркало придержанных входящих не снято — рестарт разберёт их повторно"
        );
    }
    if wires.is_empty() {
        return;
    }
    let total = wires.len();
    let mut parsed = 0usize;
    for wire in wires {
        let Some(lxmf) = crate::handlers::ingest_link_lxmf(
            clock,
            &wire,
            path_table,
            Some(store),
            me,
            background_delivery,
            None,
        ) else {
            continue;
        };
        // Привязка была — и всё-таки не проверяется. Значит бандл принадлежал
        // не тому, кто это письмо подписал. Наверх не отдаём (это был бы
        // пустой пузырь) и обратно в очередь НЕ кладём: там оно ждало бы
        // привязки, которая уже случилась.
        if lxmf.needs_bundle {
            warn!(
                peer = %hex::encode(peer),
                "A5: придержанное так и не проверяется после привязки — НЕ принято"
            );
            continue;
        }
        parsed += 1;
        let relay_pkts = prepare_relay_packets(clock, &lxmf, store, me);
        let consumed = handle_incoming_group_meta_pushing(
            clock,
            events_tx,
            me,
            transport,
            &lxmf,
            &mut GroupMetaCtx {
                store: &mut *store,
                path_table,
                group_registry: &mut *group_registry,
                blocked_sends: &mut *blocked_sends,
            },
            Some(&mut push),
        )
        .await;
        if !consumed {
            emit_lxmf_or_apply_receipt(clock, events_tx, store, me, lxmf);
        }
        broadcast_relay_packets(relay_pkts, transport).await;
    }
    info!(
        peer = %hex::encode(peer),
        total,
        parsed,
        "A5: придержанное разобрано после привязки"
    );
}

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: двигатель очереди придержанных ВХОДЯЩИХ.
///
/// Симметричен [`drive_blocked_sends`], и его отсутствие было дырой ровно в том
/// месте, ради которого очередь и заводилась. Придержать входящее приём стал и
/// от отправителя, не известного ВОВСЕ (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`), —
/// а подтянуть его бандл в тот момент было НЕ С ЧЕГО: `pq_readiness` отдаёт
/// `Unknown`, пока нет ни адреса, ни core-ключа. Попытка подтяжки стояла
/// одна-единственная, на месте приёма, и для этого случая она заведомо пустая:
/// пришедшая позже визитка отправителя ничего не запускала, и сообщение лежало
/// до конца процесса.
///
/// Три исхода — те же три, что у отправки, и по той же причине: `Bound`
/// означает, что событие привязки уже прошло мимо нас (пир мог привязаться по
/// чужому поводу), и ждать его второй раз нечего.
#[allow(clippy::too_many_arguments)]
async fn drive_held_inbound<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    background_delivery: bool,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    // Срок годности — первым: разбирать то, что уже никого не дождётся, смысла
    // нет, а слот освободить надо.
    for (peer, dropped) in state
        .awaiting_sender_bundle
        .expire(now, crate::held_inbound::HELD_INBOUND_TTL)
    {
        if let Some(sink) = events_tx {
            sink.note_held_inbound_expired(dropped);
        }
        if let Err(e) = state.store.held_inbound_clear_sender(&peer) {
            warn!(
                source = %hex::encode(peer),
                error = %e,
                "A5-HOLD: зеркало протухшего входящего не снято — рестарт воскресит его"
            );
        }
        warn!(
            source = %hex::encode(peer),
            dropped,
            "A5-HOLD: визитка отправителя так и не приехала — придержанное ПОТЕРЯНО"
        );
    }
    // `senders()`/`expire()` отдают ВЛАДЕЮЩИЙ `Vec` — заём `state` живёт только
    // на время самого вызова, а не через весь цикл (иначе `&mut state` в теле
    // конфликтовал бы с ним же, как у `MetaResourcePush` выше).
    for peer in state.awaiting_sender_bundle.senders() {
        match pq_readiness(&peer, &state.path_table, &state.store) {
            PqReadiness::Bound(_) => {
                let wires = state.awaiting_sender_bundle.take(&peer);
                replay_held_inbound(
                    clock,
                    peer,
                    wires,
                    me,
                    transport,
                    events_tx,
                    background_delivery,
                    state,
                )
                .await;
            }
            PqReadiness::NeedsBundle(core_pub) => {
                // Входящее письмо: нужна подпись отправителя, а не его пре-ключ
                // (`BUNDLE-B-LAZY-PULL`) — намерение отмечаем как `ToVerify`.
                let noted = note_prekey_intent(&state.store, peer, PullIntent::ToVerify);
                initiate_bundle_pull(
                    peer,
                    core_pub,
                    PqBundleWant::Verify,
                    noted,
                    transport,
                    &mut state.bundle_pulls,
                    events_tx,
                )
                .await;
            }
            // О пире по-прежнему не известно ничего — тянуть не с чего, ждём
            // визитку до срока годности.
            PqReadiness::Unknown => {}
        }
    }
}

/// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: перевести отметку стенных часов в
/// `Instant` текущего процесса, сохранив ВОЗРАСТ.
///
/// Сроки годности обеих очередей отмеряются от `Instant`, а он умирает вместе
/// с процессом. Считать возраст по стенным часам и вычитать его из «сейчас» —
/// единственный способ, при котором пережившая рестарт очередь доживает
/// ровно свой остаток, а не получает срок заново.
///
/// Отметка из будущего (часы подкрутили назад) даёт возраст 0, а не панику:
/// зеркало — не то место, где стоит падать из-за системного времени.
fn wall_mark_as_instant(
    now: tokio::time::Instant,
    now_ms: i64,
    mark_ms: i64,
) -> tokio::time::Instant {
    let age = std::time::Duration::from_millis(now_ms.saturating_sub(mark_ms).max(0) as u64);
    now.checked_sub(age).unwrap_or(now)
}

/// `HELD-INBOUND-KEYED-ON-UNVERIFIED-SOURCE`: слышали ли мы визитку этого
/// адреса.
///
/// Вынесено по той же причине, что и [`mirror_held_inbound`]: сайтов
/// удержания два, и вторая инлайн-копия разошлась бы с первой молча — а тут
/// расхождение было бы не в логе, а в потолке.
fn sender_knowledge(
    table: &PathTable,
    source: &[u8; ADDRESS_LEN],
) -> crate::held_inbound::SenderKnowledge {
    if table.get(source).is_some() {
        crate::held_inbound::SenderKnowledge::PathKnown
    } else {
        crate::held_inbound::SenderKnowledge::Unknown
    }
}

/// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: положить придержанное входящее в
/// долговечное зеркало.
///
/// Вынесено, а не вписано дважды, по причине, уже названной у
/// [`replay_held_inbound`]: сайтов удержания два, и вторая инлайн-копия
/// разошлась бы с первой молча. Отказ зеркала не отменяет удержания —
/// сообщение переживёт ожидание визитки, но не рестарт, и лог говорит именно
/// это, а не «потеряно».
fn mirror_held_inbound(
    store: &min_store::Store,
    sender: &[u8; ADDRESS_LEN],
    wire: &[u8],
    now_ms: i64,
) {
    if let Err(e) = store.held_inbound_push(sender, wire, now_ms) {
        warn!(
            source = %hex::encode(sender),
            error = %e,
            "A5-HOLD: придержанное входящее не легло в долговечное зеркало — \
             переживёт удержание, но не рестарт"
        );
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
#[allow(clippy::too_many_arguments)]
async fn drive_blocked_sends<T: Transport>(
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: выпуск придержанных идёт
    // через `send_opportunistic`, а та подписывает фрагменты нарезки.
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: стенные часы для зеркала. Двигатель
    // своих не имел — TTL он меряет монотонным `now: Instant`, а метку в
    // спуле надо переживать процесс, то есть она обязана быть стенной.
    now_ms: i64,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    let blocked_sends = &mut state.blocked_sends;
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: когда по каждому адресату впервые
    // придержали. Ведётся ЗДЕСЬ, потому что это единственное место, которому
    // видно всё множество ключей разом: постановка в очередь живёт в
    // `send_opportunistic`, у неё карты времён нет и протаскивать её через
    // четыре десятка вызовов не за что.
    let blocked_since = &mut state.blocked_since;
    let bundle_pulls = &mut state.bundle_pulls;
    let path_table = &state.path_table;
    let store = &mut state.store;
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` часть 2: выпуск придержанной
    // меты — тот же `send_opportunistic`, значит и Resource-путь ему доступен
    // ровно там же. Собран здесь, а не принят параметром — та же причина, что
    // у `replay_held_inbound`: `MetaResourcePush` — чистое view без своего
    // состояния, а сборка из полей `state` конфликтовала бы с `&mut state`
    // на вызывающей стороне (E0502).
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resource_links,
    );
    // Метки заводим до обхода, снимаем — после: ключ, ушедший из очереди на
    // этом же проходе, не должен оставить за собой вечную метку.
    for peer in blocked_sends.keys() {
        blocked_since.entry(*peer).or_insert(now);
    }
    // Срок годности: пир известен, а бандла нет и нет. Отдельная ветка от
    // `Unknown` ниже намеренно — там «пути не стало», здесь «пир не отдаёт
    // ключи», и лечится это разным.
    for peer in blocked_sends.keys().copied().collect::<Vec<_>>() {
        let expired = blocked_since
            .get(&peer)
            .is_some_and(|since| now.saturating_duration_since(*since) >= BLOCKED_SEND_TTL);
        if !expired {
            continue;
        }
        let dropped = blocked_sends.remove(&peer).map(|q| q.len()).unwrap_or(0);
        // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: очередь ушла из ОЗУ — снимаем
        // и зеркало, иначе рестарт воскресит уже протухшее.
        if let Err(e) = store.blocked_send_clear_peer(&peer) {
            tracing::warn!(
                dest_hash = %hex::encode(peer),
                error = %e,
                "A5-HOLD: зеркало придержанных не снято — рестарт воскресит очередь"
            );
        }
        if dropped > 0 {
            if let Some(sink) = events_tx {
                sink.note_opportunistic_dropped_expired(dropped);
            }
            tracing::warn!(
                dest_hash = %hex::encode(peer),
                dropped,
                "A5-HOLD: бандл адресата так и не приехал — придержанные отправки ПОТЕРЯНЫ"
            );
        }
    }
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
                    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: очередь ушла из ОЗУ — снимаем
                    // и зеркало, иначе рестарт воскресит уже отправленное.
                    if let Err(e) = store.blocked_send_clear_peer(&peer) {
                        tracing::warn!(
                            dest_hash = %hex::encode(peer),
                            error = %e,
                            "A5-HOLD: зеркало придержанных не снято — рестарт воскресит очередь"
                        );
                    }
                    // Второй сайт выпуска, и до `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`
                    // он молчал ЦЕЛИКОМ — ни счётчика, ни лога, в отличие от
                    // арма `PqBundleBound`. Пара «выпущено здесь» и «выпущено
                    // там» обязана считаться одним числом, иначе замер
                    // «пережила ли очередь рестарт» зависит от того, каким из
                    // двух путей пир оказался привязан.
                    let n = queued.len();
                    for wire in queued {
                        send_opportunistic(
                            transport,
                            me,
                            peer,
                            &bound_pub,
                            &wire,
                            blocked_sends,
                            events_tx,
                            store,
                            now_ms,
                            Some(&mut push),
                        )
                        .await;
                    }
                    if let Some(sink) = events_tx {
                        sink.note_opportunistic_released(n);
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
                    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: очередь ушла из ОЗУ — снимаем
                    // и зеркало, иначе рестарт воскресит уже выброшенное.
                    if let Err(e) = store.blocked_send_clear_peer(&peer) {
                        tracing::warn!(
                            dest_hash = %hex::encode(peer),
                            error = %e,
                            "A5-HOLD: зеркало придержанных не снято — рестарт воскресит очередь"
                        );
                    }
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
    // Метка живёт ровно столько же, сколько очередь, которую она датирует.
    blocked_since.retain(|peer, _| blocked_sends.contains_key(peer));
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: накладные LXMF-обвязки одного
/// фрагмента нарезки над самим чанком — всё, что
/// [`min_lxmf::build_group_meta_frag`] дописывает вокруг `chunk`, в ХУДШЕМ
/// случае: `index`/`total` со значением `>= 128` стоят в msgpack'е по два
/// байта вместо одного, и нарезка из 200 частей иначе вылезла бы за бюджет
/// ровно на последних сорока фрагментах.
///
/// Число снято прибором, а не выведено: `build_group_meta_frag` с чанком
/// 1/100/200 Б даёт 165 Б накладных при малых `index`/`total` и 167 при
/// больших (замер 2026-09-02). Пинит его
/// `tests/wire_group_meta_budget.rs::group_meta_frag_chunk_is_the_exact_boundary`
/// — не повтором арифметики, а сборкой настоящего пакета на границе.
const GROUP_META_FRAG_LXMF_OVERHEAD: usize = 167;

/// Сколько байт исходного signed-wire несёт один фрагмент. Считается из
/// бюджета originator'а, а не пишется литералом: смена ширины адреса или
/// AEAD-сюиты пересчитывает его сама.
pub const GROUP_META_FRAG_CHUNK_BYTES: usize = min_packet::mtu::ORIGINATOR_WIRE_MAX
    - min_packet::mtu::HEADER_MINSIZE_SINGLE
    - min_packet::mtu::SINGLE_ENVELOPE_OVERHEAD
    - GROUP_META_FRAG_LXMF_OVERHEAD;

// Накладные выше сняты в bin8-режиме msgpack'а (чанк < 256 Б); при чанке
// от 256 Б они на байт больше, и константа стала бы враньём молча.
const _: () = assert!(GROUP_META_FRAG_CHUNK_BYTES < 256);
const _: () = assert!(GROUP_META_FRAG_CHUNK_BYTES > 0);
// Приёмный декодер режет чанк своим cap'ом — отправитель обязан быть под ним.
const _: () =
    assert!(GROUP_META_FRAG_CHUNK_BYTES as u64 <= min_lxmf::MAX_GROUP_META_FRAG_CHUNK_BYTES);

/// `index`/`total` — `u8`, значит частей не больше 255.
const MAX_GROUP_META_FRAG_PARTS: usize = u8::MAX as usize;

/// Сколько раз повторять фрагмент, отброшенный переполненной очередью пира.
///
/// `broadcast` роняет кадр на полной очереди намеренно
/// (`try_send`, `F12-TX-STALL-UNBOUNDED-AWAIT`), и для одиночного пакета цена
/// потери — один пакет. У нарезки цена другая: приёмник склеивает по
/// полноте, значит потеря ОДНОЙ части хоронит всё сообщение целиком, а
/// повтора у этого потока нет. Замер на `group_5node_scale` до повторов:
/// `lost=12 parts=23 dropped=12` — половина нарезки не ушла ни к кому.
///
/// Ограниченный повтор, а не ожидание: `send().await` здесь запрещён тем же
/// `F12-TX-STALL-UNBOUNDED-AWAIT`. Потолок задержки на фрагмент —
/// `RETRIES × BACKOFF`.
const GROUP_META_FRAG_SEND_RETRIES: usize = 8;

/// Пауза между повторами фрагмента: за это время writer-задача пира успевает
/// снять кадры с очереди. Ноль (`yield_now`) недостаточен — очередь снимает
/// не планировщик, а завершившаяся запись в сокет.
const GROUP_META_FRAG_SEND_BACKOFF: Duration = Duration::from_millis(2);

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: годится ли уже подписанный
/// `min:`-wire под опаковую нарезку.
///
/// Гейт не «это мета-сообщение», а «приёмник это соберёт И РАЗБЕРЁТ»:
/// собранный wire уходит в [`dispatch_group_meta_fields`], а тот берёт
/// сообщение только с пустыми `content`/`title` и хотя бы одним из
/// перечисленных ниже полей. Нарезать что-то ещё значило бы заменить
/// негабарит потерей: получатель собрал бы фрагменты, не нашёл, кому отдать
/// склейку, и выбросил бы её молча — а сегодня такое сообщение хотя бы
/// доезжает по TCP/BLE.
///
/// Перечень зеркалит поля, которые читает `dispatch_group_meta_fields`
/// (`lxmf.*` в его теле). Разъезд перечней fail-safe в одну сторону: забытое
/// здесь поле просто не нарежется — то есть поведение останется сегодняшним.
/// Собственный фрагмент (`group_meta_frag`) сюда не попадает ни при каком
/// перечне: ни одного из этих полей у него нет.
fn is_segmentable_group_meta(m: &min_lxmf::LxmfMessage) -> bool {
    if !m.content.is_empty() || !m.title.is_empty() {
        return false;
    }
    m.kp_request
        || m.kp_response.is_some()
        || m.mls_welcome.is_some()
        || m.mls_commit.is_some()
        || m.group_msg.is_some()
        || m.welcome_relay.is_some()
        || m.mls_left.is_some()
        || m.mls_kicked.is_some()
        || m.qr_invite_token.is_some()
        || m.role_change.is_some()
        || m.member_block.is_some()
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: нарезать уже подписанный
/// `signed_lxmf` на фрагменты и разослать их вместо одного негабаритного
/// кадра. Возвращает число отправленных частей либо `None`, если нарезка
/// неприменима (не тот класс сообщения / частей вышло больше
/// [`MAX_GROUP_META_FRAG_PARTS`]) — тогда вызывающий шлёт как раньше.
///
/// Режется **байтовый поток**, а не структура: чанк непрозрачен, каждый
/// фрагмент — самостоятельное подписанное `min:`-сообщение, поэтому приёмный
/// путь (`parse`/`verify`/диспетчер) не меняется вообще. Подпись исходного
/// сообщения едет внутри чанков и проверяется после склейки —
/// [`handle_incoming_group_meta`] прогоняет собранный wire через те же
/// `parse`+`verify`, что и нефрагментированный.
///
/// `blob_id` — случайные байты, а не счётчик: приёмник ключует буфер парой
/// `(source_hash, blob_id)`, и совпадение двух нарезок одного отправителя
/// склеило бы разные сообщения в одно.
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: свести нарезку к ОДНОМУ
/// придерживаемому сообщению.
///
/// Глубина `held_inbound::MAX_HELD_PER_SENDER` = 8 взята симметрично
/// [`MAX_BLOCKED_SENDS_PER_PEER`] и считает **сообщения**. Нарезка — одно
/// сообщение, но приходит N пакетами, и уложенная в очередь поштучно тратит N
/// слотов из восьми. Замер на `group_5node_capstone` (нарезки 17–24 части):
/// **62 отказа `RefusedDepth` против 0 на базе того же дерева**, а потерянная
/// часть хоронит сообщение целиком — повтора у этого потока нет.
///
/// Поэтому фрагмент поглощается сборочным буфером ДО очереди, а придерживается
/// уже склейка:
/// * `Some(wire)` — придержать это (склейка либо вовсе не фрагмент);
/// * `None` — фрагмент учтён буфером, придерживать нечего.
///
/// Буфер тот же, что у проверенного пути (`handle_incoming_group_meta`), ключ
/// тот же `(source_hash, blob_id)`, поэтому нарезка, начатая до подтяжки
/// бандла и дособранная после, склеивается без разрыва.
///
/// ⚠️ Цена, названная явно: `GroupRegistry::frag_bufs` теперь наполняется и
/// НЕпроверенным отправителем. Его потолок — `MAX_FRAG_BUFS` = 64 буфера по
/// ≤ 255 частей ≤ `MAX_GROUP_META_FRAG_CHUNK_BYTES`, то есть до ~8 МБ против
/// `MAX_HELD_BYTES` = 1 МБ у очереди удержания. Сузить его — вопрос к линии
/// A5/DoS-капов, а не к этой правке: константа живёт в `group_session.rs`.
fn absorb_frag_before_hold(
    group_registry: &mut crate::group_session::GroupRegistry,
    src: [u8; ADDRESS_LEN],
    wire: Vec<u8>,
) -> Option<Vec<u8>> {
    let frag = min_lxmf::parse(&wire).ok().and_then(|m| m.group_meta_frag);
    match frag {
        Some(frag) => group_registry.record_fragment(src, &frag),
        None => Some(wire),
    }
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` часть 2: всё, что нужно, чтобы
/// толкнуть негабаритную групповую мету Resource'ом по УЖЕ ПОДНЯТОМУ Link'у.
///
/// Три ссылки, а не одна: `ratchet` отвечает на вопрос «есть ли Link к этому
/// адресату» (`established_link_id` — та же связь, по которой ходит 1-1
/// доставка `MSGR-DELIVERY`), `links` даёт ключ/роль/RTT сессии, а
/// `resource_links` — сам передатчик. Структура собирается на месте вызова и
/// живёт ровно одно выражение, поэтому `&RatchetRegistry` здесь никогда не
/// встречается рядом с `&mut` того же реестра в соседних аргументах.
///
/// Link здесь НЕ поднимается. Это осознанная граница части 2: подъём Link'а
/// ради меты — отдельная работа (пришлось бы вести LR/LP-ожидание и очередь
/// отложенных пушей, как у PQ-бандла), а сегментация части 1 остаётся полом,
/// который работает и без всякого Link'а.
pub(crate) struct MetaResourcePush<'a> {
    pub ratchet: &'a RatchetRegistry,
    pub links: &'a LinkRegistry,
    pub resource_links: &'a mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
}

impl<'a> MetaResourcePush<'a> {
    pub fn new(
        ratchet: &'a RatchetRegistry,
        links: &'a LinkRegistry,
        resource_links: &'a mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    ) -> Self {
        Self {
            ratchet,
            links,
            resource_links,
        }
    }
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` часть 2: отдать негабаритную
/// групповую мету Resource'ом поверх уже поднятого Link'а к адресату.
///
/// Образец — ответ PQ-бандла (`A3b: PQ-bundle answered via Resource`): тот же
/// `start_send_untracked` с collision-retry ≤2 и новым `resource_random`, тот
/// же `DataPacket::new_for_link`, тот же `set_rtt` ДО создания sender'а
/// (`PKT-F6b`: иначе передача заводится с консервативным `ASSUMED_RTT` и
/// ретрансмиссии считаются не по той сцене).
///
/// Полезная нагрузка — **тот же signed-wire**, что уехал бы одним пакетом:
/// приёмная сторона у собранного Resource'а уже есть и не меняется ни на
/// байт (`ingest_link_lxmf` → `handle_incoming_group_meta`), потому что этим
/// же путём сегодня приезжает обычный LXMF-Resource. Конверт
/// `min_crypto::encrypt` здесь не нужен и был бы вреден: Link уже шифрует
/// каждый part'ом (`seal_link`), а второй слой сделал бы склейку неразбираемой
/// для приёмника.
///
/// Почему это не заменяет нарезку: Resource — точка-точка по поднятому Link'у,
/// а мета обязана уезжать и туда, где Link'а нет (в том числе форвардом через
/// участника группы). Поэтому `false` здесь — не ошибка, а штатный ответ
/// «Link'а нет», после которого вызывающий режет по части 1.
///
/// Бюджет кадра держится по построению, а не проверкой: части Resource'а
/// нарезаны по `min_resource::consts::SDU` = [`min_packet::mtu::LINK_MDU`], и
/// LINK-пакет с такой нагрузкой ровно равен
/// [`min_packet::mtu::ORIGINATOR_WIRE_MAX`]. Пинит это утверждение
/// `tests/group_meta_resource_push.rs` — он меряет каждый порождённый кадр, а
/// не повторяет арифметику.
async fn push_group_meta_via_resource<T: Transport>(
    transport: &T,
    push: &mut MetaResourcePush<'_>,
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
) -> bool {
    let Some(link_id) = push.ratchet.established_link_id(&dest_hash) else {
        return false;
    };
    // Ключ и роль — одним lookup'ом, как на `PKT-F12-mtu-policy`-пути: AAD
    // внешнего слоя направленный (anti-reflection), и угаданная роль означала
    // бы, что пир не откроет ни одной части.
    let Some((link_key, link_role)) = push
        .links
        .derived_key(&link_id)
        .zip(push.links.get(&link_id).map(|s| s.role))
    else {
        return false;
    };
    let rctx = push
        .resource_links
        .entry(link_id)
        .or_insert_with(|| ResourceLinkContext::new(link_key, link_id, link_role));
    rctx.set_rtt(push.links.rtt(&link_id));
    // Collision-retry ≤2 с новым `resource_random` — тот же инвариант, что у
    // остальных `start_send`-сайтов (advisor R4a).
    let mut adv: Option<(u8, Vec<u8>)> = None;
    for attempt in 0..3 {
        match rctx.start_send_untracked(signed_lxmf, &random4(), &random4()) {
            Ok(Some(a)) => {
                adv = Some(a);
                break;
            }
            // RES-OUTGOING-NOT-SERIALIZED измерение: Link занят, мета
            // встала в очередь у rctx — стартует сама следующим тиком.
            // Возврат `false` здесь запустил бы ЕЩЁ и сегментированную
            // отправку той же меты (дубль) — считаем Resource-путь
            // состоявшимся.
            Ok(None) => return true,
            Err(e) if attempt < 2 => warn!(
                error = %e, attempt,
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: meta start_send collision, retry"
            ),
            Err(e) => warn!(
                error = %e,
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: meta start_send failed"
            ),
        }
    }
    // Не удалось завести передачу — молча возвращаем `false`, и мета уедет
    // нарезкой. Это ровно тот исход, ради которого нарезка остаётся полом.
    let Some((ctx, payload)) = adv else {
        return false;
    };
    let pkt = DataPacket::new_for_link(link_id, payload, ctx);
    transport.broadcast(pkt.to_bytes()).await;
    info!(
        dest_hash = %hex::encode(dest_hash),
        link_id = %hex::encode(link_id),
        bytes = signed_lxmf.len(),
        "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: групповая мета ушла Resource'ом \
         поверх поднятого Link'а"
    );
    true
}
async fn send_group_meta_segmented<T: Transport>(
    transport: &T,
    me: &PrivateIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    signed_lxmf: &[u8],
    now_ms: i64,
) -> Option<usize> {
    let parsed = min_lxmf::parse(signed_lxmf).ok()?;
    if !is_segmentable_group_meta(&parsed) {
        return None;
    }
    let total = signed_lxmf.len().div_ceil(GROUP_META_FRAG_CHUNK_BYTES);
    if total == 0 || total > MAX_GROUP_META_FRAG_PARTS {
        // Явный отказ, а не молчаливое обрезание: 255 частей — это 53 040 Б
        // исходного wire, и сообщение крупнее означает, что где-то выше
        // сняли cap, а не что нарезке не повезло.
        tracing::warn!(
            dest_hash = %hex::encode(dest_hash),
            len = signed_lxmf.len(),
            parts = total,
            cap = MAX_GROUP_META_FRAG_PARTS,
            "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: групповая мета не режется — \
             частей больше, чем вмещает индекс фрагмента"
        );
        return None;
    }
    let mut blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
    {
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut blob_id);
    }
    let timestamp = now_ms as f64 / 1000.0;
    let mut lost = 0usize;
    let mut retries = 0usize;
    let dropped_before = transport.dropped_frames();
    for (index, chunk) in signed_lxmf.chunks(GROUP_META_FRAG_CHUNK_BYTES).enumerate() {
        let frag = min_lxmf::build_group_meta_frag(
            me,
            dest_hash,
            timestamp,
            &blob_id,
            index as u8,
            total as u8,
            chunk,
        );
        let envelope = min_crypto::encrypt(recipient_pub, &frag);
        let wire = DataPacket::new(dest_hash, envelope, min_packet::CONTEXT_NONE).to_bytes();
        // Различитель самой нарезки: если хоть один фрагмент вылез за бюджет,
        // лечение не состоялось, и молчать об этом нельзя — снаружи это
        // выглядело бы ровно как вылеченный дефект.
        if let Err(e) = min_packet::mtu::ensure_relayable(&wire) {
            tracing::error!(
                dest_hash = %hex::encode(dest_hash),
                len = e.len,
                budget = e.max,
                index,
                total,
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: ФРАГМЕНТ сам за бюджетом — \
                 пересчитайте GROUP_META_FRAG_CHUNK_BYTES"
            );
        }
        // Различитель «очередь полна» против «пиров нет»: у первого повтор
        // осмыслен, у второго он только жжёт потолок задержки. Отличает их
        // счётчик дропов — он растёт лишь когда кадр отброшен очередью.
        let before = transport.dropped_frames();
        let mut sent = transport.broadcast(wire.clone()).await;
        let mut attempt = 0usize;
        while sent == 0
            && transport.dropped_frames() > before
            && attempt < GROUP_META_FRAG_SEND_RETRIES
        {
            attempt += 1;
            tokio::time::sleep(GROUP_META_FRAG_SEND_BACKOFF).await;
            sent = transport.broadcast(wire.clone()).await;
        }
        if sent == 0 {
            lost += 1;
        }
        retries += attempt;
        // Точка передачи управления между частями: без неё цикл `try_send`'ов
        // не даёт writer'у пира ни одного шанса встать на процессор, и
        // очередь наполняется до потолка за один тик.
        tokio::task::yield_now().await;
    }
    // `QUEUE-2`, но с другой ценой: у нецелой отправки терялся ОДИН хинт, а
    // у нарезки потеря любого фрагмента хоронит ВСЁ сообщение — приёмник
    // держит остальные части, а склейка не случится никогда. Поэтому здесь
    // не debug, а warn, и считается именно число фрагментов, не дошедших ни
    // до кого.
    if lost > 0 {
        tracing::warn!(
            dest_hash = %hex::encode(dest_hash),
            lost,
            parts = total,
            dropped = transport.dropped_frames().saturating_sub(dropped_before),
            "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: часть фрагментов не ушла \
             ни к кому — нарезка НЕ СОБЕРЁТСЯ, сообщение потеряно"
        );
    }
    tracing::debug!(
        dest_hash = %hex::encode(dest_hash),
        len = signed_lxmf.len(),
        parts = total,
        lost,
        retries,
        chunk = GROUP_META_FRAG_CHUNK_BYTES,
        "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: групповая мета нарезана"
    );
    Some(total)
}

/// REFACTOR-2: best-effort opportunistic LXMF hint send. Encrypts the already
/// signed LXMF bytes to `recipient_pub` (AES-256-CBC envelope via
/// `min_crypto::encrypt`), wraps in a `DataPacket{dest, CONTEXT_NONE}` and
/// hands it to the transport for broadcast. Per-site tracing stays at the
/// call-site so it can carry site-specific fields (group/peer/role/etc).
#[allow(clippy::too_many_arguments)]
async fn send_opportunistic<T: Transport>(
    transport: &T,
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: своя identity нужна здесь,
    // потому что нарезка негабаритной групповой меты ПОДПИСЫВАЕТ каждый
    // фрагмент. Резать раньше — до постановки в очередь придержанных —
    // нельзя: `MAX_BLOCKED_SENDS_PER_PEER` = 8, а Welcome@6 и add-burst дают
    // десятки частей, то есть первая же нарезка выбила бы очередь целиком.
    me: &PrivateIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    signed_lxmf: &[u8],
    blocked: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    events_tx: &Option<EventSink>,
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: долговечное зеркало очереди.
    //
    // Протаскивание через все вызовы — осознанная цена, и соседний комментарий
    // у `drive_blocked_sends` объясняет, почему для КАРТЫ ВРЕМЁН оно того не
    // стоило, а здесь стоит: удержание случается ровно тут, и другого места,
    // которому видно КАЖДУЮ придержанную отправку, в узле нет. Двигатель
    // точкой синхронизации быть не может — его арм гаснет, как только подтяжка
    // стартовала, и отправка, придержанная во время уже идущей подтяжки, не
    // попала бы в зеркало никогда.
    //
    // `&mut`, а не `&`: `Store` не `Sync`, и разделяемая ссылка через `.await`
    // сделала бы future узла не-`Send`.
    store: &mut min_store::Store,
    now_ms: i64,
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` часть 2: Resource-передатчик
    // по уже поднятому Link'у, если у сайта он под рукой. `None` — законный
    // ответ «контекста нет», а не забытый аргумент: у части сайтов (тесты
    // модуля, пути без Link'ов) его и не может быть, и тогда работает пол
    // части 1 — нарезка.
    mut push: Option<&mut MetaResourcePush<'_>>,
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
        // вытеснение меняло бы уже принятую в работу очередь на ещё не
        // принятую. Довод «durable-двойника нет» здесь стоял до
        // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART` и с появлением зеркала стал
        // ложью — двойник есть, а решение не вытеснять от него не зависит.
        if !blocked.contains_key(&dest_hash) && blocked.len() >= MAX_BLOCKED_SEND_PEERS {
            if let Some(sink) = events_tx {
                sink.note_opportunistic_dropped_peer_cap();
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
                sink.note_opportunistic_dropped_queue_full();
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
        // Зеркало пишем ПОСЛЕ того, как очередь в ОЗУ приняла отправку: оба
        // потолка выше уже сказали своё, и на диск не попадёт то, что в память
        // не легло. Ошибка зеркала отправку НЕ роняет — рабочее множество
        // по-прежнему в ОЗУ, теряется только долговечность, — но молчать о ней
        // нельзя: залоченный Store здесь честно отдаёт `Locked`.
        if let Err(e) = store.blocked_send_push(&dest_hash, signed_lxmf, now_ms) {
            tracing::warn!(
                dest_hash = %hex::encode(dest_hash),
                error = %e,
                "A5-HOLD: придержанная отправка не легла в долговечное зеркало — \
                 переживёт удержание, но не рестарт"
            );
        }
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
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: с этого места превышение
        // не только фиксируется, но и лечится — там, где приёмник умеет
        // собрать нарезку обратно. Точка выбрана здесь, а не на сайтах
        // сборки меты, ровно потому, что тот же путь проходят выпущенные из
        // очереди придержанные отправки: сайтов сборки 26, а этот один.
        //
        // Часть 2 стоит ПЕРЕД частью 1 и только внутри этой ветки: Resource
        // берётся, когда Link к адресату уже поднят, и тогда вместо N
        // самостоятельных Data-кадров едет одна передача с proof-of-receipt.
        // Габаритная мета сюда не заходит вовсе — короткое групповое
        // сообщение остаётся одним дешёвым пакетом, как было.
        //
        // Гейт класса общий с нарезкой (`is_segmentable_group_meta`), и это
        // не украшение: приёмная сторона у собранного Resource'а отдаёт wire
        // в `handle_incoming_group_meta`, то есть ровно тому диспетчеру, под
        // который написан перечень полей. Разъедься гейты — мета уехала бы
        // Resource'ом туда, где её никто не разберёт.
        if let Some(p) = push.as_mut() {
            if min_lxmf::parse(signed_lxmf)
                .ok()
                .is_some_and(|m| is_segmentable_group_meta(&m))
                && push_group_meta_via_resource(transport, p, dest_hash, signed_lxmf).await
            {
                return OpportunisticSend::Sent;
            }
        }
        if send_group_meta_segmented(transport, me, dest_hash, recipient_pub, signed_lxmf, now_ms)
            .await
            .is_some()
        {
            return OpportunisticSend::Sent;
        }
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

#[cfg(test)]
mod tests;
