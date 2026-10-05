// SPDX-License-Identifier: Apache-2.0
//! Link session state machine: keepalive + STALE + teardown + GC.
//!
//! Pure logic — без сокетов, без I/O, без tokio. Caller вызывает `apply_inbound`
//! при получении пакета на link и `tick(now)` каждые `WATCHDOG_MAX_SLEEP`,
//! применяет возвращённые [`TickAction`] (send keepalive/teardown packets,
//! очистить ресурсы).
//!
//! **RNS-2 (wired):** node_loop шлёт initiator-probe `0xFF` по `TickAction::
//! SendKeepalive` (+`note_keepalive_sent`), responder отвечает echo `0xFE`
//! (`LinkDataOutcome::keepalive_reply` → `build_keepalive_reply_packet`).
//!
//! Reference: `RNS/Link.py::__watchdog_job` (строки ~750-810).
//!
//! Состояния (зеркало RNS):
//! - `Active`: link работает, обмен идёт.
//! - `Stale`: тишина больше `STALE_TIME`. Промежуточное состояние; следующий
//!   tick после `STALE_GRACE` → teardown.
//! - `Closed`: link окончательно закрыт. Будет удалён из registry в следующий tick.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_packet::identify::{IdentifyProof, LINKIDENTIFY_CONTEXT, LINK_ID_LEN};
use min_packet::{encode_rtt, DataPacket, CONTEXT_KEEPALIVE, CONTEXT_LINKCLOSE, LRRTT_CONTEXT};
use min_transport::TransportAddr;
use zeroize::Zeroizing;

/// Default keepalive interval. Reference: `Link.py::KEEPALIVE_MAX = 360`.
pub const KEEPALIVE: Duration = Duration::from_secs(360);
/// The shortest keepalive interval. `Link.py::KEEPALIVE_MIN = 5`.
pub const KEEPALIVE_MIN: Duration = Duration::from_secs(5);
/// The RTT at which the keepalive reaches `KEEPALIVE`.
/// `Link.py::KEEPALIVE_MAX_RTT = 1.75`.
pub const KEEPALIVE_MAX_RTT: f64 = 1.75;
/// Payload keepalive-запроса (initiator → responder).
/// Reference: `Link.py:849` `RNS.Packet(self, bytes([0xFF]), context=KEEPALIVE)`.
pub const KEEPALIVE_PROBE: u8 = 0xFF;
/// Payload keepalive-ответа (responder → initiator, echo).
/// Reference: `Link.py:1151` `RNS.Packet(self, bytes([0xFE]), context=KEEPALIVE)`.
pub const KEEPALIVE_REPLY: u8 = 0xFE;
/// `Link.py::STALE_FACTOR = 2`.
pub const STALE_FACTOR: u32 = 2;
/// `STALE_TIME = STALE_FACTOR * KEEPALIVE` = 720 s.
pub const STALE_TIME: Duration = Duration::from_secs(KEEPALIVE.as_secs() * STALE_FACTOR as u64);
/// `Link.py::STALE_GRACE = 5`.
pub const STALE_GRACE: Duration = Duration::from_secs(5);
/// `Link.py::WATCHDOG_MAX_SLEEP = 5`.
pub const WATCHDOG_MAX_SLEEP: Duration = Duration::from_secs(5);

/// `LINK-COUNT-UNCAPPED`: сколько НЕПРОШЕНЫХ (responder-role) Link-сессий узел
/// держит одновременно.
///
/// **Почему потолок вообще нужен.** Сессию с этой стороны заводит удалённый
/// пир одним пакетом `LinkRequest`, а снимает её только watchdog — через
/// `STALE_TIME + STALE_GRACE` = 725 с молчания. То есть установившийся размер
/// карты равен `частота LR × 725 с` и не ограничен ничем: узел, которому шлют
/// LR, растит не только эту карту, но и её спутников в `node_loop`
/// (`resource_links`, `bundle_served`), заводимых на КАЖДОМ поднятом Link'е.
///
/// **Откуда число — замер, а не вкус.** 20 000 responder-сессий, поднятых
/// настоящим `handle_incoming_link_request`, по дельте RSS:
///
/// ```text
/// сам реестр (LinkSession, 240 Б struct)          471 Б/сессию
/// resource_links + bundle_served (368 Б struct)   965 Б/сессию
/// ИТОГО                                          1436 Б/сессию
/// ```
///
/// (Больше `size_of` — в цену входят слот таблицы и удвоение `HashMap` при
/// росте; это резидентная память, поэтому считаем именно её.)
///
/// Отсюда и опасность: `LinkRequest` весит 94 Б на проводе и покупает
/// отправителю ~1.4 КБ чужой памяти на 725 с — усиление ~15× по байтам и
/// неограниченное по времени. Без капа 100 МБ набираются ~70 000 сессий, то
/// есть потоком ~96 LR/с (~9 КБ/с трафика) — цена, доступная кому угодно.
///
/// 256 сессий — это ~0.36 МБ по замеренной цене: потолок, незаметный даже на
/// телефоне, и при этом 8× больше самой крупной ЗАМЕРЕННОЙ легитимной группы
/// (~32 участника, `GROUP-WIRE-RESOURCE-CUT`) и 4× больше потолка адресатов
/// `QUEUE-3`. Считаются только responder-сессии: исходящие Link'и заводит наш
/// собственный код, и их число уже ограничено его же очередями.
pub const MAX_RESPONDER_LINKS: usize = 256;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkState {
    Active,
    Stale,
    Closed,
}

/// Роль нашего узла в данной Link-сессии. Зеркало RNS `initiator: bool`.
/// **Initiator** активно шлёт `KEEPALIVE`-probe (`0xFF`); **Responder** не
/// инициирует, но отвечает echo (`0xFE`) на каждый probe (RNS-2, mirror
/// `Link.py:1149-1153`). Watchdog STALE/teardown работает у обеих сторон
/// одинаково.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkRole {
    Initiator,
    Responder,
}

impl LinkRole {
    /// `dir`-байт AAD для пакета, который ОТПРАВЛЯЕМ МЫ (WIRE-CRYPTO-2 S4
    /// anti-reflection). См. `min_crypto::seal_link`.
    pub fn tx_dir(self) -> u8 {
        match self {
            LinkRole::Initiator => min_crypto::LINK_DIR_INITIATOR,
            LinkRole::Responder => min_crypto::LINK_DIR_RESPONDER,
        }
    }

    /// Ожидаемый `dir`-байт ВХОДЯЩЕГО пакета (= роль ПИРА, противоположная нашей).
    /// Отражённый назад наш же пакет несёт наш `tx_dir` → не сойдётся с этим.
    pub fn rx_dir(self) -> u8 {
        match self {
            LinkRole::Initiator => min_crypto::LINK_DIR_RESPONDER,
            LinkRole::Responder => min_crypto::LINK_DIR_INITIATOR,
        }
    }
}

/// Назначение Link-сессии (Шаг 4.5). Responder тегирует при LR-приёме по
/// тому, к какому из наших destination'ов адресован LinkRequest; dispatch
/// link-data маршрутизирует `CONTEXT_NONE` payload: `Delivery` → расшифровать
/// + emit LxmfReceived; `Propagation` → parse `0xC0`-batch + ingest в очередь.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum LinkTargetKind {
    #[default]
    Delivery,
    Propagation,
    /// `CHANNEL-S1`: a Link to a hosted `min.channel` address, or
    /// one we opened to fetch its card. Carries the address, since the
    /// channel key, not the node identity, answers for it.
    Channel {
        dest: [u8; min_identity::ADDRESS_LEN],
    },
}

/// `LINK-PQ-UPGRADE` §3.6: the stage of an upgrade in flight. The I stages
/// and the R stages are disjoint; the role of the session tells which side
/// it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeStage {
    /// I: `ANNOUNCE` sent, waiting for its `ANNOUNCE_ACK`.
    AwaitAck,
    /// R: `ANNOUNCE` admitted, waiting for M1.
    AwaitInit,
    /// I: M1 sent, waiting for M2.
    AwaitResp,
    /// R: M2 sent, waiting for M3.
    AwaitFin,
    /// I: M3 sent, waiting for M4 under the pending `base'`.
    AwaitDone,
}

/// `LINK-PQ-UPGRADE` §3.6 `LinkSecurity`. `Failed` of the design is not a
/// value here: a failed upgrade closes the Link in the same step, so no
/// session is left to carry it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum LinkSecurity {
    /// The classical handshake only; an upgrade may still start.
    #[default]
    Classical,
    /// In quarantine (§3.6 I2).
    Upgrading(UpgradeStage),
    /// The key is `base'`; the peer is proved by both signatures (I4).
    /// Boxed: the identity is ~2 KB, and every session carries this enum.
    Upgraded(Box<min_ratchet::link_upgrade::VerifiedPeer>),
}

/// The upgrade's part of a [`LinkSession`] (§3.6: the state lives in the
/// session). The heavy per-stage crypto state lives in the node's upgrade
/// engine, keyed by `link_id`.
#[derive(Clone, Debug, Default)]
pub struct LinkPq {
    pub security: LinkSecurity,
    /// `TB` of the classical handshake (§3.3). `None` where the session was
    /// not built by it (pre-auth PQ Link, tests).
    pub tb: Option<min_ratchet::link_upgrade::Tb>,
    /// Payload arrived on this Link — any context but keepalive, `LRRTT`,
    /// `LINKCLOSE` and `0x13`, a `LINKIDENTIFY` included (§3.2 item 2). An
    /// `ANNOUNCE` is not admitted after it.
    pub carried_payload: bool,
    /// Rule E (§5.4): the core bound by a classical `LINKIDENTIFY` equals the
    /// core of a configured peer. Evaluated when it is bound; while it holds,
    /// `allow_unstamped` does not apply to uploads on this Link.
    pub classic_peer_core: bool,
    /// R, §16.6 D6: the peer a restore marker on this Link's request named.
    /// The session is resumed on `Upgraded` only if the upgrade proved this
    /// address; it goes with the Link, so a failed upgrade leaves nothing.
    pub restore_peer: Option<[u8; min_identity::ADDRESS_LEN]>,
}

#[derive(Clone, Debug)]
pub struct LinkSession {
    pub link_id: [u8; 16],
    /// SEC-4: session key зануляется при drop сессии (HashMap-evict в `tick`/
    /// `close`, drop регистра). Deref'ится в `&[u8; 64]` / `[u8; 64]` через
    /// `*session.derived_key` для transient-use (Token-конструкция, teardown-
    /// пакет) — Token сам уже zeroize-on-drop (SEC-4 keystone).
    pub derived_key: Zeroizing<[u8; 64]>,
    pub role: LinkRole,
    /// Назначение сессии (delivery vs propagation). Default `Delivery`.
    pub target_kind: LinkTargetKind,
    pub state: LinkState,
    /// Когда состояние стало `Active`.
    pub activated_at: Instant,
    /// Последний входящий пакет (любого типа, в т.ч. keepalive).
    pub last_inbound: Instant,
    /// Последний keepalive отправленный нами (только initiator).
    pub last_keepalive_sent: Option<Instant>,
    /// TASK-233: since when we wait for the peer to answer something we
    /// sent on this Link; cleared by any inbound packet.
    pub awaiting_reply_since: Option<Instant>,
    /// G7 LINK_IDENTIFY: pubkey64 = X25519_pub(32) ‖ Ed25519_pub(32)
    /// инициатора, после успешной верификации входящего IDENTIFY-пакета
    /// (`handle_incoming_link_data` arm `LINKIDENTIFY_CONTEXT`).
    /// `None` пока initiator не идентифицировался (это опциональная RNS-фича;
    /// Link работает и без identify). Mirror python-rns `Link.set_remote_
    /// identity()` (`Link.py:1020-1024`).
    pub verified_identity: Option<[u8; 64]>,
    /// RNS-C2-S3b (LRRTT): измеренный round-trip-time линка в секундах.
    /// Initiator меряет handshake-RTT (`now - LR_sent`) и шлёт его peer'у
    /// LRRTT-пакетом (`Link.py:440`); responder заполняет из входящего LRRTT.
    /// `None` пока не измерен. Потребляется Resource-ретрансмиссией
    /// (`PART_TIMEOUT_FACTOR * rtt` вместо `ASSUMED_RTT`-константы).
    pub rtt: Option<f64>,
    /// SIM-FIND-4: wire-байты LinkProof, отправленного нами как responder.
    /// Дубликат LR с тем же link_id (flood в петлевой топологии) НЕ ре-ключит
    /// сессию — вместо этого ре-шлём байт-идентичный LP (идемпотентность;
    /// заодно лечит потерянный LP). `None` у initiator-сессий. LP = публичные
    /// wire-данные, zeroize не требуется.
    pub responder_lp_wire: Option<Vec<u8>>,
    /// `LINK-CAP-PER-SOURCE`: транспортный адрес, с которого пришёл LR,
    /// породивший эту responder-сессию. `None` у initiator-сессий (Link
    /// подняли мы сами — вытеснять её чужой волей `responder_victim` и так
    /// не станет, `role` фильтрует раньше) и там, где источник не важен.
    /// Единственный потребитель — [`LinkRegistry::responder_victim`]: не
    /// даёт одному источнику вытеснять ЧУЖИЕ сессии, пока у него самого
    /// есть что вытеснить в том же ярусе (Unproven/Proven).
    pub source: Option<TransportAddr>,
    /// `LINK-PQ-UPGRADE`: where this Link stands in the PQ upgrade.
    pub pq: LinkPq,
}

impl LinkSession {
    /// TASK-233, `Link.py::__update_keepalive`: the probe interval of a Link
    /// awaiting a reply, `rtt × KEEPALIVE / KEEPALIVE_MAX_RTT` within
    /// `KEEPALIVE_MIN`..`KEEPALIVE`. An RTT that is not a number (a
    /// responder takes it from the peer's `LRRTT`) keeps `KEEPALIVE`.
    pub fn waiting_keepalive(&self) -> Duration {
        match self.rtt {
            Some(rtt) if rtt.is_finite() => Duration::from_secs_f64(
                (rtt * KEEPALIVE.as_secs_f64() / KEEPALIVE_MAX_RTT)
                    .clamp(KEEPALIVE_MIN.as_secs_f64(), KEEPALIVE.as_secs_f64()),
            ),
            _ => KEEPALIVE,
        }
    }
}

/// Действия, которые должен выполнить caller после `tick`.
#[derive(Clone, PartialEq, Eq)]
pub enum TickAction {
    /// Послать KEEPALIVE-пакет (DataPacket context=0xFA, payload=`encrypt([0xFF])`).
    SendKeepalive { link_id: [u8; 16] },
    /// Послать LINKCLOSE-пакет (DataPacket context=0xFC, payload=encrypt(link_id)).
    /// Сессия удалена из registry — caller должен ОТПРАВИТЬ пакет до того как live_links
    /// мапинг dropнет. `dir` = `tx_dir` нашей роли (S4 anti-reflection): snapshot'им
    /// здесь, т.к. сессия уже выселена из registry к моменту send.
    SendTeardown {
        link_id: [u8; 16],
        derived_key: Zeroizing<[u8; 64]>,
        dir: u8,
    },
}

/// By hand, so that the teardown's Link key stays out of logs.
impl std::fmt::Debug for TickAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SendKeepalive { link_id } => f
                .debug_struct("SendKeepalive")
                .field("link_id", &hex::encode(link_id))
                .finish(),
            Self::SendTeardown { link_id, dir, .. } => f
                .debug_struct("SendTeardown")
                .field("link_id", &hex::encode(link_id))
                .field("dir", dir)
                .finish_non_exhaustive(),
        }
    }
}

/// `RESPONDER-EVICTION-PROOF-IS-ONE-PACKET`: ранг кандидата на вытеснение.
/// Меньший уходит первым; порядок вариантов — часть контракта, поэтому `Ord`
/// выведен, а не написан руками.
///
/// Обе величины ранга ставим МЫ: `activated_at` пишут наши часы при вставке
/// сессии. `last_inbound` в ранг не входит намеренно — это поведение пира, и
/// у responder-сессии её выбирает тот, кто эту сессию завёл. Разбор — в доке
/// [`LinkRegistry::responder_victim`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum VictimRank {
    /// После установки по сессии не пришло ничего. Уходит первой, среди таких
    /// — самая старая.
    Unproven(Instant),
    /// По сессии что-то приходило. Уходит последней, среди таких — самая
    /// поздно установленная (`Reverse` = «свежая раньше старой»).
    Proven(Reverse<Instant>),
}

impl VictimRank {
    fn of(session: &LinkSession) -> Self {
        if session.last_inbound == session.activated_at {
            VictimRank::Unproven(session.activated_at)
        } else {
            VictimRank::Proven(Reverse(session.activated_at))
        }
    }
}

#[derive(Default)]
pub struct LinkRegistry {
    /// Ключ — `link_id` (не адрес): 16 байт.
    sessions: HashMap<[u8; LINK_ID_LEN], LinkSession>,
}

impl LinkRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Зарегистрировать новую сессию (после успешного LR/LP handshake).
    ///
    /// `LINK-COUNT-UNCAPPED`: если новая сессия — **responder**-роль и
    /// непрошеных сессий уже [`MAX_RESPONDER_LINKS`], одна вытесняется, и
    /// возвращается сюда. Caller ОБЯЗАН снять её спутников (`resource_links`,
    /// `bundle_served`, `sync_links`, ratchet-привязку) — иначе кап на реестр
    /// не даёт ничего: карты `node_loop` продолжат расти.
    ///
    /// Возврат `Some` возможен ТОЛЬКО на responder-вставке: исходящие Link'и
    /// заводит наш собственный код, и вытеснять их по чужому LR значило бы
    /// отдать наши сессии тому, кто громче шлёт.
    ///
    /// `#[must_use]` не для красоты: проглоченный возврат = утечка спутников,
    /// которую уже ничто не подберёт. Пусть новые call-сайты перечисляет
    /// компилятор, а не ревью, — ровно так и была пропущена PQ-preauth-дверь.
    #[must_use = "вытесненную сессию обязан прибрать caller (forget_link_satellites)"]
    pub fn insert(&mut self, session: LinkSession) -> Option<LinkSession> {
        let evicted = self
            .responder_victim(&session)
            .and_then(|victim| self.sessions.remove(&victim));
        self.sessions.insert(session.link_id, session);
        evicted
    }

    /// `LINK-COUNT-UNCAPPED`: кого вытеснить ради `incoming`, если непрошеных
    /// сессий уже [`MAX_RESPONDER_LINKS`]. `None` — место есть либо вставка
    /// вообще не увеличивает их число.
    ///
    /// **Вытесняем, а не отказываем.** Отказ в `LinkRequest` по переполнению
    /// сделал бы флуд способом ВЫДАВИТЬ чужие сессии: заняв все слоты, атакующий
    /// закрывал бы узел для всех остальных на те же 725 с. Вытеснение оставляет
    /// узел достижимым всегда, а цена ошибки ограничена: вытесненный пир узнаёт
    /// о смерти Link'а своим же watchdog'ом и поднимает его заново.
    ///
    /// **Жертва — сначала НЕПОДТВЕРЖДЁННАЯ, среди них самая старая.**
    ///
    /// Первая редакция брала просто `min last_inbound` («самая молчащая»), и
    /// посылка под этим была ЛОЖНОЙ — её сняло ревью, а не замер, поэтому она
    /// записана здесь целиком. Рассуждение было: живой Link освежает
    /// `last_inbound` не реже `KEEPALIVE` (360 с), а брошенная сессия только
    /// стареет. Но во время флуда всё наоборот: сессии атакующего создаются
    /// прямо сейчас и потому САМЫЕ СВЕЖИЕ в таблице, а легитимная сессия между
    /// keepalive'ами молчит до 360 с. При 96 LR/с (цена, посчитанная у
    /// [`MAX_RESPONDER_LINKS`]) весь возраст флуд-сессий укладывается в ~2.7 с,
    /// то есть по «самой молчащей» первыми вылетали бы ровно ЛЕГИТИМНЫЕ пиры.
    /// Вытеснение тогда защищало бы доступность не лучше отказа.
    ///
    /// Различитель первого яруса: **приходило ли по сессии хоть что-нибудь
    /// после установки** (`last_inbound != activated_at`). Легитимный Link
    /// поднимают, чтобы им пользоваться, и первый же входящий пакет по нему —
    /// LRRTT инициатора сразу после handshake (`RNS-C2-S3b`, `Link.py:440`) —
    /// переводит сессию в «подтверждённые» за один RTT.
    ///
    /// **`RESPONDER-EVICTION-PROOF-IS-ONE-PACKET`: вторая редакция стояла на
    /// второй непроверенной посылке, и её сняло измерение.** Посылка была
    /// «сессия флуда не присылает НИЧЕГО и остаётся неподтверждённой
    /// навсегда». Она ложна: ключ каждой своей responder-сессии атакующий
    /// держит сам (handshake провёл он), поэтому один keepalive-probe или
    /// LRRTT на сессию помечает её подтверждённой — и **вход в ярус выбирает
    /// он, а не мы**. Второй ярус ранжировал подтверждённые по молчанию, а
    /// сессии флуда самые свежие в таблице ⇒ жертвой снова становился
    /// легитимный пир, молчащий между keepalive'ами до 360 с. Один лишний
    /// пакет на сессию возвращал ровно тот дефект, против которого писалась
    /// первая редакция.
    ///
    /// Поэтому второй ярус больше не смотрит на `last_inbound` вовсе:
    /// поведение пира — та величина, которую атакующий подделывает бесплатно.
    /// Смотрит он на `activated_at`, а его ставим МЫ своими часами в момент
    /// вставки, и подделать его нельзя ничем, кроме времени. Итог:
    ///
    /// 1. если есть неподтверждённые — уходит самая старая из них (у неё было
    ///    больше всего времени себя проявить, и она им не воспользовалась);
    /// 2. если подтверждены все — уходит **самая поздно установленная**.
    ///
    /// Под флудом обе ветки заставляют атакующего вытеснять СОБСТВЕННЫЕ
    /// сессии: они и самые молодые, и (если он молчит) самые свежие
    /// неподтверждённые. Установившаяся сессия переживает шторм любой длины
    /// независимо от того, идёт ли по ней сейчас трафик.
    ///
    /// **Цена названа, а не умолчана.** Плата за второй ярус — «первым пришёл,
    /// первым остался»: пока таблица полна, новый легитимный пир занимает
    /// слот, но и вылетает из него первым, а мёртвую-но-подтверждённую сессию
    /// теперь снимает не вытеснение, а watchdog (`STALE_TIME + STALE_GRACE`
    /// = 725 с). Это осознанный обмен: установившееся состояние (ratchet,
    /// Resource, очередь) дороже нового handshake'а, который пир повторит
    /// сам. Легитимный потолок в 256 непрошеных сессий на порядок выше
    /// замеренного (~32 участника, `GROUP-WIRE-RESOURCE-CUT`), так что в
    /// доброкачественном режиме второй ярус вообще не достижим.
    ///
    /// **Вытесняем, а не отказываем** (см. выше) — тем самым узел остаётся
    /// достижимым, а не запирается на 725 с первым же, кто занял все слоты.
    ///
    /// Ничья разводится по `link_id`, а НЕ порядком обхода `HashMap`: обход
    /// недетерминирован (`SIM-FIND-2` — OsRng узла меняет его между прогонами),
    /// и вытеснение по нему было бы невоспроизводимо.
    /// `LINK-CAP-PER-SOURCE`: внутри яруса (Unproven/Proven — какой из них
    /// вытесняется, решает всё то же правило, что и раньше), жертва
    /// предпочтительно берётся из ТОГО ЖЕ источника, что и `incoming`, а не
    /// глобально худшая по ярусу. Источник узнаёт про самого себя первым:
    /// под флудом с одного адреса атакующий вытесняет СВОИ ЖЕ более старые
    /// сессии, а чужой (легитимный, другого адреса) источник этот ярус не
    /// трогает, пока у атакующего есть что вытеснить в нём самому. Ровно тот
    /// же принцип, каким второй ярус уже защищён от «атакующий вытесняет
    /// легитимного» — здесь он применён по источнику, а не только по рангу.
    /// Глобальное правило — fallback ровно для первой сессии нового
    /// источника, когда вытеснять у него самого ещё нечего.
    fn responder_victim(&self, incoming: &LinkSession) -> Option<[u8; LINK_ID_LEN]> {
        // Ре-вставка уже известного link_id (идемпотентный дубль LR) число
        // сессий не растит — вытеснять не за что.
        if incoming.role != LinkRole::Responder || self.sessions.contains_key(&incoming.link_id) {
            return None;
        }
        // Один проход: и счёт непрошеных, и поиск жертвы (глобальной И
        // «свой источник»). Отдельный кэшированный счётчик пришлось бы
        // синхронизировать ещё в `tick` и `close` — лишний источник
        // рассинхрона, а `n` здесь ограничен самим капом.
        let mut live = 0usize;
        let mut victim: Option<([u8; LINK_ID_LEN], VictimRank)> = None;
        let mut own_source_victim: Option<([u8; LINK_ID_LEN], VictimRank)> = None;
        for (link_id, s) in self.sessions.iter() {
            if s.role != LinkRole::Responder {
                continue;
            }
            live += 1;
            let rank = VictimRank::of(s);
            let better = victim.is_none_or(|(vid, vrank)| (rank, *link_id) < (vrank, vid));
            if better {
                victim = Some((*link_id, rank));
            }
            if s.source == incoming.source {
                let own_better =
                    own_source_victim.is_none_or(|(vid, vrank)| (rank, *link_id) < (vrank, vid));
                if own_better {
                    own_source_victim = Some((*link_id, rank));
                }
            }
        }
        if live < MAX_RESPONDER_LINKS {
            return None;
        }
        // «Свой источник» бьёт глобальную жертву, только если он нашёлся в
        // ТОМ ЖЕ ярусе — иначе пришлось бы вытеснять Proven ради Unproven-
        // флуда (или наоборот), что развязывает уже принятый порядок ярусов.
        match (victim, own_source_victim) {
            (Some((_, vrank)), Some((oid, orank)))
                if std::mem::discriminant(&orank) == std::mem::discriminant(&vrank) =>
            {
                Some(oid)
            }
            _ => victim.map(|(link_id, _)| link_id),
        }
    }

    /// `LINK-COUNT-UNCAPPED`: сколько сейчас непрошеных (responder) сессий.
    /// Отдельно от [`Self::len`]: под капом ходят только они.
    pub fn responder_len(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| s.role == LinkRole::Responder)
            .count()
    }

    pub fn get(&self, link_id: &[u8; 16]) -> Option<&LinkSession> {
        self.sessions.get(link_id)
    }

    /// Достать session key для decrypt'а incoming пакета.
    pub fn derived_key(&self, link_id: &[u8; 16]) -> Option<Zeroizing<[u8; 64]>> {
        self.sessions.get(link_id).map(|s| s.derived_key.clone())
    }

    /// G7: проставить verified identity (pubkey64) после успешного verify
    /// LINK_IDENTIFY proof'а. Идемпотентно: повторный identify с тем же
    /// pubkey64 = no-op; с другим = перезапись (caller должен решать, нужно ли
    /// логировать смену).
    ///
    /// Returns whether the core was bound (`LINK-PQ-UPGRADE` §5.4): `false`
    /// for an unknown Link and for a Link in `Upgrading` or `Upgraded` — a
    /// classical core never overwrites a PQ-proved one, and the quarantine
    /// does not let one in mid-upgrade. `LinkIdentified` is emitted from this
    /// result, so the event means "the core is bound".
    pub fn note_identified(&mut self, link_id: &[u8; 16], pubkey64: [u8; 64]) -> bool {
        let Some(s) = self.sessions.get_mut(link_id) else {
            return false;
        };
        if s.pq.security != LinkSecurity::Classical {
            return false;
        }
        s.verified_identity = Some(pubkey64);
        true
    }

    /// `LINK-PQ-UPGRADE` §3.6 I4: the peer an upgrade proved — `Some` only in
    /// `Upgraded`. Peer rights are read from here and nowhere else.
    pub fn verified_peer(
        &self,
        link_id: &[u8; 16],
    ) -> Option<&min_ratchet::link_upgrade::VerifiedPeer> {
        match &self.sessions.get(link_id)?.pq.security {
            LinkSecurity::Upgraded(peer) => Some(peer.as_ref()),
            _ => None,
        }
    }

    /// `LINK-PQ-UPGRADE`: the upgrade state of a Link.
    pub fn security(&self, link_id: &[u8; 16]) -> Option<&LinkSecurity> {
        self.sessions.get(link_id).map(|s| &s.pq.security)
    }

    /// `LINK-PQ-UPGRADE` §3.6: the Link is in quarantine at `stage`. Refused on
    /// an upgraded Link (I1: one upgrade per Link); `false` also for an
    /// unknown one.
    pub fn set_upgrading(&mut self, link_id: &[u8; 16], stage: UpgradeStage) -> bool {
        let Some(s) = self.sessions.get_mut(link_id) else {
            return false;
        };
        if matches!(s.pq.security, LinkSecurity::Upgraded(_)) {
            return false;
        }
        s.pq.security = LinkSecurity::Upgrading(stage);
        true
    }

    /// `LINK-PQ-UPGRADE` §5.3 item 2, the registry's half of the switch: the
    /// key becomes `base'`, `verified_identity` the PQ-proved core (§5.4),
    /// and the state `Upgraded`. The old key is zeroized as its `Zeroizing`
    /// is dropped. `false` if the Link is gone or not upgrading.
    pub fn upgrade(
        &mut self,
        link_id: &[u8; 16],
        base: &[u8; 64],
        peer: min_ratchet::link_upgrade::VerifiedPeer,
    ) -> bool {
        let Some(s) = self.sessions.get_mut(link_id) else {
            return false;
        };
        if !matches!(s.pq.security, LinkSecurity::Upgrading(_)) {
            return false;
        }
        s.derived_key = Zeroizing::new(*base);
        s.verified_identity = Some(peer.identity.to_bytes());
        s.pq.classic_peer_core = false;
        s.pq.security = LinkSecurity::Upgraded(Box::new(peer));
        true
    }

    /// §16.6 D6: hold the restore of `peer` until this Link is upgraded.
    /// `false` for an unknown Link.
    pub fn defer_restore(
        &mut self,
        link_id: &[u8; 16],
        peer: [u8; min_identity::ADDRESS_LEN],
    ) -> bool {
        let Some(s) = self.sessions.get_mut(link_id) else {
            return false;
        };
        s.pq.restore_peer = Some(peer);
        true
    }

    /// `LINK-PQ-UPGRADE` §3.2 item 2: payload arrived on this Link.
    pub fn note_payload(&mut self, link_id: &[u8; 16]) {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.pq.carried_payload = true;
        }
    }

    /// Rule E (§5.4): the classically bound core of this Link is a configured
    /// peer's core.
    pub fn note_classic_peer_core(&mut self, link_id: &[u8; 16]) {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.pq.classic_peer_core = true;
        }
    }

    /// Rule E (§5.4): whether the stamp exception is withheld on this Link.
    /// Only a classical binding counts; an upgraded Link's core is PQ-proved.
    pub fn classic_peer_core(&self, link_id: &[u8; 16]) -> bool {
        self.sessions.get(link_id).is_some_and(|s| {
            s.pq.classic_peer_core && !matches!(s.pq.security, LinkSecurity::Upgraded(_))
        })
    }

    /// G7: вытащить verified pubkey64 инициатора по link_id (`None` если не
    /// идентифицировался ИЛИ link не найден).
    pub fn verified_identity(&self, link_id: &[u8; 16]) -> Option<[u8; 64]> {
        self.sessions.get(link_id).and_then(|s| s.verified_identity)
    }

    /// RNS-C2-S3b: записать измеренный RTT (сек) для линка. Возвращает `true`
    /// если сессия найдена. Идемпотентно (последнее значение побеждает —
    /// LRRTT шлётся однократно после establish, mirror `Link.py:440`).
    pub fn note_rtt(&mut self, link_id: &[u8; 16], rtt: f64) -> bool {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.rtt = Some(rtt);
            true
        } else {
            false
        }
    }

    /// RNS-C2-S3b: измеренный RTT (сек) линка (`None` если не измерен ИЛИ
    /// link не найден). Потребляется Resource-ретрансмиссией.
    pub fn rtt(&self, link_id: &[u8; 16]) -> Option<f64> {
        self.sessions.get(link_id).and_then(|s| s.rtt)
    }

    /// Отметить что мы получили валидный пакет на этот link (любой context: data, keepalive).
    /// Обновляет `last_inbound`; `Stale`-сессию возвращает в `Active` (mirror
    /// `Link.py:983-984` — любой inbound оживляет STALE-link). `Closed` не
    /// оживляет. Возвращает `true` если сессия найдена.
    pub fn note_inbound(&mut self, link_id: &[u8; 16], at: Instant) -> bool {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.last_inbound = at;
            s.awaiting_reply_since = None;
            if s.state == LinkState::Stale {
                s.state = LinkState::Active;
            }
            true
        } else {
            false
        }
    }

    /// TASK-233: we sent on this Link something the peer answers (a 1-1
    /// message waits for its delivery ACK). Until a packet comes back, an
    /// initiator probes on the scale of the Link's RTT, so a peer that
    /// restarted and forgot the Link is found out in seconds, not in 725 s.
    /// An idle Link keeps the long keepalive: probes on a Link that carries
    /// nothing cost the narrow channel more than they save (measured in the
    /// task file). The first send of a wait sets the mark; later ones keep it.
    pub fn note_awaiting_reply(&mut self, link_id: &[u8; 16], at: Instant) {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.awaiting_reply_since.get_or_insert(at);
        }
    }

    /// Отметить что мы отправили keepalive (вызывать после реального send).
    pub fn note_keepalive_sent(&mut self, link_id: &[u8; 16], at: Instant) {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.last_keepalive_sent = Some(at);
        }
    }

    /// Принудительно закрыть link (явный teardown пользователем / получен LINKCLOSE
    /// от peer'а). Удаляет из registry, возвращает сессию для финального send.
    pub fn close(&mut self, link_id: &[u8; 16]) -> Option<LinkSession> {
        self.sessions.remove(link_id)
    }

    /// Один тик watchdog'а. Вызывать каждые `WATCHDOG_MAX_SLEEP`.
    ///
    /// Логика:
    /// 1. **Active**, тишина ≥ `STALE_TIME` → `Stale`.
    /// 2. **Active**, initiator + тишина ≥ `KEEPALIVE` + давно не слали keepalive
    ///    → `SendKeepalive`.
    /// 3. **Stale**, тишина ≥ `STALE_TIME + STALE_GRACE` → `SendTeardown` + remove.
    ///
    /// TASK-233: an initiator awaiting a reply uses
    /// [`LinkSession::waiting_keepalive`] for `KEEPALIVE` and twice it for
    /// `STALE_TIME`, and counts the quiet from the later of its last inbound
    /// packet and the send it waits on.
    pub fn tick(&mut self, now: Instant) -> Vec<TickAction> {
        let mut actions = Vec::new();
        let mut to_remove: Vec<[u8; LINK_ID_LEN]> = Vec::new();

        for (link_id, s) in self.sessions.iter_mut() {
            let waiting = s
                .awaiting_reply_since
                .filter(|_| s.role == LinkRole::Initiator);
            let (keepalive, quiet_from) = match waiting {
                Some(sent) => (s.waiting_keepalive(), sent.max(s.last_inbound)),
                None => (KEEPALIVE, s.last_inbound),
            };
            let stale_time = keepalive * STALE_FACTOR;
            let since_inbound = now.saturating_duration_since(quiet_from);

            match s.state {
                LinkState::Active => {
                    // Initiator: actively send keepalive когда долго тихо
                    // и мы давно не слали свой keepalive.
                    if s.role == LinkRole::Initiator && since_inbound >= keepalive {
                        let last_ka = s.last_keepalive_sent.unwrap_or(s.activated_at);
                        if now.saturating_duration_since(last_ka.max(quiet_from)) >= keepalive {
                            actions.push(TickAction::SendKeepalive { link_id: *link_id });
                        }
                    }

                    if since_inbound >= stale_time {
                        s.state = LinkState::Stale;
                    }
                }
                LinkState::Stale => {
                    if since_inbound >= stale_time + STALE_GRACE {
                        actions.push(TickAction::SendTeardown {
                            link_id: *link_id,
                            derived_key: s.derived_key.clone(),
                            dir: s.role.tx_dir(),
                        });
                        to_remove.push(*link_id);
                    }
                }
                LinkState::Closed => {
                    to_remove.push(*link_id);
                }
            }
        }

        for link_id in to_remove {
            self.sessions.remove(&link_id);
        }

        actions
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

/// Построить KEEPALIVE-пакет: DataPacket(LINK, context=0xFA, payload=`wrap(encrypt([0xFF]))`).
/// SEC-11: type-enforced 256 — Link session key всегда 64 байта (X25519+HKDF).
/// Payload запечатан `seal_link` (Link AEAD, anti-downgrade через suite-tag).
/// `Result` сохранён сурджично для совместимости call-сайтов; ветка `Err`
/// недостижима по конструкции `&[u8; 64]`.
pub fn build_keepalive_packet(
    link_id: [u8; 16],
    derived_key: &[u8; 64],
) -> Result<DataPacket, min_crypto::TokenError> {
    // Probe (0xFF) шлёт ТОЛЬКО initiator ⇒ dir=Initiator.
    build_keepalive_with(
        link_id,
        derived_key,
        min_crypto::LINK_DIR_INITIATOR,
        KEEPALIVE_PROBE,
    )
}

/// Построить keepalive-ОТВЕТ (echo, payload `0xFE`): responder шлёт его
/// initiator'у на каждый probe `0xFF` — иначе у initiator'а `last_inbound`
/// не освежается и живой link уходит в STALE. Mirror `Link.py:1149-1153`.
pub fn build_keepalive_reply_packet(
    link_id: [u8; 16],
    derived_key: &[u8; 64],
) -> Result<DataPacket, min_crypto::TokenError> {
    // Echo-reply (0xFE) шлёт ТОЛЬКО responder ⇒ dir=Responder.
    build_keepalive_with(
        link_id,
        derived_key,
        min_crypto::LINK_DIR_RESPONDER,
        KEEPALIVE_REPLY,
    )
}

/// WIRE-CRYPTO-2 S4: keepalive payload через `seal_link` (flags=0, без ratchet).
/// `dir` = роль отправителя данного payload'а.
fn build_keepalive_with(
    link_id: [u8; 16],
    derived_key: &[u8; 64],
    dir: u8,
    payload: u8,
) -> Result<DataPacket, min_crypto::TokenError> {
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &[payload]);
    Ok(DataPacket::new_for_link(link_id, cipher, CONTEXT_KEEPALIVE))
}

/// RNS-C2-S3b: построить LRRTT-пакет (initiator → responder, `Link.py:440`).
/// Payload = msgpack-f64 измеренного handshake-RTT (сек), encrypt'нутый через
/// `seal_link` (dir=Initiator — LRRTT шлёт ТОЛЬКО initiator), context=0xFE.
pub fn build_lrrtt_packet(link_id: [u8; 16], derived_key: &[u8; 64], rtt: f64) -> DataPacket {
    let cipher = min_crypto::seal_link(
        derived_key,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        0,
        &encode_rtt(rtt),
    );
    DataPacket::new_for_link(link_id, cipher, LRRTT_CONTEXT)
}

/// `PKT-F10d` G1: построить REQUEST-пакет поверх живого Link.
///
/// Mirror `RNS.Link.request` (`Link.py:489-497`): payload = umsgpack
/// `[time, path_hash16, data]`, контекст `0x09`. Возвращает `(пакет,
/// request_id)`; `request_id = truncated_hash(packed)` — тот же хеш, который
/// посчитает по этим байтам отвечающий, поэтому сверка ответа не требует
/// договорённостей сверх формата.
///
/// `dir` — `tx_dir` отправителя: запрос шлёт кто угодно из двух сторон
/// (клиент — ноде), поэтому роль здесь параметр, а не константа как у
/// keepalive-probe.
pub fn build_request_packet(
    link_id: [u8; 16],
    derived_key: &[u8; 64],
    dir: u8,
    time_s: f64,
    path_hash: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    data: Option<Vec<u8>>,
) -> (DataPacket, [u8; min_packet::request::TRUNCATED_HASH_LEN]) {
    let packed = min_packet::request::Request {
        time_s,
        path_hash,
        data,
    }
    .pack();
    let request_id = min_packet::request::truncated_hash(&packed);
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &packed);
    (
        DataPacket::new_for_link(link_id, cipher, min_packet::request::REQUEST_CONTEXT),
        request_id,
    )
}

/// `PKT-F10d` G1: построить RESPONSE-пакет (`Link.py:897-899`, контекст `0x0A`).
pub fn build_response_packet(
    link_id: [u8; 16],
    derived_key: &[u8; 64],
    dir: u8,
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    response: Option<Vec<u8>>,
) -> DataPacket {
    let packed = min_packet::request::Response {
        request_id,
        response,
    }
    .pack();
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &packed);
    DataPacket::new_for_link(link_id, cipher, min_packet::request::RESPONSE_CONTEXT)
}

/// G7 initiator-side helper: построить LINKIDENTIFY-пакет.
///
/// Mirror python-rns `Link.identify()` (`Link.py:459-475`):
/// ```text
/// signed_data = link_id ‖ pubkey64
/// signature   = Ed25519(sign_key, signed_data)
/// proof_data  = pubkey64 ‖ signature                  // 128 байт plaintext
/// packet      = DataPacket(LINK, context=LINKIDENTIFY=0xFB,
///                          payload=wrap(encrypt(proof_data)))
/// ```
///
/// `me.public_bytes()` = `X25519_pub(32) ‖ Ed25519_pub(32)` (mirror
/// `Identity.py:730-734`). Подписываем `link_id ‖ pubkey64` Ed25519-ключом
/// инициатора, and seal it with the Link AEAD (`min_crypto::link::seal_link`).
///
/// Receiver вызовет `IdentifyProof::unpack(plaintext).verify(&link_id)` и
/// при успехе — `note_identified(link_id, pubkey64)`.
pub fn build_identify_packet(
    link_id: [u8; LINK_ID_LEN],
    derived_key: &[u8; 64],
    me: &min_identity::PrivateIdentity,
) -> Result<DataPacket, min_crypto::TokenError> {
    let pubkey64 = me.public_bytes();
    let mut signed = [0u8; LINK_ID_LEN + 64];
    signed[..LINK_ID_LEN].copy_from_slice(&link_id);
    signed[LINK_ID_LEN..].copy_from_slice(&pubkey64);
    let signature = me.sign(&signed);
    let proof = IdentifyProof {
        pubkey64,
        signature,
    };
    let plain = proof.pack();
    // IDENTIFY шлёт ТОЛЬКО initiator ⇒ dir=Initiator.
    let cipher = min_crypto::seal_link(
        derived_key,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        0,
        &plain,
    );
    Ok(DataPacket::new_for_link(
        link_id,
        cipher,
        LINKIDENTIFY_CONTEXT,
    ))
}

/// Построить LINKCLOSE-пакет: DataPacket(LINK, context=0xFC, payload=wrap(encrypt(link_id))).
/// Receiver unwrap'ит + decrypt'ит и проверит `plaintext == link_id` (proof владения session key).
/// SEC-11: type-enforced 256 — Link session key всегда 64 байта (X25519+HKDF).
/// Payload запечатан `seal_link` (Link AEAD).
/// `Result` сохранён сурджично для совместимости call-сайтов; ветка `Err`
/// недостижима по конструкции `&[u8; 64]`.
pub fn build_linkclose_packet(
    link_id: [u8; 16],
    derived_key: &[u8; 64],
    dir: u8,
) -> Result<DataPacket, min_crypto::TokenError> {
    // Закрыть link может любая сторона ⇒ `dir` = tx_dir НАШЕЙ роли (caller).
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &link_id);
    Ok(DataPacket::new_for_link(link_id, cipher, CONTEXT_LINKCLOSE))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `link_id` из порядкового номера: 16 сессий одной пачки должны быть
    /// различимы, а порядок байт — предсказуем (ничья капа разводится по
    /// `link_id`, и тест обязан знать ожидаемого победителя).
    fn link_id_of(n: u16) -> [u8; LINK_ID_LEN] {
        let mut link_id = [0u8; LINK_ID_LEN];
        link_id[..2].copy_from_slice(&n.to_be_bytes());
        link_id
    }

    fn session_of(n: u16, role: LinkRole, last_inbound: Instant) -> LinkSession {
        session_of_source(n, role, last_inbound, None)
    }

    /// `LINK-CAP-PER-SOURCE`: то же самое, но с явным источником — только
    /// он и отличает флуд-сессии одного источника от другого в тестах.
    fn session_of_source(
        n: u16,
        role: LinkRole,
        last_inbound: Instant,
        source: Option<TransportAddr>,
    ) -> LinkSession {
        LinkSession {
            link_id: link_id_of(n),
            derived_key: Zeroizing::new([0xCD; 64]),
            role,
            target_kind: LinkTargetKind::Delivery,
            state: LinkState::Active,
            activated_at: last_inbound,
            last_inbound,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source,
            pq: Default::default(),
        }
    }

    /// Реестр, забитый responder-сессиями ровно до потолка. `n`-я молчит тем
    /// дольше, чем меньше `n` (у нулевой `last_inbound == t0`).
    fn registry_at_cap(t0: Instant) -> LinkRegistry {
        let mut reg = LinkRegistry::new();
        for n in 0..MAX_RESPONDER_LINKS as u16 {
            let _ = reg.insert(session_of(
                n,
                LinkRole::Responder,
                t0 + Duration::from_secs(n as u64),
            ));
        }
        reg
    }

    fn make_session(role: LinkRole, at: Instant) -> LinkSession {
        LinkSession {
            link_id: [0xAB; 16],
            derived_key: Zeroizing::new([0xCD; 64]),
            role,
            target_kind: LinkTargetKind::Delivery,
            state: LinkState::Active,
            activated_at: at,
            last_inbound: at,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
        }
    }

    /// An initiator's session of RTT 0.1 s: its probe interval while it
    /// waits is 0.1 × 360 / 1.75 ≈ 20.6 s.
    fn fast_session(role: LinkRole, at: Instant) -> (LinkSession, Duration) {
        let mut session = make_session(role, at);
        session.rtt = Some(0.1);
        (session, Duration::from_secs_f64(0.1 * 360.0 / 1.75))
    }

    fn has_keepalive(actions: &[TickAction]) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, TickAction::SendKeepalive { .. }))
    }

    fn has_teardown(actions: &[TickAction]) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, TickAction::SendTeardown { .. }))
    }

    /// TASK-233: a Link that carries nothing keeps the 360 s keepalive
    /// however fast it is — probes on an idle Link cost the narrow channel.
    #[test]
    fn an_idle_fast_link_keeps_the_long_keepalive() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let (session, fast) = fast_session(LinkRole::Initiator, t0);
        let _ = reg.insert(session);
        assert!(!has_keepalive(&reg.tick(t0 + fast * 3)));
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
        assert!(has_keepalive(&reg.tick(t0 + KEEPALIVE)));
    }

    /// TASK-233: an initiator that sent something after 300 s of quiet and
    /// hears nothing probes one RTT-scaled interval after the send, goes
    /// stale at two and tears down `STALE_GRACE` later — counted from the
    /// send, not from the old quiet.
    #[test]
    fn a_link_awaiting_a_reply_probes_on_the_scale_of_its_rtt() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let (session, fast) = fast_session(LinkRole::Initiator, t0);
        let _ = reg.insert(session);
        let sent = t0 + Duration::from_secs(300);
        reg.note_awaiting_reply(&[0xAB; 16], sent);

        assert!(reg.tick(sent + Duration::from_millis(1)).is_empty());
        assert!(!has_keepalive(
            &reg.tick(sent + fast - Duration::from_millis(1))
        ));
        assert!(has_keepalive(&reg.tick(sent + fast)));
        reg.note_keepalive_sent(&[0xAB; 16], sent + fast);
        let _ = reg.tick(sent + fast * 2);
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);
        assert!(has_teardown(&reg.tick(sent + fast * 2 + STALE_GRACE)));
        assert!(reg.is_empty());
    }

    /// TASK-233: any packet back ends the wait; the Link returns to the
    /// long keepalive.
    #[test]
    fn an_inbound_packet_ends_the_wait() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let (session, fast) = fast_session(LinkRole::Initiator, t0);
        let _ = reg.insert(session);
        reg.note_awaiting_reply(&[0xAB; 16], t0);
        reg.note_inbound(&[0xAB; 16], t0 + Duration::from_secs(1));
        assert!(!has_keepalive(&reg.tick(t0 + fast * 3)));
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
    }

    /// TASK-233: a responder does not probe (as in `Link.py`), so its wait
    /// changes nothing: a lost answer must not tear a healthy Link down.
    #[test]
    fn a_responder_awaiting_a_reply_keeps_the_long_timers() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let (session, fast) = fast_session(LinkRole::Responder, t0);
        let _ = reg.insert(session);
        reg.note_awaiting_reply(&[0xAB; 16], t0);
        assert!(reg.tick(t0 + fast * 3).is_empty());
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
    }

    /// The probe interval stays between `KEEPALIVE_MIN` and `KEEPALIVE`; an
    /// RTT that is not a number keeps the long one.
    #[test]
    fn the_waiting_interval_stays_between_its_floor_and_its_ceiling() {
        let t0 = Instant::now();
        let with = |rtt| LinkSession {
            rtt,
            ..make_session(LinkRole::Initiator, t0)
        };
        assert_eq!(with(Some(0.001)).waiting_keepalive(), KEEPALIVE_MIN);
        assert_eq!(with(Some(-1.0)).waiting_keepalive(), KEEPALIVE_MIN);
        assert_eq!(with(Some(1.75)).waiting_keepalive(), KEEPALIVE);
        assert_eq!(with(Some(1e300)).waiting_keepalive(), KEEPALIVE);
        for rtt in [None, Some(f64::NAN), Some(f64::INFINITY)] {
            assert_eq!(with(rtt).waiting_keepalive(), KEEPALIVE, "{rtt:?}");
        }
    }

    fn upgraded_peer() -> min_ratchet::link_upgrade::VerifiedPeer {
        let id = min_identity::PrivateIdentity::generate();
        min_ratchet::link_upgrade::VerifiedPeer {
            address: [0x5E; min_identity::ADDRESS_LEN],
            identity: id.public(),
        }
    }

    /// `LINK-PQ-UPGRADE` §5.4: a classical `LINKIDENTIFY` binds on a classical
    /// Link, and is refused in `Upgrading` and `Upgraded` — the refusal leaves
    /// `verified_identity` as it was. Counterfactual 9 (binding in `Upgraded`)
    /// turns the last two arms red.
    #[test]
    fn note_identified_binds_only_on_a_classical_link() {
        let t0 = Instant::now();
        let core = [0x77; 64];
        let mut reg = LinkRegistry::new();
        let link_id = [0xAB; 16];

        let _ = reg.insert(make_session(LinkRole::Responder, t0));
        assert!(reg.note_identified(&link_id, core), "classical: bound");
        assert_eq!(reg.verified_identity(&link_id), Some(core));

        for security in [
            LinkSecurity::Upgrading(UpgradeStage::AwaitInit),
            LinkSecurity::Upgraded(Box::new(upgraded_peer())),
        ] {
            let mut session = make_session(LinkRole::Responder, t0);
            session.verified_identity = Some([0x11; 64]);
            session.pq.security = security.clone();
            let _ = reg.insert(session);
            assert!(
                !reg.note_identified(&link_id, core),
                "{security:?}: refused"
            );
            assert_eq!(
                reg.verified_identity(&link_id),
                Some([0x11; 64]),
                "{security:?}: the bound core is untouched"
            );
        }
        assert!(!reg.note_identified(&[0xEE; 16], core), "unknown Link");
    }

    /// §3.6 I4: `verified_peer` is `Some` only in `Upgraded`; rule E reads a
    /// classical binding only.
    #[test]
    fn verified_peer_and_rule_e_follow_the_link_security() {
        let t0 = Instant::now();
        let link_id = [0xAB; 16];
        let peer = upgraded_peer();
        for (security, want_peer) in [
            (LinkSecurity::Classical, None),
            (LinkSecurity::Upgrading(UpgradeStage::AwaitFin), None),
            (
                LinkSecurity::Upgraded(Box::new(peer.clone())),
                Some(peer.clone()),
            ),
        ] {
            let mut reg = LinkRegistry::new();
            let mut session = make_session(LinkRole::Responder, t0);
            session.pq.security = security.clone();
            let _ = reg.insert(session);
            reg.note_classic_peer_core(&link_id);
            assert_eq!(
                reg.verified_peer(&link_id).cloned(),
                want_peer,
                "{security:?}"
            );
            assert_eq!(
                reg.classic_peer_core(&link_id),
                want_peer.is_none(),
                "{security:?}: rule E applies to a classical binding only"
            );
        }
    }

    #[test]
    fn fresh_active_session_no_actions_in_first_tick() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        let actions = reg.tick(t0);
        assert!(actions.is_empty());
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
    }

    #[test]
    fn initiator_emits_keepalive_after_silence() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        // Через KEEPALIVE (360s) тишины → keepalive должен быть отправлен.
        let t1 = t0 + KEEPALIVE;
        let actions = reg.tick(t1);
        assert_eq!(
            actions,
            vec![TickAction::SendKeepalive {
                link_id: [0xAB; 16]
            }]
        );
    }

    #[test]
    fn responder_never_emits_keepalive() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Responder, t0));

        // Через KEEPALIVE — responder НЕ шлёт keepalive (только initiator).
        let actions = reg.tick(t0 + KEEPALIVE);
        assert!(actions.is_empty());
    }

    #[test]
    fn note_inbound_resets_silence_window() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        // t0 + 200s — пришёл пакет, reset.
        let t_msg = t0 + Duration::from_secs(200);
        assert!(reg.note_inbound(&[0xAB; 16], t_msg));

        // t0 + 500s — не было бы keepalive (потому что last_inbound = t0+200,
        // не t0; 500 - 200 = 300 < 360 = KEEPALIVE).
        let actions = reg.tick(t0 + Duration::from_secs(500));
        assert!(actions.is_empty());
    }

    #[test]
    fn after_stale_time_transitions_to_stale_no_action_yet() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        // t0 + STALE_TIME (720s) — STALE состояние, но teardown ещё нет.
        let t_stale = t0 + STALE_TIME;
        let actions = reg.tick(t_stale);
        // Initiator успеет ещё разок попытаться keepalive до stale (because both branches run).
        // Главное: state стал Stale.
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);
        // SendTeardown ещё нет (grace не прошёл).
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, TickAction::SendTeardown { .. })),
            "{actions:?}"
        );
    }

    #[test]
    fn after_stale_grace_emits_teardown_and_removes() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Responder, t0));

        // Сначала пройдём через STALE.
        reg.tick(t0 + STALE_TIME);
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);

        // Затем через STALE_GRACE → teardown.
        let actions = reg.tick(t0 + STALE_TIME + STALE_GRACE);
        let teardowns: Vec<_> = actions
            .iter()
            .filter_map(|a| match a {
                TickAction::SendTeardown { link_id, .. } => Some(*link_id),
                _ => None,
            })
            .collect();
        assert_eq!(teardowns, vec![[0xAB; 16]]);
        // Сессия удалена.
        assert!(reg.is_empty());
    }

    #[test]
    fn note_inbound_revives_stale_session() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Responder, t0));

        // Тишина STALE_TIME → Stale.
        reg.tick(t0 + STALE_TIME);
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);

        // Любой inbound до teardown → обратно Active (Link.py:983-984).
        assert!(reg.note_inbound(&[0xAB; 16], t0 + STALE_TIME + Duration::from_secs(1)));
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);

        // И teardown по старому таймеру больше не случается.
        let actions = reg.tick(t0 + STALE_TIME + STALE_GRACE);
        assert!(actions.is_empty(), "{actions:?}");
    }

    #[test]
    fn explicit_close_removes_session() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));
        assert_eq!(reg.len(), 1);

        let removed = reg.close(&[0xAB; 16]);
        assert!(removed.is_some());
        assert!(reg.is_empty());
    }

    #[test]
    fn note_keepalive_sent_postpones_next_keepalive() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        // t0 + KEEPALIVE → отправляем keepalive
        let t1 = t0 + KEEPALIVE;
        let actions = reg.tick(t1);
        assert_eq!(actions.len(), 1);
        reg.note_keepalive_sent(&[0xAB; 16], t1);

        // t0 + KEEPALIVE + 100s — рано для следующего (last_keepalive_sent = t1,
        // ещё 360s не прошло).
        let actions = reg.tick(t1 + Duration::from_secs(100));
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, TickAction::SendKeepalive { .. })),
            "{actions:?}"
        );

        // t0 + 2 * KEEPALIVE — снова пора. Но! к этому времени уже since_inbound = 720s = STALE_TIME,
        // так что мы попадём в STALE без emit'а keepalive. Проверяем что state стал Stale.
        let _ = reg.tick(t0 + KEEPALIVE * 2);
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);
    }

    // --- `LINK-COUNT-UNCAPPED`: потолок непрошеных сессий ---

    #[test]
    fn responder_sessions_stop_at_the_cap_instead_of_growing_without_bound() {
        let t0 = Instant::now();
        let mut reg = registry_at_cap(t0);
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

        // Ещё десять LR подряд: каждый вытесняет ровно одну сессию, и размер
        // реестра не меняется НИ НА ОДНУ. До капа здесь росло линейно.
        for n in 0..10u16 {
            let evicted = reg.insert(session_of(
                1000 + n,
                LinkRole::Responder,
                t0 + Duration::from_secs(10_000 + n as u64),
            ));
            assert!(
                evicted.is_some(),
                "на полном реестре вставка обязана вытеснить (n={n})"
            );
            assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
        }
        assert_eq!(reg.len(), MAX_RESPONDER_LINKS);
    }

    #[test]
    fn the_evicted_responder_is_the_oldest_unproven_one_not_an_arbitrary_one() {
        let t0 = Instant::now();
        let mut reg = registry_at_cap(t0);

        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                t0 + Duration::from_secs(99_999),
            ))
            .expect("реестр полон ⇒ кап сработал");

        // Нулевая молчит дольше всех (last_inbound == t0) — она и уходит.
        assert_eq!(evicted.link_id, link_id_of(0));
        assert!(reg.get(&link_id_of(0)).is_none(), "жертва снята с реестра");
        assert!(
            reg.get(&link_id_of(1)).is_some(),
            "вторая по молчанию обязана остаться — вытесняем ОДНУ, не пачку"
        );
        assert!(reg.get(&link_id_of(9999)).is_some(), "новая сессия принята");
    }

    #[test]
    fn a_tie_on_silence_is_broken_by_link_id_not_by_hashmap_traversal_order() {
        // Все сессии с ОДНИМ `last_inbound`: разрешать ничью порядком обхода
        // `HashMap` нельзя — он недетерминирован (`SIM-FIND-2`), и жертва
        // менялась бы от прогона к прогону. Пять независимых реестров обязаны
        // назвать одну и ту же.
        let victims: Vec<[u8; LINK_ID_LEN]> = (0..5)
            .map(|_| {
                let t0 = Instant::now();
                let mut reg = LinkRegistry::new();
                for n in 1..=MAX_RESPONDER_LINKS as u16 {
                    let _ = reg.insert(session_of(n, LinkRole::Responder, t0));
                }
                reg.insert(session_of(9999, LinkRole::Responder, t0))
                    .expect("кап сработал")
                    .link_id
            })
            .collect();

        assert_eq!(
            victims
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            1,
            "жертва обязана быть воспроизводима: {victims:?}"
        );
        assert_eq!(
            victims[0],
            link_id_of(1),
            "при ничьей уходит меньший link_id"
        );
    }

    #[test]
    fn a_session_that_carried_traffic_outlives_a_flood_of_fresher_silent_ones() {
        // Регрессия на ЛОЖНУЮ посылку первой редакции: жертву выбирали по
        // `min last_inbound`, а во время флуда сессии атакующего — самые
        // СВЕЖИЕ, и вылетал ровно легитимный пир. Здесь легитимная сессия
        // старая (last_inbound давно), но подтверждённая: по ней приходил
        // трафик. Флуд-сессии моложе её на часы — и уходить обязаны они.
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();

        // Легитимная: установлена в t0, входящий пришёл на секунду позже
        // (LRRTT инициатора) ⇒ last_inbound != activated_at.
        let mut proven = session_of(1, LinkRole::Responder, t0);
        proven.last_inbound = t0 + Duration::from_secs(1);
        let _ = reg.insert(proven);

        // Потолок добираем «тихими» сессиями, каждая СВЕЖЕЕ легитимной.
        let flood_base = t0 + Duration::from_secs(3600);
        for n in 2..=MAX_RESPONDER_LINKS as u16 {
            let _ = reg.insert(session_of(
                n,
                LinkRole::Responder,
                flood_base + Duration::from_secs(n as u64),
            ));
        }
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                flood_base + Duration::from_secs(99_999),
            ))
            .expect("реестр полон ⇒ кап сработал");

        // Ушла самая старая НЕПОДТВЕРЖДЁННАЯ (n=2), а не самая молчащая (n=1).
        assert_eq!(evicted.link_id, link_id_of(2));
        assert!(
            reg.get(&link_id_of(1)).is_some(),
            "сессия, по которой шёл трафик, обязана пережить флуд"
        );
    }

    #[test]
    fn with_every_session_proven_the_victim_is_the_latest_established_one() {
        // Вторая ветка политики: неподтверждённых нет — жертва выбирается по
        // МОМЕНТУ УСТАНОВКИ, а не по молчанию.
        //
        // Сцена разводит две оси НАВСТРЕЧУ друг другу, иначе тест зеленел бы
        // при обеих политиках: `n`-я установлена тем позже, чем больше `n`,
        // а молчит тем дольше, чем `n` МЕНЬШЕ. Прежний порядок («самая
        // молчащая») назвал бы жертвой `n=0`, нынешний — `n=MAX-1`.
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();
        for n in 0..MAX_RESPONDER_LINKS as u16 {
            let activated = t0 + Duration::from_secs(n as u64);
            let mut s = session_of(n, LinkRole::Responder, activated);
            // Каждая что-то приняла ⇒ подтверждена.
            s.last_inbound = activated + Duration::from_secs(1 + n as u64);
            let _ = reg.insert(s);
        }

        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                t0 + Duration::from_secs(99_999),
            ))
            .expect("кап сработал");

        assert_eq!(
            evicted.link_id,
            link_id_of(MAX_RESPONDER_LINKS as u16 - 1),
            "уходит самая поздно установленная, а не самая молчащая"
        );
        assert!(
            reg.get(&link_id_of(0)).is_some(),
            "самая молчащая — она же самая старая — обязана остаться"
        );
    }

    #[test]
    fn one_extra_packet_per_session_no_longer_picks_the_victim() {
        // `RESPONDER-EVICTION-PROOF-IS-ONE-PACKET`: сцена из разбора строки.
        // Порядок вытеснения управлялся снаружи — атакующий помечал свои
        // сессии «подтверждёнными» ОДНИМ лишним пакетом на сессию, после чего
        // второй ярус ранжировал по молчанию, и самой молчащей оказывалась
        // легитимная сессия, молчащая между keepalive'ами до 360 с.
        //
        // Различитель прямой: обе руки отличаются РОВНО тем, послал ли флуд
        // по одному пакету. Молчащая рука — соседний тест
        // `a_session_that_carried_traffic_outlives_a_flood_of_fresher_silent_ones`.
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();

        // Легитимная: установлена в t0, LRRTT инициатора пришёл через
        // секунду ⇒ подтверждена, дальше молчит.
        let mut legit = session_of(1, LinkRole::Responder, t0);
        legit.last_inbound = t0 + Duration::from_secs(1);
        let _ = reg.insert(legit);

        // Флуд часом позже: каждая сессия шлёт РОВНО ОДИН пакет сразу после
        // handshake'а — ключ сессии у атакующего свой, `note_inbound`
        // достижим штатно.
        let flood_base = t0 + Duration::from_secs(3600);
        for n in 2..=MAX_RESPONDER_LINKS as u16 {
            let activated = flood_base + Duration::from_millis(n as u64);
            let mut s = session_of(n, LinkRole::Responder, activated);
            s.last_inbound = activated + Duration::from_millis(1);
            let _ = reg.insert(s);
        }
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

        let newest = MAX_RESPONDER_LINKS as u16;
        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                flood_base + Duration::from_secs(1),
            ))
            .expect("реестр полон ⇒ кап сработал");

        assert_eq!(
            evicted.link_id,
            link_id_of(newest),
            "жертва обязана быть самой поздней сессией флуда, а не легитимной"
        );
        assert!(
            reg.get(&link_id_of(1)).is_some(),
            "легитимную сессию нельзя вытеснить лишним пакетом атакующего"
        );
    }

    #[test]
    fn a_flood_from_one_source_evicts_its_own_sessions_not_a_quiet_stranger() {
        // `LINK-CAP-PER-SOURCE`: контрфакт на «резерв слотов». Без source-aware
        // предпочтения глобальная жертва в Unproven-ярусе — самая старая
        // неподтверждённая сессия ВООБЩЕ, и легитимный молчащий пир (B),
        // установившийся раньше флуда, вылетал бы первым, хотя ничего не
        // натворил. С предпочтением источник A вытесняет СВОИ ЖЕ более старые
        // неподтверждённые сессии, пока они у него есть.
        let addr_a = TransportAddr::Tcp("10.0.0.1:4242".parse().unwrap());
        let addr_b = TransportAddr::Tcp("10.0.0.2:4242".parse().unwrap());
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();

        // B: единственная сессия легитимного, другого источника — самая
        // старая неподтверждённая в таблице (last_inbound == activated_at).
        let _ = reg.insert(session_of_source(1, LinkRole::Responder, t0, Some(addr_b)));

        // Флуд с A: все Unproven, все моложе B, добираем до потолка минус 1.
        let flood_base = t0 + Duration::from_secs(3600);
        for n in 2..=MAX_RESPONDER_LINKS as u16 {
            let activated = flood_base + Duration::from_secs(n as u64);
            let _ = reg.insert(session_of_source(
                n,
                LinkRole::Responder,
                activated,
                Some(addr_a),
            ));
        }
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

        // Реестр полон ⇒ ещё одна сессия того же A вытесняет.
        let evicted = reg
            .insert(session_of_source(
                9999,
                LinkRole::Responder,
                flood_base + Duration::from_secs(99_999),
                Some(addr_a),
            ))
            .expect("кап сработал");

        assert_eq!(
            evicted.source,
            Some(addr_a),
            "жертва обязана быть из ТОГО ЖЕ источника, что и флуд, а не B"
        );
        assert!(
            reg.get(&link_id_of(1)).is_some(),
            "молчащий пир другого источника не должен пострадать от чужого флуда"
        );
    }

    #[test]
    fn our_own_initiator_links_are_never_evicted_by_a_stranger_link_request() {
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();
        // Три НАШИХ исходящих Link'а, молчащих дольше всех в реестре.
        for n in 0..3u16 {
            let _ = reg.insert(session_of(n, LinkRole::Initiator, t0));
        }
        for n in 100..(100 + MAX_RESPONDER_LINKS as u16) {
            let _ = reg.insert(session_of(
                n,
                LinkRole::Responder,
                t0 + Duration::from_secs(1 + n as u64),
            ));
        }

        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                t0 + Duration::from_secs(99_999),
            ))
            .expect("непрошеных ровно потолок ⇒ кап сработал");

        // Жертва — responder, ХОТЯ наши initiator'ы молчат дольше: иначе
        // чужой флуд выдавливал бы наши собственные сессии.
        assert_eq!(evicted.role, LinkRole::Responder);
        for n in 0..3u16 {
            assert!(
                reg.get(&link_id_of(n)).is_some(),
                "наш исходящий Link {n} обязан пережить чужой LR"
            );
        }
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
        assert_eq!(reg.len(), MAX_RESPONDER_LINKS + 3);
    }

    #[test]
    fn an_initiator_link_evicts_nobody_even_with_responders_at_the_cap() {
        let t0 = Instant::now();
        let mut reg = registry_at_cap(t0);

        let evicted = reg.insert(session_of(9999, LinkRole::Initiator, t0));

        // Потолок считает ТОЛЬКО непрошеные сессии — наш исходящий Link
        // проходит поверх него и никого не трогает.
        assert!(evicted.is_none());
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
        assert_eq!(reg.len(), MAX_RESPONDER_LINKS + 1);
    }

    #[test]
    fn re_inserting_a_known_link_id_at_the_cap_evicts_nobody() {
        let t0 = Instant::now();
        let mut reg = registry_at_cap(t0);

        // Идемпотентный дубль LR (`SIM-FIND-4`) числа сессий не растит —
        // вытеснять не за что.
        let evicted = reg.insert(session_of(
            5,
            LinkRole::Responder,
            t0 + Duration::from_secs(50_000),
        ));

        assert!(evicted.is_none());
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
        assert!(reg.get(&link_id_of(0)).is_some(), "самая молчащая цела");
    }

    /// TASK-213: a teardown action carries the Link key; its `Debug` must
    /// not print it.
    #[test]
    fn teardown_debug_does_not_print_the_link_key() {
        let action = TickAction::SendTeardown {
            link_id: [1; 16],
            derived_key: [0xAB; 64].into(),
            dir: 0,
        };
        let shown = format!("{action:?}");
        assert!(!shown.contains("171"), "key bytes in Debug: {shown}");
        assert!(shown.contains("SendTeardown"));
    }
}
