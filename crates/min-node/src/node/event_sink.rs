// SPDX-License-Identifier: Apache-2.0
//! Полосы событий узла (`EventSink`) и отправка в них.
//!
//! Вынесено из `node.rs`. Единственное расширение видимости здесь — `emit`:
//! родитель и его тест-модуль зовут её снаружи этого модуля.

use super::*;

#[derive(Clone)]
pub struct EventSink {
    events: mpsc::Sender<NodeEvent>,
    receipts: Option<mpsc::UnboundedSender<NodeEvent>>,
    /// PROD-OBS-CRASH Part 2: общие счётчики. По умолчанию свежий Arc
    /// (тесты/CLI его игнорируют); production инъектит общий из `NodeApi`
    /// через [`EventSink::with_metrics`] ⇒ FFI snapshot'ит те же значения.
    metrics: Arc<Metrics>,
    /// TASK-209: the open roster-invite questions, which bound how many
    /// prompts remote owners put in the unbounded reliable lane.
    roster_prompts: Arc<std::sync::Mutex<crate::roster_prompts::RosterPrompts>>,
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
            roster_prompts: Default::default(),
        }
    }

    /// Test/CLI-конструктор: одна наблюдаемая полоса. Reliable-события
    /// падают в неё же ⇒ существующие ассерты на `SendReceipt` целы.
    pub fn test(events: mpsc::Sender<NodeEvent>) -> Self {
        Self {
            events,
            receipts: None,
            metrics: Arc::new(Metrics::default()),
            roster_prompts: Default::default(),
        }
    }

    /// Инъекция общих счётчиков (production: один Arc на процесс из `NodeApi`).
    /// Builder, чтобы не менять сигнатуры `new`/`test` (тест-конструкции целы).
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// TASK-209: may `owner`'s invite to `roster_id` raise a prompt at
    /// `now_ms`? A repeat and a refusal are counted.
    pub(crate) fn admit_roster_prompt(
        &self,
        owner: [u8; ADDRESS_LEN],
        roster_id: [u8; 16],
        now_ms: i64,
        held: impl Fn(&[u8; 16]) -> bool,
    ) -> crate::roster_prompts::RosterPrompt {
        use crate::roster_prompts::RosterPrompt;
        let verdict = self
            .roster_prompts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(owner, roster_id, now_ms, held);
        match verdict {
            RosterPrompt::Ask => {}
            RosterPrompt::Repeat => {
                self.metrics
                    .roster_invite_repeat
                    .fetch_add(1, Ordering::Relaxed);
            }
            RosterPrompt::Refused => {
                self.metrics
                    .roster_invite_refused
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        verdict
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

    /// `RES-INCOMING-UNCAPPED`: отказы принять входящий Resource, по причинам.
    /// Три числа одним вызовом ровно потому, что приходят они из одного
    /// `RouterOut` и врозь разъехались бы по сайтам.
    pub fn note_resource_rx_refused(&self, oversize: u64, sessions: u64, bytes: u64, global: u64) {
        if oversize == 0 && sessions == 0 && bytes == 0 && global == 0 {
            return;
        }
        self.metrics
            .resource_rx_refused_oversize
            .fetch_add(oversize, Ordering::Relaxed);
        self.metrics
            .resource_rx_refused_sessions
            .fetch_add(sessions, Ordering::Relaxed);
        self.metrics
            .resource_rx_refused_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        self.metrics
            .resource_rx_refused_global
            .fetch_add(global, Ordering::Relaxed);
    }

    /// `LINK-BUDGET-PRODUCT`: последнее значение `GlobalRxBudget::drift`.
    /// `store`, не `fetch_add`: интересно текущее число расхождений поля с
    /// картой, а не их сумма за жизнь узла.
    pub fn note_resource_budget_drift(&self, drift: u64) {
        self.metrics
            .resource_rx_budget_drift
            .store(drift, Ordering::Relaxed);
    }

    /// `LINK-BUDGET-PRODUCT`: входящие Resource'ы, ДОШЕДШИЕ до `accept`.
    ///
    /// Пара к [`Self::note_resource_rx_refused`]: без неё ноль отказов не
    /// отличить от «до потолка никто не дошёл».
    pub fn note_resource_rx_accepted(&self, accepted: u64) {
        if accepted == 0 {
            return;
        }
        self.metrics
            .resource_rx_accepted
            .fetch_add(accepted, Ordering::Relaxed);
    }

    /// `LINK-BUDGET-PRODUCT`: зафиксировать текущие суммы по ВСЕМ Link'ам как
    /// кандидатов в пики.
    ///
    /// `fetch_max`, а не `store`, по той же причине, что у
    /// [`Self::note_prop_delivery_inflight`]: снимок в конце прогона показал
    /// бы последнее значение — обычно ноль, сессии разошлись.
    ///
    /// Оба числа сразу и одним вызовом: врозь они разъехались бы по сайтам, а
    /// смысл строки бэклога именно в том, что их надо читать рядом.
    pub fn note_resource_rx_footprint(&self, markup_bytes: usize, declared_bytes: usize) {
        self.metrics
            .resource_rx_markup_bytes_max
            .fetch_max(markup_bytes as u64, Ordering::Relaxed);
        self.metrics
            .resource_rx_declared_bytes_max
            .fetch_max(declared_bytes as u64, Ordering::Relaxed);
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

    /// P0: ЧУЖОЙ announce погашен до verify — SEC-10 per-source лимитером
    /// либо (с `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING` verify-budget)
    /// узловым `AnnounceVerifyBudget`. Обе причины ведут в один и тот же
    /// hold, поэтому и счётчик один: разбор по причине — в trace-логе.
    pub fn note_announce_rx_rate_limited(&self) {
        self.metrics
            .announce_rx_rate_limited
            .fetch_add(1, Ordering::Relaxed);
    }

    /// P0: НАШ announce не ушёл в эфир — полосовой кап
    /// (`ANNOUNCE-CAP-HIT-NOT-COUNTED`).
    pub fn note_announce_tx_capped(&self) {
        self.metrics
            .announce_tx_capped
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

    /// `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: офлайн-плечо не собралось —
    /// записать ПРИЧИНУ.
    ///
    /// Один метод на все пять намеренно, а не пять методов: вызывающих у
    /// `offline_target` двое (истечение establish-TTL и delivery-тик), и
    /// разложение, собранное на каждом из них отдельно, разъехалось бы на
    /// первой новой причине — ровно как разъехались бы две копии самого
    /// `offline_target`, о чём сказано в его доке.
    ///
    /// `pub(crate)`, а не `pub`: [`OfflineDecline`] — внутренний тип узла, и
    /// снаружи причина отказа читается из снапшота числами, а не вариантом.
    pub(crate) fn note_offline_decline(&self, why: OfflineDecline) {
        let field = match why {
            OfflineDecline::NoNode => &self.metrics.offline_seal_no_node,
            OfflineDecline::NodeUnreachable => &self.metrics.offline_seal_node_unreachable,
            OfflineDecline::NodeDeclines => &self.metrics.offline_seal_node_declines,
            OfflineDecline::RecipientUnknown => &self.metrics.offline_seal_recipient_unknown,
            OfflineDecline::NoPrekey => &self.metrics.offline_seal_no_prekey,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: зафиксировать текущее число Link'ов
    /// доставки, ждущих `LinkProof`, как кандидата в пик.
    ///
    /// `fetch_max`, а не `store`: снимок в конце прогона иначе показал бы
    /// последнее значение (обычно ноль — очередь слилась), то есть отвечал бы
    /// не на тот вопрос. Пик переживает слив.
    pub(crate) fn note_prop_delivery_inflight(&self, links: usize, total: usize) {
        self.metrics
            .prop_delivery_links_inflight_max
            .fetch_max(links as u64, Ordering::Relaxed);
        self.metrics
            .prop_delivery_inflight_max
            .fetch_max(total as u64, Ordering::Relaxed);
    }

    /// `PROP-FANOUT-CAP-FLAKE`: a delivery pass found `n` envelopes queued
    /// and not in flight.
    pub(crate) fn note_prop_delivery_eligible(&self, n: usize) {
        self.metrics
            .prop_delivery_pass_eligible_max
            .fetch_max(n as u64, Ordering::Relaxed);
    }

    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: столько конвертов проход не начал —
    /// упёрся в потолок.
    pub(crate) fn note_prop_delivery_deferred(&self, n: u64) {
        self.metrics
            .prop_delivery_deferred_max
            .fetch_max(n, Ordering::Relaxed);
    }

    /// `PROP-PEER-SYNC-INSTRUMENT`: исход одного приёма конверта на ноде.
    ///
    /// Один метод на все три входа приёма (Resource, одиночный пакет,
    /// link-пакет) по той же причине, что у [`Self::note_offline_decline`]:
    /// разложение, собранное на каждом входе отдельно, разъехалось бы на
    /// первой новой причине. Исходы без своего поля не считаются — см.
    /// [`Metrics::prop_ingest_stored`].
    pub(crate) fn note_propagation_ingest(&self, outcome: crate::propagation::IngestOutcome) {
        use crate::propagation::{IngestOutcome, UploadReject};
        let field = match outcome {
            IngestOutcome::Stored => &self.metrics.prop_ingest_stored,
            IngestOutcome::Duplicate => &self.metrics.prop_ingest_duplicate,
            IngestOutcome::Rejected(UploadReject::InvalidStamp) => {
                &self.metrics.prop_ingest_refused_stamp
            }
            IngestOutcome::Rejected(UploadReject::NotAdmitted) => {
                &self.metrics.prop_ingest_refused_admission
            }
            // Перечислены поимённо, а не `_`: новая причина отказа обязана
            // получить решение «считать ли её», и спросит о нём компилятор.
            IngestOutcome::Rejected(
                UploadReject::InvalidData | UploadReject::QueueFull | UploadReject::Throttled,
            )
            | IngestOutcome::NodeFault => return,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// `PROP-PEER-SYNC-DRIVER`: одно решение драйвера синка с пиром.
    ///
    /// Один метод на все имена (тот же приём, что у
    /// [`Self::note_propagation_ingest`]): новая ветка драйвера обязана
    /// получить решение «каким счётчиком она видна», и спросит о нём
    /// компилятор, а не ревьюер.
    pub(crate) fn note_peer_sync(&self, counter: crate::peer_sync::PeerSyncCounter) {
        use crate::peer_sync::PeerSyncCounter as C;
        let m = &self.metrics;
        let field = match counter {
            C::Started => &m.prop_peer_sync_started,
            C::NoPath => &m.prop_peer_no_path,
            C::LinkFailed => &m.prop_peer_link_failed,
            C::BodySent => &m.prop_peer_bodies_sent,
            C::BodyAccepted => &m.prop_peer_bodies_accepted,
            C::BodyRefused => &m.prop_peer_bodies_refused,
            C::Throttled => &m.prop_peer_throttled,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// `PROP-OFFER-WIRE`: one decision of the offer phase.
    ///
    /// One method over all the names, for the reason [`Self::note_peer_sync`]
    /// gives: a new branch of the phase has to be told which counter it is
    /// visible under, and the compiler asks it, not a reviewer.
    ///
    /// Two of the names carry a number rather than an event — how many ids
    /// were offered, how many came back wanted — because the question the
    /// phase has to answer is "what did it cost against what it saved", and
    /// that is an amount, not a count of rounds.
    pub(crate) fn note_peer_offer(&self, counter: crate::prop_offer::OfferCounter) {
        use crate::prop_offer::OfferCounter as C;
        let m = &self.metrics;
        let (field, by) = match counter {
            C::Sent => (&m.prop_peer_offers_sent, 1),
            C::Offered(n) => (&m.prop_peer_offer_ids, u64::from(n)),
            C::Wanted(n) => (&m.prop_peer_offer_wanted, u64::from(n)),
            C::Empty => (&m.prop_peer_offer_empty, 1),
            C::Refused => (&m.prop_peer_offer_refused, 1),
            C::Timeout => (&m.prop_peer_offer_timeout, 1),
            C::Served => (&m.prop_peer_offers_served, 1),
            C::Denied => (&m.prop_peer_offers_denied, 1),
        };
        field.fetch_add(by, Ordering::Relaxed);
    }

    /// TASK-170 §3.0: one counter of the bundle relay.
    pub fn note_bundle_relay(&self, counter: crate::bundle_relay::RelayCounter) {
        use crate::bundle_relay::RelayCounter as C;
        let m = &self.metrics;
        let field = match counter {
            C::CachedAsked => &m.bundle_cached_asked,
            C::CachedBound => &m.bundle_cached_bound,
            C::PartBFuture => &m.bundle_part_b_future,
            C::PartBRollback => &m.bundle_part_b_rollback,
            C::CacheRefusedFull => &m.bundle_cache_refused_full,
            C::BusySent => &m.bundle_busy_sent,
            C::BusyHeard => &m.bundle_busy_heard,
            C::MemberAsked => &m.bundle_member_asked,
        };
        field.fetch_add(1, Ordering::Relaxed);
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

    /// `QUEUE-1`: отправка выброшена глубиной очереди К ОДНОМУ пиру
    /// (`MAX_BLOCKED_SENDS_PER_PEER`) — «этот собеседник шумит».
    pub fn note_opportunistic_dropped_queue_full(&self) {
        self.metrics
            .opportunistic_dropped_queue_full
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .opportunistic_dropped_overflow
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `GROUP-SIZE-CEILING-IS-SILENT`: одно групповое управляющее сообщение
    /// не выписано, потому что артефакт перерос поле-носитель.
    pub fn note_group_meta_refused_over_cap(&self) {
        self.metrics
            .group_meta_refused_over_cap
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5: a live group message did not open; counted by kind.
    pub fn note_group_decrypt_failed(&self, err: &min_ratchet::RatchetError) {
        use min_ratchet::{DecryptFailure, RatchetError};
        let counter = match err {
            RatchetError::Decrypt(DecryptFailure::TooFarPast) => {
                &self.metrics.group_decrypt_failed_past
            }
            RatchetError::Decrypt(DecryptFailure::TooFarFuture) => {
                &self.metrics.group_decrypt_failed_future
            }
            RatchetError::Decrypt(DecryptFailure::WrongEpoch) => {
                &self.metrics.group_decrypt_failed_epoch
            }
            _ => &self.metrics.group_decrypt_failed_other,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5: one MLS generation spent on a group message.
    pub fn note_group_mls_encrypted(&self) {
        self.metrics
            .group_mls_encrypted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §9: a live group message for a group not held, dropped.
    pub fn note_group_msg_unknown_group(&self) {
        self.metrics
            .group_msg_unknown_group
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-245: `n` group copies parked on a storage node, or lost on
    /// the way there.
    pub(crate) fn note_group_parked(&self, parked: bool, n: usize) {
        let counter = if parked {
            &self.metrics.group_parked_on_node
        } else {
            &self.metrics.group_park_lost
        };
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// TASK-245: a member's copy dropped at the sender for want of a path.
    pub fn note_group_fanout_no_path(&self) {
        self.metrics
            .group_fanout_no_path
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-256: a new cut refused, the reassembly buffers all taken.
    pub fn note_group_frag_refused_full(&self, refused: u64) {
        self.metrics
            .group_frag_refused_full
            .fetch_add(refused, Ordering::Relaxed);
    }

    /// TASK-170 §5: the dedup set pushed out an entry younger than
    /// `GROUP_CATCHUP_MAX_AGE_MS`.
    pub fn note_group_dedup_mem_evicted_young(&self) {
        self.metrics
            .group_dedup_mem_evicted_young
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5 step 1: a catch-up for another dest, dropped.
    pub fn note_group_catchup_wrong_dest(&self) {
        self.metrics
            .group_catchup_wrong_dest
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5 step 2: a catch-up message too old, dropped.
    pub fn note_group_catchup_stale(&self) {
        self.metrics
            .group_catchup_stale
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-245 step 4: `n` catch-up messages a node kept, taken past the
    /// dedup set's age.
    pub(crate) fn note_group_catchup_past_dedup(&self, n: usize) {
        self.metrics
            .group_catchup_past_dedup
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    /// TASK-170 §5 step 3: a catch-up for a group not held, dropped.
    pub fn note_group_catchup_unheld(&self) {
        self.metrics
            .group_catchup_unheld
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5: held catch-ups pushed out, by what decided the victim.
    pub(crate) fn note_group_catchup_held_evicted(
        &self,
        evictions: crate::catchup_hold::HoldEvictions,
    ) {
        let m = &self.metrics;
        m.group_catchup_held_evicted_stranger
            .fetch_add(evictions.stranger, Ordering::Relaxed);
        m.group_catchup_held_evicted_share
            .fetch_add(evictions.share, Ordering::Relaxed);
        m.group_catchup_held_evicted_age
            .fetch_add(evictions.age, Ordering::Relaxed);
    }

    /// TASK-170 §5: held catch-ups expired unreleased.
    pub fn note_group_catchup_held_expired_ttl(&self, count: usize) {
        self.metrics
            .group_catchup_held_expired_ttl
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-170 §5: held catch-ups dropped with a group this node left.
    pub fn note_group_catchup_held_expired_left(&self, count: usize) {
        self.metrics
            .group_catchup_held_expired_left
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-170 §3.2–§3.3, §6: one pair transfer or ack event.
    pub(crate) fn note_pair(&self, counter: crate::pair_intake::PairCounter) {
        use crate::pair_intake::{PairCounter as C, PairRefusal as R};
        use min_ratchet::pair_registry::SenderTrust as T;
        let m = &self.metrics;
        let field = match counter {
            C::Refused(R::BindRejected) => &m.pair_bind_rejected,
            C::Refused(R::TooOld) => &m.pair_refused_too_old,
            C::Refused(R::InFuture) => &m.pair_refused_in_future,
            C::Refused(R::Blocked) => &m.pair_refused_blocked,
            C::Refused(R::Collision) => &m.pair_id_collision,
            C::Refused(R::Older) => &m.pair_refused_older,
            C::Refused(R::Full) => &m.inbound_pair_refused_full,
            C::Evicted(T::Stranger) => &m.inbound_pair_evicted_stranger,
            C::Evicted(T::CoMember) => &m.inbound_pair_evicted_co_member,
            C::Evicted(T::Contact) => &m.inbound_pair_evicted_contact,
            C::LegacyEpoch => &m.pair_refused_legacy_epoch,
            C::Unverified => &m.pair_refused_unverified,
            C::Held => &m.pair_held,
            C::AckSentLink => &m.pair_ack_sent_link,
            C::AckSentSingle => &m.pair_ack_sent_single,
            C::AckThrottled => &m.pair_ack_throttled,
            C::AliveSent => &m.pair_alive_sent,
            C::AliveThrottled => &m.pair_alive_throttled,
            C::AliveTaken => &m.pair_alive_taken,
            C::ReackSentLink => &m.pair_reack_sent_link,
            C::CarryLinkRaised => &m.pair_carry_link_raised,
            C::CarrySentDirect => &m.pair_carry_sent_direct,
            C::CarrySentNode => &m.pair_carry_sent_node,
            C::CarryLost => &m.pair_carry_lost,
            C::CarryWaiting => &m.pair_carry_waiting,
            C::AckConfirmed => &m.pair_ack_confirmed,
            C::AckUnmatched => &m.pair_ack_unmatched,
            C::EnvelopeOpened => &m.pair_envelope_opened,
            C::EnvelopeUnknownPair => &m.pair_envelope_unknown_pair,
            C::EnvelopeSourceMismatch => &m.pair_envelope_source_mismatch,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §7.3: what a record in the proof registry gave way, and the
    /// bytes it holds after.
    pub(crate) fn note_unproven(&self, recorded: &crate::pair_proof::Recorded, bytes: usize) {
        let m = &self.metrics;
        m.pair_unproven_evicted
            .fetch_add(recorded.evicted as u64, Ordering::Relaxed);
        m.pair_unproven_evicted_bytes
            .fetch_add(recorded.evicted_bytes as u64, Ordering::Relaxed);
        if recorded.overflow {
            m.pair_unproven_overflow.fetch_add(1, Ordering::Relaxed);
        }
        self.set_unproven_bytes(bytes);
    }

    /// TASK-170 §7.3: `count` of one outcome of the dead-pair verdict.
    pub(crate) fn note_resend(&self, counter: crate::pair_proof::ResendCounter, count: usize) {
        use crate::pair_proof::ResendCounter as R;
        let m = &self.metrics;
        let field = match counter {
            R::Dead => &m.pair_dead,
            R::Resent => &m.pair_resent,
            R::SpkStale => &m.pair_spk_stale,
            R::DroppedGroup => &m.pair_resend_dropped_group,
            R::DroppedMember => &m.pair_resend_dropped_member,
        };
        field.fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-220: `count` of one outcome of a lost group message.
    pub(crate) fn note_group_nack(&self, counter: crate::group_nack::NackCounter, count: usize) {
        use crate::group_nack::NackCounter as N;
        let m = &self.metrics;
        let field = match counter {
            N::Named => &m.group_nack_named,
            N::Unnamed => &m.group_nack_unnamed,
            N::Resent => &m.group_nack_resent,
            N::Refused => &m.group_nack_refused,
        };
        field.fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-170 §7.3: the unique resend bytes the proof registry holds.
    pub(crate) fn set_unproven_bytes(&self, bytes: usize) {
        self.metrics
            .pair_unproven_bytes
            .store(bytes as u64, Ordering::Relaxed);
    }

    /// TASK-170 §3.0: the epoch of the own prekey slot part B carries now.
    pub(crate) fn set_own_prekey_epoch(&self, epoch: u64) {
        self.metrics
            .own_prekey_epoch
            .store(epoch, Ordering::Relaxed);
    }

    /// TASK-170 §7.1: `count` sends of one kind in the bundle wait.
    pub(crate) fn note_bundle_wait(&self, counter: crate::pair_wait::WaitCounter, count: usize) {
        use crate::pair_wait::WaitCounter as W;
        let m = &self.metrics;
        let field = match counter {
            W::Queued => &m.needs_bundle_queued,
            W::Released => &m.needs_bundle_released,
            W::DroppedTtl => &m.needs_bundle_dropped_ttl,
            W::DroppedCap => &m.needs_bundle_dropped_cap,
            W::DroppedGroup => &m.needs_bundle_dropped_group,
            W::DroppedMember => &m.needs_bundle_dropped_member,
            W::CatchupTooLarge => &m.group_catchup_too_large,
        };
        field.fetch_add(count as u64, Ordering::Relaxed);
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
    /// TASK-177: a 1-1 session dropped for a rolled-back peer.
    pub(crate) fn note_ratchet_stale_sender(&self) {
        self.metrics
            .ratchet_stale_sender
            .fetch_add(1, Ordering::Relaxed);
    }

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

    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: адресный гейт приёмника погасил
    /// data-пакет (адресован не нам).
    pub fn note_data_dropped_not_our_dest(&self) {
        self.metrics
            .data_dropped_not_our_dest
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: Link-data погашена — живой
    /// сессии с таким `link_id` нет.
    pub fn note_link_data_dropped_no_session(&self) {
        self.metrics
            .link_data_dropped_no_session
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: pre-Link PQ-фрагмент отвергнут
    /// DoS-guard'ом.
    pub fn note_preauth_fragment_dropped_guard(&self) {
        self.metrics
            .preauth_fragment_dropped_guard
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `LP-FORGED-DROPS-PENDING-HANDSHAKE`: `LinkProof` не сошёлся подписью с
    /// pending-записью — запись сохранена, наружу ничего не сказано.
    pub fn note_link_proof_verify_rejected(&self) {
        self.metrics
            .link_proof_verify_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: собранный pre-auth
    /// PQ-LR остался без ответа — бюджет окна исчерпан.
    pub fn note_pq_respond_budget_exhausted(&self) {
        self.metrics
            .pq_respond_budget_exhausted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `LINK-PQ-UPGRADE` §9: one counter, one reason. The reason arrives as a
    /// parameter, so a new one is a new variant rather than a new method.
    pub fn note_link_pq(&self, counter: crate::link_pq::LinkPqCounter) {
        self.note_link_pq_n(counter, 1);
    }

    /// [`Self::note_link_pq`] for `n` occurrences at once (the quarantine of a
    /// Resource context reports its drops per routed packet).
    pub fn note_link_pq_n(&self, counter: crate::link_pq::LinkPqCounter, n: u64) {
        use crate::link_pq::{LinkPqCounter as C, LinkPqFailure as F};
        if n == 0 {
            return;
        }
        let m = &self.metrics;
        let field = match counter {
            C::UpgradeStarted => &m.link_pq_upgrade_started,
            C::UpgradeOk => &m.link_pq_upgrade_ok,
            C::AnnounceNotAdmitted => &m.link_pq_announce_not_admitted,
            C::AnnounceResent => &m.link_pq_announce_resent,
            C::Failed(F::AnnounceUnacked) => &m.link_pq_failed_announce_unacked,
            C::Failed(F::AckMismatch) => &m.link_pq_failed_ack_mismatch,
            C::Failed(F::Timeout) => &m.link_pq_failed_timeout,
            C::Failed(F::ResourceRx) => &m.link_pq_failed_resource_rx,
            C::Failed(F::Codec) => &m.link_pq_failed_codec,
            C::Failed(F::NoCommonVersion) => &m.link_pq_failed_no_common_version,
            C::Failed(F::ClaimMismatch) => &m.link_pq_failed_claim_mismatch,
            C::Failed(F::BadResponderSig) => &m.link_pq_failed_bad_responder_sig,
            C::Failed(F::ResponderAddrMismatch) => &m.link_pq_failed_responder_addr_mismatch,
            C::Failed(F::BadInitiatorSig) => &m.link_pq_failed_bad_initiator_sig,
            C::Failed(F::Aead) => &m.link_pq_failed_aead,
            C::Failed(F::DegenerateX25519) => &m.link_pq_failed_degenerate_x25519,
            C::Failed(F::BudgetAnon) => &m.link_pq_failed_budget_anon,
            C::Failed(F::BudgetPeer) => &m.link_pq_failed_budget_peer,
            C::Failed(F::BudgetKnown) => &m.link_pq_failed_budget_known,
            C::Failed(F::BudgetAnonGlobal) => &m.link_pq_failed_budget_anon_global,
            C::Failed(F::BudgetKnownGlobal) => &m.link_pq_failed_budget_known_global,
            C::Failed(F::LinkClosed) => &m.link_pq_failed_link_closed,
            C::Failed(F::PeerUnknown) => &m.link_pq_peer_unknown,
            C::ResponderKeyInline => &m.link_pq_responder_key_inline,
            C::ClaimUnverifiable => &m.link_pq_claim_unverifiable,
            C::TicketUnknown => &m.link_pq_ticket_unknown,
            C::TicketKnown => &m.link_pq_ticket_known,
            C::ClaimBad => &m.link_pq_claim_bad,
            C::QuarantineDrop => &m.link_pq_quarantine_drops,
            C::UnopenedAfterSwitch => &m.link_pq_unopened_after_switch,
            C::ClassicRatchetDrop => &m.link_pq_classic_ratchet_drop,
            C::RestorePeerMismatch => &m.link_pq_restore_peer_mismatch,
            C::IdentifyPeerCoreClassic => &m.link_identify_peer_core_classic,
            C::StaleDuplicate => &m.link_pq_stale_duplicate,
            C::M1LenConflict => &m.link_pq_m1_len_conflict,
        };
        field.fetch_add(n, Ordering::Relaxed);
    }

    /// `LINK-PQ-UPGRADE` §10: a pre-auth PQ `LinkRequest` to us went
    /// unanswered because that responder is disabled.
    pub fn note_pq_link_responder_disabled(&self) {
        self.metrics
            .pq_link_responder_disabled
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `RELAY-HOP-GATES-OBSERVED-THREE-WAYS`: кадр не ретранслирован, исчерпан
    /// счётчик хопов. **Один метод на все шесть типов** — тип приходит
    /// параметром, а не именем метода: иначе седьмой тип потребовал бы седьмого
    /// имени, и способов наблюдения снова стало бы больше одного.
    pub(crate) fn note_relay_hop_limit(&self, kind: RelayHopKind) {
        let counter = match kind {
            RelayHopKind::Announce => &self.metrics.relay_hop_limit_announce,
            RelayHopKind::Data => &self.metrics.relay_hop_limit_data,
            RelayHopKind::PathRequest => &self.metrics.relay_hop_limit_path_request,
            RelayHopKind::LinkRequest => &self.metrics.relay_hop_limit_link_request,
            RelayHopKind::LinkProof => &self.metrics.relay_hop_limit_link_proof,
            RelayHopKind::Proof => &self.metrics.relay_hop_limit_proof,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: кадр не ретранслирован как
    /// повтор. Один метод на все типы — по той же причине, что у
    /// [`Self::note_relay_hop_limit`]: иначе четвёртому типу понадобилось бы
    /// четвёртое имя.
    pub(crate) fn note_relay_duplicate(&self, kind: RelayDupKind) {
        let counter = match kind {
            RelayDupKind::Announce => &self.metrics.relay_duplicate_announce,
            RelayDupKind::Data => &self.metrics.relay_duplicate_data,
            RelayDupKind::PathRequest => &self.metrics.relay_duplicate_path_request,
            RelayDupKind::LinkRequest => &self.metrics.relay_duplicate_link_request,
        };
        counter.fetch_add(1, Ordering::Relaxed);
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

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: очередь придержанных отправок выброшена
    /// по сроку годности. `count` — сколько отправок в ней лежало.
    pub fn note_opportunistic_dropped_expired(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_dropped_expired
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: придержанные отправки выпущены
    /// после привязки пира. `count` — сколько отправок уехало.
    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: потолок отказал придержанным
    /// отправкам на подъёме. `count` — сколько отправок не поднято.
    pub fn note_opportunistic_restore_refused(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_restore_refused
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// То же по входящей очереди.
    pub fn note_held_inbound_restore_refused(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .held_inbound_restore_refused
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: выпуск отложен — bound-identity
    /// не собралась, очередь осталась на месте. `count` — сколько отправок
    /// ждёт дальше.
    pub fn note_opportunistic_release_deferred(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_release_deferred
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-234: this node forwarded a newcomer's Welcome.
    pub(crate) fn note_welcome_relay_forwarded(&self) {
        self.metrics
            .welcome_relay_forwarded
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_opportunistic_released(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_released
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: входящее не удалось придержать.
    pub fn note_held_inbound_refused(&self, outcome: crate::held_inbound::HoldOutcome) {
        use crate::held_inbound::HoldOutcome as H;
        let counter = match outcome {
            H::Held => return,
            H::RefusedDepth => &self.metrics.held_inbound_refused_depth,
            H::RefusedSenders => &self.metrics.held_inbound_refused_senders,
            // Обе причины размерные, и лечатся они одним — «кто-то шлёт
            // слишком много»; какая именно, говорит `?held` в логе.
            H::RefusedTooBig | H::RefusedBytes => &self.metrics.held_inbound_refused_size,
            H::RefusedForged => &self.metrics.held_inbound_refused_forged,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: придержанные входящие выброшены по сроку
    /// годности. `count` — СООБЩЕНИЯ, не отправители.
    pub fn note_held_inbound_expired(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .held_inbound_expired
            .fetch_add(count as u64, Ordering::Relaxed);
    }
}

/// Полоса, в которую уходит событие.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Band {
    /// Unbounded `EventSink.receipts` — не дропается никогда.
    Reliable,
    /// Bounded `EventSink.events` — при переполнении `try_send` дропает.
    Droppable,
}

/// Полоса события и его имя для логов — **одним** исчерпывающим `match`'ем.
///
/// В reliable-полосе два разных основания, и путать их не надо: событие либо
/// меняет ПОВЕДЕНИЕ защиты/статуса, либо является единственным носителем
/// дельты, которую потребитель не может переспросить
/// (`GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`).
///
/// `EVENT-BAND-OVERFLOW-DROPS-SECURITY-EVENTS`: перечисление без `_`
/// намеренно. Прежняя редакция была `matches!` с двумя именами, и любой новый
/// вариант молча оказывался в дропаемой полосе — так туда попали защитные
/// события, среди них `ScreenPolicyReceived`, **единственный** путь, которым у
/// пира включается запрет скриншота: дропнутое событие означает, что запрет не
/// применён и не сохранён, то есть защитный контроль отказывает открытым.
/// Наполнить полосу может третья сторона (announce'ы идут в неё же), поэтому
/// «полоса не переполняется на практике» посылкой не является. Теперь новый
/// вариант **не компилируется**, пока автор не назовёт его полосу.
///
/// Имя рядом с полосой, а не отдельной таблицей: две таблицы по 47 строк
/// разъехались бы, а `Debug` в лог отдавать нельзя — в полях тела сообщений
/// и адреса.
fn event_band(ev: &NodeEvent) -> (Band, &'static str) {
    match ev {
        // Reliable — потеря меняет поведение защиты или статуса, а не вид UI.
        NodeEvent::SendReceipt { .. } => (Band::Reliable, "SendReceipt"),
        NodeEvent::BackgroundMessageSpooled { .. } => (Band::Reliable, "BackgroundMessageSpooled"),
        NodeEvent::SessionDesyncDetected { .. } => (Band::Reliable, "SessionDesyncDetected"),
        NodeEvent::ScreenPolicyReceived { .. } => (Band::Reliable, "ScreenPolicyReceived"),
        NodeEvent::RosterRemovedSelf { .. } => (Band::Reliable, "RosterRemovedSelf"),
        // Reliable: the event is the only carrier of the invite. The store is
        // not mutated before an explicit accept, so a dropped event could only
        // be recovered by the owner sending the invite again by hand.
        NodeEvent::RosterInviteReceived { .. } => (Band::Reliable, "RosterInviteReceived"),
        NodeEvent::GroupMemberRemoved { .. } => (Band::Reliable, "GroupMemberRemoved"),
        NodeEvent::GroupKicked { .. } => (Band::Reliable, "GroupKicked"),
        // Reliable: sent once, and the banner it drops would otherwise stay
        // until the chat asks for a fresh roles snapshot.
        NodeEvent::GroupLivenessConfirmed { .. } => (Band::Reliable, "GroupLivenessConfirmed"),
        NodeEvent::GroupMemberBlockedReject { .. } => (Band::Reliable, "GroupMemberBlockedReject"),
        // Reliable — дельта меняет ЗЕРКАЛО состава группы у потребителя,
        // а переспросить состав ему негде: снимка наружу нет у состава
        // (`refreshGroups` перечитывает локальный store, не узел). Снимок
        // blocklist'а есть (`RequestGroupBlocklist`), но он только добавляет:
        // пропущенное `GroupMemberUnblocked` им не исправить.
        // Поимённый перечень и его проверка — `every_group_mirror_delta_is_reliable`.
        NodeEvent::GroupCreated { .. } => (Band::Reliable, "GroupCreated"),
        // Reliable, same reasoning as `RosterInviteReceived`: this event is
        // the only carrier of the question, the node joins nothing until it
        // is answered, and the Welcome it refers to will not be sent again.
        // A dropped one leaves an invitation nobody can accept.
        NodeEvent::GroupInviteOffered { .. } => (Band::Reliable, "GroupInviteOffered"),
        NodeEvent::GroupMemberAdded { .. } => (Band::Reliable, "GroupMemberAdded"),
        // Reliable, same reasoning as `RosterInviteReceived`: this event is
        // the only carrier of the "Приглашён"→"В группе" transition
        // (`GROUP-CONTROL-NO-APPLY-ACK` decision 2026-09-14) — a dropped
        // one strands the member on "Приглашён" until they manually retry.
        // Not in `group_mirror_deltas()`: it is a per-member status flag,
        // not a membership-set delta (that's already `GroupMemberAdded`).
        NodeEvent::GroupMemberJoinConfirmed { .. } => (Band::Reliable, "GroupMemberJoinConfirmed"),
        NodeEvent::GroupLeft { .. } => (Band::Reliable, "GroupLeft"),
        NodeEvent::GroupRoleChanged { .. } => (Band::Reliable, "GroupRoleChanged"),
        NodeEvent::GroupMemberBlocked { .. } => (Band::Reliable, "GroupMemberBlocked"),
        NodeEvent::GroupMemberUnblocked { .. } => (Band::Reliable, "GroupMemberUnblocked"),
        // Reliable (`LINK-PQ-UPGRADE` §9): the security outcome of I's own
        // attempt; its number is bounded by I's own schedule, so no third
        // party can fill the lane with it.
        NodeEvent::LinkPqUpgradeFailed { .. } => (Band::Reliable, "LinkPqUpgradeFailed"),
        // Droppable — при переполнении полосы теряются; UI переспросит
        // состояние сам либо переживёт пропуск кадра.
        NodeEvent::AnnounceReceived { .. } => (Band::Droppable, "AnnounceReceived"),
        NodeEvent::LxmfReceived { .. } => (Band::Droppable, "LxmfReceived"),
        NodeEvent::ChannelPostReceived { .. } => (Band::Droppable, "ChannelPostReceived"),
        NodeEvent::EditApplied { .. } => (Band::Droppable, "EditApplied"),
        NodeEvent::DeleteApplied { .. } => (Band::Droppable, "DeleteApplied"),
        NodeEvent::PeerConnected { .. } => (Band::Droppable, "PeerConnected"),
        NodeEvent::PeerDisconnected { .. } => (Band::Droppable, "PeerDisconnected"),
        NodeEvent::LinkEstablished { .. } => (Band::Droppable, "LinkEstablished"),
        NodeEvent::LinkIdentified { .. } => (Band::Droppable, "LinkIdentified"),
        // Droppable (`LINK-PQ-UPGRADE` §9): success repeats the counter
        // `link_pq_upgrade_ok`.
        NodeEvent::LinkPqUpgraded { .. } => (Band::Droppable, "LinkPqUpgraded"),
        // Droppable (§9): on R a foreign node chooses how many of these there
        // are, and the reliable lane is unbounded. R's numbers are counters.
        NodeEvent::LinkPqInboundUpgradeFailed { .. } => {
            (Band::Droppable, "LinkPqInboundUpgradeFailed")
        }
        NodeEvent::SecureSessionEstablished { .. } => (Band::Droppable, "SecureSessionEstablished"),
        NodeEvent::SecureSessionFailed { .. } => (Band::Droppable, "SecureSessionFailed"),
        NodeEvent::PqBundleBound { .. } => (Band::Droppable, "PqBundleBound"),
        NodeEvent::PqPrekeyBound { .. } => (Band::Droppable, "PqPrekeyBound"),
        NodeEvent::PqBundleFailed { .. } => (Band::Droppable, "PqBundleFailed"),
        NodeEvent::ResourceSendProgress { .. } => (Band::Droppable, "ResourceSendProgress"),
        NodeEvent::ResourceReceiveProgress { .. } => (Band::Droppable, "ResourceReceiveProgress"),
        NodeEvent::ReadReceiptApplied { .. } => (Band::Droppable, "ReadReceiptApplied"),
        NodeEvent::OutboxLxmfTimestampSet { .. } => (Band::Droppable, "OutboxLxmfTimestampSet"),
        NodeEvent::ReactionApplied { .. } => (Band::Droppable, "ReactionApplied"),
        NodeEvent::TypingReceived { .. } => (Band::Droppable, "TypingReceived"),
        NodeEvent::ScreenshotTaken { .. } => (Band::Droppable, "ScreenshotTaken"),
        NodeEvent::AvatarReceived { .. } => (Band::Droppable, "AvatarReceived"),
        NodeEvent::RosterMemberLeft { .. } => (Band::Droppable, "RosterMemberLeft"),
        NodeEvent::RosterMemberJoined { .. } => (Band::Droppable, "RosterMemberJoined"),
        NodeEvent::RosterMemberRemoved { .. } => (Band::Droppable, "RosterMemberRemoved"),
        NodeEvent::GroupMemberInviteFailed { .. } => (Band::Droppable, "GroupMemberInviteFailed"),
        // Droppable, and that is the point: it is an aggregate counter under
        // the list, re-sent with the next refusal. Putting a flood's own
        // by-product in the reliable lane would let the flood fill it.
        NodeEvent::GroupInvitesRefused { .. } => (Band::Droppable, "GroupInvitesRefused"),
        NodeEvent::GroupMessageReceived { .. } => (Band::Droppable, "GroupMessageReceived"),
        NodeEvent::GroupCommitApplied { .. } => (Band::Droppable, "GroupCommitApplied"),
        NodeEvent::GroupMemberRemoveFailed { .. } => (Band::Droppable, "GroupMemberRemoveFailed"),
        NodeEvent::GroupMemberLeft { .. } => (Band::Droppable, "GroupMemberLeft"),
        // Droppable: one per member per message, and a later status of the
        // same copy supersedes it; the counters keep the totals.
        NodeEvent::GroupCopyStatus { .. } => (Band::Droppable, "GroupCopyStatus"),
        NodeEvent::GroupRolesSnapshot { .. } => (Band::Droppable, "GroupRolesSnapshot"),
        NodeEvent::InviteTokenGenerated { .. } => (Band::Droppable, "InviteTokenGenerated"),
        NodeEvent::QrInviteAccepted { .. } => (Band::Droppable, "QrInviteAccepted"),
        NodeEvent::PropagationSyncState { .. } => (Band::Droppable, "PropagationSyncState"),
        // Droppable, same reasoning as `AnnounceReceived` right above it: this
        // is the same announce, emitted alongside it, and the node re-announces
        // periodically — a dropped one is refreshed by the node's next announce,
        // not lost for good.
        NodeEvent::PropagationNodeAnnounced { .. } => (Band::Droppable, "PropagationNodeAnnounced"),
        // Droppable for the same reason: the channel announces again.
        NodeEvent::ChannelAnnounced { .. } => (Band::Droppable, "ChannelAnnounced"),
        // Reliable: each answers a command of our own (at most
        // `MAX_CARD_FETCHES` fetches in flight), and nothing asks again.
        NodeEvent::ChannelCardFetched { .. } => (Band::Reliable, "ChannelCardFetched"),
        NodeEvent::ChannelCardFailed { .. } => (Band::Reliable, "ChannelCardFailed"),
        NodeEvent::ChannelHosted { .. } => (Band::Reliable, "ChannelHosted"),
        NodeEvent::ChannelHostRefused { .. } => (Band::Reliable, "ChannelHostRefused"),
        NodeEvent::ChannelPostPublished { .. } => (Band::Reliable, "ChannelPostPublished"),
        NodeEvent::ChannelPostRefused { .. } => (Band::Reliable, "ChannelPostRefused"),
        NodeEvent::ChannelPostsPulled { .. } => (Band::Reliable, "ChannelPostsPulled"),
        NodeEvent::ChannelPullFailed { .. } => (Band::Reliable, "ChannelPullFailed"),
        NodeEvent::ChannelPostArchived { .. } => (Band::Reliable, "ChannelPostArchived"),
        NodeEvent::ChannelArchiveFailed { .. } => (Band::Reliable, "ChannelArchiveFailed"),
        NodeEvent::ChannelCatalogFetched { .. } => (Band::Reliable, "ChannelCatalogFetched"),
        NodeEvent::ChannelCatalogFailed { .. } => (Band::Reliable, "ChannelCatalogFailed"),
        NodeEvent::ChannelJoined { .. } => (Band::Reliable, "ChannelJoined"),
        NodeEvent::ChannelJoinFailed { .. } => (Band::Reliable, "ChannelJoinFailed"),
        NodeEvent::ChannelKeyRotated { .. } => (Band::Reliable, "ChannelKeyRotated"),
        NodeEvent::ChannelReadersCounted { .. } => (Band::Reliable, "ChannelReadersCounted"),
        NodeEvent::ChannelReadersFailed { .. } => (Band::Reliable, "ChannelReadersFailed"),
        NodeEvent::ChannelMemberRemoveFailed { .. } => {
            (Band::Reliable, "ChannelMemberRemoveFailed")
        }
    }
}

/// Push event в sink, если он есть. Reliable-события → unbounded receipts-
/// полоса (никогда не дропаются); остальные → bounded events-полоса с
/// `try_send` (overflow = warn+drop, loop никогда не блокируется).
pub(super) fn emit(tx: &Option<EventSink>, ev: NodeEvent) {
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
        NodeEvent::SendReceipt {
            status: SendStatus::WaitingForPeer,
            ..
        } => {
            sink.metrics
                .offline_wait_surfaced
                .fetch_add(1, Ordering::Relaxed);
        }
        NodeEvent::BackgroundMessageSpooled { .. } => {
            sink.metrics.spooled.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
    let (band, kind) = event_band(&ev);
    if band == Band::Reliable {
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
                warn!(
                    event = kind,
                    "events_tx overflow — dropping NodeEvent (consumer is slow)"
                );
            }
            mpsc::error::TrySendError::Closed(_) => {
                tracing::trace!("events_tx closed (consumer dropped receiver)");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{emit, event_band, Band, EventSink};
    use crate::events::NodeEvent;
    use crate::node::Metrics;
    use min_identity::ADDRESS_LEN;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    /// Защитные варианты, дроп которых меняет ПОВЕДЕНИЕ, а не вид UI.
    /// Перечислены поимённо: «их шесть» без имён проверять нечем.
    fn protective_events() -> Vec<NodeEvent> {
        vec![
            NodeEvent::ScreenPolicyReceived {
                peer_hash: [0x11; ADDRESS_LEN],
                no_screenshot: true,
                no_forward: true,
            },
            NodeEvent::SessionDesyncDetected {
                peer_credential_pk: vec![0x22],
                own_epoch: 1,
                peer_epoch: 2,
            },
            NodeEvent::GroupKicked {
                group_id: b"g".to_vec(),
            },
            NodeEvent::GroupMemberRemoved {
                group_id: b"g".to_vec(),
                member_dest_hash: [0x33; ADDRESS_LEN],
                new_epoch: 2,
            },
            NodeEvent::RosterRemovedSelf {
                roster_id_hex: "ab".into(),
            },
            NodeEvent::GroupMemberBlockedReject {
                group_id: b"g".to_vec(),
                member_dest_hash: [0x44; ADDRESS_LEN],
            },
        ]
    }

    /// `EVENT-BAND-OVERFLOW-DROPS-SECURITY-EVENTS`: bounded-полоса забита под
    /// завязку (её наполняет кто угодно — announce'ы идут туда же), и защитное
    /// событие обязано всё равно доехать, а не увеличить `metrics.dropped`.
    #[test]
    fn protective_events_survive_a_full_droppable_band() {
        for ev in protective_events() {
            let (_, kind) = event_band(&ev);
            // events-полоса capacity=1 и уже занята ⇒ любой droppable дропнется.
            let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
            let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
            let metrics = Arc::new(Metrics::default());
            let sink =
                Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

            // Забиваем полосу посторонним трафиком и убеждаемся, что она
            // ДЕЙСТВИТЕЛЬНО полна: следующий droppable уже дропается.
            emit(
                &sink,
                NodeEvent::TypingReceived {
                    peer_hash: [0x55; ADDRESS_LEN],
                },
            );
            emit(
                &sink,
                NodeEvent::TypingReceived {
                    peer_hash: [0x55; ADDRESS_LEN],
                },
            );
            assert_eq!(
                metrics.snapshot().dropped,
                1,
                "справка об исполнении: полоса переполнена ДО защитного события"
            );

            emit(&sink, ev);
            let got = receipts_rx
                .try_recv()
                .unwrap_or_else(|e| panic!("{kind} не доехал по reliable-полосе: {e:?}"));
            assert_eq!(event_band(&got).1, kind);
            assert_eq!(
                metrics.snapshot().dropped,
                1,
                "{kind} не должен был увеличить счётчик дропов"
            );
        }
    }

    /// Положительный контроль: обычное событие в той же сцене ДЕЙСТВИТЕЛЬНО
    /// дропается. Без него «зелёное» выше не отличить от «полоса не полна».
    #[test]
    fn ordinary_event_is_still_dropped_when_band_is_full() {
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = Arc::new(Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

        for _ in 0..3 {
            emit(
                &sink,
                NodeEvent::TypingReceived {
                    peer_hash: [0x55; ADDRESS_LEN],
                },
            );
        }
        assert_eq!(metrics.snapshot().dropped, 2);
        assert!(
            receipts_rx.try_recv().is_err(),
            "droppable-событие в reliable-полосу не попадает"
        );
    }

    /// Барьер против возврата дефекта другим путём: полоса каждого варианта
    /// названа явно, и число вариантов в таблице сходится с числом вариантов
    /// перечисления. Компилятор держит первое (match без `_`), эта рука —
    /// второе: имя без полосы не собралось бы, а полоса без имени — да.
    #[test]
    fn every_protective_event_is_reliable() {
        for ev in protective_events() {
            let (band, kind) = event_band(&ev);
            assert_eq!(band, Band::Reliable, "{kind} обязан быть reliable");
        }
    }

    /// Ёмкость droppable-полосы в production — зеркало `min-ffi::EVENTS_BUFFER`
    /// (`crates/min-ffi/src/lib.rs:86`). Литерал, а не импорт: зависимость идёт
    /// в обратную сторону (`min-ffi` → `min-node`). Расхождение с той
    /// константой видно по справке об исполнении ниже — полоса не наполнится
    /// ровно на этом числе, и рука покраснеет на справке, а не на предмете.
    const PROD_EVENTS_BUFFER: usize = 256;

    /// Дельты, которые меняют ЗЕРКАЛО состава группы у потребителя и которые
    /// переспросить негде. Перечислены поимённо — «их восемь» без имён
    /// проверять нечем.
    ///
    /// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: состав группы в UI собран
    /// ТОЛЬКО из этого потока. `refreshGroups`
    /// (`android/.../NodeViewModel.kt:601-616`) перечитывает локальный
    /// Kotlin-`GroupStore`, а не узел, и FFI-метода «дай состав группы» не
    /// существует вовсе. У roster'ов он есть (`min-ffi/src/lib.rs:2782`
    /// `roster_members`), поэтому `RosterMemberLeft`/`RosterMemberRemoved`
    /// сюда НЕ входят: они лишь тик «перечитай», а авторитет за
    /// перечитыванием. У blocklist'а снимок есть, но он только добавляет, и
    /// пропущенное снятие блокировки не исправляет — причина рядом с полосой
    /// в `event_band`. `GroupMemberLeft` и
    /// `GroupCommitApplied` тоже не входят — на стороне потребителя они
    /// только строчка в лог (`NodeViewModel.kt:1671`, `:1611`), зеркала не
    /// трогают.
    fn group_mirror_deltas() -> Vec<NodeEvent> {
        let gid = b"g".to_vec();
        vec![
            NodeEvent::GroupCreated {
                group_id: gid.clone(),
                members: vec![[0x01; ADDRESS_LEN]],
                previous_membership: false,
            },
            NodeEvent::GroupMemberAdded {
                group_id: gid.clone(),
                member_dest_hash: [0x02; ADDRESS_LEN],
                new_epoch: 1,
            },
            NodeEvent::GroupMemberRemoved {
                group_id: gid.clone(),
                member_dest_hash: [0x02; ADDRESS_LEN],
                new_epoch: 2,
            },
            NodeEvent::GroupLeft {
                group_id: gid.clone(),
            },
            NodeEvent::GroupKicked {
                group_id: gid.clone(),
            },
            NodeEvent::GroupRoleChanged {
                group_id: gid.clone(),
                target_dest_hash: [0x03; ADDRESS_LEN],
                new_role: 1,
            },
            NodeEvent::GroupMemberBlocked {
                group_id: gid.clone(),
                member_dest_hash: [0x04; ADDRESS_LEN],
                inserted: true,
            },
            NodeEvent::GroupMemberUnblocked {
                group_id: gid,
                member_dest_hash: [0x04; ADDRESS_LEN],
                removed: true,
            },
        ]
    }

    /// Зеркало состава, собранное ровно так, как его собирает потребитель
    /// (`android/.../GroupReducer.kt`): из дельт и ниоткуда больше.
    #[derive(Default, PartialEq, Eq, Debug)]
    struct GroupMirror {
        groups: BTreeSet<Vec<u8>>,
        members: BTreeSet<[u8; ADDRESS_LEN]>,
    }

    impl GroupMirror {
        fn apply(&mut self, ev: &NodeEvent) {
            match ev {
                NodeEvent::GroupCreated {
                    group_id, members, ..
                } => {
                    self.groups.insert(group_id.clone());
                    self.members.extend(members.iter().copied());
                }
                NodeEvent::GroupMemberAdded {
                    member_dest_hash, ..
                } => {
                    self.members.insert(*member_dest_hash);
                }
                NodeEvent::GroupMemberRemoved {
                    member_dest_hash, ..
                } => {
                    self.members.remove(member_dest_hash);
                }
                NodeEvent::GroupLeft { group_id } | NodeEvent::GroupKicked { group_id } => {
                    self.groups.remove(group_id);
                }
                _ => {}
            }
        }
    }

    fn is_mirror_delta(ev: &NodeEvent) -> bool {
        matches!(
            ev,
            NodeEvent::GroupCreated { .. }
                | NodeEvent::GroupMemberAdded { .. }
                | NodeEvent::GroupMemberRemoved { .. }
                | NodeEvent::GroupLeft { .. }
                | NodeEvent::GroupKicked { .. }
        )
    }

    fn announce(tag: u8) -> NodeEvent {
        NodeEvent::AnnounceReceived {
            destination_hash: [tag; ADDRESS_LEN],
            identity_hash: None,
            app_data: Vec::new(),
        }
    }

    /// Фоновый эпизод: владелец завёл группу и позвал двоих, потом одного
    /// убрал. Истина после эпизода — группа известна, в ней один участник.
    fn background_episode() -> Vec<NodeEvent> {
        let gid = b"gid".to_vec();
        vec![
            NodeEvent::GroupCreated {
                group_id: gid.clone(),
                members: Vec::new(),
                previous_membership: false,
            },
            NodeEvent::GroupMemberAdded {
                group_id: gid.clone(),
                member_dest_hash: [0xa1; ADDRESS_LEN],
                new_epoch: 1,
            },
            NodeEvent::GroupMemberAdded {
                group_id: gid.clone(),
                member_dest_hash: [0xb2; ADDRESS_LEN],
                new_epoch: 2,
            },
            NodeEvent::GroupMemberRemoved {
                group_id: gid,
                member_dest_hash: [0xa1; ADDRESS_LEN],
                new_epoch: 3,
            },
        ]
    }

    /// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: полоса забита сторонним
    /// трафиком (announce'ы идут в неё же, и темп задаёт сеть), после чего
    /// проходит фоновый эпизод изменений состава. Зеркало потребителя обязано
    /// сойтись с истиной.
    ///
    /// Мерится РАСХОЖДЕНИЕ зеркала, а не «есть ли проверка в коде»: до
    /// лечения доезжала 1 дельта из 4 (единственная reliable — удаление), и
    /// зеркало показывало пустоту при истине «группа + один участник», то
    /// есть потребитель видел корректное удаление участника, о котором
    /// никогда не узнавал.
    #[test]
    #[allow(clippy::print_stdout)] // конвенция дерева для мерящих рук: config.rs:1425, stamp.rs:189
    fn group_mirror_deltas_survive_a_full_droppable_band() {
        let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(PROD_EVENTS_BUFFER);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = Arc::new(Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

        for i in 0..PROD_EVENTS_BUFFER {
            emit(&sink, announce(i as u8));
        }
        assert_eq!(
            metrics.snapshot().dropped,
            0,
            "справка об исполнении: полоса переполнилась РАНЬШЕ {PROD_EVENTS_BUFFER} — \
             ёмкость в min-ffi разошлась с константой этой руки"
        );
        emit(&sink, announce(0xff));
        assert_eq!(
            metrics.snapshot().dropped,
            1,
            "справка об исполнении: полоса не полна ДО эпизода, нули ниже читать нельзя"
        );
        let dropped_before = metrics.snapshot().dropped;

        let episode = background_episode();
        let episode_len = episode.len();
        let mut truth = GroupMirror::default();
        for ev in &episode {
            truth.apply(ev);
        }
        for ev in episode {
            emit(&sink, ev);
        }

        // Дренируем ОБЕ полосы, как это делает FFI (`min-ffi/src/lib.rs:3857`,
        // biased в пользу reliable): зеркало собирается из того, что дошло.
        let mut mirror = GroupMirror::default();
        let mut delivered = 0usize;
        while let Ok(ev) = receipts_rx.try_recv() {
            if is_mirror_delta(&ev) {
                delivered += 1;
            }
            mirror.apply(&ev);
        }
        while let Ok(ev) = events_rx.try_recv() {
            if is_mirror_delta(&ev) {
                delivered += 1;
            }
            mirror.apply(&ev);
        }

        let dropped_after = metrics.snapshot().dropped;
        println!(
            "дельт в эпизоде={episode_len} доехало={delivered}; \
             дропов до={dropped_before} после={dropped_after}; \
             зеркало={mirror:?}; истина={truth:?}"
        );

        assert_eq!(
            delivered, episode_len,
            "дельты состава потеряны на забитой полосе"
        );
        assert_eq!(
            dropped_after, dropped_before,
            "эпизод увеличил счётчик дропов — часть дельт ушла в droppable-полосу"
        );
        assert_eq!(mirror, truth, "зеркало состава разъехалось с истиной");
    }

    /// Второй способ разъехаться — **порядок**, а не потеря, и полоса при
    /// этом даже не полна.
    ///
    /// До лечения `GroupMemberAdded` жил в droppable-полосе, а
    /// `GroupMemberRemoved` — в reliable, и FFI дренирует полосы с biased
    /// в пользу reliable (`min-ffi/src/lib.rs:3872`). Пара «добавили, потом
    /// удалили» приезжала к потребителю ПЕРЕВЁРНУТОЙ: удаление применялось к
    /// зеркалу, которое ещё не знало участника (no-op), а следом приходило
    /// добавление — и участник оставался в зеркале навсегда. Замер: зеркало
    /// `{a1}` при истине `{}`. Лечение сводит обе дельты в одну полосу, чем
    /// порядок между ними и восстанавливается.
    #[test]
    #[allow(clippy::print_stdout)] // конвенция дерева для мерящих рук: config.rs:1425, stamp.rs:189
    fn add_and_remove_of_one_member_keep_their_order() {
        let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(PROD_EVENTS_BUFFER);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = Arc::new(Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

        let gid = b"gid".to_vec();
        let member = [0xa1; ADDRESS_LEN];
        emit(
            &sink,
            NodeEvent::GroupMemberAdded {
                group_id: gid.clone(),
                member_dest_hash: member,
                new_epoch: 1,
            },
        );
        emit(
            &sink,
            NodeEvent::GroupMemberRemoved {
                group_id: gid,
                member_dest_hash: member,
                new_epoch: 2,
            },
        );

        let mut mirror = GroupMirror::default();
        let mut seen = 0usize;
        while let Ok(ev) = receipts_rx.try_recv() {
            seen += 1;
            mirror.apply(&ev);
        }
        while let Ok(ev) = events_rx.try_recv() {
            seen += 1;
            mirror.apply(&ev);
        }
        println!("порядок: увидено={seen} зеркало={mirror:?}");

        assert_eq!(
            metrics.snapshot().dropped,
            0,
            "справка об исполнении: полоса НЕ полна — предмет руки порядок, а не потеря"
        );
        assert_eq!(
            seen, 2,
            "справка об исполнении: дошли обе дельты, а не одна"
        );
        assert!(
            mirror.members.is_empty(),
            "удаление применилось раньше добавления: зеркало={mirror:?}"
        );
    }

    /// Барьер против возврата дефекта другим путём — зеркало
    /// `every_protective_event_is_reliable`: полоса каждой зеркальной дельты
    /// названа явно. Компилятор держит «вариант обязан быть в таблице»
    /// (`match` без `_`), эта рука — «дельта обязана быть reliable».
    /// `LINK-PQ-UPGRADE` §9: I's own failure is reliable, R's failure and the
    /// success are droppable. Counterfactual 16 swaps the two failure lanes.
    #[test]
    fn link_pq_events_ride_their_lanes() {
        use crate::link_pq::LinkPqFailure;
        let lanes = [
            (
                NodeEvent::LinkPqUpgradeFailed {
                    dest_hash: [0x66; ADDRESS_LEN],
                    link_id: Some([0x67; 16]),
                    reason: LinkPqFailure::BadResponderSig,
                },
                Band::Reliable,
            ),
            (
                NodeEvent::LinkPqInboundUpgradeFailed {
                    link_id: [0x68; 16],
                    reason: LinkPqFailure::BudgetAnon,
                },
                Band::Droppable,
            ),
            (
                NodeEvent::LinkPqUpgraded {
                    link_id: [0x69; 16],
                    peer: [0x6A; ADDRESS_LEN],
                },
                Band::Droppable,
            ),
        ];
        for (ev, want) in lanes {
            let (band, kind) = event_band(&ev);
            assert_eq!(band, want, "{kind}");
        }
    }

    #[test]
    fn every_group_mirror_delta_is_reliable() {
        for ev in group_mirror_deltas() {
            let (band, kind) = event_band(&ev);
            assert_eq!(
                band,
                Band::Reliable,
                "{kind} меняет зеркало состава, а переспросить состав потребителю негде"
            );
        }
    }
}
