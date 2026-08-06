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
//! `#[allow(dead_code)]` остался для CLI-only хелперов (`min link` one-shot).
#![allow(dead_code)]
//!
//! Reference: `RNS/Link.py::__watchdog_job` (строки ~750-810).
//!
//! Состояния (зеркало RNS):
//! - `Active`: link работает, обмен идёт.
//! - `Stale`: тишина больше `STALE_TIME`. Промежуточное состояние; следующий
//!   tick после `STALE_GRACE` → teardown.
//! - `Closed`: link окончательно закрыт. Будет удалён из registry в следующий tick.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_packet::identify::{IdentifyProof, LINKIDENTIFY_CONTEXT, LINK_ID_LEN};
use min_packet::{encode_rtt, DataPacket, CONTEXT_KEEPALIVE, CONTEXT_LINKCLOSE, LRRTT_CONTEXT};
use zeroize::Zeroizing;

/// Default keepalive interval. Reference: `Link.py::KEEPALIVE_MAX = 360`.
pub const KEEPALIVE: Duration = Duration::from_secs(360);
/// Payload keepalive-запроса (initiator → responder).
/// Reference: `Link.py:849` `RNS.Packet(self, bytes([0xFF]), context=KEEPALIVE)`.
pub const KEEPALIVE_PROBE: u8 = 0xFF;
/// Payload keepalive-ответа (responder → initiator, echo).
/// Reference: `Link.py:1151` `RNS.Packet(self, bytes([0xFE]), context=KEEPALIVE)`.
pub const KEEPALIVE_REPLY: u8 = 0xFE;
/// `Link.py::STALE_FACTOR = 2`.
pub const STALE_FACTOR: u32 = 2;
/// `STALE_TIME = STALE_FACTOR * KEEPALIVE` = 720 s.
pub const STALE_TIME: Duration = Duration::from_secs(360 * 2);
/// `Link.py::STALE_GRACE = 5`.
pub const STALE_GRACE: Duration = Duration::from_secs(5);
/// `Link.py::WATCHDOG_MAX_SLEEP = 5`.
pub const WATCHDOG_MAX_SLEEP: Duration = Duration::from_secs(5);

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
}

/// Действия, которые должен выполнить caller после `tick`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TickAction {
    /// Послать KEEPALIVE-пакет (DataPacket context=0xFA, payload=encrypt([0xFF])).
    SendKeepalive { link_id: [u8; 16] },
    /// Послать LINKCLOSE-пакет (DataPacket context=0xFC, payload=encrypt(link_id)).
    /// Сессия удалена из registry — caller должен ОТПРАВИТЬ пакет до того как live_links
    /// мапинг dropнет. `dir` = `tx_dir` нашей роли (S4 anti-reflection): snapshot'им
    /// здесь, т.к. сессия уже выселена из registry к моменту send.
    SendTeardown {
        link_id: [u8; 16],
        derived_key: [u8; 64],
        dir: u8,
    },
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
    pub fn insert(&mut self, session: LinkSession) {
        self.sessions.insert(session.link_id, session);
    }

    pub fn get(&self, link_id: &[u8; 16]) -> Option<&LinkSession> {
        self.sessions.get(link_id)
    }

    /// Достать session key для decrypt'а incoming пакета.
    pub fn derived_key(&self, link_id: &[u8; 16]) -> Option<[u8; 64]> {
        self.sessions.get(link_id).map(|s| *s.derived_key)
    }

    /// G7: проставить verified identity (pubkey64) после успешного verify
    /// LINK_IDENTIFY proof'а. Возвращает `true` если сессия найдена.
    /// Идемпотентно: повторный identify с тем же pubkey64 = no-op; с другим =
    /// перезапись (caller должен решать, нужно ли логировать смену).
    pub fn note_identified(&mut self, link_id: &[u8; 16], pubkey64: [u8; 64]) -> bool {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.verified_identity = Some(pubkey64);
            true
        } else {
            false
        }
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
            if s.state == LinkState::Stale {
                s.state = LinkState::Active;
            }
            true
        } else {
            false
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
    pub fn tick(&mut self, now: Instant) -> Vec<TickAction> {
        let mut actions = Vec::new();
        let mut to_remove: Vec<[u8; LINK_ID_LEN]> = Vec::new();

        for (link_id, s) in self.sessions.iter_mut() {
            let since_inbound = now.saturating_duration_since(s.last_inbound);

            match s.state {
                LinkState::Active => {
                    // Initiator: actively send keepalive когда долго тихо
                    // и мы давно не слали свой keepalive.
                    if s.role == LinkRole::Initiator && since_inbound >= KEEPALIVE {
                        let last_ka = s.last_keepalive_sent.unwrap_or(s.activated_at);
                        if now.saturating_duration_since(last_ka) >= KEEPALIVE {
                            actions.push(TickAction::SendKeepalive { link_id: *link_id });
                        }
                    }

                    if since_inbound >= STALE_TIME {
                        s.state = LinkState::Stale;
                    }
                }
                LinkState::Stale => {
                    if since_inbound >= STALE_TIME + STALE_GRACE {
                        actions.push(TickAction::SendTeardown {
                            link_id: *link_id,
                            derived_key: *s.derived_key,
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

/// Построить KEEPALIVE-пакет: DataPacket(LINK, context=0xFA, payload=wrap(encrypt([0xFF]))).
/// SEC-11: type-enforced 256 — Link session key всегда 64 байта (X25519+HKDF).
/// C-S1b (provisional, scope=2 non-Resource Link-data): payload обёрнут
/// `WireToken::wrap` (external wrapper, anti-downgrade, см.
/// `plans/long-investment-design.md` §C C2).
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
/// инициатора, encrypt'им через session derived_key (AES-256-CBC).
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
/// C-S1b (provisional, scope=2): payload обёрнут `WireToken::wrap`.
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
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
        }
    }

    #[test]
    fn fresh_active_session_no_actions_in_first_tick() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        reg.insert(make_session(LinkRole::Initiator, t0));

        let actions = reg.tick(t0);
        assert!(actions.is_empty());
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
    }

    #[test]
    fn initiator_emits_keepalive_after_silence() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        reg.insert(make_session(LinkRole::Initiator, t0));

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
        reg.insert(make_session(LinkRole::Responder, t0));

        // Через KEEPALIVE — responder НЕ шлёт keepalive (только initiator).
        let actions = reg.tick(t0 + KEEPALIVE);
        assert!(actions.is_empty());
    }

    #[test]
    fn note_inbound_resets_silence_window() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        reg.insert(make_session(LinkRole::Initiator, t0));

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
        reg.insert(make_session(LinkRole::Initiator, t0));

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
        reg.insert(make_session(LinkRole::Responder, t0));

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
        reg.insert(make_session(LinkRole::Responder, t0));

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
        reg.insert(make_session(LinkRole::Initiator, t0));
        assert_eq!(reg.len(), 1);

        let removed = reg.close(&[0xAB; 16]);
        assert!(removed.is_some());
        assert!(reg.is_empty());
    }

    #[test]
    fn note_keepalive_sent_postpones_next_keepalive() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        reg.insert(make_session(LinkRole::Initiator, t0));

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
}
