// SPDX-License-Identifier: Apache-2.0
//! A-S4c1: state-machine PQXDH→MLS handshake между двумя пирами (1:1).
//!
//! Внутри-крейтный sans-io слой: принимает байты, отдаёт байты + готовый
//! [`crate::Session`]. Без транспорта, без min-node — этот модуль проверяется
//! изолированно через mock-byte-exchange (tests/handshake.rs).
//!
//! ## Wire-формат сообщений
//!
//! Все сообщения = 1-байтовый sub-type marker + полезная нагрузка.
//! Заворачиваются в Token с flag `F_MLS_HANDSHAKE = 0x04` при отправке
//! (это делает A-S4c2 wiring; здесь чистые байты subtype||payload).
//!
//! - **`0x01` BUNDLE_REQUEST** — Alice → Bob:
//!   `subtype(1) | initiator_lxmf_dest_hash(24) | bundle_wire(1601)` = 1626B fixed.
//!   Bundle = [`crate::pqxdh::InitiatorBundle::to_wire_bytes`].
//!   `initiator_lxmf_dest_hash` нужен Bob'у для identity-binding (lookup
//!   alice's long-term Ed25519 в path_table) и для адресации
//!   `NodeEvent::SecureSessionEstablished` обратно UI — Link-уровень
//!   сообщает только эфемерный pub, не long-term identity.
//!
//! - **`0x02` RESPONSE_AND_KP** — Bob → Alice:
//!   `subtype(1) | response_wire(1601) | psk_id_len(4 BE) | psk_id(N)
//!    | kp_len(4 BE) | kp(N)`
//!   где `psk_id` = TLS-serialized [`openmls::schedule::PreSharedKeyId`]
//!   (`ExternalPskHandle::id_bytes`), сгенерированный Bob'ом после
//!   вычисления hybrid (только Bob может его создать с осмысленным
//!   `PskNonce` — openmls генерит nonce внутри `PreSharedKeyId::new`).
//!   `kp` = TLS-serialized Bob's KeyPackage.
//!
//! - **`0x03` WELCOME** — Alice → Bob:
//!   `subtype(1) | welcome_len(4 BE) | welcome(N)`.
//!
//! ## Что делает НЕ этот модуль (всё поставлено, ссылки — куда смотреть)
//! - **Встречная инициация.** Оба пира initiate одновременно ⇒ tiebreak
//!   `lower dest_hash wins`; живёт в `min-node` (`ratchet_session`).
//! - **Timeout.** `Pending(...)` без прогресса дропается по
//!   `RATCHET_PENDING_TTL` (30 с) в `RatchetRegistry::gc_expired`.
//! - **Link.** Время жизни сессии синхронизировано с Link'ом там же
//!   (`on_link_closed`), а не «новый Link на каждый handshake».
//! - **N>2.** Групповой wire — `min-node::group_session` поверх
//!   `Session::create_group`/`join_from_welcome`.
//!
//! ⚠️ Одноразовость KeyPackage'а обеспечивает НЕ `KeyPackageIn::validate`
//! (replay он не отслеживает), а потребление приватной половины init-key
//! при `into_group`.

use crate::pqxdh::{
    initiator_finish, initiator_start, responder_complete, InitiatorBundle, InitiatorEphemeral,
    ResponderResponse, PQXDH_BUNDLE_WIRE_LEN, PQXDH_RESPONSE_WIRE_LEN,
};
use crate::{codec_err, Identity, RatchetError, Session};

/// HKDF/PQXDH context для handshake (binding-domain).
pub const HANDSHAKE_CONTEXT: &[u8] = b"min-ratchet-handshake-v1";

/// Sub-type marker'ы (1 байт, в начале payload Token'а).
pub const HS_TYPE_BUNDLE_REQUEST: u8 = 0x01;
pub const HS_TYPE_RESPONSE_AND_KP: u8 = 0x02;
pub const HS_TYPE_WELCOME: u8 = 0x03;

/// Длина «label»-байт PSK, генерируемых Bob'ом (для уникальности external-PSK
/// id'ов между параллельными сессиями в одном provider'е).
pub const PSK_LABEL_LEN: usize = 16;

/// Длина identity-binding-якоря (LXMF dest_hash) в BUNDLE_REQUEST.
pub const INITIATOR_DEST_HASH_LEN: usize = min_identity::ADDRESS_LEN;

/// State-machine инициатора handshake'а (Alice).
pub struct HandshakeInitiator {
    identity: Option<Identity>,
    my_dest_hash: [u8; INITIATOR_DEST_HASH_LEN],
    eph: Option<InitiatorEphemeral>,
    session: Option<Session>,
}

impl HandshakeInitiator {
    /// Создаёт инициатора. Не отправляет ничего — звать [`Self::start`].
    ///
    /// `my_lxmf_dest_hash` — собственный LXMF dest_hash инициатора; Bob
    /// использует его для lookup'а Alice's long-term Ed25519 в path_table
    /// (identity-binding ⇒ MITM-reject если KP.signature_key не совпал).
    pub fn new(identity: Identity, my_lxmf_dest_hash: [u8; INITIATOR_DEST_HASH_LEN]) -> Self {
        Self {
            identity: Some(identity),
            my_dest_hash: my_lxmf_dest_hash,
            eph: None,
            session: None,
        }
    }

    /// Шаг 1 (RT1↑): генерирует PQXDH-bundle, возвращает сериализованный
    /// `BUNDLE_REQUEST` для отправки Bob'у.
    pub fn start(&mut self) -> Result<Vec<u8>, RatchetError> {
        if self.eph.is_some() {
            return Err(RatchetError::Library("handshake уже начат".into()));
        }
        let (eph, bundle) = initiator_start();
        self.eph = Some(eph);
        Ok(encode_bundle_request(&self.my_dest_hash, &bundle))
    }

    /// Шаг 3 (после получения `RESPONSE_AND_KP` от Bob'а): восстанавливает
    /// hybrid-secret, импортирует PSK по присланному id, создаёт MLS-группу,
    /// добавляет Bob'а ⇒ session становится Established локально. Возвращает
    /// сериализованный `WELCOME` для отправки Bob'у.
    pub fn on_response(&mut self, msg: &[u8]) -> Result<Vec<u8>, RatchetError> {
        let (response, psk_id_bytes, bob_kp_bytes) = decode_response_and_kp(msg)?;
        let eph = self
            .eph
            .take()
            .ok_or_else(|| RatchetError::Library("on_response без start".into()))?;
        let hybrid = initiator_finish(eph, &response, HANDSHAKE_CONTEXT)?;

        let identity = self
            .identity
            .take()
            .ok_or_else(|| RatchetError::Library("identity уже потреблена".into()))?;
        // PSK id создан Bob'ом — импортируем секрет под тем же id.
        let psk_handle = identity.import_external_psk(&psk_id_bytes, &hybrid[..])?;

        let mut session = Session::create_group(identity)?;
        session.propose_external_psk(&psk_handle)?;
        let artifacts = session.add_member(&bob_kp_bytes)?;
        self.session = Some(session);
        Ok(encode_welcome(&artifacts.welcome))
    }

    /// Готовая Established-сессия. `None` если handshake ещё не Established.
    pub fn into_session(self) -> Option<Session> {
        self.session
    }
}

/// State-machine ответчика handshake'а (Bob).
pub struct HandshakeResponder {
    identity: Option<Identity>,
    session: Option<Session>,
    /// The PSK id registered in [`Self::on_bundle_request`]; the Welcome must
    /// carry it (TASK-198).
    psk_id: Option<Vec<u8>>,
}

impl HandshakeResponder {
    pub fn new(identity: Identity) -> Self {
        Self {
            identity: Some(identity),
            session: None,
            psk_id: None,
        }
    }

    /// Шаг 2 (RT1↓): принимает `BUNDLE_REQUEST` от Alice'ы, выполняет
    /// PQXDH-responder, регистрирует свой PSK с свежим label, формирует
    /// свой KeyPackage. Возвращает кортеж `(initiator_lxmf_dest_hash,
    /// response_bytes)` — `initiator_lxmf_dest_hash` нужен caller'у в
    /// min-node для identity-binding (lookup peer's Ed25519 в path_table)
    /// и для записи Pending → Established по dest_hash.
    pub fn on_bundle_request(
        &mut self,
        msg: &[u8],
    ) -> Result<([u8; INITIATOR_DEST_HASH_LEN], Vec<u8>), RatchetError> {
        let identity_ref = self
            .identity
            .as_ref()
            .ok_or_else(|| RatchetError::Library("identity уже потреблена".into()))?;
        let (initiator_dest_hash, bundle) = decode_bundle_request(msg)?;
        let (hybrid, response) = responder_complete(&bundle, HANDSHAKE_CONTEXT)?;

        // Bob — создатель PSK id (только он знает hybrid одновременно с RNG).
        let mut label = [0u8; PSK_LABEL_LEN];
        getrandom::fill(&mut label)
            .map_err(|e| RatchetError::Library(format!("getrandom psk_label: {e}")))?;
        let psk_handle = identity_ref.register_new_external_psk(label.to_vec(), &hybrid[..])?;
        let psk_id_bytes = psk_handle.id_bytes()?;

        let kp_bytes = identity_ref.keypackage()?;
        self.psk_id = Some(psk_id_bytes.clone());
        Ok((
            initiator_dest_hash,
            encode_response_and_kp(&response, &psk_id_bytes, &kp_bytes),
        ))
    }

    /// Шаг 4 (после получения `WELCOME` от Alice'ы): join'ится → Established.
    pub fn on_welcome(&mut self, msg: &[u8]) -> Result<(), RatchetError> {
        let welcome_bytes = decode_welcome(msg)?;
        let psk_id = self
            .psk_id
            .as_deref()
            .ok_or_else(|| RatchetError::Library("on_welcome без on_bundle_request".into()))?;
        let identity = self
            .identity
            .take()
            .ok_or_else(|| RatchetError::Library("identity уже потреблена".into()))?;
        let session = Session::join_from_welcome_with_psk(identity, &welcome_bytes, psk_id)?;
        self.session = Some(session);
        Ok(())
    }

    pub fn into_session(self) -> Option<Session> {
        self.session
    }
}

// ---- Codecs ----

/// Полная длина BUNDLE_REQUEST на проводе (subtype + dest_hash + bundle).
pub const BUNDLE_REQUEST_WIRE_LEN: usize = 1 + INITIATOR_DEST_HASH_LEN + PQXDH_BUNDLE_WIRE_LEN;

fn encode_bundle_request(
    initiator_dest_hash: &[u8; INITIATOR_DEST_HASH_LEN],
    bundle: &InitiatorBundle,
) -> Vec<u8> {
    let bw = bundle.to_wire_bytes();
    let mut out = Vec::with_capacity(BUNDLE_REQUEST_WIRE_LEN);
    out.push(HS_TYPE_BUNDLE_REQUEST);
    out.extend_from_slice(initiator_dest_hash);
    out.extend_from_slice(&bw);
    out
}

fn decode_bundle_request(
    msg: &[u8],
) -> Result<([u8; INITIATOR_DEST_HASH_LEN], InitiatorBundle), RatchetError> {
    if msg.len() != BUNDLE_REQUEST_WIRE_LEN {
        return Err(codec_err(format!(
            "BUNDLE_REQUEST: длина {} ≠ {}",
            msg.len(),
            BUNDLE_REQUEST_WIRE_LEN
        )));
    }
    if msg[0] != HS_TYPE_BUNDLE_REQUEST {
        return Err(codec_err(format!(
            "BUNDLE_REQUEST: ожидался subtype 0x{:02X}, получен 0x{:02X}",
            HS_TYPE_BUNDLE_REQUEST, msg[0]
        )));
    }
    let mut dest_hash = [0u8; INITIATOR_DEST_HASH_LEN];
    dest_hash.copy_from_slice(&msg[1..1 + INITIATOR_DEST_HASH_LEN]);
    let bundle = InitiatorBundle::from_wire_bytes(&msg[1 + INITIATOR_DEST_HASH_LEN..])?;
    Ok((dest_hash, bundle))
}

fn encode_response_and_kp(response: &ResponderResponse, psk_id: &[u8], kp_bytes: &[u8]) -> Vec<u8> {
    let rw = response.to_wire_bytes();
    let mut out = Vec::with_capacity(1 + rw.len() + 4 + psk_id.len() + 4 + kp_bytes.len());
    out.push(HS_TYPE_RESPONSE_AND_KP);
    out.extend_from_slice(&rw);
    out.extend_from_slice(&(psk_id.len() as u32).to_be_bytes());
    out.extend_from_slice(psk_id);
    out.extend_from_slice(&(kp_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(kp_bytes);
    out
}

fn decode_response_and_kp(
    msg: &[u8],
) -> Result<(ResponderResponse, Vec<u8>, Vec<u8>), RatchetError> {
    let min_len = 1 + PQXDH_RESPONSE_WIRE_LEN + 4 + 4;
    if msg.len() < min_len {
        return Err(codec_err("RESPONSE_AND_KP: слишком короткое"));
    }
    if msg[0] != HS_TYPE_RESPONSE_AND_KP {
        return Err(codec_err(format!(
            "RESPONSE_AND_KP: ожидался subtype 0x{:02X}, получен 0x{:02X}",
            HS_TYPE_RESPONSE_AND_KP, msg[0]
        )));
    }
    let response = ResponderResponse::from_wire_bytes(&msg[1..1 + PQXDH_RESPONSE_WIRE_LEN])?;
    let psk_len_off = 1 + PQXDH_RESPONSE_WIRE_LEN;
    let psk_len =
        u32::from_be_bytes(msg[psk_len_off..psk_len_off + 4].try_into().unwrap()) as usize;
    let psk_start = psk_len_off + 4;
    let psk_end = psk_start + psk_len;
    if msg.len() < psk_end + 4 {
        return Err(codec_err("RESPONSE_AND_KP: усечён psk_id"));
    }
    let psk_id_bytes = msg[psk_start..psk_end].to_vec();
    let kp_len = u32::from_be_bytes(msg[psk_end..psk_end + 4].try_into().unwrap()) as usize;
    let kp_start = psk_end + 4;
    if msg.len() != kp_start + kp_len {
        return Err(codec_err(format!(
            "RESPONSE_AND_KP: общая длина {} ≠ {}",
            msg.len(),
            kp_start + kp_len
        )));
    }
    let kp_bytes = msg[kp_start..].to_vec();
    Ok((response, psk_id_bytes, kp_bytes))
}

fn encode_welcome(welcome: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + welcome.len());
    out.push(HS_TYPE_WELCOME);
    out.extend_from_slice(&(welcome.len() as u32).to_be_bytes());
    out.extend_from_slice(welcome);
    out
}

fn decode_welcome(msg: &[u8]) -> Result<Vec<u8>, RatchetError> {
    if msg.len() < 5 {
        return Err(codec_err("WELCOME: слишком короткое"));
    }
    if msg[0] != HS_TYPE_WELCOME {
        return Err(codec_err(format!(
            "WELCOME: ожидался subtype 0x{:02X}, получен 0x{:02X}",
            HS_TYPE_WELCOME, msg[0]
        )));
    }
    let wlen = u32::from_be_bytes(msg[1..5].try_into().unwrap()) as usize;
    if msg.len() != 5 + wlen {
        return Err(codec_err(format!(
            "WELCOME: общая длина {} ≠ {}",
            msg.len(),
            5 + wlen
        )));
    }
    Ok(msg[5..].to_vec())
}
