//! ROSTER R-S2 — invite-codec для роста (share-string roster'а).
//!
//! Binary wire (caller выбирает текстовое представление: hex/base32/base64 — для
//! QR или текстового share). pack/parse — детерминированные; sign/verify — через
//! Ed25519 половину `PublicIdentity`.
//!
//! Layout (BE, без выравнивания):
//! ```text
//!  0..4   magic "MRI1"
//!  4..5   policy_byte (0=channel, 1=group)
//!  5..13  created_at_ms i64
//! 13..77  owner_identity 64B (X25519 pub || Ed25519 pub)
//! 77..79  name_len u16
//! 79..79+name_len  name (UTF-8, ≤ MAX_NAME_LEN байт)
//! +64    sig Ed25519 владельца над всем предыдущим (header+payload)
//! ```
//!
//! Дизайн-инварианты:
//! - Магия отделяет от других min-форматов; ver-байт-в-магии (MRI**1**)
//!   позволит будущий MRI2 без overload sig'а.
//! - `roster_id` НЕ в проводе — выводится detereministic'ом из (owner||created)
//!   на стороне получателя, эквивалентность пересчёт==invite-id служит
//!   non-circular consistency-check'у (одного sig мало против сбоев derive_*).
//! - Имя ≤ 256B (UI-предел; sanity-cap, не security).

use min_identity::{PrivateIdentity, PublicIdentity};
use thiserror::Error;

use crate::roster::{derive_roster_id, RosterPolicy};

/// Магия+версия invite-codec'а.
pub const INVITE_MAGIC: &[u8; 4] = b"MRI1";
/// Sanity-cap на имя группы/канала (UI-предел; не security).
pub const MAX_NAME_LEN: usize = 256;

const POLICY_CHANNEL: u8 = 0;
const POLICY_GROUP: u8 = 1;
const SIG_LEN: usize = 64;
/// S8c: owner_identity = hybrid (2016B = core 64 + ML-DSA-65 pub 1952).
const OWNER_ID_LEN: usize = 64 + min_identity::ML_DSA_65_PUB_LEN;
/// magic+policy+ts+owner+name_len. S8c: owner вырос 64→2016 ⇒ HEADER сдвинут.
const HEADER_LEN: usize = 4 + 1 + 8 + OWNER_ID_LEN + 2;

#[derive(Debug, Error)]
pub enum InviteError {
    #[error("invite слишком короткий ({0}B), минимум {min}B", min = HEADER_LEN + SIG_LEN)]
    TooShort(usize),
    #[error("неверная магия: ожидали MRI1, получили {0:02x?}")]
    BadMagic([u8; 4]),
    #[error("неизвестная policy-byte: {0}")]
    UnknownPolicy(u8),
    #[error("name_len={got} > MAX_NAME_LEN={max}", max = MAX_NAME_LEN)]
    NameTooLong { got: usize },
    #[error("name_len={declared} не совпадает с фактическим payload (доступно {available}B)")]
    NameLenMismatch { declared: usize, available: usize },
    #[error("name невалидный UTF-8: {0}")]
    NameNotUtf8(String),
    #[error("owner_identity невалиден: {0}")]
    InvalidOwnerIdentity(String),
    #[error("Ed25519 подпись владельца не прошла")]
    BadSignature,
}

/// Распарсенный и провернутый sig-verify invite (по факту — доверенный).
/// Используется caller'ом для `Store::roster_join`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterInvite {
    pub roster_id: [u8; 16],
    /// S8c: hybrid (2016B). Joiner хранит для адресации owner'а binding-хешем.
    pub owner_identity: Vec<u8>,
    pub name: String,
    pub policy: RosterPolicy,
    pub created_at_ms: i64,
}

/// Подписать и упаковать invite. Owner поставляется как `PrivateIdentity` —
/// только Ed25519 половина задействована для sig (X25519 идёт в payload как
/// publicly-shared часть identity).
///
/// Возвращает `Err` если имя превышает `MAX_NAME_LEN` (тот же лимит, что в
/// parse — symmetric guard, не сюрприз parse-time на decode).
pub fn sign_invite(
    owner: &PrivateIdentity,
    name: &str,
    policy: RosterPolicy,
    created_at_ms: i64,
) -> Result<Vec<u8>, InviteError> {
    let name_bytes = name.as_bytes();
    if name_bytes.len() > MAX_NAME_LEN {
        return Err(InviteError::NameTooLong {
            got: name_bytes.len(),
        });
    }
    let owner_id = owner.public_hybrid_bytes(); // S8c: 2016B hybrid
    let mut buf = Vec::with_capacity(HEADER_LEN + name_bytes.len() + SIG_LEN);
    buf.extend_from_slice(INVITE_MAGIC);
    buf.push(policy_to_byte(policy));
    buf.extend_from_slice(&created_at_ms.to_be_bytes());
    buf.extend_from_slice(&owner_id);
    buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(name_bytes);
    let sig = owner.sign(&buf);
    buf.extend_from_slice(&sig);
    Ok(buf)
}

/// Распаковать + проверить sig. Возвращает `RosterInvite` с пересчитанным
/// `roster_id` (consistency-check между sig и derive_).
pub fn parse_invite(bytes: &[u8]) -> Result<RosterInvite, InviteError> {
    if bytes.len() < HEADER_LEN + SIG_LEN {
        return Err(InviteError::TooShort(bytes.len()));
    }
    let mut magic = [0u8; 4];
    magic.copy_from_slice(&bytes[0..4]);
    if &magic != INVITE_MAGIC {
        return Err(InviteError::BadMagic(magic));
    }
    let policy = policy_from_byte(bytes[4])?;
    let mut ts_arr = [0u8; 8];
    ts_arr.copy_from_slice(&bytes[5..13]);
    let created_at_ms = i64::from_be_bytes(ts_arr);
    // S8c: owner_identity = hybrid (2016B) at offset 13..13+OWNER_ID_LEN.
    let owner_id = bytes[13..13 + OWNER_ID_LEN].to_vec();
    let name_len_off = 13 + OWNER_ID_LEN;
    let mut name_len_arr = [0u8; 2];
    name_len_arr.copy_from_slice(&bytes[name_len_off..name_len_off + 2]);
    let name_len = u16::from_be_bytes(name_len_arr) as usize;
    if name_len > MAX_NAME_LEN {
        return Err(InviteError::NameTooLong { got: name_len });
    }
    let payload_end = HEADER_LEN + name_len;
    if bytes.len() < payload_end + SIG_LEN {
        return Err(InviteError::NameLenMismatch {
            declared: name_len,
            available: bytes.len().saturating_sub(HEADER_LEN + SIG_LEN),
        });
    }
    let name_bytes = &bytes[HEADER_LEN..payload_end];
    let name = std::str::from_utf8(name_bytes)
        .map_err(|e| InviteError::NameNotUtf8(format!("{e}")))?
        .to_string();

    // Verify sig over всё предыдущее.
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&bytes[payload_end..payload_end + SIG_LEN]);
    let signed = &bytes[..payload_end];
    let pub_id = PublicIdentity::from_hybrid_bytes(&owner_id)
        .map_err(|e| InviteError::InvalidOwnerIdentity(format!("{e}")))?;
    if !pub_id.verify(signed, &sig) {
        return Err(InviteError::BadSignature);
    }

    let roster_id = derive_roster_id(&owner_id, created_at_ms);
    Ok(RosterInvite {
        roster_id,
        owner_identity: owner_id,
        name,
        policy,
        created_at_ms,
    })
}

fn policy_to_byte(p: RosterPolicy) -> u8 {
    match p {
        RosterPolicy::Channel => POLICY_CHANNEL,
        RosterPolicy::Group => POLICY_GROUP,
    }
}
fn policy_from_byte(b: u8) -> Result<RosterPolicy, InviteError> {
    match b {
        POLICY_CHANNEL => Ok(RosterPolicy::Channel),
        POLICY_GROUP => Ok(RosterPolicy::Group),
        other => Err(InviteError::UnknownPolicy(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    fn fake_priv(seed_byte: u8) -> PrivateIdentity {
        PrivateIdentity::from_seeds([seed_byte; 32], [seed_byte ^ 0x77; 32])
    }

    #[test]
    fn sign_then_parse_roundtrips_channel() {
        let owner = fake_priv(0x11);
        let blob =
            sign_invite(&owner, "общий-канал", RosterPolicy::Channel, 1_700_000_000).unwrap();
        let parsed = parse_invite(&blob).unwrap();
        assert_eq!(parsed.owner_identity, owner.public_hybrid_bytes());
        assert_eq!(parsed.name, "общий-канал");
        assert_eq!(parsed.policy, RosterPolicy::Channel);
        assert_eq!(parsed.created_at_ms, 1_700_000_000);
        // Consistency: roster_id из parse == derive_roster_id (catch sig+derive
        // расхождения — оба должны быть из одного источника правды).
        assert_eq!(
            parsed.roster_id,
            derive_roster_id(&parsed.owner_identity, parsed.created_at_ms)
        );
    }

    #[test]
    fn sign_then_parse_roundtrips_group() {
        let owner = fake_priv(0x22);
        let blob = sign_invite(&owner, "грп", RosterPolicy::Group, 42).unwrap();
        let parsed = parse_invite(&blob).unwrap();
        assert_eq!(parsed.policy, RosterPolicy::Group);
        assert_eq!(parsed.created_at_ms, 42);
    }

    #[test]
    fn flipped_bit_anywhere_breaks_sig() {
        let owner = fake_priv(0x33);
        let blob = sign_invite(&owner, "x", RosterPolicy::Channel, 9).unwrap();
        // Флипаем по байту в name (середина payload).
        let mut tamper = blob.clone();
        let name_idx = HEADER_LEN; // первый байт name
        tamper[name_idx] ^= 0x01;
        let err = parse_invite(&tamper).unwrap_err();
        assert!(matches!(err, InviteError::BadSignature));
    }

    #[test]
    fn flipped_owner_pubkey_breaks_sig() {
        let owner = fake_priv(0x44);
        let blob = sign_invite(&owner, "x", RosterPolicy::Channel, 9).unwrap();
        let mut tamper = blob.clone();
        tamper[20] ^= 0x10; // в середине owner_identity (X25519 половина)
        let err = parse_invite(&tamper).unwrap_err();
        // Подмена pub-байтов даёт ИНОГО validator'а; либо sig не verify, либо
        // PublicIdentity::from_bytes падает (Ed25519 invalid encoding) — обе
        // ветки = honest reject.
        assert!(
            matches!(
                err,
                InviteError::BadSignature | InviteError::InvalidOwnerIdentity(_)
            ),
            "{err:?}"
        );
    }

    #[test]
    fn truncated_below_min_rejected() {
        let owner = fake_priv(0x55);
        let blob = sign_invite(&owner, "x", RosterPolicy::Channel, 1).unwrap();
        let half = &blob[..blob.len() / 2];
        let err = parse_invite(half).unwrap_err();
        assert!(matches!(
            err,
            InviteError::TooShort(_) | InviteError::NameLenMismatch { .. }
        ));
    }

    #[test]
    fn bad_magic_rejected_before_anything_else() {
        let bytes = vec![0u8; HEADER_LEN + SIG_LEN + 8];
        let err = parse_invite(&bytes).unwrap_err();
        assert!(matches!(err, InviteError::BadMagic(_)));
    }

    #[test]
    fn unknown_policy_byte_rejected() {
        let owner = fake_priv(0x66);
        let mut blob = sign_invite(&owner, "x", RosterPolicy::Channel, 1).unwrap();
        blob[4] = 0x99; // unknown policy
        let err = parse_invite(&blob).unwrap_err();
        // Либо UnknownPolicy (parsing рано отбивает), либо BadSig (если flow
        // дотянул бы) — оба honest. Текущий код проверяет policy раньше sig'а.
        assert!(matches!(err, InviteError::UnknownPolicy(0x99)));
    }

    #[test]
    fn excessive_name_len_in_header_rejected() {
        let owner = fake_priv(0x77);
        let mut blob = sign_invite(&owner, "x", RosterPolicy::Channel, 1).unwrap();
        // Заменим name_len байты (offset 13+OWNER_ID_LEN..+2) на огромное значение.
        blob[13 + OWNER_ID_LEN] = 0xFF;
        blob[13 + OWNER_ID_LEN + 1] = 0xFF;
        let err = parse_invite(&blob).unwrap_err();
        assert!(matches!(err, InviteError::NameTooLong { .. }));
    }

    #[test]
    fn sign_rejects_oversized_name_symmetrically() {
        let owner = fake_priv(0x88);
        let name = "ы".repeat(MAX_NAME_LEN); // 2B per char × MAX = 2*MAX > MAX
        let err = sign_invite(&owner, &name, RosterPolicy::Group, 1).unwrap_err();
        assert!(matches!(err, InviteError::NameTooLong { .. }));
    }

    #[test]
    fn two_distinct_owners_produce_distinct_roster_ids_same_name() {
        let o1 = fake_priv(0x91);
        let o2 = fake_priv(0x92);
        let b1 = sign_invite(&o1, "общая", RosterPolicy::Channel, 100).unwrap();
        let b2 = sign_invite(&o2, "общая", RosterPolicy::Channel, 100).unwrap();
        let p1 = parse_invite(&b1).unwrap();
        let p2 = parse_invite(&b2).unwrap();
        assert_ne!(p1.roster_id, p2.roster_id);
        assert_eq!(p1.name, p2.name);
    }
}
