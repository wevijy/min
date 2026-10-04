// SPDX-License-Identifier: Apache-2.0
//! PQ-BODY-1 P3-B.4: офлайн пост-квантовый конверт (ver=3) для store-and-forward
//! доставки приватного 1-1 тела, когда получатель офлайн (нет живого secure-Link).
//!
//! Строится поверх P3-A one-shot offline-seal (гибрид X25519∧ML-KEM-1024,
//! [`crate::pqxdh::offline_seal_derive`]) + wire-AEAD (XChaCha20-Poly1305,
//! `min_crypto::aead`). **Anti-harvest-now-decrypt-later**: атакующему нужно
//! сломать И X25519, И ML-KEM-1024, чтобы восстановить ключ. Это единственный
//! живой офлайн-конверт — классический X25519-only `ver=2` удалён (`PKT-F18`).
//!
//! Wire-формат:
//! ```text
//! 0xC0 || ver=3 || dest_hash(ADDRESS_LEN) || eph_x25519_pub(32) || mlkem_ct(1568) || aead_wire
//! ```
//! где `aead_wire = aead::seal(XChaChaPqHybrid, key32, aad = eph_pub ‖ mlkem_ct, body)`
//! (`suite_tag(1) ‖ nonce(24) ‖ ct ‖ poly1305_tag(16)`), а
//! `key32 = HKDF(X25519(eph, static_x) ‖ ML-KEM.decap, info = dest_hash ‖ "min-offline-seal-v1")`.
//!
//! **Prefix и версия — single-source `min_crypto::propagation`**: propagation-
//! нода роутит по outer-заголовку (`parse_envelope_outer`), конверт остаётся
//! для неё непрозрачным (нет ни X25519-priv, ни ML-KEM-dk).
//! `mlkem_ct` и `eph_pub` вплетены в AEAD-AAD ⇒ подмена любого ломает тег.

use min_crypto::aead::{self, AeadError, AEAD_MIN_WIRE_LEN};
use min_crypto::propagation::{
    ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ,
    PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
};
use min_crypto::suite::CryptoSuite;
use min_identity::PrivateIdentity;

use crate::pqxdh::{
    offline_seal_context, offline_seal_derive, offline_seal_recover, offline_seal_recover_from_dh,
    OfflineDecapKey, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN,
};
use crate::RatchetError;
use x25519_dalek::StaticSecret as X25519Secret;

/// Версия офлайн PQ-конверта = версия propagation-конверта на wire
/// (single-source `min_crypto::propagation`, чтобы номер жил в одном месте).
pub const OFFLINE_ENVELOPE_VER: u8 = PROPAGATION_ENVELOPE_VER_PQ;
/// То же тело + 32-байтный штамп-PoW в хвосте (`PKT-F10b`).
pub const OFFLINE_ENVELOPE_VER_STAMPED: u8 = PROPAGATION_ENVELOPE_VER_PQ_STAMPED;

/// Байт версии принадлежит живому офлайн-конверту (`3` без штампа либо `4`
/// со штампом). Дешёвая проверка ДО [`open_offline_envelope`] — держится
/// здесь, чтобы «какие версии живы» не размножалось по call-сайтам: ровно
/// на этом сломался `PKT-F18` (сожжённые `1`/`2` жили в трёх местах).
pub fn is_offline_envelope_version(ver: u8) -> bool {
    ver == OFFLINE_ENVELOPE_VER || ver == OFFLINE_ENVELOPE_VER_STAMPED
}

/// Ширина `dest_hash` в offline-конверте = ширина адреса
/// ([`min_identity::ADDRESS_LEN`]).
const DEST_HASH_LEN: usize = min_identity::ADDRESS_LEN;
const EPH_PUB_LEN: usize = 32;
/// Длина фикс-заголовка: prefix(1) + ver(1) + dest_hash(ADDRESS_LEN = 24) + eph_pub(32).
pub const OFFLINE_ENVELOPE_HEADER_LEN: usize = 1 + 1 + DEST_HASH_LEN + EPH_PUB_LEN;
/// Минимальная длина валидного конверта: заголовок + ML-KEM ct + минимум AEAD-wire.
pub const OFFLINE_ENVELOPE_MIN_LEN: usize =
    OFFLINE_ENVELOPE_HEADER_LEN + MLKEM1024_CT_LEN + AEAD_MIN_WIRE_LEN;

/// suite офлайн-конверта (max-security cutover, тот же что весь wire после S3).
const SUITE: CryptoSuite = CryptoSuite::XChaChaPqHybrid;

/// AAD офлайн-AEAD: `eph_x25519_pub(32) ‖ mlkem_ct(1568)`. Вплетает оба KEM-
/// материала в Poly1305-тег ⇒ их подмена делает open неуспешным (tamper-evidence
/// поверх FO implicit-reject самого ML-KEM).
fn build_aad(eph_pub: &[u8; EPH_PUB_LEN], mlkem_ct: &[u8; MLKEM1024_CT_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(EPH_PUB_LEN + MLKEM1024_CT_LEN);
    aad.extend_from_slice(eph_pub);
    aad.extend_from_slice(mlkem_ct);
    aad
}

/// Запечатать `body` для офлайн-получателя по его СТАТИЧЕСКИМ пре-ключам
/// (`recipient_x25519_pub` + `recipient_mlkem_ek`, из его announce). `body` —
/// уже сериализованное и подписанное отправителем LXMF-тело (sender-auth =
/// подпись внутри body, не задача этого слоя). Round-trip не требуется —
/// получатель офлайн.
pub fn seal_offline_envelope(
    recipient_dest_hash: &[u8; DEST_HASH_LEN],
    recipient_x25519_pub: &[u8; EPH_PUB_LEN],
    recipient_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
    body: &[u8],
) -> Result<Vec<u8>, RatchetError> {
    seal_with_version(
        OFFLINE_ENVELOPE_VER,
        recipient_dest_hash,
        recipient_x25519_pub,
        recipient_mlkem_ek,
        body,
    )
}

/// `PKT-F10b`: **тело** штампованного конверта (`ver=4`) — всё, кроме
/// 32-байтного штампа. Собирается отдельным вызовом, потому что штамп
/// считается ПО ЭТИМ байтам (`material = SHA-256(тело)`, см.
/// `min_node::stamp::envelope_stamp_material`): сначала тело, потом работа,
/// потом дописать хвост. Версия внутри тела уже `4` ⇒ штамп коммитит и к ней,
/// и его нельзя переставить на неоплаченный `ver=3`.
pub fn seal_offline_envelope_stamped_body(
    recipient_dest_hash: &[u8; DEST_HASH_LEN],
    recipient_x25519_pub: &[u8; EPH_PUB_LEN],
    recipient_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
    body: &[u8],
) -> Result<Vec<u8>, RatchetError> {
    seal_with_version(
        OFFLINE_ENVELOPE_VER_STAMPED,
        recipient_dest_hash,
        recipient_x25519_pub,
        recipient_mlkem_ek,
        body,
    )
}

/// TASK-170 §3.1: the stamped body (`ver=4`) of an envelope already sealed
/// as `ver=3`, so it can go to a storage node that charges a stamp without
/// being sealed again. The version byte is outside the AEAD (the AAD is the
/// ephemeral key and the ML-KEM ciphertext), so the recipient opens the
/// result as it would the original. `None` for anything but a `ver=3`
/// envelope.
pub fn stamped_body_of(envelope: &[u8]) -> Option<Vec<u8>> {
    if envelope.first() != Some(&PROPAGATION_ENVELOPE_PREFIX)
        || envelope.get(1) != Some(&OFFLINE_ENVELOPE_VER)
    {
        return None;
    }
    let mut body = envelope.to_vec();
    body[1] = OFFLINE_ENVELOPE_VER_STAMPED;
    Some(body)
}

fn seal_with_version(
    version: u8,
    recipient_dest_hash: &[u8; DEST_HASH_LEN],
    recipient_x25519_pub: &[u8; EPH_PUB_LEN],
    recipient_mlkem_ek: &[u8; MLKEM1024_EK_LEN],
    body: &[u8],
) -> Result<Vec<u8>, RatchetError> {
    // context = dest_hash (привязка к адресату; domain-tag "min-offline-seal-v1"
    // добавляется внутри offline_seal_derive).
    let ctx = offline_seal_context(recipient_dest_hash);
    let sender = offline_seal_derive(recipient_x25519_pub, recipient_mlkem_ek, &ctx)?;

    let aad = build_aad(&sender.eph_x25519_pub, &sender.mlkem_ct);
    let aead_wire = aead::seal(SUITE, &sender.key, &aad, body);

    let mut out =
        Vec::with_capacity(OFFLINE_ENVELOPE_HEADER_LEN + MLKEM1024_CT_LEN + aead_wire.len());
    out.push(PROPAGATION_ENVELOPE_PREFIX);
    out.push(version);
    out.extend_from_slice(recipient_dest_hash);
    out.extend_from_slice(&sender.eph_x25519_pub);
    out.extend_from_slice(&sender.mlkem_ct);
    out.extend_from_slice(&aead_wire);
    Ok(out)
}

/// Разобранный outer-слой конверта (borrow исходных байт). Node-side роутит по
/// `dest_hash`; `mlkem_ct`/`aead_wire` — recipient-side.
pub struct OfflineEnvelopeOuter<'a> {
    pub dest_hash: [u8; DEST_HASH_LEN],
    pub eph_x25519_pub: [u8; EPH_PUB_LEN],
    pub mlkem_ct: [u8; MLKEM1024_CT_LEN],
    pub aead_wire: &'a [u8],
}

/// Разобрать конверт БЕЗ криптографии (валидация prefix/ver/длины + нарезка
/// полей). Fail-closed: неизвестный prefix/version или короткий буфер ⇒ Err.
///
/// `ver=4` разбирается так же, как `ver=3`, только `aead_wire` НЕ включает
/// хвостовые 32 байта штампа: получателю штамп не нужен (его проверила нода),
/// но съесть его в AEAD-хвост нельзя — тег не сойдётся.
pub fn parse_offline_envelope(bytes: &[u8]) -> Result<OfflineEnvelopeOuter<'_>, RatchetError> {
    let stamped = bytes.get(1) == Some(&OFFLINE_ENVELOPE_VER_STAMPED);
    let stamp_tail = if stamped { ENVELOPE_STAMP_LEN } else { 0 };
    if bytes.len() < OFFLINE_ENVELOPE_MIN_LEN + stamp_tail {
        return Err(RatchetError::OfflineEnvelope(format!(
            "слишком короткий: {} < {}",
            bytes.len(),
            OFFLINE_ENVELOPE_MIN_LEN + stamp_tail
        )));
    }
    if bytes[0] != PROPAGATION_ENVELOPE_PREFIX {
        return Err(RatchetError::OfflineEnvelope(format!(
            "неизвестный prefix 0x{:02X}",
            bytes[0]
        )));
    }
    if bytes[1] != OFFLINE_ENVELOPE_VER && !stamped {
        return Err(RatchetError::OfflineEnvelope(format!(
            "неподдерживаемая version {} (ожидаем {} или {})",
            bytes[1], OFFLINE_ENVELOPE_VER, OFFLINE_ENVELOPE_VER_STAMPED
        )));
    }
    let mut dest_hash = [0u8; DEST_HASH_LEN];
    dest_hash.copy_from_slice(&bytes[2..2 + DEST_HASH_LEN]);
    let eph_off = 2 + DEST_HASH_LEN;
    let mut eph_x25519_pub = [0u8; EPH_PUB_LEN];
    eph_x25519_pub.copy_from_slice(&bytes[eph_off..eph_off + EPH_PUB_LEN]);
    let ct_off = eph_off + EPH_PUB_LEN;
    let mut mlkem_ct = [0u8; MLKEM1024_CT_LEN];
    mlkem_ct.copy_from_slice(&bytes[ct_off..ct_off + MLKEM1024_CT_LEN]);
    let aead_wire = &bytes[ct_off + MLKEM1024_CT_LEN..bytes.len() - stamp_tail];
    Ok(OfflineEnvelopeOuter {
        dest_hash,
        eph_x25519_pub,
        mlkem_ct,
        aead_wire,
    })
}

/// Recipient-side: восстановить ключ и расшифровать. X25519-half берётся из
/// долговременного enc-ключа `me` (`PrivateIdentity::diffie_hellman`, тот же
/// ключ, что published в announce `public_key`);
/// ML-KEM-half — из статического `recipient_mlkem_dk`
/// ([`crate::pqxdh::derive_static_mlkem_from_seed`] над `me.mlkem_derivation_seed()`).
/// Возвращает `(dest_hash, body)`. AEAD-tag не сошёлся (tamper / чужой ключ /
/// неверный пре-ключ) ⇒ `Err(OfflineEnvelope)`.
pub fn open_offline_envelope(
    me: &PrivateIdentity,
    recipient_mlkem_dk: &OfflineDecapKey,
    bytes: &[u8],
) -> Result<([u8; DEST_HASH_LEN], Vec<u8>), RatchetError> {
    let outer = parse_offline_envelope(bytes)?;
    let ctx = offline_seal_context(&outer.dest_hash);
    let x_ss = me.diffie_hellman(&outer.eph_x25519_pub);
    // `X25519-LOW-ORDER-UNCHECKED`: эфемерная точка отправителя пришла с
    // провода вместе с конвертом.
    if !min_identity::x25519_shared_is_contributory(&x_ss) {
        return Err(RatchetError::DegenerateX25519);
    }
    let key = offline_seal_recover_from_dh(recipient_mlkem_dk, &x_ss, &outer.mlkem_ct, &ctx)?;
    let aad = build_aad(&outer.eph_x25519_pub, &outer.mlkem_ct);
    let body = aead::open(&key, &aad, outer.aead_wire)
        .map_err(|e: AeadError| RatchetError::OfflineEnvelope(format!("aead open: {e}")))?;
    Ok((outer.dest_hash, body))
}

/// `PREKEY-ROTATION` S1: то же открытие, но ОБЕ приватные половины подаются
/// явно — из ротируемого слота ([`crate::prekey_rotation`]), а не из личности.
///
/// Отличие от [`open_offline_envelope`] ровно одно и оно принципиальное: там
/// X25519-половина берётся у `PrivateIdentity` (долговременный enc-ключ, тот
/// же, что в уравнении адреса), и ротироваться она поэтому не может. Здесь
/// X25519 — ключ слота, и после стирания слота обе половины гибрида исчезают
/// вместе. Ротация одной только ML-KEM-половины оставила бы прямую секретность
/// висеть на единственном примитиве.
///
/// Функция **пробная**: вызывающий перебирает живые слоты, и «не тот слот»
/// здесь штатный исход, а не происшествие.
pub fn open_offline_envelope_with_keys(
    recipient_x25519_priv: &X25519Secret,
    recipient_mlkem_dk: &OfflineDecapKey,
    bytes: &[u8],
) -> Result<([u8; DEST_HASH_LEN], Vec<u8>), RatchetError> {
    let outer = parse_offline_envelope(bytes)?;
    let ctx = offline_seal_context(&outer.dest_hash);
    // Low-order-проверка эфемерной точки живёт внутри `offline_seal_recover`.
    let key = offline_seal_recover(
        recipient_mlkem_dk,
        recipient_x25519_priv,
        &outer.eph_x25519_pub,
        &outer.mlkem_ct,
        &ctx,
    )?;
    let aad = build_aad(&outer.eph_x25519_pub, &outer.mlkem_ct);
    let body = aead::open(&key, &aad, outer.aead_wire)
        .map_err(|e: AeadError| RatchetError::OfflineEnvelope(format!("aead open: {e}")))?;
    Ok((outer.dest_hash, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqxdh::derive_static_mlkem_from_seed;
    use min_identity::ADDRESS_LEN;

    /// Реальный получатель: одна `PrivateIdentity` даёт и долговременный X25519
    /// (enc-ключ), и детерминированный статический ML-KEM пре-ключ.
    fn recipient() -> (
        PrivateIdentity,
        OfflineDecapKey,
        [u8; MLKEM1024_EK_LEN],
        [u8; 32],
        [u8; DEST_HASH_LEN],
    ) {
        let id = PrivateIdentity::from_seeds([0x11u8; 32], [0x22u8; 32]);
        let seed = id.mlkem_derivation_seed();
        let (dk, ek) = derive_static_mlkem_from_seed(&seed);
        let x_pub = id.public().encryption_pub_bytes();
        (id, dk, ek, x_pub, [0xAB; ADDRESS_LEN])
    }

    #[test]
    fn seal_open_roundtrip() {
        let (id, dk, ek, x_pub, dh) = recipient();
        for body in [b"".as_ref(), b"hi".as_ref(), &[0x5Au8; 3000]] {
            let env = seal_offline_envelope(&dh, &x_pub, &ek, body).expect("seal");
            let (got_dh, plain) = open_offline_envelope(&id, &dk, &env).expect("open");
            assert_eq!(got_dh, dh);
            assert_eq!(plain, body);
        }
    }

    /// TASK-170 §3.1: an envelope sealed once for the direct leg goes to the
    /// storage node as a stamped body without being sealed again; the stamp
    /// is paid over the converted bytes and the recipient opens them.
    #[test]
    fn a_sealed_envelope_converts_to_a_stamped_body() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let env = seal_offline_envelope(&dh, &x_pub, &ek, b"carried").expect("seal");
        let mut stamped = stamped_body_of(&env).expect("a ver=3 envelope converts");
        assert_eq!(stamped[1], OFFLINE_ENVELOPE_VER_STAMPED);
        assert_eq!(stamped[2..], env[2..]);
        stamped.extend_from_slice(&[0x77; ENVELOPE_STAMP_LEN]);
        let (got_dh, plain) = open_offline_envelope(&id, &dk, &stamped).expect("open");
        assert_eq!((got_dh, plain.as_slice()), (dh, b"carried".as_ref()));
        assert!(
            stamped_body_of(&stamped).is_none(),
            "a stamped one does not"
        );
        assert!(stamped_body_of(&[PROPAGATION_ENVELOPE_PREFIX]).is_none());
    }

    #[test]
    fn wire_layout_offsets() {
        let (_id, _dk, ek, x_pub, dh) = recipient();
        let env = seal_offline_envelope(&dh, &x_pub, &ek, b"x").expect("seal");
        assert_eq!(env[0], PROPAGATION_ENVELOPE_PREFIX);
        assert_eq!(env[1], OFFLINE_ENVELOPE_VER);
        assert_eq!(&env[2..2 + DEST_HASH_LEN], &dh);
        // eph_pub сразу за dest_hash, затем mlkem_ct, затем aead_wire.
        let ct_at = OFFLINE_ENVELOPE_HEADER_LEN;
        assert_eq!(env[ct_at..ct_at + MLKEM1024_CT_LEN].len(), MLKEM1024_CT_LEN);
        assert_eq!(
            env.len(),
            OFFLINE_ENVELOPE_HEADER_LEN + MLKEM1024_CT_LEN + (1 + 24 + 1 + 16)
        );
    }

    #[test]
    fn wrong_recipient_cannot_open() {
        let (_id, _dk, ek, x_pub, dh) = recipient();
        let env = seal_offline_envelope(&dh, &x_pub, &ek, b"secret").expect("seal");
        // Чужой получатель (другой identity ⇒ другой X25519 И другой ML-KEM dk).
        let other = PrivateIdentity::from_seeds([0x99u8; 32], [0x88u8; 32]);
        let (other_dk, _ek2) = derive_static_mlkem_from_seed(&other.mlkem_derivation_seed());
        let err = open_offline_envelope(&other, &other_dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn tampered_mlkem_ct_breaks_open() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"binding").expect("seal");
        // Порча первого байта ML-KEM ct (offset 50).
        env[50] ^= 0xFF;
        let err = open_offline_envelope(&id, &dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn tampered_eph_pub_breaks_open() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"eph").expect("seal");
        env[18] ^= 0x01; // первый байт eph_pub
        let err = open_offline_envelope(&id, &dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn tampered_aead_ct_breaks_open() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"aead").expect("seal");
        let n = env.len();
        env[n - 1] ^= 0x01; // последний байт poly1305-тега
        let err = open_offline_envelope(&id, &dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn tampered_dest_hash_breaks_open() {
        // dest_hash входит в HKDF-context ⇒ подмена даёт другой ключ ⇒ AEAD fail.
        let (id, dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"ctx-bind").expect("seal");
        env[2] ^= 0x01;
        let err = open_offline_envelope(&id, &dk, &env).unwrap_err();
        assert!(matches!(err, RatchetError::OfflineEnvelope(_)));
    }

    #[test]
    fn wrong_prefix_and_version_rejected() {
        let (_id, _dk, ek, x_pub, dh) = recipient();
        let mut env = seal_offline_envelope(&dh, &x_pub, &ek, b"v").expect("seal");
        let mut bad_prefix = env.clone();
        bad_prefix[0] = 0xAA;
        assert!(matches!(
            parse_offline_envelope(&bad_prefix),
            Err(RatchetError::OfflineEnvelope(_))
        ));
        env[1] = 2; // сожжённый ver=2 (`PKT-F18`) — не принимаем
        assert!(matches!(
            parse_offline_envelope(&env),
            Err(RatchetError::OfflineEnvelope(_))
        ));
    }

    #[test]
    fn too_short_rejected() {
        assert!(matches!(
            parse_offline_envelope(&[PROPAGATION_ENVELOPE_PREFIX, OFFLINE_ENVELOPE_VER, 0, 0]),
            Err(RatchetError::OfflineEnvelope(_))
        ));
    }
    /// Каноническая малопорядковая точка Curve25519 (порядок 8) — тот же
    /// список, что у libsodium. X25519 с ней даёт 32 нуля при ЛЮБОМ секрете.
    const LOW_ORDER_X25519: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];

    /// `X25519-LOW-ORDER-UNCHECKED`: эфемерная точка конверта подменена на
    /// малопорядковую ⇒ X25519-половина гибрида вырождается в нули, и её
    /// вклад в ключ исчезает. Отвергаем ДО вывода ключа — отдельной ошибкой,
    /// а не «tag не сошёлся»: причина здесь другая, и различать их нужно.
    #[test]
    fn degenerate_ephemeral_point_is_refused() {
        let (id, dk, ek, x_pub, dh) = recipient();
        let env = seal_offline_envelope(&dh, &x_pub, &ek, b"secret").expect("seal");
        // Контрольная рука: нетронутый конверт на этой же сцене открывается.
        open_offline_envelope(&id, &dk, &env).expect("честный конверт обязан открываться");

        let mut forged = env.clone();
        let eph_at = OFFLINE_ENVELOPE_HEADER_LEN - 32;
        forged[eph_at..eph_at + 32].copy_from_slice(&LOW_ORDER_X25519);
        // Справка об исполнении: сцена та — DH получателя действительно нулевой.
        assert_eq!(
            id.diffie_hellman(&LOW_ORDER_X25519),
            [0u8; 32],
            "точка не вырождает DH — тест меряет не то"
        );

        let err = open_offline_envelope(&id, &dk, &forged).unwrap_err();
        assert!(
            matches!(err, RatchetError::DegenerateX25519),
            "ожидался DegenerateX25519, получено {err:?}"
        );
    }
}
