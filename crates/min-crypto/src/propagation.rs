//! SEC-3 propagation envelope — **outer-слой (роутинг), без криптографии**.
//!
//! Wire-формат (единственный живой — PQ-конверт `ver=3`, PQ-BODY-1 P3):
//! ```text
//! 0xC0 || ver(3) || dest_hash(ADDRESS_LEN) || eph_pub(32) || opaque…
//! ```
//! Всё, что после `eph_pub`, для propagation-ноды непрозрачно
//! ([`PropagationEnvelopeOuter::token_bytes`]): внутренний layout (ML-KEM ct +
//! AEAD-wire) — recipient-side, его знает [`min_ratchet::offline_envelope`],
//! он же единственный, кто конверт запечатывает и открывает.
//!
//! **Privacy инвариант (advisor-discriminator):** propagation-нода без
//! recipient-priv физически НЕ может decrypt — это закрывает SEC-3 (раньше
//! Min ARCH-2 переоборачивал plaintext на ноде).
//!
//! **Классический X25519-конверт `ver=2` удалён (`PKT-F18`).** Он не был
//! «legacy, который кто-то ещё шлёт» — он был недостижим С ОБЕИХ сторон:
//! отправка 1-1 перехватывается secure-MLS до фолбэка, а доставленный
//! Resource'ом `ver=2` получатель не открывал вовсе (delivery-путь открывает
//! только `ver=3`). Здесь остался ровно роутинг, потому что только он и
//! исполнялся.

use thiserror::Error;

/// Wire-prefix propagation-конверта (исторический «`0xC0`-batch» marker,
/// см. `handlers.rs::handle_propagation_data`).
pub const PROPAGATION_ENVELOPE_PREFIX: u8 = 0xC0;
/// Версия живого конверта: PQ-офлайн (X25519∧ML-KEM гибрид, тело в
/// [`min_ratchet::offline_envelope`]). Нода роутит его по `dest_hash`,
/// внутрь не смотрит. Номера `1` (legacy batch) и `2` (классический X25519)
/// **сожжены и не переиспользуются**: `1` снят под CC-1, `2` — под `PKT-F18`.
pub const PROPAGATION_ENVELOPE_VER_PQ: u8 = 3;

/// Ширина `dest_hash` в propagation-конверте = ширина адреса
/// ([`min_identity::ADDRESS_LEN`]); держится локальной константой, чтобы
/// wire-layout читался без прыжка в другой крейт.
const DEST_HASH_LEN: usize = min_identity::ADDRESS_LEN;
const EPH_PUB_LEN: usize = 32;
/// Минимальная длина wire-заголовка: prefix(1) + ver(1) + dest_hash + eph_pub(32).
/// Дальше идёт opaque-хвост, его длину знает только recipient-side.
pub const PROPAGATION_ENVELOPE_HEADER_LEN: usize = 1 + 1 + DEST_HASH_LEN + EPH_PUB_LEN;

#[derive(Debug, Error)]
pub enum PropagationEnvelopeError {
    #[error("envelope короче минимума: {got} < {min}")]
    TooShort { got: usize, min: usize },
    #[error("неизвестный prefix-байт: 0x{got:02X}")]
    WrongPrefix { got: u8 },
    #[error("неподдерживаемая version: {got} (ожидаем {expected})")]
    WrongVersion { got: u8, expected: u8 },
}

/// Decoded outer layer (node-side: всё что нужно для роутинга, БЕЗ доступа к inner).
#[derive(Debug, Clone, Copy)]
pub struct PropagationEnvelopeOuter<'a> {
    pub version: u8,
    pub dest_hash: [u8; DEST_HASH_LEN],
    pub eph_pub: [u8; EPH_PUB_LEN],
    /// Хвост конверта (для `ver=3` — `mlkem_ct ‖ aead_wire`). Node-side хранит
    /// opaque, recipient-side разбирает. Borrow от исходных wire-байт.
    pub token_bytes: &'a [u8],
}

/// Распарсить outer-слой БЕЗ криптографии. Node-side: всё что нужно для
/// `propagation_queue` routing. Privacy: node физически не имеет ключа,
/// чтобы decrypt'ить `token_bytes`.
pub fn parse_envelope_outer(
    bytes: &[u8],
) -> Result<PropagationEnvelopeOuter<'_>, PropagationEnvelopeError> {
    if bytes.len() < PROPAGATION_ENVELOPE_HEADER_LEN {
        return Err(PropagationEnvelopeError::TooShort {
            got: bytes.len(),
            min: PROPAGATION_ENVELOPE_HEADER_LEN,
        });
    }
    if bytes[0] != PROPAGATION_ENVELOPE_PREFIX {
        return Err(PropagationEnvelopeError::WrongPrefix { got: bytes[0] });
    }
    let version = bytes[1];
    if version != PROPAGATION_ENVELOPE_VER_PQ {
        return Err(PropagationEnvelopeError::WrongVersion {
            got: version,
            expected: PROPAGATION_ENVELOPE_VER_PQ,
        });
    }
    let mut dest_hash = [0u8; DEST_HASH_LEN];
    dest_hash.copy_from_slice(&bytes[2..2 + DEST_HASH_LEN]);
    let mut eph_pub = [0u8; EPH_PUB_LEN];
    eph_pub.copy_from_slice(&bytes[2 + DEST_HASH_LEN..2 + DEST_HASH_LEN + EPH_PUB_LEN]);
    let token_bytes = &bytes[PROPAGATION_ENVELOPE_HEADER_LEN..];
    Ok(PropagationEnvelopeOuter {
        version,
        dest_hash,
        eph_pub,
        token_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::ADDRESS_LEN;

    fn dest_hash(b: u8) -> [u8; ADDRESS_LEN] {
        [b; ADDRESS_LEN]
    }

    /// Синтетический конверт: только outer-заголовок + произвольный хвост.
    /// Настоящий `ver=3` строит `min_ratchet::offline_envelope` (там же и
    /// крипто-тесты) — роутингу содержимое хвоста безразлично.
    fn outer_bytes(ver: u8, dh: [u8; ADDRESS_LEN], tail: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; PROPAGATION_ENVELOPE_HEADER_LEN + tail];
        bytes[0] = PROPAGATION_ENVELOPE_PREFIX;
        bytes[1] = ver;
        bytes[2..2 + ADDRESS_LEN].copy_from_slice(&dh);
        bytes
    }

    #[test]
    fn parse_outer_exposes_routing_only() {
        let dh = dest_hash(0xBB);
        let bytes = outer_bytes(PROPAGATION_ENVELOPE_VER_PQ, dh, 48);
        let outer = parse_envelope_outer(&bytes).unwrap();
        assert_eq!(outer.version, PROPAGATION_ENVELOPE_VER_PQ);
        assert_eq!(outer.dest_hash, dh);
        assert_eq!(outer.eph_pub.len(), 32);
        // Token-bytes остаются opaque — outer-парсер их не интерпретирует.
        assert_eq!(outer.token_bytes.len(), 48);
    }

    #[test]
    fn wrong_prefix_rejected() {
        let mut bytes = outer_bytes(PROPAGATION_ENVELOPE_VER_PQ, dest_hash(0x01), 48);
        bytes[0] = 0xAA;
        let err = parse_envelope_outer(&bytes).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::WrongPrefix { got: 0xAA }
        ));
    }

    /// `PKT-F18`: сожжённый `ver=2` роутится наравне с мусором — принять его
    /// значило бы снова обещать плечо, которого нет.
    #[test]
    fn burned_and_unknown_versions_rejected() {
        for ver in [1u8, 2, 9] {
            let bytes = outer_bytes(ver, dest_hash(0x02), 48);
            let err = parse_envelope_outer(&bytes).unwrap_err();
            assert!(
                matches!(err, PropagationEnvelopeError::WrongVersion { got, expected: 3 } if got == ver),
                "ver={ver} должен быть отвергнут по версии"
            );
        }
    }

    #[test]
    fn too_short_rejected() {
        let err = parse_envelope_outer(&[PROPAGATION_ENVELOPE_PREFIX, 3]).unwrap_err();
        assert!(matches!(err, PropagationEnvelopeError::TooShort { .. }));
    }
}
