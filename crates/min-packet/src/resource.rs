//! Resource wire-codec (RNS-Шаг RES). Reference: `python-rns/RNS/Resource.py`.
//!
//! `Resource` передаёт произвольный объём данных поверх Link: нарезка на
//! part'ы (`context=RESOURCE` 0x01), `ResourceAdvertisement` (умsgpack-дикт,
//! `context=RESOURCE_ADV` 0x02), запрос part'ов (`RESOURCE_REQ` 0x03),
//! hashmap-update (`RESOURCE_HMU` 0x04), proof (`RESOURCE_PRF` 0x05), отмены
//! инициатором/получателем (`RESOURCE_ICL` 0x06 / `RESOURCE_RCL` 0x07).
//!
//! Слой-разделение (зеркало `channel`↔`min-channel`): здесь — **wire-codec
//! константы и framing** (нижний слой, min-packet); state-machine
//! (window/retry/watchdog/segmentation) — крейт `min-resource`.
//!
//! Slice R0 (этот коммит): только context-байты + запиненные wire-якоря
//! (без логики кодека — R1). Якоря выведены из `python-rns` константно
//! (НЕ runtime — урок `MAX_DATA_LEN` Buffer S4b: детерминизм нарезки).
//!
//! R1 (carry): `ResourceAdvertisement::{pack,unpack}` byte-exact golden vs
//! РЕАЛЬНОГО python-rns 1.2.5 (`tests/interop/resource_vectors.json`) +
//! 5 малых payload-layout (REQ/HMU/PRF/ICL/RCL). Проектный wire red-line.

/// `Packet.RESOURCE` — part потока Resource. (`Resource.py` →
/// `RNS.Packet(link, data, context=RNS.Packet.RESOURCE)`.)
pub const RESOURCE_CONTEXT: u8 = 0x01;
/// `Packet.RESOURCE_ADV` — `ResourceAdvertisement` (umsgpack-дикт).
pub const RESOURCE_ADV_CONTEXT: u8 = 0x02;
/// `Packet.RESOURCE_REQ` — запрос недостающих part'ов получателем.
pub const RESOURCE_REQ_CONTEXT: u8 = 0x03;
/// `Packet.RESOURCE_HMU` — hashmap-update (продолжение карты хешей).
pub const RESOURCE_HMU_CONTEXT: u8 = 0x04;
/// `Packet.RESOURCE_PRF` — proof завершения (`packet_type=PROOF`).
pub const RESOURCE_PRF_CONTEXT: u8 = 0x05;
/// `Packet.RESOURCE_ICL` — отмена инициатором (initiator cancel).
pub const RESOURCE_ICL_CONTEXT: u8 = 0x06;
/// `Packet.RESOURCE_RCL` — отмена/reject получателем (receiver cancel).
pub const RESOURCE_RCL_CONTEXT: u8 = 0x07;

/// `Resource.MAPHASH_LEN` — длина map-хеша part'а (`get_map_hash` =
/// `full_hash(data+random_hash)[:4]`).
pub const MAPHASH_LEN: usize = 4;

/// `Resource.RANDOM_HASH_SIZE` — префикс случайного хеша перед телом
/// (`data = get_random_hash()[:4] + payload`).
pub const RANDOM_HASH_SIZE: usize = 4;

/// `ResourceAdvertisement.OVERHEAD` — резерв под не-`m` поля
/// advertisement-дикта при расчёте `HASHMAP_MAX_LEN`.
pub const ADV_OVERHEAD: usize = 134;

/// `ResourceAdvertisement.HASHMAP_MAX_LEN` =
/// `floor((Link.MDU - OVERHEAD) / MAPHASH_LEN)`.
/// Запинено константно: `floor((431 - 134) / 4) = 74`.
/// (`Link.MDU=431`: `floor((MTU 500 - IFAC_MIN_SIZE 1 - HEADER_MINSIZE 19
/// - TOKEN_OVERHEAD 48)/16)*16 - 1`; сверено с Buffer S4b.)
pub const HASHMAP_MAX_LEN: usize = 74;

/// `ResourceAdvertisement.COLLISION_GUARD_SIZE` =
/// `2*Resource.WINDOW_MAX + HASHMAP_MAX_LEN` = `2*75 + 74 = 224`.
pub const COLLISION_GUARD_SIZE: usize = 224;

// --- ResourceAdvertisement flag-byte layout (`Resource.py:1307`) ---
// `f = 0x00 | x<<5 | p<<4 | u<<3 | s<<2 | c<<1 | e`
// e=encrypted, c=compressed, s=split, u=is_request, p=is_response,
// x=has_metadata. Распаковка зеркальна (`unpack`: `(f>>n)&1`).
/// Бит `e` — encrypted (позиция 0).
pub const ADV_FLAG_ENCRYPTED_SHIFT: u8 = 0;
/// Бит `c` — compressed (позиция 1).
pub const ADV_FLAG_COMPRESSED_SHIFT: u8 = 1;
/// Бит `s` — split (позиция 2).
pub const ADV_FLAG_SPLIT_SHIFT: u8 = 2;
/// Бит `u` — is_request (позиция 3).
pub const ADV_FLAG_IS_REQUEST_SHIFT: u8 = 3;
/// Бит `p` — is_response (позиция 4).
pub const ADV_FLAG_IS_RESPONSE_SHIFT: u8 = 4;
/// Бит `x` — has_metadata (позиция 5).
pub const ADV_FLAG_HAS_METADATA_SHIFT: u8 = 5;
