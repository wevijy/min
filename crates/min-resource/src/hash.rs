//! Хеш-примитивы Resource (транскрипт `python-rns/RNS/Resource.py`).
//!
//! Все — `full_hash`/`truncated_hash` (`min_identity`, R0) поверх
//! конкатенации `payload || random_hash` (либо `|| resource_hash`
//! для proof). `random_hash` = `get_random_hash()[:RANDOM_HASH_SIZE]`
//! (4 байта, `Resource.py:440`) — генерится драйвером, не здесь.
//!
//! Семантика (не framing) → слой `min-resource`, НЕ `min-packet`.

use min_identity::{full_hash, truncated_hash, TRUNCATED_HASH_LEN};
use min_packet::MAPHASH_LEN;

/// `Resource.hash = full_hash(data + random_hash)` (`Resource.py:441`).
/// `data` = payload (для инициатора — зашифрованный поток без
/// random-префикса в момент расчёта; см. R2/R3). 32 байта.
pub fn resource_hash(data: &[u8], random_hash: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(data.len() + random_hash.len());
    buf.extend_from_slice(data);
    buf.extend_from_slice(random_hash);
    full_hash(&buf)
}

/// `Resource.truncated_hash = truncated_hash(data + random_hash)`
/// (`Resource.py:442`) — 16 байт (адресация пакета).
pub fn resource_truncated_hash(data: &[u8], random_hash: &[u8]) -> [u8; TRUNCATED_HASH_LEN] {
    let mut buf = Vec::with_capacity(data.len() + random_hash.len());
    buf.extend_from_slice(data);
    buf.extend_from_slice(random_hash);
    truncated_hash(&buf)
}

/// `get_map_hash(data) = full_hash(data + random_hash)[:MAPHASH_LEN]`
/// (`Resource.py:505-506`) — 4 байта, идентификатор part'а в hashmap.
pub fn map_hash(data: &[u8], random_hash: &[u8]) -> [u8; MAPHASH_LEN] {
    let full = resource_hash(data, random_hash);
    let mut out = [0u8; MAPHASH_LEN];
    out.copy_from_slice(&full[..MAPHASH_LEN]);
    out
}

/// `expected_proof = full_hash(data + hash)` (`Resource.py:443`);
/// зеркально `prove()`: `proof = full_hash(self.data + self.hash)`
/// (`:755`). `hash` = `resource_hash` (32B). 32 байта.
pub fn expected_proof(data: &[u8], resource_hash: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(data.len() + resource_hash.len());
    buf.extend_from_slice(data);
    buf.extend_from_slice(resource_hash);
    full_hash(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_hash_is_prefix_of_resource_hash() {
        let d = b"the quick brown fox";
        let rh = [0x01, 0x02, 0x03, 0x04];
        assert_eq!(map_hash(d, &rh), resource_hash(d, &rh)[..MAPHASH_LEN]);
    }

    #[test]
    fn truncated_is_prefix_of_full() {
        let d = b"payload";
        let rh = [0xAA, 0xBB, 0xCC, 0xDD];
        assert_eq!(
            resource_truncated_hash(d, &rh),
            resource_hash(d, &rh)[..TRUNCATED_HASH_LEN]
        );
    }

    #[test]
    fn expected_proof_distinct_from_hash() {
        let d = b"abc";
        let rh = [0u8, 0, 0, 0];
        let h = resource_hash(d, &rh);
        // proof = full_hash(data + hash) ≠ hash = full_hash(data + rh)
        assert_ne!(expected_proof(d, &h), h);
    }
}
