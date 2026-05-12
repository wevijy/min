//! In-memory path table: `destination_hash → PublicIdentity` плюс meta.
//!
//! Заполняется из принятых `AnnouncePacket` — после `verify()` мы сохраняем
//! `destination → public_key`, чтобы потом можно было `encrypt` адресату.
//! Шаг 2d не реализует TTL/eviction; persistence и stale-cleanup — Шаг 3+.

use std::collections::HashMap;

use min_identity::{PublicIdentity, TRUNCATED_HASH_LEN};
use min_packet::AnnouncePacket;

#[derive(Clone, Debug)]
pub struct PathEntry {
    pub public_identity: PublicIdentity,
    pub hops: u8,
    pub transport_id: Option<[u8; TRUNCATED_HASH_LEN]>,
    pub app_data: Vec<u8>,
}

impl PathEntry {
    pub fn identity_hash(&self) -> [u8; TRUNCATED_HASH_LEN] {
        self.public_identity.hash()
    }
}

#[derive(Default)]
pub struct PathTable {
    by_destination: HashMap<[u8; TRUNCATED_HASH_LEN], PathEntry>,
}

impl PathTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Записать запись из принятого announce. `verify` должен быть успешным до этого.
    pub fn record(&mut self, packet: &AnnouncePacket, public_identity: PublicIdentity) {
        let entry = PathEntry {
            public_identity,
            hops: packet.hops,
            transport_id: packet.transport_id,
            app_data: packet.app_data.clone(),
        };
        self.by_destination.insert(packet.destination_hash, entry);
    }

    pub fn get(&self, destination_hash: &[u8; TRUNCATED_HASH_LEN]) -> Option<&PathEntry> {
        self.by_destination.get(destination_hash)
    }

    pub fn len(&self) -> usize {
        self.by_destination.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_destination.is_empty()
    }

    pub fn destinations(&self) -> impl Iterator<Item = (&[u8; TRUNCATED_HASH_LEN], &PathEntry)> {
        self.by_destination.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_packet::AnnouncePacket;

    #[test]
    fn record_then_get_returns_entry() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let announce = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"alice-meta");
        let pub_id = announce.verify().expect("self-verify");

        let mut table = PathTable::new();
        table.record(&announce, pub_id.clone());
        assert_eq!(table.len(), 1);
        let entry = table.get(&dest.hash).unwrap();
        assert_eq!(entry.public_identity.hash(), pub_id.hash());
        assert_eq!(entry.app_data, b"alice-meta");
    }

    #[test]
    fn record_overwrites_same_destination() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let a1 = AnnouncePacket::build(&alice, &dest, [1u8; 10], b"v1");
        let a2 = AnnouncePacket::build(&alice, &dest, [2u8; 10], b"v2");
        let pub_id = alice.public();

        let mut t = PathTable::new();
        t.record(&a1, pub_id.clone());
        t.record(&a2, pub_id);
        assert_eq!(t.len(), 1);
        assert_eq!(t.get(&dest.hash).unwrap().app_data, b"v2");
    }
}
