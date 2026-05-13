//! In-memory path table: `destination_hash → PublicIdentity` плюс meta.
//!
//! Заполняется из принятых `AnnouncePacket` — после `verify()` мы сохраняем
//! `destination → public_key`, чтобы потом можно было `encrypt` адресату.
//!
//! **3e Task #32 (G2):** `PathEntry.last_seen` + `PathTable::gc(now, ttl)` —
//! evict записей старше TTL. Reference RNS `Transport.py: DESTINATION_TIMEOUT = 7*24*60*60`
//! (1 неделя). Caller тикает `gc` периодически (run_server / run_auto loop).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_identity::{PublicIdentity, TRUNCATED_HASH_LEN};
use min_packet::AnnouncePacket;

/// Default TTL для path-записей = 7 дней (`DESTINATION_TIMEOUT` в RNS).
pub const DEFAULT_PATH_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[derive(Clone, Debug)]
pub struct PathEntry {
    pub public_identity: PublicIdentity,
    pub hops: u8,
    pub transport_id: Option<[u8; TRUNCATED_HASH_LEN]>,
    pub app_data: Vec<u8>,
    /// Момент последнего обновления (запись/refresh после re-announce).
    pub last_seen: Instant,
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

    /// Записать запись из принятого announce (последний-видели = сейчас).
    /// `verify` должен быть успешным до этого.
    pub fn record(&mut self, packet: &AnnouncePacket, public_identity: PublicIdentity) {
        self.record_at(packet, public_identity, Instant::now());
    }

    /// То же что `record`, но с явным timestamp'ом — для тестов.
    pub fn record_at(
        &mut self,
        packet: &AnnouncePacket,
        public_identity: PublicIdentity,
        at: Instant,
    ) {
        let entry = PathEntry {
            public_identity,
            hops: packet.hops,
            transport_id: packet.transport_id,
            app_data: packet.app_data.clone(),
            last_seen: at,
        };
        self.by_destination.insert(packet.destination_hash, entry);
    }

    pub fn get(&self, destination_hash: &[u8; TRUNCATED_HASH_LEN]) -> Option<&PathEntry> {
        self.by_destination.get(destination_hash)
    }

    /// Прямая вставка entry (для warm-up из persistent snapshot, где нет AnnouncePacket).
    /// `record`/`record_at` использовать когда есть подписанный AnnouncePacket; `seed` —
    /// когда строим entry вручную из disk-кэша. Перезаписывает существующую запись.
    pub fn seed(
        &mut self,
        destination_hash: [u8; TRUNCATED_HASH_LEN],
        entry: PathEntry,
    ) {
        self.by_destination.insert(destination_hash, entry);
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

    /// Удалить записи, у которых `now - last_seen > ttl`. Возвращает число evicted.
    /// Вызывать периодически (run_server tick, например каждую минуту).
    pub fn gc(&mut self, now: Instant, ttl: Duration) -> usize {
        let before = self.by_destination.len();
        self.by_destination
            .retain(|_, entry| now.saturating_duration_since(entry.last_seen) <= ttl);
        before - self.by_destination.len()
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

    #[test]
    fn gc_evicts_expired_entries() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let a_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let b_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let a_announce = AnnouncePacket::build(&alice, &a_dest, [0u8; 10], b"alice");
        let b_announce = AnnouncePacket::build(&bob, &b_dest, [0u8; 10], b"bob");

        let t0 = Instant::now();
        let mut t = PathTable::new();
        t.record_at(&a_announce, alice.public(), t0);
        t.record_at(&b_announce, bob.public(), t0 + Duration::from_secs(60));

        // TTL = 100s, момент now = t0 + 120s.
        // Alice: last_seen=t0, прошло 120s > 100s → evict.
        // Bob: last_seen=t0+60, прошло 60s ≤ 100s → keep.
        let evicted = t.gc(t0 + Duration::from_secs(120), Duration::from_secs(100));
        assert_eq!(evicted, 1);
        assert_eq!(t.len(), 1);
        assert!(t.get(&b_dest.hash).is_some());
        assert!(t.get(&a_dest.hash).is_none());
    }

    #[test]
    fn gc_keeps_everything_if_ttl_not_reached() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let a = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"a");
        let t0 = Instant::now();
        let mut t = PathTable::new();
        t.record_at(&a, alice.public(), t0);

        let evicted = t.gc(t0 + Duration::from_secs(50), Duration::from_secs(100));
        assert_eq!(evicted, 0);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn record_refreshes_last_seen_for_existing_entry() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let a1 = AnnouncePacket::build(&alice, &dest, [1u8; 10], b"v1");
        let a2 = AnnouncePacket::build(&alice, &dest, [2u8; 10], b"v2");
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(120);
        let mut t = PathTable::new();
        t.record_at(&a1, alice.public(), t0);
        t.record_at(&a2, alice.public(), t1);
        // last_seen должен быть t1 — после re-announce пир считается живым.
        assert_eq!(t.get(&dest.hash).unwrap().last_seen, t1);
    }
}
