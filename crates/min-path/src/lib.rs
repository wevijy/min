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

use min_identity::{PublicIdentity, ADDRESS_LEN};
use min_packet::AnnouncePacket;

/// Default TTL для path-записей = 7 дней (`DESTINATION_TIMEOUT` в RNS).
pub const DEFAULT_PATH_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// SEC-10: hard-cap размера path-table для защиты от announce-flood DoS.
/// Без cap'а атакующий-rogue в открытом сегменте (default — без IFAC,
/// см. [SEC-16]) шлёт уникальные announce → unbounded HashMap →
/// RAM-exhaustion → Android kills. TTL-gc не спасает на потоке.
///
/// 4096 destinations — порядка десятков MB при заполненных PathEntry с
/// длинным `app_data`; для P2P-мессенджера это много (а не infrastructure-
/// router). При переполнении эвиктится запись с наименьшим `last_seen`
/// (LRU поверх existing TTL-gc — освобождаем место под новый dest).
pub const MAX_KNOWN_DESTINATIONS: usize = 4096;

#[derive(Clone, Debug)]
pub struct PathEntry {
    pub public_identity: PublicIdentity,
    pub hops: u8,
    pub transport_id: Option<[u8; ADDRESS_LEN]>,
    pub app_data: Vec<u8>,
    /// Момент последнего обновления (запись/refresh после re-announce).
    pub last_seen: Instant,
    /// PKT-F15: байты визитки, которой эта запись заведена — ровно как они
    /// пришли с провода.
    ///
    /// Нужны, чтобы ответить на чужой path-request: собрать визитку заново мы
    /// не можем — подпись авторская. RNS держит их отдельным пакет-кешем
    /// (`Transport.cache`, ключ в `path_table[..][IDX_PT_PACKET]`); у нас они
    /// лежат прямо в записи, поэтому «путь знаю» и «ответить могу»
    /// расходиться не умеют.
    ///
    /// `None` — запись поднята из disk-snapshot'а ([`PathTable::seed`]), где
    /// визитки нет. Честная цена: сразу после рестарта узел путь знает, а
    /// отвечать за него не может, пока не услышит свежую визитку. У RNS кеш
    /// на диске и рестарт переживает — это осознанная разница, а не забытый
    /// код (177 Б × 4096 записей в RAM против ещё одной таблицы на диске).
    pub announce_wire: Option<Vec<u8>>,
}

impl PathEntry {
    /// Адрес identity этого пира — **только** если PQ-ключ известен.
    ///
    /// ANNOUNCE-A2: у core-only записи (PQ-бандл ещё не получен)
    /// `PublicIdentity::hash()` вернул бы хеш core-ключей той же ширины —
    /// значение, которое выглядит адресом, но им не является. Поэтому здесь
    /// `Option`, а не молчаливая подмена.
    pub fn identity_hash(&self) -> Option<[u8; ADDRESS_LEN]> {
        self.public_identity
            .is_pq_bound()
            .then(|| self.public_identity.hash())
    }

    /// ANNOUNCE-A2: получен ли PQ-ключ пира. `false` ⇒ путь знаем, бандл —
    /// нет (вход для ленивой подтяжки в A4).
    pub fn is_pq_bound(&self) -> bool {
        self.public_identity.is_pq_bound()
    }
}

pub struct PathTable {
    by_destination: HashMap<[u8; ADDRESS_LEN], PathEntry>,
    /// SEC-10: предел `by_destination.len()`. Production = `MAX_KNOWN_
    /// DESTINATIONS`; тесты могут уменьшить через [`PathTable::with_cap`].
    max_destinations: usize,
    /// P0-наблюдаемость: сколько записей вытеснено cap'ом за время жизни
    /// таблицы. Ненулевое значение означает, что сеть больше, чем узел
    /// способен помнить — путь к вытесненному адресату придётся
    /// восстанавливать path-request'ом. Ключевой сигнал ёмкости.
    evictions: u64,
}

impl Default for PathTable {
    fn default() -> Self {
        Self {
            by_destination: HashMap::new(),
            max_destinations: MAX_KNOWN_DESTINATIONS,
            evictions: 0,
        }
    }
}

impl PathTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// PathTable с произвольным cap'ом — для тестов SEC-10-поведения
    /// (с production-cap 4096 unit-тест эвикта непрактично долог).
    /// Production-call: всегда `new()`.
    pub fn with_cap(max_destinations: usize) -> Self {
        Self {
            by_destination: HashMap::new(),
            max_destinations,
            evictions: 0,
        }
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
        // ANNOUNCE-A4: RAM-зеркало правила A2 (`Store::known_dest_upsert`).
        // Слим-визитка (core-only) обновляет ПУТЬ, но не имеет права понизить
        // уже проверенную identity: пересчитать core-only визитку в адрес
        // нельзя (ML-DSA-ключ в неё не входит) ⇒ и права на замену ключей у
        // неё нет. Без этого правила ленивая подтяжка бандла зацикливалась бы:
        // каждая визитка пира снова делала бы его «не подтянутым», и узел
        // качал бы 6.9 КБ после каждого announce.
        let public_identity = match self.by_destination.get(&packet.destination_hash) {
            Some(prev) if prev.is_pq_bound() && !public_identity.is_pq_bound() => {
                prev.public_identity.clone()
            }
            _ => public_identity,
        };
        let entry = PathEntry {
            public_identity,
            hops: packet.hops,
            transport_id: packet.transport_id,
            app_data: packet.app_data.clone(),
            last_seen: at,
            // PKT-F15: сохраняем визитку как она пришла. `to_bytes` здесь —
            // не пересборка: у `AnnouncePacket` roundtrip байт-точен
            // (`relayed_announce_wire_format_is_header2_roundtrip`), а подпись
            // и `random_hash` лежат в самих полях.
            announce_wire: Some(packet.to_bytes()),
        };
        // SEC-10: cap+LRU-evict ДО insert (только если новый dest;
        // refresh existing — без роста, не триггерим evict).
        self.evict_oldest_if_full(&packet.destination_hash);
        self.by_destination.insert(packet.destination_hash, entry);
    }

    /// SEC-10: если новый ключ И таблица заполнена — эвиктим запись с
    /// минимальным `last_seen`. Для существующего ключа — no-op (это
    /// refresh, размер не растёт).
    fn evict_oldest_if_full(&mut self, incoming_key: &[u8; ADDRESS_LEN]) {
        if self.by_destination.contains_key(incoming_key) {
            return;
        }
        if self.by_destination.len() < self.max_destinations {
            return;
        }
        if let Some(oldest_key) = self
            .by_destination
            .iter()
            .min_by_key(|(_, e)| e.last_seen)
            .map(|(k, _)| *k)
        {
            self.by_destination.remove(&oldest_key);
            self.evictions += 1;
        }
    }

    /// P0: сколько записей вытеснено cap'ом за время жизни таблицы.
    /// `> 0` ⇒ узел уже не помещает сеть в `MAX_KNOWN_DESTINATIONS`.
    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    pub fn get(&self, destination_hash: &[u8; ADDRESS_LEN]) -> Option<&PathEntry> {
        self.by_destination.get(destination_hash)
    }

    /// Прямая вставка entry (для warm-up из persistent snapshot, где нет AnnouncePacket).
    /// `record`/`record_at` использовать когда есть подписанный AnnouncePacket; `seed` —
    /// когда строим entry вручную из disk-кэша. Перезаписывает существующую запись.
    pub fn seed(&mut self, destination_hash: [u8; ADDRESS_LEN], entry: PathEntry) {
        // SEC-10: тот же cap+LRU и для warm-up snapshot'а.
        self.evict_oldest_if_full(&destination_hash);
        self.by_destination.insert(destination_hash, entry);
    }

    pub fn len(&self) -> usize {
        self.by_destination.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_destination.is_empty()
    }

    pub fn destinations(&self) -> impl Iterator<Item = (&[u8; ADDRESS_LEN], &PathEntry)> {
        self.by_destination.iter()
    }

    /// Contact-delete S2: точечно удалить запись по destination_hash.
    /// Возвращает `true` если строка была. Idempotent.
    pub fn remove(&mut self, destination_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.by_destination.remove(destination_hash).is_some()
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
        let pub_id = announce
            .verify(Some(&alice.mldsa_public_bytes()))
            .expect("self-verify");

        let mut table = PathTable::new();
        table.record(&announce, pub_id.clone());
        assert_eq!(table.len(), 1);
        let entry = table.get(&dest.hash).unwrap();
        assert_eq!(entry.public_identity.to_bytes(), pub_id.to_bytes());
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

    /// ANNOUNCE-A4: слим-визитка (core-only) освежает ПУТЬ, но не понижает уже
    /// проверенную identity. RAM-зеркало правила A2 на диске; без него ленивая
    /// подтяжка бандла качала бы 6.9 КБ после каждого announce пира.
    #[test]
    fn core_only_announce_refreshes_path_but_keeps_bound_identity() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let fat = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"v1");
        let mut slim = AnnouncePacket::build(&alice, &dest, [1u8; 10], b"v2");
        slim.hops = 4;
        let core_only = PublicIdentity::from_bytes(&alice.public().to_bytes()).unwrap();
        assert!(!core_only.is_pq_bound());

        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(60);
        let mut t = PathTable::new();
        t.record_at(&fat, alice.public(), t0);
        assert!(t.get(&dest.hash).unwrap().is_pq_bound());

        t.record_at(&slim, core_only, t1);
        let entry = t.get(&dest.hash).unwrap();
        assert!(
            entry.is_pq_bound(),
            "PQ-ключ пира не должен теряться от слим-визитки"
        );
        assert_eq!(entry.identity_hash(), Some(dest.identity_hash));
        // Путевые поля при этом обновились — визитка своё дело сделала.
        assert_eq!(entry.hops, 4);
        assert_eq!(entry.app_data, b"v2");
        assert_eq!(entry.last_seen, t1);
    }

    /// Обратное направление разрешено: core-only запись повышается до bound,
    /// иначе первый же слим-announce запирал бы пира в непроверенном виде.
    #[test]
    fn bound_identity_upgrades_core_only_entry() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let ann = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"v1");
        let core_only = PublicIdentity::from_bytes(&alice.public().to_bytes()).unwrap();

        let t0 = Instant::now();
        let mut t = PathTable::new();
        t.record_at(&ann, core_only, t0);
        assert!(!t.get(&dest.hash).unwrap().is_pq_bound());

        t.record_at(&ann, alice.public(), t0 + Duration::from_secs(1));
        assert!(t.get(&dest.hash).unwrap().is_pq_bound());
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

    /// SEC-10: при переполнении cap'а новая запись вытесняет самую
    /// старую по `last_seen` (LRU). Refresh существующей записи (тот же
    /// dest_hash) НЕ триггерит evict — это update, не рост.
    #[test]
    fn sec10_cap_lru_evicts_oldest() {
        let a = PrivateIdentity::generate();
        let b = PrivateIdentity::generate();
        let c = PrivateIdentity::generate();
        let a_dest = Destination::single_input(&a.public(), "lxmf", &["delivery"]).unwrap();
        let b_dest = Destination::single_input(&b.public(), "lxmf", &["delivery"]).unwrap();
        let c_dest = Destination::single_input(&c.public(), "lxmf", &["delivery"]).unwrap();
        let a_ann = AnnouncePacket::build(&a, &a_dest, [0u8; 10], b"a");
        let b_ann = AnnouncePacket::build(&b, &b_dest, [0u8; 10], b"b");
        let c_ann = AnnouncePacket::build(&c, &c_dest, [0u8; 10], b"c");

        let t0 = Instant::now();
        let mut t = PathTable::with_cap(2);
        t.record_at(&a_ann, a.public(), t0);
        t.record_at(&b_ann, b.public(), t0 + Duration::from_secs(10));
        assert_eq!(t.len(), 2);
        assert_eq!(t.evictions(), 0, "до переполнения эвиктов нет");

        // Вставка третьей → cap exceeded → эвиктится самая старая (a).
        t.record_at(&c_ann, c.public(), t0 + Duration::from_secs(20));
        assert_eq!(t.len(), 2, "cap соблюдён");
        assert!(t.get(&a_dest.hash).is_none(), "oldest (a) вытеснена");
        assert!(t.get(&b_dest.hash).is_some());
        assert!(t.get(&c_dest.hash).is_some());
        assert_eq!(t.evictions(), 1, "P0: вытеснение посчитано");

        // Refresh существующего dest (b) — не эвиктит ничего, размер тот же.
        let b_ann2 = AnnouncePacket::build(&b, &b_dest, [1u8; 10], b"b-v2");
        t.record_at(&b_ann2, b.public(), t0 + Duration::from_secs(30));
        assert_eq!(t.len(), 2);
        assert!(t.get(&c_dest.hash).is_some(), "c НЕ эвиктнут refresh'ем b");
        assert_eq!(t.evictions(), 1, "refresh не инкрементит счётчик");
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

    /// Contact-delete S2: targeted remove работает идемпотентно и не трогает
    /// соседей.
    #[test]
    fn remove_is_targeted_and_idempotent() {
        let a = PrivateIdentity::generate();
        let b = PrivateIdentity::generate();
        let a_dest = Destination::single_input(&a.public(), "lxmf", &["delivery"]).unwrap();
        let b_dest = Destination::single_input(&b.public(), "lxmf", &["delivery"]).unwrap();
        let a_ann = AnnouncePacket::build(&a, &a_dest, [0u8; 10], b"a");
        let b_ann = AnnouncePacket::build(&b, &b_dest, [0u8; 10], b"b");
        let mut t = PathTable::new();
        t.record(&a_ann, a.public());
        t.record(&b_ann, b.public());
        assert_eq!(t.len(), 2);
        assert!(t.remove(&a_dest.hash));
        assert_eq!(t.len(), 1);
        assert!(t.get(&a_dest.hash).is_none());
        assert!(t.get(&b_dest.hash).is_some(), "сосед b нетронут");
        // Idempotent: повторный remove → false, размер не меняется.
        assert!(!t.remove(&a_dest.hash));
        assert_eq!(t.len(), 1);
    }
}
