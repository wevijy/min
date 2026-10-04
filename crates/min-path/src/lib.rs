// SPDX-License-Identifier: Apache-2.0
//! In-memory path table: `destination_hash → PublicIdentity` плюс meta.
//!
//! Заполняется из принятых `AnnouncePacket` — после `verify()` мы сохраняем
//! `destination → public_key`, чтобы потом можно было `encrypt` адресату.
//!
//! **3e Task #32 (G2):** `PathEntry.last_seen` + `PathTable::gc(now, ttl)` —
//! evict записей старше TTL. Reference RNS `Transport.py: DESTINATION_TIMEOUT = 7*24*60*60`
//! (1 неделя). Caller тикает `gc` периодически (run_server / run_auto loop).
//!
//! **`PATH-TABLE-ACCEPTS-ANY-ANNOUNCE`:** запись обновляется не любой
//! визиткой, а только прошедшей правило приёма ([`PathTable::record_at`]).
//! До этого `insert` был безусловным, и дословный replay чужой визитки
//! перезаписывал `transport_id`, то есть следующий хоп к адресату.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_identity::{PublicIdentity, ADDRESS_LEN};
use min_packet::announce::RANDOM_HASH_LEN;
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

/// `PATH-TABLE-ACCEPTS-ANY-ANNOUNCE`: сколько `random_hash` ОДНОЙ И ТОЙ ЖЕ
/// метки времени помним на запись. Reference RNS
/// `Transport.MAX_RANDOM_BLOBS = 64` с комментарием «so announces can't be
/// replayed to forge paths» (`Transport.py:1746-1757`).
///
/// У RNS список блобов несёт два смысла сразу: он же и timebase пути
/// (`timebase_from_random_blobs` = максимум `blob[5..10]` по списку). У нас
/// timebase хранится отдельным числом, поэтому список остаётся нужен ровно
/// для одного случая — двух РАЗНЫХ визиток с одной и той же секундой
/// эмиссии, — и при росте метки сбрасывается целиком. Отсюда и его реальная
/// длина: единицы, а не 64.
pub const MAX_RANDOM_BLOBS: usize = 64;

/// TASK-205: how far ahead of our clock an announce's emission stamp may be.
/// Covers ordinary clock skew between phones; a stamp beyond it is refused.
pub const MAX_EMITTED_AHEAD: Duration = Duration::from_secs(60 * 60);

/// `NO-PATH-EXPIRY-NO-STATES`: состояние пути. Reference RNS
/// `Transport.STATE_UNKNOWN` / `STATE_UNRESPONSIVE` (`Transport.py:1757`,
/// `mark_path_unresponsive`).
///
/// Зачем состояние вообще: правило приёма ([`PathTable::record_at`]) по
/// построению отвергает уже слышанную визитку, поэтому запись, оказавшаяся
/// негодной, сама себя не переучит. RNS разрешает этот тупик ровно одним
/// исключением — путь, помеченный неотвечающим, принимает любую следующую
/// визитку.
///
/// `STATE_RESPONSIVE` третьим вариантом не заводится: читателя у него нет —
/// правило приёма спрашивает «признан ли путь негодным», и третье значение
/// отвечало бы на вопрос, которого никто не задаёт.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathState {
    /// Путь либо свежий, либо просто работает — приём идёт по общему правилу.
    Unknown,
    /// Путь признан негодным вызывающим (доставка по нему не удалась).
    Unresponsive,
}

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

/// Метка времени эмиссии визитки: `random_hash[5..10]`, 5 байт big-endian
/// unix-seconds (формат reference RNS `Identity.get_random_hash`, у нас его
/// строит `min_node::handlers::generate_random_hash`). RNS читает то же поле
/// через `Transport.timebase_from_random_blob`.
fn announce_emitted(packet: &AnnouncePacket) -> u64 {
    let mut be = [0u8; 8];
    be[3..8].copy_from_slice(&packet.random_hash[5..RANDOM_HASH_LEN]);
    u64::from_be_bytes(be)
}

/// Запись таблицы: сам путь плюс память о визитках, которыми он заведён.
/// Приватная — наружу по-прежнему отдаётся только [`PathEntry`], поэтому
/// память о replay'ях не может разъехаться с записью: она живёт в том же
/// значении, а не во второй карте, которую надо синхронно чистить.
struct Record {
    entry: PathEntry,
    /// Метка эмиссии последней ПРИНЯТОЙ визитки.
    emitted: u64,
    /// `random_hash` принятых визиток с меткой [`Record::emitted`].
    /// Длина ≤ [`MAX_RANDOM_BLOBS`].
    blobs: Vec<[u8; RANDOM_HASH_LEN]>,
    state: PathState,
}

impl Record {
    /// Правило приёма визитки на уже известный адрес. Reference RNS
    /// `Transport.py:1744-1817`: во ВСЕХ ветках «адресат известен» требуется
    /// либо более поздняя метка эмиссии, либо неслышанный ранее блоб.
    ///
    /// - метка НОВЕЕ — визитка свежая, принимаем;
    /// - метка ТА ЖЕ — принимаем, только если такого `random_hash` мы ещё не
    ///   слышали (две разных визитки в одну секунду законны; дословный
    ///   повтор — нет);
    /// - метка СТАРШЕ — это запись прошлого, отвергаем.
    ///
    /// Замечание про `hops`: счётчик хопов в правило НЕ входит, и это
    /// намеренно. Он не подписан, поэтому «пришло по более короткому пути»
    /// назначает сам отправитель копии — то есть ровно тот, от кого правило
    /// защищает. RNS по той же причине смотрит на `hops` только вместе с
    /// блобом.
    fn accepts(&self, emitted: u64, blob: &[u8; RANDOM_HASH_LEN]) -> bool {
        match emitted.cmp(&self.emitted) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => !self.blobs.contains(blob),
            std::cmp::Ordering::Less => false,
        }
    }
}

pub struct PathTable {
    by_destination: HashMap<[u8; ADDRESS_LEN], Record>,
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
    /// `verify` должен быть успешным до этого. `false` — визитка отвергнута
    /// правилом приёма (см. [`PathTable::record_at`]).
    pub fn record(&mut self, packet: &AnnouncePacket, public_identity: PublicIdentity) -> bool {
        self.record_at(packet, public_identity, Instant::now())
    }

    /// [`PathTable::record_at`] behind a bound on the emission stamp: an
    /// announce stamped later than `now_unix_secs + MAX_EMITTED_AHEAD` is
    /// rejected (TASK-205).
    ///
    /// The acceptance rule wants a newer stamp than the last one accepted, so
    /// one announce from the far future — a peer whose clock ran ahead, or a
    /// deliberate stamp — would make every honest announce "older" and freeze
    /// the path until TTL-gc, seven days. Refusing it costs a peer whose clock
    /// is more than [`MAX_EMITTED_AHEAD`] fast its path; accepting it and
    /// storing a clamped stamp instead would let a replay of it rewrite the
    /// path again and again.
    pub fn record_announce_at(
        &mut self,
        packet: &AnnouncePacket,
        public_identity: PublicIdentity,
        at: Instant,
        now_unix_secs: u64,
    ) -> bool {
        let limit = now_unix_secs.saturating_add(MAX_EMITTED_AHEAD.as_secs());
        if announce_emitted(packet) > limit {
            return false;
        }
        self.record_at(packet, public_identity, at)
    }

    /// То же что `record`, но с явным timestamp'ом — для тестов.
    /// Верхней границы на метку эмиссии здесь нет — её ставит
    /// [`PathTable::record_announce_at`].
    ///
    /// Возвращает `true`, если запись обновлена, и `false`, если визитка
    /// отвергнута как повтор или как устаревшая ([`Record::accepts`]).
    /// Отвергнутая визитка не трогает запись вовсе — в том числе `last_seen`,
    /// поэтому потоком повторов нельзя удержать чужую запись от TTL-gc.
    pub fn record_at(
        &mut self,
        packet: &AnnouncePacket,
        public_identity: PublicIdentity,
        at: Instant,
    ) -> bool {
        let emitted = announce_emitted(packet);
        // Всё, что нужно от предыдущей записи, снимаем ДО мутаций таблицы.
        let (kept_identity, mut blobs) = match self.by_destination.get(&packet.destination_hash) {
            None => (None, Vec::new()),
            Some(prev) => {
                // `NO-PATH-EXPIRY-NO-STATES`: путь, объявленный негодным,
                // принимает следующую визитку без правила приёма — иначе
                // отвергнутая один раз запись держала бы адрес до TTL.
                // Unreachable in prod: nothing calls `mark_unresponsive`
                // (TASK-216, see its doc).
                let forced = prev.state == PathState::Unresponsive;
                if !forced && !prev.accepts(emitted, &packet.random_hash) {
                    return false;
                }
                // Блобы помним в пределах ОДНОЙ метки: выросла метка —
                // прошлые повторы больше не могут быть приняты по числу.
                let blobs = if !forced && emitted == prev.emitted {
                    prev.blobs.clone()
                } else {
                    Vec::new()
                };
                // `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`: RAM-зеркало правила
                // A2 (`Store::known_dest_upsert`). Слим-визитка (core-only)
                // обновляет ПУТЬ, но не имеет права поставить свои ключи:
                // пересчитать core-only визитку в адрес нельзя (ML-DSA-ключ в
                // неё не входит) ⇒ и права на замену ключей у неё нет.
                //
                // `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`: «обновляет
                // ПУТЬ» читать как «обновляет путь СВОЕЙ записи». Сюда
                // визитка с ЧУЖИМ core-ключом на занятый адрес больше не
                // доходит — её отсекает `handlers::pinned_core_key` до
                // `known_dest_upsert`, потому что иначе она уводила `next_hop`
                // на себя (ключи при этом оставались целы, то есть цена была
                // DoS-по-маршруту). Здесь по-прежнему стоит правило о КЛЮЧАХ:
                // оно держит и тот случай, когда путь заведён не визиткой.
                //
                // Прежняя редакция зеркалила НЕ ТО правило: она держала ключ,
                // только если предыдущая запись была PQ-привязана. При
                // core-only предшественнике (обычный случай после A5) ветка
                // уходила в `_ => public_identity` и брала ключ той визитки,
                // которая пришла последней, — то есть чужой ключ уезжал в
                // `min_crypto::pair_envelope::seal` как ключ адресата. На диске такого не
                // было никогда: `DO UPDATE SET` там не содержит
                // `identity_pub`.
                let kept =
                    (!public_identity.is_pq_bound()).then(|| prev.entry.public_identity.clone());
                (kept, blobs)
            }
        };
        if blobs.len() >= MAX_RANDOM_BLOBS {
            blobs.remove(0);
        }
        blobs.push(packet.random_hash);
        let public_identity = kept_identity.unwrap_or(public_identity);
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
        self.by_destination.insert(
            packet.destination_hash,
            Record {
                entry,
                emitted,
                blobs,
                state: PathState::Unknown,
            },
        );
        true
    }

    /// SEC-10: если новый ключ И таблица заполнена — эвиктим запись с
    /// минимальным `last_seen`. Для существующего ключа — no-op (это
    /// refresh, размер не растёт).
    ///
    /// `PATH-LRU-HAS-NO-PROTECTED-CLASS`: голый `min_by_key(last_seen)` не
    /// отличал пира, с которым мы реально общаемся, от услышанного однажды, а
    /// заливаемые записи всегда несут `last_seen = сейчас` ⇒ структурно
    /// оказывались последними кандидатами на вытеснение. Защищённый класс —
    /// **PQ-привязанные записи**: `is_pq_bound` означает, что бандл пира
    /// приехал и сошёлся с его адресом, то есть за эту запись уже заплачено
    /// работой, которую заливающий чужие визитки выполнить не может (после A5
    /// визитка PQ-ключа не несёт вовсе, он приходит только бандлом). Поэтому
    /// сперва вытесняем самую старую НЕпривязанную, и лишь если таких нет —
    /// самую старую вообще.
    fn evict_oldest_if_full(&mut self, incoming_key: &[u8; ADDRESS_LEN]) {
        if self.by_destination.contains_key(incoming_key) {
            return;
        }
        if self.by_destination.len() < self.max_destinations {
            return;
        }
        let victim = self
            .by_destination
            .iter()
            .filter(|(_, r)| !r.entry.is_pq_bound())
            .min_by_key(|(_, r)| r.entry.last_seen)
            .map(|(k, _)| *k)
            .or_else(|| {
                self.by_destination
                    .iter()
                    .min_by_key(|(_, r)| r.entry.last_seen)
                    .map(|(k, _)| *k)
            });
        if let Some(oldest_key) = victim {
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
        self.by_destination.get(destination_hash).map(|r| &r.entry)
    }

    /// The emission stamp of the announce the path of `destination_hash` was
    /// last accepted by: what a fresh announce of it has to exceed.
    pub fn emitted(&self, destination_hash: &[u8; ADDRESS_LEN]) -> Option<u64> {
        self.by_destination.get(destination_hash).map(|r| r.emitted)
    }

    /// `NO-PATH-EXPIRY-NO-STATES`: пометить путь негодным. Reference RNS
    /// `Transport.mark_path_unresponsive` — вызывается тем, у кого доставка по
    /// этому пути не удалась. Следующая визитка после пометки принимается без
    /// правила приёма. `false` — записи нет.
    ///
    /// Not called in prod, by decision (TASK-216): a path entry here picks no
    /// neighbour — link requests and data to a destination are flooded, link
    /// traffic follows `link_paths` — so there is no other path to relearn,
    /// and the mark alone would only let a verbatim replay of the announce in.
    pub fn mark_unresponsive(&mut self, destination_hash: &[u8; ADDRESS_LEN]) -> bool {
        match self.by_destination.get_mut(destination_hash) {
            Some(record) => {
                record.state = PathState::Unresponsive;
                true
            }
            None => false,
        }
    }

    /// Состояние пути; `None` — записи нет.
    pub fn path_state(&self, destination_hash: &[u8; ADDRESS_LEN]) -> Option<PathState> {
        self.by_destination.get(destination_hash).map(|r| r.state)
    }

    /// Прямая вставка entry (для warm-up из persistent snapshot, где нет AnnouncePacket).
    /// `record`/`record_at` использовать когда есть подписанный AnnouncePacket; `seed` —
    /// когда строим entry вручную из disk-кэша. Перезаписывает существующую запись.
    ///
    /// Память о принятых визитках при этом **переносится**: `seed` меняет
    /// содержимое пути (диск, PQ-бандл), но не отменяет того, что мы уже
    /// слышали, — иначе бандл открывал бы окно для повтора старой визитки.
    pub fn seed(&mut self, destination_hash: [u8; ADDRESS_LEN], entry: PathEntry) {
        let carried = self
            .by_destination
            .get(&destination_hash)
            .map(|r| (r.emitted, r.blobs.clone()));
        // SEC-10: тот же cap+LRU и для warm-up snapshot'а.
        self.evict_oldest_if_full(&destination_hash);
        let (emitted, blobs) = carried.unwrap_or((0, Vec::new()));
        self.by_destination.insert(
            destination_hash,
            Record {
                entry,
                emitted,
                blobs,
                state: PathState::Unknown,
            },
        );
    }

    pub fn len(&self) -> usize {
        self.by_destination.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_destination.is_empty()
    }

    pub fn destinations(&self) -> impl Iterator<Item = (&[u8; ADDRESS_LEN], &PathEntry)> {
        self.by_destination.iter().map(|(k, r)| (k, &r.entry))
    }

    /// Contact-delete S2: точечно удалить запись по destination_hash.
    /// Возвращает `true` если строка была. Idempotent.
    ///
    /// Это же и RNS `Transport.expire_path`: там запись не удаляют, а
    /// проставляют ей нулевой timestamp, чтобы следующая визитка прошла как в
    /// пустую таблицу. Отдельного метода под это у нас нет намеренно — у него
    /// не осталось бы собственного смысла.
    pub fn remove(&mut self, destination_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.by_destination.remove(destination_hash).is_some()
    }

    /// Удалить записи, у которых `now - last_seen > ttl`. Возвращает число evicted.
    /// Вызывать периодически (run_server tick, например каждую минуту).
    pub fn gc(&mut self, now: Instant, ttl: Duration) -> usize {
        let before = self.by_destination.len();
        self.by_destination
            .retain(|_, r| now.saturating_duration_since(r.entry.last_seen) <= ttl);
        before - self.by_destination.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_packet::AnnouncePacket;

    /// `random_hash` с заданной меткой эмиссии: 5 байт «случайных» (здесь —
    /// различитель `tag`) + 5 байт big-endian секунд, ровно как на проводе.
    fn emitted_at(secs: u64, tag: u8) -> [u8; 10] {
        let mut rh = [tag; 10];
        let be = secs.to_be_bytes();
        rh[5..10].copy_from_slice(&be[3..8]);
        rh
    }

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
    ///
    /// Вторая визитка здесь несёт ДРУГОЙ `random_hash` — того же требует
    /// правило приёма (`PATH-TABLE-ACCEPTS-ANY-ANNOUNCE`), и это не подгонка
    /// под фикс: на проводе две визитки одного пира байт-идентичными не
    /// бывают, `random_hash` несёт 5 случайных байт и метку времени.
    #[test]
    fn bound_identity_upgrades_core_only_entry() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let first = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"v1");
        let second = AnnouncePacket::build(&alice, &dest, [1u8; 10], b"v2");
        let core_only = PublicIdentity::from_bytes(&alice.public().to_bytes()).unwrap();

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&first, core_only, t0));
        assert!(!t.get(&dest.hash).unwrap().is_pq_bound());

        assert!(t.record_at(&second, alice.public(), t0 + Duration::from_secs(1)));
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

    // ─── PATH-TABLE-ACCEPTS-ANY-ANNOUNCE ────────────────────────────────────

    /// Дословный replay чужой визитки не имеет права переписать путь.
    ///
    /// Сцена — та, ради которой правило и заводится: атакующий записал чужую
    /// визитку с провода и шлёт её снова, поменяв НЕподписанные поля
    /// (`hops`, `transport_id`). Подпись при этом безупречна — отличить
    /// повтор от оригинала можно только по тому, что мы его уже слышали.
    #[test]
    fn replayed_announce_does_not_rewrite_next_hop() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let mut genuine = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"v1");
        genuine.hops = 2;
        genuine.transport_id = Some([0xAA; ADDRESS_LEN]);

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&genuine, alice.public(), t0));
        assert_eq!(
            t.get(&dest.hash).unwrap().transport_id,
            Some([0xAA; ADDRESS_LEN])
        );

        // Тот же подписанный материал, чужой next-hop и «более короткий» путь.
        let mut replayed = genuine.clone();
        replayed.hops = 0;
        replayed.transport_id = Some([0xEE; ADDRESS_LEN]);
        assert!(replayed.verify(None).is_ok(), "подпись повтора безупречна");

        let accepted = t.record_at(&replayed, alice.public(), t0 + Duration::from_secs(30));
        assert!(!accepted, "повтор уже слышанной визитки принимать нельзя");
        let entry = t.get(&dest.hash).unwrap();
        assert_eq!(
            entry.transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "next-hop остался тем, что назвала настоящая визитка"
        );
        assert_eq!(entry.hops, 2);
        assert_eq!(
            entry.last_seen, t0,
            "отвергнутая визитка не освежает last_seen — иначе потоком повторов \
             можно было бы удержать чужую запись от TTL-gc"
        );
    }

    /// Устаревшая визитка (метка эмиссии СТАРШЕ уже принятой) тоже отвергается:
    /// иначе достаточно было бы придержать более раннюю копию и подать её после.
    #[test]
    fn older_announce_does_not_rewrite_the_path() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let older = AnnouncePacket::build(&alice, &dest, emitted_at(1_000, 0xA1), b"old");
        let newer = AnnouncePacket::build(&alice, &dest, emitted_at(2_000, 0xB2), b"new");

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&newer, alice.public(), t0));
        assert!(!t.record_at(&older, alice.public(), t0 + Duration::from_secs(1)));
        assert_eq!(t.get(&dest.hash).unwrap().app_data, b"new");
        assert_eq!(t.emitted(&dest.hash), Some(2_000), "the accepted stamp");
    }

    /// TASK-205: one announce stamped a day ahead must not freeze the path
    /// against the honest announces that follow it.
    #[test]
    fn a_future_stamp_does_not_freeze_the_path() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let now = 1_000_000u64;
        let day = 24 * 60 * 60;
        let future = AnnouncePacket::build(&alice, &dest, emitted_at(now + day, 0xF0), b"future");
        let honest = AnnouncePacket::build(&alice, &dest, emitted_at(now + 10, 0x01), b"honest");

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(!t.record_announce_at(&future, alice.public(), t0, now));
        assert!(t.record_announce_at(&honest, alice.public(), t0, now + 10));
        assert_eq!(t.get(&dest.hash).unwrap().app_data, b"honest");
    }

    /// Control to the arm above: skew inside the tolerance is accepted.
    #[test]
    fn a_stamp_within_the_tolerance_is_accepted() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let now = 1_000_000u64;
        let ahead = now + MAX_EMITTED_AHEAD.as_secs();
        let ann = AnnouncePacket::build(&alice, &dest, emitted_at(ahead, 0x02), b"skewed");
        let mut t = PathTable::new();
        assert!(t.record_announce_at(&ann, alice.public(), Instant::now(), now));
    }

    /// Две РАЗНЫЕ визитки одной секунды — законны (симулятор с виртуальными
    /// часами укладывает в одну реальную секунду много раундов), и правило их
    /// пропускает: отличает не время, а `random_hash`.
    #[test]
    fn distinct_announce_in_the_same_second_is_accepted() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let first = AnnouncePacket::build(&alice, &dest, emitted_at(7_000, 0x01), b"a");
        let second = AnnouncePacket::build(&alice, &dest, emitted_at(7_000, 0x02), b"b");

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&first, alice.public(), t0));
        assert!(t.record_at(&second, alice.public(), t0 + Duration::from_secs(1)));
        assert_eq!(t.get(&dest.hash).unwrap().app_data, b"b");
        // ...а вот повтор первой из них — уже нет.
        assert!(!t.record_at(&first, alice.public(), t0 + Duration::from_secs(2)));
    }

    /// Кольцо блобов не растёт без предела и сбрасывается при росте метки.
    #[test]
    fn blob_ring_is_capped_and_reset_by_a_newer_timestamp() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let t0 = Instant::now();
        let mut t = PathTable::new();
        // Больше MAX_RANDOM_BLOBS различных визиток в одну и ту же секунду.
        for i in 0..(MAX_RANDOM_BLOBS as u16 + 20) {
            let a = AnnouncePacket::build(&alice, &dest, emitted_at(5_000, i as u8), b"x");
            // Первые 256 seed'ов различны по построению `emitted_at`.
            t.record_at(&a, alice.public(), t0);
        }
        let ring = t.by_destination.get(&dest.hash).unwrap().blobs.len();
        assert_eq!(ring, MAX_RANDOM_BLOBS, "кольцо держит потолок RNS");

        let later = AnnouncePacket::build(&alice, &dest, emitted_at(5_001, 0), b"y");
        assert!(t.record_at(&later, alice.public(), t0));
        assert_eq!(
            t.by_destination.get(&dest.hash).unwrap().blobs.len(),
            1,
            "выросла метка — прошлые блобы больше не нужны"
        );
    }

    // ─── ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY ────────────────────────────────

    /// Слим-визитка (core-only) НЕ ставит свои ключи в уже заведённую запись —
    /// даже если предыдущая запись тоже core-only. Это RAM-зеркало правила A2
    /// на диске (`known_dest_upsert`: `identity_pub` не в списке
    /// `DO UPDATE SET`), и до фикса оно зеркалило не то правило.
    ///
    /// Что ломалось без него: `path_entry.public_identity` уходит прямо в
    /// `min_crypto::pair_envelope::seal(&recipient_pub, …)`, поэтому подмена ключа —
    /// потеря конфиденциальности, а не отказ.
    #[test]
    fn core_only_announce_never_rebinds_a_known_identity() {
        let alice = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let alice_core = PublicIdentity::from_bytes(&alice.public().to_bytes()).unwrap();
        let attacker_core = PublicIdentity::from_bytes(&attacker.public().to_bytes()).unwrap();
        assert!(!alice_core.is_pq_bound() && !attacker_core.is_pq_bound());

        let first = AnnouncePacket::build(&alice, &dest, emitted_at(1_000, 1), b"alice");
        // Подделка: чужой адрес, свои ключи, честная самоподпись.
        let attacker_dest =
            Destination::single_input(&attacker.public(), "lxmf", &["delivery"]).unwrap();
        let mut forged =
            AnnouncePacket::build(&attacker, &attacker_dest, emitted_at(2_000, 2), b"eve");
        forged.destination_hash = dest.hash;

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&first, alice_core.clone(), t0));
        // Путевые поля подделка обновить вправе — ключи нет.
        assert!(t.record_at(&forged, attacker_core.clone(), t0 + Duration::from_secs(1)));
        let entry = t.get(&dest.hash).unwrap();
        assert_eq!(
            entry.public_identity.to_bytes(),
            alice_core.to_bytes(),
            "ключ адресата подменён core-only визиткой — это и есть утечка"
        );
        assert_ne!(entry.public_identity.to_bytes(), attacker_core.to_bytes());
        assert_eq!(entry.app_data, b"eve", "путевые поля при этом обновились");
    }

    // ─── PATH-LRU-HAS-NO-PROTECTED-CLASS ────────────────────────────────────

    /// При переполнении вытесняется НЕподтверждённая запись, даже если она
    /// свежее подтверждённой. До фикса `min_by_key(last_seen)` выбирал
    /// молчащий проверенный контакт, а заливаемые визитки всегда несут
    /// `last_seen = сейчас` и потому оказывались последними кандидатами.
    #[test]
    fn lru_evicts_unbound_before_pq_bound() {
        let contact = PrivateIdentity::generate();
        let flood = PrivateIdentity::generate();
        let fresh = PrivateIdentity::generate();
        let c_dest = Destination::single_input(&contact.public(), "lxmf", &["delivery"]).unwrap();
        let f_dest = Destination::single_input(&flood.public(), "lxmf", &["delivery"]).unwrap();
        let n_dest = Destination::single_input(&fresh.public(), "lxmf", &["delivery"]).unwrap();
        let c_ann = AnnouncePacket::build(&contact, &c_dest, emitted_at(1_000, 1), b"c");
        let f_ann = AnnouncePacket::build(&flood, &f_dest, emitted_at(1_000, 2), b"f");
        let n_ann = AnnouncePacket::build(&fresh, &n_dest, emitted_at(1_000, 3), b"n");
        let flood_core = PublicIdentity::from_bytes(&flood.public().to_bytes()).unwrap();

        let t0 = Instant::now();
        let mut t = PathTable::with_cap(2);
        // Проверенный контакт — самый СТАРЫЙ по last_seen.
        assert!(t.record_at(&c_ann, contact.public(), t0));
        // Заливаемая core-only запись — свежее.
        assert!(t.record_at(&f_ann, flood_core, t0 + Duration::from_secs(10)));
        assert!(t.get(&c_dest.hash).unwrap().is_pq_bound());
        assert!(!t.get(&f_dest.hash).unwrap().is_pq_bound());

        t.record_at(&n_ann, fresh.public(), t0 + Duration::from_secs(20));
        assert_eq!(t.len(), 2, "cap соблюдён");
        assert!(
            t.get(&c_dest.hash).is_some(),
            "проверенный контакт пережил вытеснение, хотя он старейший"
        );
        assert!(
            t.get(&f_dest.hash).is_none(),
            "вытеснена непроверенная запись"
        );
        assert_eq!(t.evictions(), 1);
    }

    // ─── NO-PATH-EXPIRY-NO-STATES ───────────────────────────────────────────

    /// Путь, помеченный неотвечающим, принимает следующую визитку в обход
    /// правила приёма. Без этого исключения запись, оказавшаяся негодной, не
    /// переучилась бы до TTL: правило по построению отвергает всё уже
    /// слышанное.
    #[test]
    fn unresponsive_path_accepts_a_previously_rejected_announce() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let ann = AnnouncePacket::build(&alice, &dest, emitted_at(3_000, 7), b"v1");

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&ann, alice.public(), t0));
        assert_eq!(t.path_state(&dest.hash), Some(PathState::Unknown));
        // Повтор той же визитки отвергнут — общее правило.
        assert!(!t.record_at(&ann, alice.public(), t0 + Duration::from_secs(1)));

        assert!(t.mark_unresponsive(&dest.hash));
        assert_eq!(t.path_state(&dest.hash), Some(PathState::Unresponsive));
        assert!(
            t.record_at(&ann, alice.public(), t0 + Duration::from_secs(2)),
            "после пометки путь обязан переучиться с ближайшей визитки"
        );
        assert_eq!(
            t.path_state(&dest.hash),
            Some(PathState::Unknown),
            "принятая визитка снимает пометку"
        );
    }

    #[test]
    fn mark_unresponsive_on_missing_path_is_false() {
        let mut t = PathTable::new();
        assert!(!t.mark_unresponsive(&[0x42; ADDRESS_LEN]));
        assert_eq!(t.path_state(&[0x42; ADDRESS_LEN]), None);
    }

    /// `seed` не открывает окно для повтора: память о слышанных визитках
    /// переживает пересборку записи из бандла/диска.
    #[test]
    fn seed_carries_replay_memory() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let ann = AnnouncePacket::build(&alice, &dest, emitted_at(9_000, 3), b"v1");
        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&ann, alice.public(), t0));

        let seeded = PathEntry {
            public_identity: alice.public(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: t0,
            announce_wire: None,
        };
        t.seed(dest.hash, seeded);
        assert!(
            !t.record_at(&ann, alice.public(), t0 + Duration::from_secs(1)),
            "после seed'а старая визитка по-прежнему повтор"
        );
    }
}
