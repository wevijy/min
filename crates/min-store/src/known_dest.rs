// SPDX-License-Identifier: Apache-2.0
//! Disk-backed snapshot для `PathTable` (G16 из gap-analysis).
//!
//! При старте: загрузить весь снепшот в in-RAM `PathTable`.
//! Периодически (или на announce-receive): upsert одной записи.
//! GC по TTL делает сам `PathTable::gc` в RAM; на диске следующий snapshot перепишет.

use min_identity::{ADDRESS_LEN, CORE_PUBLIC_LEN, HYBRID_PUBLIC_LEN};
use rusqlite::{params, OptionalExtension};

use crate::{Result, Store, StoreError};

#[derive(Debug, Clone)]
pub struct KnownDest {
    pub dest_hash: [u8; ADDRESS_LEN],
    /// Публичная identity пира в persist-представлении: [`HYBRID_PUBLIC_LEN`]
    /// байт, если PQ-ключ получен, либо [`CORE_PUBLIC_LEN`] (core-only), если
    /// ещё нет. Разбирать — только через `PublicIdentity::from_stored_bytes`.
    pub identity_pub: Vec<u8>,
    pub next_hop: Option<[u8; ADDRESS_LEN]>,
    pub hops: u8,
    pub last_seen_ms: i64,
    /// PREKEY-ROTATION S2: the peer's current signed offline prekey, as
    /// verified from part B ver=3. `None` — not learnt yet (the lazy pull
    /// fetches it before an offline send).
    pub prekey: Option<PeerPrekey>,
}

/// Width of the X25519 half of a signed prekey.
pub const PREKEY_X25519_LEN: usize = 32;

/// PREKEY-ROTATION S2: a peer's signed offline prekey. Public keys only; the
/// private halves stay on the peer's device. The sender seals an offline
/// envelope to both halves (`seal_offline_envelope`).
#[derive(Clone, PartialEq, Eq)]
pub struct PeerPrekey {
    /// X25519 half of the prekey.
    pub x25519_pub: [u8; PREKEY_X25519_LEN],
    /// ML-KEM-1024 encapsulation key (1568 B; the store does not check width,
    /// `min-ratchet` does when it verifies part B).
    pub mlkem_ek: Vec<u8>,
    /// Unix seconds after which the peer no longer vouches for the key.
    pub valid_until: u64,
}

impl std::fmt::Debug for PeerPrekey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerPrekey")
            .field("x25519_pub", &self.x25519_pub)
            .field("mlkem_ek_len", &self.mlkem_ek.len())
            .field("valid_until", &self.valid_until)
            .finish()
    }
}

/// Rebuild a prekey from its three columns; any column unset means no prekey.
fn prekey_from_columns(
    x25519: Option<Vec<u8>>,
    mlkem_ek: Option<Vec<u8>>,
    valid_until: Option<i64>,
) -> Option<PeerPrekey> {
    let x25519_pub: [u8; PREKEY_X25519_LEN] = x25519?.try_into().ok()?;
    Some(PeerPrekey {
        x25519_pub,
        mlkem_ek: mlkem_ek?,
        valid_until: u64::try_from(valid_until?).unwrap_or(0),
    })
}

impl KnownDest {
    /// ANNOUNCE-A2: получен ли PQ-ключ пира. `false` — запись core-only,
    /// то есть «путь знаем, PQ-бандл ещё не подтянут» (A3/A4).
    pub fn is_pq_bound(&self) -> bool {
        self.identity_pub.len() == HYBRID_PUBLIC_LEN
    }
}

impl Store {
    /// Upsert одну запись по `dest_hash`.
    ///
    /// ANNOUNCE-A2: семантика зависит от того, несёт ли `entry` PQ-ключ.
    ///
    /// - **hybrid** (`is_pq_bound`) — полная замена строки. Такая запись
    ///   проверяема против адреса (S8c: `dest_hash` коммитит к ML-DSA pub),
    ///   поэтому она вправе перезаписать всё, включая пре-ключ.
    /// - **core-only** — обновляются ТОЛЬКО путевые поля (`next_hop`, `hops`,
    ///   `last_seen_ms`); `identity_pub` и `prekey` существующей строки
    ///   остаются нетронутыми.
    ///
    /// Второе правило — не оптимизация, а условие работоспособности слим-
    /// announce (A5): после слима КАЖДЫЙ announce станет частичным, и
    /// `INSERT OR REPLACE` стирал бы 6.9 КБ PQ-бандла, добытые A3, при каждом
    /// приёме визитки — бандл перезапрашивался бы вечно. Побочно core-only
    /// announce не может переписать уже известные ключи пира: слим-визитку
    /// нельзя пересчитать в адрес, значит доверять ей замену ключей нельзя
    /// (TOFU остаётся за первой проверяемой записью, ср. SEC-15).
    pub fn known_dest_upsert(&self, entry: &KnownDest) -> Result<()> {
        let len = entry.identity_pub.len();
        if len != CORE_PUBLIC_LEN && len != HYBRID_PUBLIC_LEN {
            return Err(StoreError::InvalidIdentityPub { got: len });
        }
        let next_hop: Option<&[u8]> = entry.next_hop.as_ref().map(|h| &h[..]);
        let prekey = entry.prekey.as_ref();
        let prekey_x25519: Option<&[u8]> = prekey.map(|p| &p.x25519_pub[..]);
        let prekey_ek: Option<&[u8]> = prekey.map(|p| &p.mlkem_ek[..]);
        // SQLite INTEGER is i64; a `valid_until` past i64::MAX is "forever" anyway.
        let prekey_valid_until: Option<i64> =
            prekey.map(|p| i64::try_from(p.valid_until).unwrap_or(i64::MAX));
        let sql = if entry.is_pq_bound() {
            "INSERT OR REPLACE INTO known_destinations \
             (dest_hash, identity_pub, next_hop, hops, last_seen_ms, \
              mlkem_prekey, prekey_x25519, prekey_valid_until) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
        } else {
            "INSERT INTO known_destinations \
             (dest_hash, identity_pub, next_hop, hops, last_seen_ms, \
              mlkem_prekey, prekey_x25519, prekey_valid_until) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT(dest_hash) DO UPDATE SET \
             next_hop = excluded.next_hop, hops = excluded.hops, \
             last_seen_ms = excluded.last_seen_ms"
        };
        self.conn.execute(
            sql,
            params![
                &entry.dest_hash[..],
                &entry.identity_pub,
                next_hop,
                entry.hops as i64,
                entry.last_seen_ms,
                prekey_ek,
                prekey_x25519,
                prekey_valid_until,
            ],
        )?;
        Ok(())
    }

    /// ANNOUNCE-A6 S5 (`ANNOUNCE-A5-COREONLY-TOFU`): забыть **непроверенную**
    /// запись об адресе. Возвращает `true`, если строка была удалена.
    ///
    /// # Зачем понадобилось
    ///
    /// Правило A2 («core-only upsert не трогает ключи») защищает проверенную
    /// запись — и заодно делает НЕПРОВЕРЕННУЮ несменяемой. После слима (A5)
    /// визитка адрес не доказывает, поэтому любой узел вправе назвать чужой
    /// адрес со своими core-ключами; первая такая визитка занимала слот, а
    /// заменить её было нечем — бандл у неё не сходится по адресу, и каждая
    /// отправка упиралась в `PqBundleFailed` до истечения TTL пути. Правило A2
    /// при этом верное, менять его нельзя: лечение — не в кодеке, а в политике
    /// TOFU среди непроверенных.
    ///
    /// # Почему безопасно
    ///
    /// Условие `length(identity_pub) = CORE_PUBLIC_LEN` стоит **в самом SQL**,
    /// а не у вызывающего: проверенную (hybrid) запись этот метод не удалит
    /// никогда, чей бы код его ни позвал. Значит TOFU-«первопроходец»
    /// сменяем, а доказанная бандлом личность — нет.
    ///
    /// # Честная цена
    ///
    /// Вызывать это следует только по ДОКАЗАТЕЛЬСТВУ ошибочности записи —
    /// `PqBundleError::AddressMismatch`, то есть «бандл приехал и не сошёлся с
    /// адресом». Атакующий НА ПУТИ может вызвать такой отказ и для верной
    /// core-only записи, то есть заставить её переучиваться с ближайшей
    /// визитки. Это осознанный размен: он и так может ронять пакеты, зато
    /// сеть теперь СХОДИТСЯ (честная визитка, выиграв один раунд, замыкается
    /// бандлом и становится неприкосновенной), а не залипает на первом
    /// подделавшем.
    pub fn known_dest_forget_unverified(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<bool> {
        let removed = self.conn.execute(
            "DELETE FROM known_destinations \
             WHERE dest_hash = ?1 AND length(identity_pub) = ?2",
            params![&dest_hash[..], CORE_PUBLIC_LEN as i64],
        )?;
        Ok(removed > 0)
    }

    /// Загрузить все записи.
    ///
    /// `PATH-WARMUP-UNORDERED-OVER-CAP`: для warm-up'а PathTable звать НЕ
    /// это, а [`Self::known_dest_load_recent`] — здесь нет ни `ORDER BY`, ни
    /// `LIMIT`, поэтому при таблице больше RAM-потолка выбор «какие пути
    /// переживут старт» доставался порядку обхода SQLite.
    pub fn known_dest_load_all(&self) -> Result<Vec<KnownDest>> {
        self.known_dest_load_recent(usize::MAX)
    }

    /// Загрузить не больше `limit` САМЫХ СВЕЖИХ записей (warm-up для PathTable
    /// на старте).
    ///
    /// `PATH-WARMUP-UNORDERED-OVER-CAP`: порядок и потолок здесь — не
    /// оптимизация. У PathTable свой потолок ([`min_path::MAX_KNOWN_
    /// DESTINATIONS`] у вызывающего), и когда строк на диске больше, лишние
    /// всё равно будут вытеснены — вопрос лишь в том, какие. Без `ORDER BY`
    /// это решал порядок обхода `HashMap`, то есть контактов пользователя
    /// среди переживших старт могло не оказаться. Плюс весь набор грузился в
    /// `Vec` до всякой фильтрации.
    ///
    /// Потолок приходит параметром, а не константой: число живёт у PathTable,
    /// а `min-path` в зависимостях `min-store` не числится — вторая копия
    /// 4096 разъехалась бы молча.
    pub fn known_dest_load_recent(&self, limit: usize) -> Result<Vec<KnownDest>> {
        let limit: i64 = limit.try_into().unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT dest_hash, identity_pub, next_hop, hops, last_seen_ms, \
             prekey_x25519, mlkem_prekey, prekey_valid_until \
             FROM known_destinations ORDER BY last_seen_ms DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit], |row| {
                let dest_blob: Vec<u8> = row.get(0)?;
                let dest_hash: [u8; ADDRESS_LEN] = dest_blob.try_into().map_err(|v: Vec<u8>| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Blob,
                        format!("dest_hash: {} bytes", v.len()).into(),
                    )
                })?;
                let next_hop_blob: Option<Vec<u8>> = row.get(2)?;
                let next_hop = match next_hop_blob {
                    Some(b) => Some(b.try_into().map_err(|v: Vec<u8>| {
                        rusqlite::Error::FromSqlConversionFailure(
                            2,
                            rusqlite::types::Type::Blob,
                            format!("next_hop: {} bytes", v.len()).into(),
                        )
                    })?),
                    None => None,
                };
                Ok(KnownDest {
                    dest_hash,
                    identity_pub: row.get(1)?,
                    next_hop,
                    hops: row.get::<_, i64>(3)? as u8,
                    last_seen_ms: row.get(4)?,
                    prekey: prekey_from_columns(row.get(5)?, row.get(6)?, row.get(7)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// `KNOWN-DEST-NEVER-PURGED`: снять с диска то, что таблица уже не имеет
    /// права хранить — просроченные строки и всё сверх потолка.
    ///
    /// Возвращает число удалённых строк.
    ///
    /// # Зачем
    ///
    /// `known_destinations` была единственной персистентной таблицей без TTL и
    /// без потолка: все `DELETE` по ней точечные, а TTL применялся лишь как
    /// фильтр НА ЧТЕНИИ при warm-up'е. Пишется она безусловно на каждую
    /// прошедшую verify визитку, причём **до** того, как сработает RAM-потолок
    /// (`MAX_KNOWN_DESTINATIONS`), — то есть диск рос даже когда память уже
    /// вытесняла. При потолке скорости 128 визиток за 60 с с одного соседа это
    /// 184 320 строк в сутки.
    ///
    /// # Границы
    ///
    /// Оба числа приходят параметрами по той же причине, что у
    /// [`Self::known_dest_load_recent`]: их владелец — PathTable, а не эта
    /// таблица. Порядок вытеснения — `last_seen_ms`, тот же, что у RAM-LRU.
    pub fn known_dest_prune(&self, max_rows: usize, ttl_ms: i64, now_ms: i64) -> Result<usize> {
        let expired = self.conn.execute(
            "DELETE FROM known_destinations WHERE ?1 - last_seen_ms > ?2",
            params![now_ms, ttl_ms],
        )?;
        let max_rows: i64 = max_rows.try_into().unwrap_or(i64::MAX);
        let over_cap = self.conn.execute(
            "DELETE FROM known_destinations WHERE dest_hash IN ( \
             SELECT dest_hash FROM known_destinations \
             ORDER BY last_seen_ms DESC LIMIT -1 OFFSET ?1)",
            params![max_rows],
        )?;
        Ok(expired + over_cap)
    }

    /// PREKEY-ROTATION S2: the peer's signed offline prekey by `dest_hash`.
    /// `None` — no row, or no prekey learnt from part B ver=3 yet (including
    /// every row that predates the v31 cutover). Consumer: the offline seal.
    pub fn known_dest_prekey(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<Option<PeerPrekey>> {
        let prekey = self
            .conn
            .query_row(
                "SELECT prekey_x25519, mlkem_prekey, prekey_valid_until \
                 FROM known_destinations WHERE dest_hash = ?1",
                params![&dest_hash[..]],
                |row| Ok(prekey_from_columns(row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        // `optional()` снимает «нет строки» → внешний None; внутренний None —
        // строка есть, но пре-ключа нет. Оба схлопываем в единый None.
        Ok(prekey.flatten())
    }

    /// `BUNDLE-B-LAZY-PULL`: отметить, что офлайн пре-ключ этого пира нам
    /// понадобится, — то есть мы собираемся ему писать. Идемпотентно: повторная
    /// отметка обновляет только время.
    ///
    /// Отметка живёт отдельно от строки о пире намеренно (см. миграцию 0023):
    /// её ставят в момент, когда о пире может быть не известно ещё ничего.
    pub fn prekey_wanted_mark(&self, dest_hash: [u8; ADDRESS_LEN], now_ms: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO prekey_wanted (dest_hash, marked_at_ms) VALUES (?1, ?2) \
             ON CONFLICT(dest_hash) DO UPDATE SET marked_at_ms = excluded.marked_at_ms",
            params![&dest_hash[..], now_ms],
        )?;
        Ok(())
    }

    /// `BUNDLE-B-LAZY-PULL`: стоит ли на этом пире **непротухшая** отметка
    /// «нужен офлайн пре-ключ». Единственный гейт, пропускающий запрос части Б
    /// в эфир.
    ///
    /// `PREKEY-WANTED-NEVER-EXPIRES`: отметка обновляется только новым
    /// осознанным действием (`note_prekey_intent`), поэтому бессрочная отметка
    /// означала бы, что пир, которому написали однажды, возит часть Б при
    /// КАЖДОЙ новой привязке бандла — годы спустя. Срок годности задаёт
    /// вызывающий: `ttl_ms` — политика узла, а не store'а (то же разделение,
    /// что у [`Store::propagation_gc`]).
    ///
    /// Граница включающая: отметка ровно возраста `ttl_ms` ещё считается
    /// намерением — иначе она и [`Store::prekey_wanted_gc`] разошлись бы на
    /// одну миллисекунду.
    pub fn prekey_wanted_is_set(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM prekey_wanted WHERE dest_hash = ?1 AND marked_at_ms >= ?2",
                params![&dest_hash[..], cutoff],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// `PREKEY-WANTED-NEVER-EXPIRES`: удалить отметки старше `ttl_ms`
    /// относительно `now_ms`. Возвращает число удалённых строк.
    ///
    /// Решение гейт принимает и без GC ([`Store::prekey_wanted_is_set`] сам
    /// смотрит на возраст) — эта уборка нужна ради строки, а не ради решения:
    /// «я собирался написать по этому адресу» есть per-peer метаданные, и
    /// хранить их дольше срока годности незачем.
    ///
    /// Снятие отметки при удалении контакта живёт НЕ здесь: `forget_contact`
    /// стирает её своим SQL внутри общей транзакции wipe'а (`contact.rs`).
    pub fn prekey_wanted_gc(&self, now_ms: i64, ttl_ms: i64) -> Result<usize> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let removed = self.conn.execute(
            "DELETE FROM prekey_wanted WHERE marked_at_ms < ?1",
            params![cutoff],
        )?;
        Ok(removed)
    }

    /// ANNOUNCE-A3b: одна запись по `dest_hash`. Нужна там, где адрес уже
    /// известен и грузить всю таблицу (`known_dest_load_all`) незачем: привязка
    /// PQ-бандла случается на каждый новый контакт и должна сохранить путевые
    /// поля существующей строки (hybrid-upsert заменяет строку целиком).
    pub fn known_dest_get(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<Option<KnownDest>> {
        let row = self
            .conn
            .query_row(
                "SELECT identity_pub, next_hop, hops, last_seen_ms, \
                 prekey_x25519, mlkem_prekey, prekey_valid_until \
                 FROM known_destinations WHERE dest_hash = ?1",
                params![&dest_hash[..]],
                |row| {
                    let next_hop_blob: Option<Vec<u8>> = row.get(1)?;
                    let next_hop = match next_hop_blob {
                        Some(b) => Some(b.try_into().map_err(|v: Vec<u8>| {
                            rusqlite::Error::FromSqlConversionFailure(
                                1,
                                rusqlite::types::Type::Blob,
                                format!("next_hop: {} bytes", v.len()).into(),
                            )
                        })?),
                        None => None,
                    };
                    Ok(KnownDest {
                        dest_hash,
                        identity_pub: row.get(0)?,
                        next_hop,
                        hops: row.get::<_, i64>(2)? as u8,
                        last_seen_ms: row.get(3)?,
                        prekey: prekey_from_columns(row.get(4)?, row.get(5)?, row.get(6)?),
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn known_dest_remove(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM known_destinations WHERE dest_hash = ?1",
            params![&dest_hash[..]],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Core-only запись (PQ-ключ ещё не получен).
    fn entry(h: u8, hops: u8, last_seen: i64, next: Option<u8>) -> KnownDest {
        KnownDest {
            dest_hash: [h; ADDRESS_LEN],
            identity_pub: vec![h; CORE_PUBLIC_LEN],
            next_hop: next.map(|n| [n; ADDRESS_LEN]),
            hops,
            last_seen_ms: last_seen,
            prekey: None,
        }
    }

    /// A signed prekey whose three halves are all derived from `fill`.
    fn test_prekey(fill: u8) -> PeerPrekey {
        PeerPrekey {
            x25519_pub: [fill; PREKEY_X25519_LEN],
            mlkem_ek: vec![fill; 1568],
            valid_until: 1_800_000_000 + u64::from(fill),
        }
    }

    /// Bound-запись: тот же пир, но с PQ-ключом. Содержимое блоба store не
    /// разбирает — здесь важна только его длина.
    fn hybrid_entry(h: u8, hops: u8, last_seen: i64, next: Option<u8>) -> KnownDest {
        KnownDest {
            identity_pub: vec![h; HYBRID_PUBLIC_LEN],
            ..entry(h, hops, last_seen, next)
        }
    }

    /// A6 S5: непроверенная запись сменяема — иначе визитка-«первопроходец»
    /// на чужой адрес запирала пира до истечения TTL пути.
    #[test]
    fn forget_unverified_removes_core_only_row() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 2, 100, Some(9))).unwrap();
        assert!(store
            .known_dest_forget_unverified([1; ADDRESS_LEN])
            .unwrap());
        assert!(store.known_dest_get([1; ADDRESS_LEN]).unwrap().is_none());
        // Слот свободен: следующая визитка занимает его как новая запись.
        store.known_dest_upsert(&entry(1, 1, 200, Some(3))).unwrap();
        let back = store.known_dest_get([1; ADDRESS_LEN]).unwrap().unwrap();
        assert_eq!(back.hops, 1);
    }

    /// **Главное свойство**: доказанную бандлом личность не удаляет никто.
    /// Условие живёт в SQL, поэтому свойство держится независимо от того,
    /// какой код позовёт метод.
    #[test]
    fn forget_unverified_never_touches_a_bound_row() {
        let store = Store::open_in_memory().unwrap();
        store
            .known_dest_upsert(&hybrid_entry(1, 2, 100, Some(9)))
            .unwrap();
        assert!(!store
            .known_dest_forget_unverified([1; ADDRESS_LEN])
            .unwrap());
        let kept = store.known_dest_get([1; ADDRESS_LEN]).unwrap().unwrap();
        assert!(kept.is_pq_bound(), "PQ-привязка пережила попытку забыть");
    }

    #[test]
    fn forget_unverified_on_unknown_dest_is_noop() {
        let store = Store::open_in_memory().unwrap();
        assert!(!store
            .known_dest_forget_unverified([42; ADDRESS_LEN])
            .unwrap());
    }

    // ─── KNOWN-DEST-NEVER-PURGED ────────────────────────────────────────────

    /// Таблица была единственной персистентной без TTL и без потолка: TTL
    /// применялся лишь как фильтр НА ЧТЕНИИ, а строки оставались на диске
    /// навсегда. Прибор — счёт строк после уборки, и он же справка об
    /// исполнении: до уборки строк ровно столько, сколько положено.
    #[test]
    fn prune_drops_expired_rows() {
        let store = Store::open_in_memory().unwrap();
        let ttl_ms = 1_000i64;
        let now_ms = 10_000i64;
        // 1 свежая, 2 просроченные.
        store.known_dest_upsert(&entry(1, 0, now_ms, None)).unwrap();
        store.known_dest_upsert(&entry(2, 0, 8_000, None)).unwrap();
        store.known_dest_upsert(&entry(3, 0, 100, None)).unwrap();
        assert_eq!(store.known_dest_load_all().unwrap().len(), 3);

        let pruned = store.known_dest_prune(1024, ttl_ms, now_ms).unwrap();
        assert_eq!(pruned, 2, "убраны обе просроченные");
        let left = store.known_dest_load_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].dest_hash, [1; ADDRESS_LEN]);
    }

    /// Вторая половина уборки: потолок. Без него поток визиток растил таблицу
    /// на диске даже тогда, когда RAM-потолок уже вытеснял.
    #[test]
    fn prune_enforces_the_row_cap_keeping_the_freshest() {
        let store = Store::open_in_memory().unwrap();
        for i in 1..=10u8 {
            store
                .known_dest_upsert(&entry(i, 0, 1_000 + i as i64, None))
                .unwrap();
        }
        assert_eq!(store.known_dest_load_all().unwrap().len(), 10);

        // TTL заведомо не срабатывает — режет только потолок.
        let pruned = store.known_dest_prune(4, i64::MAX / 4, 2_000).unwrap();
        assert_eq!(pruned, 6);
        let mut left = store.known_dest_load_all().unwrap();
        left.sort_by_key(|e| e.last_seen_ms);
        assert_eq!(left.len(), 4);
        assert_eq!(
            left.iter().map(|e| e.dest_hash[0]).collect::<Vec<_>>(),
            vec![7, 8, 9, 10],
            "остались самые свежие, а не первые встречные"
        );
    }

    #[test]
    fn prune_on_a_table_within_limits_removes_nothing() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 0, 500, None)).unwrap();
        assert_eq!(store.known_dest_prune(4096, 1_000, 1_000).unwrap(), 0);
        assert_eq!(store.known_dest_load_all().unwrap().len(), 1);
    }

    // ─── PATH-WARMUP-UNORDERED-OVER-CAP ─────────────────────────────────────

    /// Warm-up обязан получать САМЫЕ СВЕЖИЕ строки, а не произвольные: у
    /// PathTable свой потолок, и лишние всё равно будут вытеснены — вопрос,
    /// какие. Без `ORDER BY` это решал порядок обхода SQLite.
    #[test]
    fn load_recent_returns_the_freshest_in_order() {
        let store = Store::open_in_memory().unwrap();
        for i in 1..=6u8 {
            store
                .known_dest_upsert(&entry(i, 0, 100 * i as i64, None))
                .unwrap();
        }
        let recent = store.known_dest_load_recent(3).unwrap();
        assert_eq!(
            recent.iter().map(|e| e.dest_hash[0]).collect::<Vec<_>>(),
            vec![6, 5, 4],
            "по убыванию last_seen_ms, ровно limit строк"
        );
        // Справка об исполнении: без потолка видно все шесть — то есть
        // усечение сделал `LIMIT`, а не пустая таблица.
        assert_eq!(store.known_dest_load_all().unwrap().len(), 6);
    }

    #[test]
    fn upsert_and_load_all() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 0, 100, None)).unwrap();
        store.known_dest_upsert(&entry(2, 3, 200, Some(7))).unwrap();
        let mut loaded = store.known_dest_load_all().unwrap();
        loaded.sort_by_key(|e| e.dest_hash[0]);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].dest_hash, [1; ADDRESS_LEN]);
        assert_eq!(loaded[0].hops, 0);
        assert!(loaded[0].next_hop.is_none());
        assert_eq!(loaded[1].next_hop, Some([7; ADDRESS_LEN]));
        assert_eq!(loaded[1].hops, 3);
    }

    #[test]
    fn upsert_replaces_existing() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 5, 100, None)).unwrap();
        store.known_dest_upsert(&entry(1, 2, 200, Some(9))).unwrap();
        let loaded = store.known_dest_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].hops, 2);
        assert_eq!(loaded[0].last_seen_ms, 200);
        assert_eq!(loaded[0].next_hop, Some([9; ADDRESS_LEN]));
    }

    /// A3b: точечное чтение видит ту же строку, что и `load_all`, и честно
    /// отдаёт `None` для незнакомого адреса.
    #[test]
    fn get_single_row() {
        let store = Store::open_in_memory().unwrap();
        let mut e = entry(1, 4, 300, Some(8));
        e.prekey = Some(test_prekey(0x33));
        store.known_dest_upsert(&e).unwrap();

        let got = store
            .known_dest_get([1; ADDRESS_LEN])
            .unwrap()
            .expect("строка есть");
        assert_eq!(got.dest_hash, [1; ADDRESS_LEN]);
        assert_eq!(got.identity_pub.len(), CORE_PUBLIC_LEN);
        assert_eq!(got.next_hop, Some([8; ADDRESS_LEN]));
        assert_eq!(got.hops, 4);
        assert_eq!(got.last_seen_ms, 300);
        assert_eq!(got.prekey, Some(test_prekey(0x33)));

        assert!(store.known_dest_get([2; ADDRESS_LEN]).unwrap().is_none());
    }

    #[test]
    fn remove() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 0, 0, None)).unwrap();
        store.known_dest_remove([1; ADDRESS_LEN]).unwrap();
        assert!(store.known_dest_load_all().unwrap().is_empty());
    }

    #[test]
    fn prekey_roundtrip_and_lookup() {
        let store = Store::open_in_memory().unwrap();
        // Пир БЕЗ пре-ключа: и load_all, и точечный lookup дают None.
        store.known_dest_upsert(&entry(1, 0, 100, None)).unwrap();
        assert!(store.known_dest_load_all().unwrap()[0].prekey.is_none());
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_none());

        // Пир С пре-ключом: значение переживает round-trip и достаётся точечно.
        let pk = test_prekey(0xAB);
        let mut e = entry(2, 0, 200, None);
        e.prekey = Some(pk.clone());
        store.known_dest_upsert(&e).unwrap();
        assert_eq!(
            store.known_dest_prekey([2; ADDRESS_LEN]).unwrap(),
            Some(pk.clone())
        );
        let loaded = store
            .known_dest_load_all()
            .unwrap()
            .into_iter()
            .find(|k| k.dest_hash == [2; ADDRESS_LEN])
            .unwrap();
        assert_eq!(loaded.prekey, Some(pk));

        // Неизвестный dest_hash — тоже None (нет строки).
        assert!(store.known_dest_prekey([9; ADDRESS_LEN]).unwrap().is_none());
    }

    /// TTL, на котором проверяется срок годности отметки. Значение
    /// произвольное и маленькое: политика узла (`PREKEY_WANTED_TTL_MS`) здесь
    /// ни при чём — store обязан считать по тому числу, которое ему дали.
    const TEST_TTL_MS: i64 = 1_000;

    #[test]
    fn prekey_wanted_survives_the_bundle_binding_that_replaces_the_row() {
        // `BUNDLE-B-LAZY-PULL`: отметка ставится ДО того, как о пире хоть что-то
        // известно (QR несёт один dest_hash), и обязана пережить hybrid-upsert —
        // тот заменяет строку `known_destinations` целиком. Колонка в этой
        // таблице обнулялась бы на каждой привязке бандла.
        let store = Store::open_in_memory().unwrap();
        let dest = [1u8; ADDRESS_LEN];
        assert!(!store
            .prekey_wanted_is_set(dest, 1_000, TEST_TTL_MS)
            .unwrap());

        store.prekey_wanted_mark(dest, 1_000).unwrap();
        assert!(store
            .prekey_wanted_is_set(dest, 1_000, TEST_TTL_MS)
            .unwrap());
        // Строки о пире всё ещё нет — намерение от неё не зависит.
        assert!(store.known_dest_get(dest).unwrap().is_none());

        // Пир познакомился: часть А привязана, строка заменена целиком.
        store
            .known_dest_upsert(&hybrid_entry(1, 0, 100, None))
            .unwrap();
        assert!(
            store
                .prekey_wanted_is_set(dest, 1_000, TEST_TTL_MS)
                .unwrap(),
            "привязка бандла стёрла намерение — часть Б не будет запрошена никогда"
        );
    }

    /// `PREKEY-WANTED-NEVER-EXPIRES`: гейт смотрит на ВОЗРАСТ отметки, и
    /// граница проверяется точным числом — «примерно через TTL» не отличило бы
    /// работающий срок годности от съехавшего на порядок.
    #[test]
    fn prekey_wanted_expires_exactly_at_the_ttl_edge() {
        let store = Store::open_in_memory().unwrap();
        let dest = [1u8; ADDRESS_LEN];
        store.prekey_wanted_mark(dest, 5_000).unwrap();

        // Ровно возраст TTL — ещё намерение (граница включающая).
        assert!(store
            .prekey_wanted_is_set(dest, 5_000 + TEST_TTL_MS, TEST_TTL_MS)
            .unwrap());
        // Одной миллисекундой позже — уже нет.
        assert!(!store
            .prekey_wanted_is_set(dest, 5_001 + TEST_TTL_MS, TEST_TTL_MS)
            .unwrap());

        // Новое осознанное действие возвращает отметку: TTL меряет время с
        // ПОСЛЕДНЕГО обращения к пиру, а не с первого.
        store.prekey_wanted_mark(dest, 9_000).unwrap();
        assert!(store
            .prekey_wanted_is_set(dest, 9_000 + TEST_TTL_MS, TEST_TTL_MS)
            .unwrap());
        // И это ОБНОВЛЕНИЕ, а не вторая строка: иначе «свежая» и «протухшая»
        // отметки одного пира сосуществовали бы, и GC чистил бы половину.
        let rows: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM prekey_wanted", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
    }

    /// GC удаляет РОВНО протухшие строки. Контрольная рука внутри сцены —
    /// свежая отметка соседнего пира: без неё «удалил протухшую» неотличимо от
    /// «вычистил таблицу целиком».
    #[test]
    fn prekey_wanted_gc_removes_exactly_the_stale_marks() {
        let store = Store::open_in_memory().unwrap();
        let stale = [1u8; ADDRESS_LEN];
        let edge = [2u8; ADDRESS_LEN];
        let fresh = [3u8; ADDRESS_LEN];
        let now = 10_000;
        store
            .prekey_wanted_mark(stale, now - TEST_TTL_MS - 1)
            .unwrap();
        store.prekey_wanted_mark(edge, now - TEST_TTL_MS).unwrap();
        store.prekey_wanted_mark(fresh, now).unwrap();

        assert_eq!(store.prekey_wanted_gc(now, TEST_TTL_MS).unwrap(), 1);
        assert!(!store.prekey_wanted_is_set(stale, now, TEST_TTL_MS).unwrap());
        assert!(store.prekey_wanted_is_set(edge, now, TEST_TTL_MS).unwrap());
        assert!(store.prekey_wanted_is_set(fresh, now, TEST_TTL_MS).unwrap());

        // Идемпотентность: протухших больше нет, вторая уборка ничего не берёт.
        assert_eq!(store.prekey_wanted_gc(now, TEST_TTL_MS).unwrap(), 0);
    }

    #[test]
    fn hybrid_upsert_clears_prekey_when_absent() {
        // Пир, ранее объявивший пре-ключ, затем прислал ПРОВЕРЯЕМУЮ (hybrid)
        // запись без него — даунгрейд/ротация ключа. Полная замена строки,
        // lookup честно возвращает None вместо устаревшего ключа.
        let store = Store::open_in_memory().unwrap();
        let mut e = hybrid_entry(1, 0, 100, None);
        e.prekey = Some(test_prekey(0x11));
        store.known_dest_upsert(&e).unwrap();
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_some());

        store
            .known_dest_upsert(&hybrid_entry(1, 0, 200, None))
            .unwrap();
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_none());
    }

    /// ANNOUNCE-A2, главный инвариант: core-only upsert обновляет путь и НЕ
    /// трогает PQ-материал. Без этого слим-announce (A5) стирал бы бандл,
    /// добытый A3, при каждом приёме визитки — и бандл качался бы вечно.
    #[test]
    fn core_only_upsert_refreshes_path_but_keeps_pq_material() {
        let store = Store::open_in_memory().unwrap();
        let mut bound = hybrid_entry(1, 5, 100, None);
        bound.prekey = Some(test_prekey(0x11));
        store.known_dest_upsert(&bound).unwrap();

        // Пришла слим-визитка того же пира: другой путь, PQ-ключа нет.
        store.known_dest_upsert(&entry(1, 2, 200, Some(9))).unwrap();

        let loaded = store.known_dest_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        let row = &loaded[0];
        // Путевые поля обновились…
        assert_eq!(row.hops, 2);
        assert_eq!(row.last_seen_ms, 200);
        assert_eq!(row.next_hop, Some([9; ADDRESS_LEN]));
        // …а PQ-материал на месте.
        assert!(row.is_pq_bound(), "identity_pub осталась hybrid");
        assert_eq!(row.identity_pub, vec![1u8; HYBRID_PUBLIC_LEN]);
        assert_eq!(
            store.known_dest_prekey([1; ADDRESS_LEN]).unwrap(),
            Some(test_prekey(0x11))
        );
    }

    /// Первая встреча с пиром по слим-визитке: строки нет — core-only
    /// вставляется как есть и честно помечена «PQ не получен».
    #[test]
    fn core_only_insert_creates_unbound_row() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 3, 100, Some(4))).unwrap();
        let loaded = store.known_dest_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(!loaded[0].is_pq_bound());
        assert_eq!(loaded[0].identity_pub.len(), CORE_PUBLIC_LEN);
        assert_eq!(loaded[0].hops, 3);
    }

    /// Bound-запись поверх core-only — штатное завершение A3: бандл получен,
    /// проверен против адреса, строка становится полной.
    #[test]
    fn hybrid_upsert_upgrades_core_only_row() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 3, 100, None)).unwrap();
        let mut bound = hybrid_entry(1, 1, 200, None);
        bound.prekey = Some(test_prekey(0x22));
        store.known_dest_upsert(&bound).unwrap();

        let loaded = store.known_dest_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].is_pq_bound());
        assert_eq!(loaded[0].hops, 1);
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_some());
    }

    /// Блоб иной длины отвергается на записи: warm-up пропустил бы такую
    /// строку молча, и путь к пиру исчез бы без следа.
    #[test]
    fn upsert_rejects_identity_pub_of_other_length() {
        let store = Store::open_in_memory().unwrap();
        for len in [0usize, 32, 63, 65, HYBRID_PUBLIC_LEN - 1] {
            let mut e = entry(1, 0, 100, None);
            e.identity_pub = vec![0u8; len];
            let err = store.known_dest_upsert(&e).unwrap_err();
            assert!(
                matches!(err, StoreError::InvalidIdentityPub { got } if got == len),
                "len={len} → {err}"
            );
        }
        assert!(store.known_dest_load_all().unwrap().is_empty());
    }
}
