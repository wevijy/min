//! Disk-backed snapshot для `PathTable` (G16 из gap-analysis).
//!
//! При старте: загрузить весь снепшот в in-RAM `PathTable`.
//! Периодически (или на announce-receive): upsert одной записи.
//! GC по TTL делает сам `PathTable::gc` в RAM; на диске следующий snapshot перепишет.

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{Result, Store};

#[derive(Debug, Clone)]
pub struct KnownDest {
    pub dest_hash: [u8; ADDRESS_LEN],
    pub identity_pub: Vec<u8>,
    pub next_hop: Option<[u8; ADDRESS_LEN]>,
    pub hops: u8,
    pub last_seen_ms: i64,
    /// PQ-BODY-1 P3-C: статический ML-KEM-1024 офлайн пре-ключ пира (1568B),
    /// извлечённый из v2-announce профиля. `None` — legacy/v1 announce (нет
    /// офлайн PQ-пути). Публичный ключ; приватная decapsulation-часть остаётся
    /// на устройстве получателя.
    pub mlkem_prekey: Option<Vec<u8>>,
}

impl Store {
    /// Upsert одну запись (INSERT OR REPLACE по `dest_hash`). Единственный
    /// продакшн-вызов — `handle_incoming_announce`, где announce всегда несёт
    /// полный профиль ⇒ `mlkem_prekey` не затирается «частичным» upsert'ом.
    pub fn known_dest_upsert(&self, entry: &KnownDest) -> Result<()> {
        let next_hop: Option<&[u8]> = entry.next_hop.as_ref().map(|h| &h[..]);
        let prekey: Option<&[u8]> = entry.mlkem_prekey.as_deref();
        self.conn.execute(
            "INSERT OR REPLACE INTO known_destinations \
             (dest_hash, identity_pub, next_hop, hops, last_seen_ms, mlkem_prekey) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &entry.dest_hash[..],
                &entry.identity_pub,
                next_hop,
                entry.hops as i64,
                entry.last_seen_ms,
                prekey,
            ],
        )?;
        Ok(())
    }

    /// Загрузить все записи (warm-up для PathTable на старте).
    pub fn known_dest_load_all(&self) -> Result<Vec<KnownDest>> {
        let mut stmt = self.conn.prepare(
            "SELECT dest_hash, identity_pub, next_hop, hops, last_seen_ms, mlkem_prekey \
             FROM known_destinations",
        )?;
        let rows = stmt
            .query_map([], |row| {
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
                    mlkem_prekey: row.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Вернуть офлайн ML-KEM пре-ключ пира по `dest_hash`, если он был извлечён
    /// из v2-announce и сохранён. `None` — записи нет либо пир анонсировался без
    /// пре-ключа (legacy/v1). Потребитель — офлайн-seal (PQ-BODY-1 P3-C).
    pub fn known_dest_prekey(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<Option<Vec<u8>>> {
        let prekey = self
            .conn
            .query_row(
                "SELECT mlkem_prekey FROM known_destinations WHERE dest_hash = ?1",
                params![&dest_hash[..]],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?;
        // `optional()` снимает «нет строки» → внешний None; внутренний None —
        // строка есть, но пре-ключа нет. Оба схлопываем в единый None.
        Ok(prekey.flatten())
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

    fn entry(h: u8, hops: u8, last_seen: i64, next: Option<u8>) -> KnownDest {
        KnownDest {
            dest_hash: [h; ADDRESS_LEN],
            identity_pub: vec![h; 64],
            next_hop: next.map(|n| [n; ADDRESS_LEN]),
            hops,
            last_seen_ms: last_seen,
            mlkem_prekey: None,
        }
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
        assert!(store.known_dest_load_all().unwrap()[0]
            .mlkem_prekey
            .is_none());
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_none());

        // Пир С пре-ключом: значение переживает round-trip и достаётся точечно.
        let pk = vec![0xABu8; 1568];
        let mut e = entry(2, 0, 200, None);
        e.mlkem_prekey = Some(pk.clone());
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
        assert_eq!(loaded.mlkem_prekey, Some(pk));

        // Неизвестный dest_hash — тоже None (нет строки).
        assert!(store.known_dest_prekey([9; ADDRESS_LEN]).unwrap().is_none());
    }

    #[test]
    fn upsert_clears_prekey_when_absent() {
        // Пир, ранее объявивший пре-ключ, затем анонсировался без него
        // (даунгрейд/ротация) — новый upsert затирает старый ключ (INSERT OR
        // REPLACE), lookup честно возвращает None вместо устаревшего ключа.
        let store = Store::open_in_memory().unwrap();
        let mut e = entry(1, 0, 100, None);
        e.mlkem_prekey = Some(vec![0x11u8; 1568]);
        store.known_dest_upsert(&e).unwrap();
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_some());

        store.known_dest_upsert(&entry(1, 0, 200, None)).unwrap();
        assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_none());
    }
}
