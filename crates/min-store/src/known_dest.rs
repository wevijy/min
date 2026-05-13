//! Disk-backed snapshot для `PathTable` (G16 из gap-analysis).
//!
//! При старте: загрузить весь снепшот в in-RAM `PathTable`.
//! Периодически (или на announce-receive): upsert одной записи.
//! GC по TTL делает сам `PathTable::gc` в RAM; на диске следующий snapshot перепишет.

use rusqlite::params;

use crate::{Result, Store};

#[derive(Debug, Clone)]
pub struct KnownDest {
    pub dest_hash: [u8; 16],
    pub identity_pub: Vec<u8>,
    pub next_hop: Option<[u8; 16]>,
    pub hops: u8,
    pub last_seen_ms: i64,
}

impl Store {
    /// Upsert одну запись (INSERT OR REPLACE по `dest_hash`).
    pub fn known_dest_upsert(&self, entry: &KnownDest) -> Result<()> {
        let next_hop: Option<&[u8]> = entry.next_hop.as_ref().map(|h| &h[..]);
        self.conn.execute(
            "INSERT OR REPLACE INTO known_destinations \
             (dest_hash, identity_pub, next_hop, hops, last_seen_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                &entry.dest_hash[..],
                &entry.identity_pub,
                next_hop,
                entry.hops as i64,
                entry.last_seen_ms,
            ],
        )?;
        Ok(())
    }

    /// Загрузить все записи (warm-up для PathTable на старте).
    pub fn known_dest_load_all(&self) -> Result<Vec<KnownDest>> {
        let mut stmt = self.conn.prepare(
            "SELECT dest_hash, identity_pub, next_hop, hops, last_seen_ms FROM known_destinations",
        )?;
        let rows = stmt
            .query_map([], |row| {
                let dest_blob: Vec<u8> = row.get(0)?;
                let dest_hash: [u8; 16] = dest_blob.try_into().map_err(|v: Vec<u8>| {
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
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn known_dest_remove(&self, dest_hash: [u8; 16]) -> Result<()> {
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
            dest_hash: [h; 16],
            identity_pub: vec![h; 64],
            next_hop: next.map(|n| [n; 16]),
            hops,
            last_seen_ms: last_seen,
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
        assert_eq!(loaded[0].dest_hash, [1; 16]);
        assert_eq!(loaded[0].hops, 0);
        assert!(loaded[0].next_hop.is_none());
        assert_eq!(loaded[1].next_hop, Some([7; 16]));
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
        assert_eq!(loaded[0].next_hop, Some([9; 16]));
    }

    #[test]
    fn remove() {
        let store = Store::open_in_memory().unwrap();
        store.known_dest_upsert(&entry(1, 0, 0, None)).unwrap();
        store.known_dest_remove([1; 16]).unwrap();
        assert!(store.known_dest_load_all().unwrap().is_empty());
    }
}
