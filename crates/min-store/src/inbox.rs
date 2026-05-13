//! Inbox — входящие сообщения, прошедшие decrypt + LXMF parse.

use rusqlite::params;

use crate::{Result, Store};

#[derive(Debug, Clone)]
pub struct InboxEntry {
    pub id: i64,
    pub from_hash: [u8; 16],
    pub title: Option<Vec<u8>>,
    pub content: Vec<u8>,
    pub received_at_ms: i64,
    pub read: bool,
}

impl Store {
    pub fn inbox_insert(
        &self,
        from_hash: [u8; 16],
        title: Option<&[u8]>,
        content: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO inbox (from_hash, title, content, received_at_ms, read) \
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![&from_hash[..], title, content, now_ms],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Возвращает последние `limit` сообщений (сначала свежие).
    pub fn inbox_list(&self, limit: usize) -> Result<Vec<InboxEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, from_hash, title, content, received_at_ms, read \
             FROM inbox ORDER BY received_at_ms DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], row_to_entry)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn inbox_mark_read(&self, id: i64) -> Result<()> {
        self.conn
            .execute("UPDATE inbox SET read = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }
}

fn row_to_entry(row: &rusqlite::Row) -> rusqlite::Result<InboxEntry> {
    let from_blob: Vec<u8> = row.get(1)?;
    let from_hash: [u8; 16] = from_blob.try_into().map_err(|v: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Blob,
            format!("from_hash: expected 16 bytes, got {}", v.len()).into(),
        )
    })?;
    Ok(InboxEntry {
        id: row.get(0)?,
        from_hash,
        title: row.get(2)?,
        content: row.get(3)?,
        received_at_ms: row.get(4)?,
        read: row.get::<_, i64>(5)? != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_list_newest_first() {
        let store = Store::open_in_memory().unwrap();
        store
            .inbox_insert([1; 16], Some(b"t1"), b"old", 1000)
            .unwrap();
        store
            .inbox_insert([2; 16], None, b"new", 2000)
            .unwrap();
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].content, b"new");
        assert_eq!(list[0].from_hash, [2; 16]);
        assert!(list[0].title.is_none());
        assert_eq!(list[1].content, b"old");
        assert_eq!(list[1].title.as_deref(), Some(&b"t1"[..]));
    }

    #[test]
    fn mark_read_flips_flag() {
        let store = Store::open_in_memory().unwrap();
        let id = store.inbox_insert([1; 16], None, b"hi", 1000).unwrap();
        assert!(!store.inbox_list(1).unwrap()[0].read);
        store.inbox_mark_read(id).unwrap();
        assert!(store.inbox_list(1).unwrap()[0].read);
    }
}
