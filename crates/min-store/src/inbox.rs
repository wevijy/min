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
    /// MSGR-REPLY-persist (v7): snapshot цитаты, на которую отвечает данное
    /// сообщение. Уже доходит по wire LXMF `fields[0xFD]={"min:reply": …}`
    /// (R1 codec, cap 120 chars / 512 bytes). `None` = не reply.
    pub reply_quote: Option<Vec<u8>>,
}

/// Сырая строка как лежит в БД (BLOB'ы ещё sealed/legacy, не распечатаны).
struct RawInbox {
    id: i64,
    from_hash: [u8; 16],
    title: Option<Vec<u8>>,
    content: Vec<u8>,
    received_at_ms: i64,
    read: bool,
    reply_quote: Option<Vec<u8>>,
}

impl Store {
    pub fn inbox_insert(
        &self,
        from_hash: [u8; 16],
        title: Option<&[u8]>,
        content: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        // SEC-1 Tier-2: чувствительные колонки sealed под device-DEK
        // (passthrough если DEK не задан — legacy backward-compat).
        // SEC-9: при locked-Store seal_col вернёт Err(Locked) → caller
        // warn+drop (higher-layer retransmit покрывает).
        let sealed_title: Option<Vec<u8>> = match title {
            Some(t) => Some(self.seal_col(t)?),
            None => None,
        };
        let sealed_content = self.seal_col(content)?;
        self.conn.execute(
            "INSERT INTO inbox (from_hash, title, content, received_at_ms, read) \
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![&from_hash[..], sealed_title, sealed_content, now_ms],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Возвращает последние `limit` сообщений (сначала свежие). Расшифровывает
    /// sealed-колонки; legacy-plaintext строки (до SEC-1) при заданном DEK
    /// молча мигрируются (per-row re-seal UPDATE). Two-phase: сначала
    /// collect сырых строк (stmt финализируется), ПОТОМ decrypt+UPDATE —
    /// иначе write-during-active-read = "database table is locked".
    pub fn inbox_list(&self, limit: usize) -> Result<Vec<InboxEntry>> {
        let raw: Vec<RawInbox> = {
            let mut stmt = self.conn.prepare(
                "SELECT id, from_hash, title, content, received_at_ms, read, reply_quote \
                 FROM inbox ORDER BY received_at_ms DESC LIMIT ?1",
            )?;
            let rows = stmt
                .query_map(params![limit as i64], |row| {
                    let from_blob: Vec<u8> = row.get(1)?;
                    let from_hash: [u8; 16] = from_blob.try_into().map_err(|v: Vec<u8>| {
                        rusqlite::Error::FromSqlConversionFailure(
                            1,
                            rusqlite::types::Type::Blob,
                            format!("from_hash: expected 16 bytes, got {}", v.len()).into(),
                        )
                    })?;
                    Ok(RawInbox {
                        id: row.get(0)?,
                        from_hash,
                        title: row.get(2)?,
                        content: row.get(3)?,
                        received_at_ms: row.get(4)?,
                        read: row.get::<_, i64>(5)? != 0,
                        reply_quote: row.get(6)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        }; // stmt здесь dropped → можно писать (миграция-UPDATE)

        let mut out = Vec::with_capacity(raw.len());
        for r in raw {
            let (content, c_legacy) = self.open_col(&r.content)?;
            let (title, t_legacy) = match &r.title {
                Some(tb) => {
                    let (p, l) = self.open_col(tb)?;
                    (Some(p), l)
                }
                None => (None, false),
            };
            let (reply_quote, q_legacy) = match &r.reply_quote {
                Some(qb) => {
                    let (p, l) = self.open_col(qb)?;
                    (Some(p), l)
                }
                None => (None, false),
            };
            if self.dek.is_some() && (c_legacy || t_legacy || q_legacy) {
                let st: Option<Vec<u8>> = match title.as_deref() {
                    Some(t) => Some(self.seal_col(t)?),
                    None => None,
                };
                let sc = self.seal_col(&content)?;
                let sq: Option<Vec<u8>> = match reply_quote.as_deref() {
                    Some(q) => Some(self.seal_col(q)?),
                    None => None,
                };
                self.conn.execute(
                    "UPDATE inbox SET title = ?1, content = ?2, reply_quote = ?3 WHERE id = ?4",
                    params![st, sc, sq, r.id],
                )?;
            }
            out.push(InboxEntry {
                id: r.id,
                from_hash: r.from_hash,
                title,
                content,
                received_at_ms: r.received_at_ms,
                read: r.read,
                reply_quote,
            });
        }
        Ok(out)
    }

    pub fn inbox_mark_read(&self, id: i64) -> Result<()> {
        self.conn
            .execute("UPDATE inbox SET read = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// MSGR-EPHEMERAL (E2): задать/снять TTL-дедлайн входящей строки.
    /// Recipient вызывает с `received_at_ms + ttl` (from-received —
    /// mesh-задержка не должна истечь до доставки), декодировав
    /// `fields[0xFD]={"min:ttl_s":…}` из LXMF. `None` = снять. No-ripple
    /// (insert-сигнатуру не трогаем); несуществующий id = no-op.
    pub fn inbox_set_expires(&self, id: i64, expires_at_ms: Option<i64>) -> Result<()> {
        self.conn.execute(
            "UPDATE inbox SET expires_at_ms = ?1 WHERE id = ?2",
            params![expires_at_ms, id],
        )?;
        Ok(())
    }

    /// MSGR-REPLY-persist (v7): задать/снять snapshot цитаты входящей строки.
    /// Recipient вызывает после `inbox_insert` с `lxmf.reply_quote.as_deref()`
    /// (LXMF wire `fields[0xFD]={"min:reply": …}`, R1 codec cap'нул на 120
    /// chars / 512 bytes). `None` = снять. No-ripple-сеттер (зеркало
    /// `inbox_set_expires`): insert-сигнатуру не трогаем, один UPDATE
    /// дешевле, чем менять контракт. Несуществующий id = no-op.
    /// SEC-1 Tier-2: sealed под device-DEK (фрагмент чужого сообщения).
    /// SEC-9: при locked-Store seal_col вернёт Err(Locked).
    pub fn inbox_set_reply_quote(&self, id: i64, quote: Option<&[u8]>) -> Result<()> {
        let sealed: Option<Vec<u8>> = match quote {
            Some(q) => Some(self.seal_col(q)?),
            None => None,
        };
        self.conn.execute(
            "UPDATE inbox SET reply_quote = ?1 WHERE id = ?2",
            params![sealed, id],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreError;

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

    // ── SEC-1 Tier-2 S4a (inbox at-rest) ──────────────────────────────────

    fn tmpdb() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-sec1-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }
    fn dek() -> [u8; 32] {
        [0x7C; 32]
    }

    /// Raw BLOB колонки `content` строки (минуя расшифровку) — для проверки
    /// что на диске реально ciphertext, а не plaintext.
    fn raw_content(store: &Store, id: i64) -> Vec<u8> {
        store
            .conn
            .query_row("SELECT content FROM inbox WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .unwrap()
    }

    #[test]
    fn sealed_roundtrip_and_disk_is_ciphertext() {
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store
                .inbox_insert([9; 16], Some(b"secret-title"), b"secret-body", 1000)
                .unwrap();
            // На диске — ciphertext (MNK1), НЕ plaintext.
            let raw = raw_content(&store, id);
            assert!(min_crypto::at_rest::is_sealed(&raw), "content sealed на диске");
            assert!(!raw.windows(11).any(|w| w == b"secret-body"));
            // list расшифровывает обратно byte-exact.
            let list = store.inbox_list(10).unwrap();
            assert_eq!(list[0].content, b"secret-body");
            assert_eq!(list[0].title.as_deref(), Some(&b"secret-title"[..]));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_plaintext_row_migrates_on_read() {
        let path = tmpdb();
        // 1) записать legacy plaintext (DEK не задан).
        {
            let store = Store::open(&path, None).unwrap();
            store
                .inbox_insert([3; 16], Some(b"t"), b"legacy-msg", 500)
                .unwrap();
        }
        // 2) переоткрыть с DEK → read должен расшифровать-как-legacy +
        //    мигрировать (re-seal) → на диске станет ciphertext.
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let list = store.inbox_list(10).unwrap();
            assert_eq!(list[0].content, b"legacy-msg", "legacy читается верно");
            assert_eq!(list[0].title.as_deref(), Some(&b"t"[..]));
            let raw = raw_content(&store, list[0].id);
            assert!(
                min_crypto::at_rest::is_sealed(&raw),
                "legacy-строка мигрирована в sealed на read"
            );
            // повторный read (уже sealed) — тоже корректно.
            assert_eq!(store.inbox_list(10).unwrap()[0].content, b"legacy-msg");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn wrong_dek_errs_loud() {
        let path = tmpdb();
        {
            let s = Store::open(&path, Some(dek())).unwrap();
            s.inbox_insert([1; 16], None, b"x", 1).unwrap();
        }
        {
            let s = Store::open(&path, Some([0x11; 32])).unwrap(); // чужой DEK
            assert!(matches!(
                s.inbox_list(10).unwrap_err(),
                StoreError::Decrypt
            ));
        }
        let _ = std::fs::remove_file(&path);
    }

    // ── MSGR-EPHEMERAL E2-примитив: inbox_set_expires ─────────────────────

    #[test]
    fn set_expires_then_purge_removes_inbox_row() {
        let store = Store::open_in_memory().unwrap();
        let a = store.inbox_insert([1; 16], None, b"a", 1000).unwrap();
        store.inbox_insert([2; 16], None, b"b", 1000).unwrap(); // NULL ttl
        store.inbox_set_expires(a, Some(500)).unwrap();
        assert_eq!(store.purge_expired(1000).unwrap(), 1);
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].content, b"b", "NULL-TTL строка выжила");
    }

    // ── MSGR-REPLY-persist (v7): inbox_set_reply_quote ───────────────────

    #[test]
    fn set_reply_quote_roundtrip_through_list() {
        let store = Store::open_in_memory().unwrap();
        let id = store.inbox_insert([1; 16], None, b"answer", 1000).unwrap();
        // До set: None.
        assert!(store.inbox_list(1).unwrap()[0].reply_quote.is_none());
        store.inbox_set_reply_quote(id, Some(b"orig msg snippet")).unwrap();
        assert_eq!(
            store.inbox_list(1).unwrap()[0].reply_quote.as_deref(),
            Some(&b"orig msg snippet"[..])
        );
        // Снять через None.
        store.inbox_set_reply_quote(id, None).unwrap();
        assert!(store.inbox_list(1).unwrap()[0].reply_quote.is_none());
    }

    #[test]
    fn inbox_reply_quote_sealed_at_rest() {
        // SEC-1 Tier-2: фрагмент чужого сообщения = чувствительный контент,
        // ciphertext на диске.
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store.inbox_insert([1; 16], None, b"reply", 1000).unwrap();
            store.inbox_set_reply_quote(id, Some(b"sensitive-quote")).unwrap();
            let raw: Vec<u8> = store
                .conn
                .query_row("SELECT reply_quote FROM inbox WHERE id = ?1", params![id], |r| r.get(0))
                .unwrap();
            assert!(min_crypto::at_rest::is_sealed(&raw), "reply_quote sealed на диске");
            assert!(!raw.windows(15).any(|w| w == b"sensitive-quote"));
            // list расшифровывает обратно.
            assert_eq!(
                store.inbox_list(1).unwrap()[0].reply_quote.as_deref(),
                Some(&b"sensitive-quote"[..])
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn inbox_set_expires_none_clears() {
        let store = Store::open_in_memory().unwrap();
        let id = store.inbox_insert([1; 16], None, b"x", 1000).unwrap();
        store.inbox_set_expires(id, Some(100)).unwrap();
        store.inbox_set_expires(id, None).unwrap(); // снять
        assert_eq!(store.purge_expired(9_999).unwrap(), 0);
        assert_eq!(store.inbox_list(10).unwrap().len(), 1);
    }
}
