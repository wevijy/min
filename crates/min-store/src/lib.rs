//! `min-store` — disk persistence для Outbox, Inbox, PROOF reverse-index и
//! `known_destinations` cache (Шаг 3f).
//!
//! Хранение — SQLite (rusqlite + bundled libsqlite). Per-identity DB:
//! `~/.config/min/<identity_hex>/messages.db`.
//!
//! Архитектурные решения:
//! - **WAL journal mode** — конкурентный чтение во время записи.
//! - **foreign_keys = ON** — `proof_index.outbox_id` каскад при удалении outbox row.
//! - **Версионирование схемы** — таблица `schema_version`, миграция через
//!   `include_str!("migrations/000X_*.sql")`. Текущая версия — v4.

use std::path::Path;

use rusqlite::Connection;
use thiserror::Error;

pub mod inbox;
pub mod known_dest;
pub mod outbox;
pub mod proof;
pub mod propagation;
pub mod retry;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("migration: {0}")]
    Migration(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Connection wrapper. Каждый Store обслуживает один файл/in-memory БД.
pub struct Store {
    pub(crate) conn: Connection,
}

impl Store {
    /// Открыть/создать БД по пути, прогнать миграции.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::configure(&conn)?;
        let mut store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    /// In-memory БД (для unit-тестов).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::configure_in_memory(&conn)?;
        let mut store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn configure(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;\n\
             PRAGMA synchronous = NORMAL;\n\
             PRAGMA foreign_keys = ON;",
        )?;
        Ok(())
    }

    fn configure_in_memory(conn: &Connection) -> Result<()> {
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        Ok(())
    }

    fn migrate(&mut self) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);",
        )?;
        let current: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )?;
        if current < 1 {
            tx.execute_batch(include_str!("migrations/0001_init.sql"))?;
            tx.execute("INSERT INTO schema_version (version) VALUES (1)", [])?;
        }
        if current < 2 {
            tx.execute_batch(include_str!("migrations/0002_send_id.sql"))?;
            tx.execute("INSERT INTO schema_version (version) VALUES (2)", [])?;
        }
        if current < 3 {
            tx.execute_batch(include_str!("migrations/0003_outbox_plaintext.sql"))?;
            tx.execute("INSERT INTO schema_version (version) VALUES (3)", [])?;
        }
        if current < 4 {
            tx.execute_batch(include_str!("migrations/0004_propagation_queue.sql"))?;
            tx.execute("INSERT INTO schema_version (version) VALUES (4)", [])?;
        }
        tx.commit()?;
        Ok(())
    }
}

/// Удобный helper — текущее unix время в миллисекундах.
pub fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_in_memory_creates_latest_schema() {
        let store = Store::open_in_memory().expect("open");
        let v: i64 = store
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 4);
    }

    #[test]
    fn migration_is_idempotent() {
        // Открыли БД (мигрировали до текущей версии), закрыли — открыли снова,
        // миграция должна увидеть актуальную version и не пытаться re-apply
        // предыдущие шаги (иначе CREATE TABLE / ADD COLUMN сфэйлится).
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        {
            let _s = Store::open(&tmp).expect("first open");
        }
        let s2 = Store::open(&tmp).expect("re-open");
        let v: i64 = s2
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 4);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn migrate_upgrades_v1_to_v2() {
        // Симулируем БД, оставленную предыдущей версией бинарника: только v1.
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY);",
            )
            .unwrap();
            conn.execute_batch(include_str!("migrations/0001_init.sql"))
                .unwrap();
            conn.execute("INSERT INTO schema_version (version) VALUES (1)", [])
                .unwrap();
            // Старая строка без send_id — должна выжить под NULL.
            conn.execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
                rusqlite::params![&[0x11u8; 16][..], b"legacy".as_ref(), 1000i64],
            )
            .unwrap();
        }
        // Открываем — миграция доводит до v2.
        let s = Store::open(&tmp).expect("re-open after v1");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 4);
        // Колонка send_id должна существовать и быть NULL для legacy строки.
        let send_id: Option<String> = s
            .conn
            .query_row("SELECT send_id FROM outbox WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert!(send_id.is_none());
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn migrate_upgrades_v2_to_v3() {
        // БД, оставленная v2-бинарником (есть send_id, нет plaintext колонок).
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY);",
            )
            .unwrap();
            conn.execute_batch(include_str!("migrations/0001_init.sql"))
                .unwrap();
            conn.execute_batch(include_str!("migrations/0002_send_id.sql"))
                .unwrap();
            conn.execute_batch(
                "INSERT INTO schema_version (version) VALUES (1), (2);",
            )
            .unwrap();
            // Legacy v2 строка без plaintext — должна выжить под NULL.
            conn.execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
                rusqlite::params![&[0x22u8; 16][..], b"legacy".as_ref(), 2000i64],
            )
            .unwrap();
        }
        let s = Store::open(&tmp).expect("re-open after v2");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 4);
        // Колонки content/title существуют и NULL для legacy строки.
        let content: Option<Vec<u8>> = s
            .conn
            .query_row("SELECT content FROM outbox WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert!(content.is_none());
        let title: Option<Vec<u8>> = s
            .conn
            .query_row("SELECT title FROM outbox WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert!(title.is_none());
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn migrate_upgrades_v3_to_v4() {
        // DEBT-5: БД, оставленная v3-бинарником (outbox+inbox с данными).
        // После миграции до v4 старые строки обязаны выжить, появляется
        // пустая propagation_queue.
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_version (version INTEGER PRIMARY KEY);",
            )
            .unwrap();
            conn.execute_batch(include_str!("migrations/0001_init.sql"))
                .unwrap();
            conn.execute_batch(include_str!("migrations/0002_send_id.sql"))
                .unwrap();
            conn.execute_batch(include_str!("migrations/0003_outbox_plaintext.sql"))
                .unwrap();
            conn.execute_batch(
                "INSERT INTO schema_version (version) VALUES (1), (2), (3);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
                rusqlite::params![&[0x33u8; 16][..], b"v3-payload".as_ref(), 3000i64],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO inbox (from_hash, content, received_at_ms) \
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![&[0x44u8; 16][..], b"v3-inbox".as_ref(), 3001i64],
            )
            .unwrap();
        }
        let s = Store::open(&tmp).expect("re-open after v3");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 4);
        // Старые данные v3 выжили.
        let payload: Vec<u8> = s
            .conn
            .query_row("SELECT payload FROM outbox WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(payload, b"v3-payload");
        let inbox_content: Vec<u8> = s
            .conn
            .query_row("SELECT content FROM inbox WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(inbox_content, b"v3-inbox");
        // Новая таблица существует и пуста.
        let n: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM propagation_queue", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        let _ = std::fs::remove_file(&tmp);
    }

    fn tempdir_path() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-test-{}-{}-{}.db",
            std::process::id(),
            now_ms(),
            n
        ));
        p
    }
}
