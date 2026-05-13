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
//!   `include_str!("migrations/000X_*.sql")`. Сейчас только v1.

use std::path::Path;

use rusqlite::Connection;
use thiserror::Error;

pub mod inbox;
pub mod known_dest;
pub mod outbox;
pub mod proof;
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
    fn open_in_memory_creates_schema_v1() {
        let store = Store::open_in_memory().expect("open");
        let v: i64 = store
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 1);
    }

    #[test]
    fn migration_is_idempotent() {
        // Открыли БД (мигрировали до v1), закрыли — открыли снова, миграция должна
        // увидеть version=1 и не пытаться re-apply 0001 (иначе CREATE TABLE сфэйлится).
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
        assert_eq!(v, 1);
        let _ = std::fs::remove_file(&tmp);
    }

    fn tempdir_path() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-test-{}-{}.db",
            std::process::id(),
            now_ms()
        ));
        p
    }
}
