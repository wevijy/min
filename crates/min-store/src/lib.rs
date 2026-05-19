//! `min-store` — disk persistence для Outbox, Inbox, PROOF reverse-index и
//! `known_destinations` cache (Шаг 3f).
//!
//! Хранение — SQLite (rusqlite + bundled libsqlite). Per-identity DB:
//! `~/.config/min/<identity_hex>/messages.db`.
//!
//! Архитектурные решения:
//! - **journal_mode=DELETE** (SEC-6) — нет persistent `-wal`-файла
//!   (plaintext-метаданные до checkpoint + не попадает в #3 backup);
//!   `messages.db` self-contained.
//! - **foreign_keys = ON** — `proof_index.outbox_id` каскад при удалении outbox row.
//! - **Версионирование схемы** — таблица `schema_version`, миграция через
//!   `include_str!("migrations/000X_*.sql")`. Текущая версия — v5.

use std::path::Path;

use rusqlite::Connection;
use thiserror::Error;
use zeroize::Zeroizing;

pub mod ephemeral;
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
    #[error("at-rest decrypt failed (wrong DEK or corruption)")]
    Decrypt,
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// SEC-1 Tier-2 HKDF domain-separation для messages.db BLOB-колонок.
/// Отличается от identity-домена (`min-ffi` `min-identity-at-rest-v1`) →
/// тот же device-DEK криптографически изолированно ключует оба контекста
/// (unit-proven `min_crypto::at_rest` `domain_separation_same_dek_isolated`).
const STORE_BLOB_DOMAIN: &[u8] = b"min-store-blob-v1";

/// Запечатать колонку под `dek` (free fn — `outbox_claim_due` зовёт её с
/// извлечённым `dek` внутри активного `tx`, где `&self`-метод недоступен:
/// `tx` держит `&mut self.conn`). `None` → passthrough (legacy).
pub(crate) fn seal_with(dek: Option<&[u8; 32]>, plain: &[u8]) -> Vec<u8> {
    match dek {
        Some(d) => min_crypto::at_rest::seal(plain, d, STORE_BLOB_DOMAIN),
        None => plain.to_vec(),
    }
}

/// Распечатать колонку → `(plaintext, was_legacy)`. Битый sealed-blob →
/// `StoreError::Decrypt` (loud). См. [`seal_with`] про free-fn.
pub(crate) fn open_with(dek: Option<&[u8; 32]>, stored: &[u8]) -> Result<(Vec<u8>, bool)> {
    match dek {
        Some(d) => {
            if min_crypto::at_rest::is_sealed(stored) {
                let pt = min_crypto::at_rest::unseal(stored, d, STORE_BLOB_DOMAIN)
                    .map_err(|_| StoreError::Decrypt)?;
                Ok((pt, false))
            } else {
                Ok((stored.to_vec(), true)) // legacy plaintext → migrate
            }
        }
        None => Ok((stored.to_vec(), false)), // legacy mode, no DEK
    }
}

/// Connection wrapper. Каждый Store обслуживает один файл/in-memory БД.
pub struct Store {
    pub(crate) conn: Connection,
    /// SEC-1 Tier-2 device-DEK (32B). `Some` → чувствительные BLOB-колонки
    /// (`inbox.title/content`, `outbox.title/content/payload`) sealed
    /// at-rest; `None` → legacy plaintext (backward-compat / in-memory).
    /// SEC-4/SEC-9: `Zeroizing` зануляет ключ при drop Store — DEK не
    /// переживает процесс в swap/crash-dump, аппаратная граница Keystore
    /// не обходится «голым» heap-копированием. (Сессионный DEK-TTL под
    /// MSGR-APPLOCK — отдельный слайс, нужен сам MSGR-APPLOCK.)
    pub(crate) dek: Option<Zeroizing<[u8; 32]>>,
}

impl Store {
    /// Открыть/создать БД по пути, прогнать миграции. `dek=Some` →
    /// чувствительные BLOB-колонки sealed at-rest (тот же device-DEK, что
    /// identity, разный HKDF-домен); `None` → legacy plaintext.
    pub fn open(path: impl AsRef<Path>, dek: Option<[u8; 32]>) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::configure(&conn)?;
        let mut store = Self { conn, dek: dek.map(Zeroizing::new) };
        store.migrate()?;
        Ok(store)
    }

    /// In-memory БД (для unit-тестов). Эфемерна → нет at-rest-угрозы →
    /// DEK не нужен (сигнатура неизменна: не раздувает blast radius тестов).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::configure_in_memory(&conn)?;
        let mut store = Self { conn, dek: None };
        store.migrate()?;
        Ok(store)
    }

    /// Запечатать чувствительную колонку под device-DEK (если задан).
    /// `None` → passthrough (legacy plaintext, backward-compat).
    pub(crate) fn seal_col(&self, plain: &[u8]) -> Vec<u8> {
        seal_with(self.dek.as_deref(), plain)
    }

    /// Распечатать колонку. Возвращает `(plaintext, was_legacy)`:
    /// `was_legacy=true` — строка хранилась plaintext, а DEK задан → caller
    /// мигрирует (re-seal UPDATE). Sealed-blob с битым DEK/порчей →
    /// `StoreError::Decrypt` (loud, как S2/S3 — не молчать о потере данных).
    pub(crate) fn open_col(&self, stored: &[u8]) -> Result<(Vec<u8>, bool)> {
        open_with(self.dek.as_deref(), stored)
    }

    fn configure(conn: &Connection) -> Result<()> {
        // SEC-6: journal_mode=DELETE (НЕ WAL). Persistent `messages.db-wal`
        // — plaintext до checkpoint (коммуникационный граф без DEK при
        // изъятии) И отдельный файл, не попадающий в IDEXPORT #3 backup.
        // DELETE убирает `-wal`-поверхность и делает `messages.db`
        // self-contained ⇒ backup_export читает один файл консистентно.
        // Trade-off: теряем WAL concurrent-read-during-write — для
        // single-process мобильного узла (один Connection на Store)
        // несущественно.
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;\n\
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
        if current < 5 {
            tx.execute_batch(include_str!("migrations/0005_ephemeral_ttl.sql"))?;
            tx.execute("INSERT INTO schema_version (version) VALUES (5)", [])?;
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
        assert_eq!(v, 5);
    }

    #[test]
    fn sec6_journal_mode_delete_no_persistent_wal() {
        // SEC-6: режим = delete и НИКАКОГО `messages.db-wal` сайдкара
        // после записи+закрытия (иначе plaintext-граф мимо backup/DEK).
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        let wal = {
            let mut w = tmp.clone().into_os_string();
            w.push("-wal");
            std::path::PathBuf::from(w)
        };
        {
            let store = Store::open(&tmp, None).expect("open");
            let mode: String = store
                .conn
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode, "delete", "journal_mode должен быть DELETE");
            store
                .inbox_insert([1u8; 16], None, b"x", 1)
                .expect("write a row");
            assert!(!wal.exists(), "WAL-сайдкар не должен существовать в DELETE");
        }
        // После Drop тоже никакого `-wal`.
        assert!(!wal.exists(), "после закрытия `-wal` не должен остаться");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn migration_is_idempotent() {
        // Открыли БД (мигрировали до текущей версии), закрыли — открыли снова,
        // миграция должна увидеть актуальную version и не пытаться re-apply
        // предыдущие шаги (иначе CREATE TABLE / ADD COLUMN сфэйлится).
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        {
            let _s = Store::open(&tmp, None).expect("first open");
        }
        let s2 = Store::open(&tmp, None).expect("re-open");
        let v: i64 = s2
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 5);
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
        let s = Store::open(&tmp, None).expect("re-open after v1");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 5);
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
        let s = Store::open(&tmp, None).expect("re-open after v2");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 5);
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
        let s = Store::open(&tmp, None).expect("re-open after v3");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 5);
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

    #[test]
    fn migrate_upgrades_v4_to_v5() {
        // MSGR-EPHEMERAL: БД от v4-бинарника. После миграции до v5 старые
        // строки выживают, появляется nullable expires_at_ms (= NULL для
        // legacy = «не истекает»).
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
            conn.execute_batch(include_str!("migrations/0004_propagation_queue.sql"))
                .unwrap();
            conn.execute_batch(
                "INSERT INTO schema_version (version) VALUES (1), (2), (3), (4);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
                rusqlite::params![&[0x33u8; 16][..], b"v4-payload".as_ref(), 4000i64],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO inbox (from_hash, content, received_at_ms) \
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![&[0x44u8; 16][..], b"v4-inbox".as_ref(), 4001i64],
            )
            .unwrap();
        }
        let s = Store::open(&tmp, None).expect("re-open after v4");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 5);
        // Старые v4-строки выжили.
        let payload: Vec<u8> = s
            .conn
            .query_row("SELECT payload FROM outbox WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(payload, b"v4-payload");
        // Новая колонка есть и NULL для legacy (= не истекает).
        let oexp: Option<i64> = s
            .conn
            .query_row("SELECT expires_at_ms FROM outbox WHERE id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(oexp, None);
        let iexp: Option<i64> = s
            .conn
            .query_row("SELECT expires_at_ms FROM inbox WHERE id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(iexp, None);
        // sweep не трогает NULL-TTL legacy-строки.
        assert_eq!(s.purge_expired(now_ms()).unwrap(), 0);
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
