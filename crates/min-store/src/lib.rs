// SPDX-License-Identifier: Apache-2.0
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
//!   `include_str!("migrations/000X_*.sql")`. Текущая версия —
//!   [`LATEST_SCHEMA_VERSION`] (не дублируем числом: разъезжается).

// Используется только в тестах этого файла (несколько test-модулей).
#[cfg(test)]
use min_identity::ADDRESS_LEN;
use std::path::Path;

use cells::Cell;
use rusqlite::Connection;
use thiserror::Error;
use zeroize::Zeroizing;

pub mod bundle_cache;
pub(crate) mod cells;
pub mod channel_archive;
pub mod channel_discovered;
pub mod channel_hosted;
pub mod channel_readers;
mod cipher;
pub(crate) mod contact;
pub(crate) mod editdel;
pub(crate) mod ephemeral;
pub(crate) mod group_inbox;
pub(crate) mod group_prejoin;
pub(crate) mod hold_spool;
pub mod inbox;
pub mod known_dest;
pub(crate) mod mls_groups;
pub mod mls_state;
pub(crate) mod nonce_journal;
pub mod outbox;
pub mod own_prekeys;
pub mod pair_secrets;
pub(crate) mod pair_seen;
pub(crate) mod proof;
pub mod propagation;
pub mod retry;
pub mod rollback_anchor;
pub mod roster;
pub mod roster_invite;
pub(crate) mod search;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("migration: {0}")]
    Migration(String),
    #[error("at-rest decrypt failed (wrong DEK or corruption)")]
    Decrypt,
    /// SEC-9: Store был открыт с DEK, затем `lock()` обнулил его. Запись/чтение
    /// зашифрованных колонок отклоняется — иначе passthrough записал бы plaintext
    /// на диск (silent at-rest downgrade). Higher-layer retransmit покрывает
    /// потерю (LXMF stamps, propagation re-pull). Reactive caller: warn+drop.
    #[error("store locked (DEK cleared by APPLOCK)")]
    Locked,
    /// A-S1-persist S2: CAS-save отвергнут — на диске уже более новый version,
    /// либо expected mismatch. Indicates либо rollback-attempt, либо race
    /// между concurrent save'ами. Caller обязан перечитать актуальный state.
    #[error("mls-state rollback (stored version {stored}, expected {expected})")]
    RollbackDetected { stored: u64, expected: u64 },
    /// SEC (backup_export): io-ошибка вокруг снапшота БД (`db_snapshot_bytes`).
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// PROD-STORE-RETENTION: вложение (`image_bytes`/`file_bytes`) превышает
    /// [`MAX_ATTACH_BYTES`]. Запись отклонена до seal/INSERT — oversized-blob
    /// на диск не попадает (защита от unbounded роста / OOM). Caller (node)
    /// warn'ит и пропускает вложение; текст/заголовок сообщения сохраняются.
    #[error("attachment too large: {size} bytes (max {max})")]
    AttachmentTooLarge { size: usize, max: usize },
    /// ANNOUNCE-A2: `known_destinations.identity_pub` допускает ровно две
    /// длины — 64 (core-only, PQ-ключ ещё не получен) и 2016 (hybrid).
    /// Отвергаем на записи: блоб иной длины warm-up молча пропустил бы, и
    /// путь к пиру потерялся бы без единого следа.
    #[error("known_dest.identity_pub: unexpected length {got}")]
    InvalidIdentityPub { got: usize },
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// PROD-STORE-RETENTION: верхняя граница на размер одного вложения
/// (`image_bytes` либо `file_bytes`) перед sealing/INSERT. 8 MiB —
/// компромисс: с запасом перекрывает практичные картинки/документы
/// мобильного мессенджера, но отсекает аномально крупные BLOB'ы, которые
/// раздули бы `messages.db` и грозили бы OOM при unseal в RAM. Лимит на
/// один blob (не на сумму строки): семантика «один за раз» уже в UX.
pub const MAX_ATTACH_BYTES: usize = 8 * 1024 * 1024;

/// PROD-STORE-RETENTION: вернуть `Err(AttachmentTooLarge)`, если blob
/// превышает [`MAX_ATTACH_BYTES`]. `None`/в пределах лимита → `Ok`.
/// Зовётся в `{inbox,outbox}_set_attachment` ДО любого seal/INSERT.
pub(crate) fn check_attach_size(blob: Option<&[u8]>) -> Result<()> {
    if let Some(b) = blob {
        if b.len() > MAX_ATTACH_BYTES {
            return Err(StoreError::AttachmentTooLarge {
                size: b.len(),
                max: MAX_ATTACH_BYTES,
            });
        }
    }
    Ok(())
}

/// Консистентный байтовый снапшот SQLite-базы для `backup_export`.
///
/// `VACUUM INTO` уважает блокировки SQLite ⇒ корректен при живом writer'е
/// (прямой `fs::read` мог захватить torn-state посреди транзакции узла —
/// backup с битой БД). Временный файл кладётся рядом и удаляется сразу.
///
/// META-1: `dek` keys the SQLCipher connection. A database the node has not
/// opened since the upgrade is still plaintext and is read without a key;
/// [`Store::open`] encrypts it on restore.
pub fn db_snapshot_bytes(db_path: &Path, dek: Option<&[u8; 32]>) -> Result<Vec<u8>> {
    let plaintext = cipher::is_plaintext_db(db_path)?;
    let conn = Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    if let (Some(d), false) = (dek, plaintext) {
        cipher::apply_key(&conn, d)?;
    }
    let tmp = db_path.with_extension("export-tmp");
    let _ = std::fs::remove_file(&tmp);
    conn.execute("VACUUM INTO ?1", rusqlite::params![tmp.to_string_lossy()])?;
    let bytes = std::fs::read(&tmp);
    let _ = std::fs::remove_file(&tmp);
    Ok(bytes?)
}

/// MSGR-REACT (v9): какой из двух reaction-слотов в строке (mine/theirs).
/// Direction-relative: «mine» — реакция текущего устройства, «theirs» —
/// реакция другой стороны. Передаётся в `{inbox,outbox}_set_reaction`,
/// которое мапит на пару колонок `reaction_{mine|theirs}_{emoji,at_ms}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReactionSide {
    Mine,
    Theirs,
}

/// Seal `plain` into `cell` under `dek` (a free fn: `outbox_claim_due` calls
/// it inside an open transaction, where `&self` methods are unavailable
/// because the transaction borrows `self.conn`). `None` → passthrough.
pub(crate) fn seal_with(dek: Option<&[u8; 32]>, cell: Cell, plain: &[u8]) -> Vec<u8> {
    match dek {
        Some(d) => min_crypto::at_rest::seal(plain, d, cell.domain, cell.place()),
        None => plain.to_vec(),
    }
}

/// Open a value of `cell` → `(plaintext, was_legacy)`. A sealed blob that
/// fails to open → `StoreError::Decrypt` (loud). Unsealed bytes under a DEK
/// are legacy plaintext the caller migrates. See [`seal_with`].
pub(crate) fn open_with(
    dek: Option<&[u8; 32]>,
    cell: Cell,
    stored: &[u8],
) -> Result<(Vec<u8>, bool)> {
    match dek {
        Some(d) => {
            if min_crypto::at_rest::is_sealed(stored) {
                let pt = min_crypto::at_rest::unseal(stored, d, cell.domain, cell.place())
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
    /// at-rest; `None` → legacy plaintext (backward-compat / in-memory) ЛИБО
    /// заблокированный режим (см. `locked`).
    /// SEC-4: `Zeroizing` зануляет ключ при drop Store — DEK не переживает
    /// процесс в swap/crash-dump, аппаратная граница Keystore не обходится
    /// «голым» heap-копированием.
    pub(crate) dek: Option<Zeroizing<[u8; 32]>>,
    /// SEC-9: `true` после `Store::lock()` — Store был открыт с DEK, но DEK
    /// сейчас обнулён по APPLOCK. Различает «legacy plaintext install»
    /// (`dek=None, locked=false`) и «временно заблокирован» (`dek=None,
    /// locked=true`). Первый — passthrough работает; второй — `seal_col`/
    /// `open_col` возвращают `Err(Locked)` (НЕ silent-plaintext, advisor).
    pub(crate) locked: bool,
    /// The sidecars of an in-memory database, kept in memory for the store's
    /// life as its rows are; a file database keeps them in files.
    pub(crate) memory_sidecars: MemorySidecars,
}

/// TASK-170 step 6: what the sidecar files hold, for a store with no file
/// (`own_prekeys`, `pair_secrets`). The simulator boots its nodes on such
/// stores and seeds their slots and pairs here.
#[derive(Default)]
pub(crate) struct MemorySidecars {
    pub(crate) own_prekeys: std::cell::RefCell<Option<Zeroizing<Vec<u8>>>>,
    pub(crate) pair_secrets: std::cell::RefCell<Option<Zeroizing<Vec<u8>>>>,
}

/// Номер последней миграции. Тесты сверяются с ней, а не с литералом —
/// иначе каждая новая миграция правит десяток `assert_eq!(v, N)`.
pub const LATEST_SCHEMA_VERSION: i64 = 44;

/// Ширина адреса, под которую написан `0021_address_width_cutover.sql`.
///
/// Литералы `length(...) <> 24` внутри той миграции — **исторический факт**
/// cutover'а 16→24, и плыть за `min_identity::ADDRESS_LEN` они не должны:
/// миграция описывает прошлое, а не текущее соглашение.
///
/// Опасность в другом: SQL компилятор не читает. При следующей смене ширины
/// та же миграция на свежей БД снесёт уже КОРРЕКТНЫЕ строки (их длина снова
/// `<> 24`), и заметить это можно было бы только по пустой истории у
/// пользователя. Поэтому смена ширины обязана ронять сборку здесь: добавьте
/// новую миграцию-cutover под новую ширину и обновите это значение.
const ADDRESS_LEN_AT_MIGRATION_0021: usize = 24;
const _: () = assert!(
    ADDRESS_LEN_AT_MIGRATION_0021 == min_identity::ADDRESS_LEN,
    "ширина адреса изменилась: `0021_address_width_cutover.sql` написан под старую и \
     удалит корректные строки — добавьте новую миграцию-cutover"
);

/// Ширина `transient_id`, под которую написан
/// `0026_propagation_transient_id_cutover.sql`, — та же, что кладёт живой
/// ingest (`SHA-256(конверт)[..16]`) и что адресует клиентский синк
/// (`min_node::propagation_sync::TRANSIENT_ID_LEN`).
///
/// Ловушка та же, что у [`ADDRESS_LEN_AT_MIGRATION_0021`]: литерал `16` внутри
/// SQL — исторический факт cutover'а 32→16, и при следующей смене ширины
/// `DELETE … WHERE length(transient_id) <> 16` снесёт на свежей БД уже
/// КОРРЕКТНЫЕ строки. Компилятор SQL не читает, поэтому смена ширины обязана
/// ронять сборку — но константа живёт в `min-node` (там протокол), а зависимость
/// у нас обратная. Поэтому равенство утверждается на стороне `min-node`
/// (`propagation_sync.rs`, `const _: () = assert!(…)`), а здесь стоит
/// **число-якорь**, на которое та проверка ссылается.
pub const TRANSIENT_ID_LEN_AT_MIGRATION_0026: usize = 16;

/// Сторож литералов ширины ВНУТРИ SQL — вторая половина пары.
///
/// Компилятивный `const _: () = assert!(…)` выше связывает константу с
/// `min_identity::ADDRESS_LEN`, то есть ловит смену ширины. Но с самим SQL
/// константу не связывает ничто: правка литерала `<> 24` в миграции (или
/// новая cutover-миграция под другое число) прошла бы мимо обеих проверок,
/// потому что каждая сторожит СВОЮ пару, а третья сторона — текст SQL —
/// не сверялась ни с чем.
#[cfg(test)]
mod migration_width_literal_tests {
    use super::{ADDRESS_LEN_AT_MIGRATION_0021, TRANSIENT_ID_LEN_AT_MIGRATION_0026};

    const SQL_0021: &str = include_str!("migrations/0021_address_width_cutover.sql");
    const SQL_0026: &str = include_str!("migrations/0026_propagation_transient_id_cutover.sql");

    /// Все числа из сравнений вида `length(<колонка>) <op> <N>`.
    fn width_literals(sql: &str) -> Vec<usize> {
        let mut out = Vec::new();
        let mut rest = sql;
        while let Some(i) = rest.find("length(") {
            rest = &rest[i + "length(".len()..];
            let Some(close) = rest.find(')') else { break };
            let after = rest[close + 1..].trim_start();
            let cmp = after
                .strip_prefix("<>")
                .or_else(|| after.strip_prefix("!="))
                .or_else(|| after.strip_prefix('='));
            if let Some(tail) = cmp {
                let digits: String = tail
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(n) = digits.parse() {
                    out.push(n);
                }
            }
        }
        out
    }

    /// Сначала прибор, потом замер: разборщик, который не находит НИЧЕГО,
    /// сделал бы оба теста ниже вечно-зелёными.
    #[test]
    fn the_parser_itself_finds_what_is_there_and_nothing_where_there_is_none() {
        assert_eq!(
            width_literals("DELETE FROM t WHERE length(a) <> 24 OR length(b) = 7;"),
            vec![24, 7]
        );
        assert!(width_literals("DELETE FROM t WHERE a IS NULL;").is_empty());
        // Сравнение с колонкой, а не с числом, числом притвориться не должно.
        assert!(width_literals("WHERE length(a) <> length(b)").is_empty());
    }

    #[test]
    fn address_cutover_sql_says_the_same_width_as_the_constant() {
        let found = width_literals(SQL_0021);
        assert!(
            found.len() >= 7,
            "разборщик нашёл {} литералов в 0021 — миграция изменилась или сломан разбор",
            found.len()
        );
        for n in found {
            assert_eq!(
                n, ADDRESS_LEN_AT_MIGRATION_0021,
                "литерал ширины в 0021 разошёлся с ADDRESS_LEN_AT_MIGRATION_0021"
            );
        }
    }

    #[test]
    fn transient_id_cutover_sql_says_the_same_width_as_the_constant() {
        // 32 — старая ширина, строки с ней миграция ПЕРЕПИСЫВАЕТ; 16 — новая,
        // всё остальное удаляется. Других чисел там быть не должно.
        const OLD_WIDTH: usize = 32;
        let found = width_literals(SQL_0026);
        assert!(
            !found.is_empty(),
            "в 0026 не найдено ни одного литерала ширины"
        );
        assert!(
            found.contains(&TRANSIENT_ID_LEN_AT_MIGRATION_0026),
            "в 0026 нет литерала новой ширины {TRANSIENT_ID_LEN_AT_MIGRATION_0026}"
        );
        for n in found {
            assert!(
                n == OLD_WIDTH || n == TRANSIENT_ID_LEN_AT_MIGRATION_0026,
                "неожиданный литерал ширины {n} в 0026"
            );
        }
    }
    /// Версии миграций, чьи литералы ширины сверены с константой ИМЕННЫМ
    /// тестом выше. Список ручной намеренно: пополнять его — и есть то
    /// действие, которого свод ниже добивается от автора новой миграции.
    const GUARDED_VERSIONS: &[i64] = &[21, 26];

    /// `MIGRATION-WIDTH-GUARD-COVERS-TWO`: свод по ВСЕМ миграциям.
    ///
    /// Два теста выше сторожат по одной паре каждый — и ровно свою. Новая
    /// cutover-миграция с литералом `length(x) = N` не покрывалась бы ни
    /// одним из них, но читалась бы как покрытая: стражи в файле есть, имя
    /// у класса есть, а до неё они не дотягиваются. Свод закрывает КЛАСС
    /// вместо двух сайтов.
    ///
    /// Значений он не сверяет намеренно — правильное число знает только
    /// автор миграции. Он требует другого: чтобы у каждой миграции с
    /// литералом ширины был СВОЙ тест, сверяющий её литералы с её
    /// константой.
    ///
    /// Сегодня свод зелёный и находит ровно 21 и 26. Это не делает его
    /// украшением: его работа начинается на следующей такой миграции.
    ///
    /// ⚠️ Разборщик читает и комментарии — в 0021 восьмой литерал приезжает
    /// из строки `-- ... (`length(...) <> 24`) ...`, а не из SQL. Для свода
    /// так и надо: комментарий, выглядящий как проверка ширины, — тоже
    /// повод завести миграции именной тест.
    #[test]
    fn every_migration_with_a_width_literal_has_a_guard_of_its_own() {
        let unguarded: Vec<i64> = super::MIGRATIONS
            .iter()
            .filter(|(_, sql)| !width_literals(sql).is_empty())
            .map(|(version, _)| *version)
            .filter(|version| !GUARDED_VERSIONS.contains(version))
            .collect();
        assert!(
            unguarded.is_empty(),
            "миграции {unguarded:?} вводят литерал ширины и не покрыты именным \
             тестом: добавь сверку литералов с константой *_AT_MIGRATION_* и \
             впиши версию в GUARDED_VERSIONS"
        );
    }

    /// Сначала прибор, потом замер — та же причина, что у теста разборщика.
    /// Свод, который не находит НИ ОДНОЙ миграции, вечно зелёный: он был бы
    /// зелёным и на новой cutover-миграции. Проверяем, что он видит те две,
    /// которые обязан видеть.
    ///
    /// Утверждение намеренно «содержит», а не «равно»: третья миграция с
    /// литералом ширины обязана покраснить свод ВЫШЕ, а не этот тест —
    /// иначе оба красных скажут одно и то же и различить их будет нечем.
    #[test]
    fn the_sweep_itself_finds_the_two_migrations_it_is_meant_to_find() {
        let with_literals: Vec<i64> = super::MIGRATIONS
            .iter()
            .filter(|(_, sql)| !width_literals(sql).is_empty())
            .map(|(version, _)| *version)
            .collect();
        for version in GUARDED_VERSIONS {
            assert!(
                with_literals.contains(version),
                "свод не нашёл литералов ширины в миграции {version} — \
                 сломан разбор или изменилась миграция"
            );
        }
    }
}

/// (version, SQL) в порядке возрастания. Новая миграция = одна строка здесь
/// (PROD-POLISH: было if-chain `if current < N { … }` на каждую).
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("migrations/0001_init.sql")),
    (2, include_str!("migrations/0002_send_id.sql")),
    (3, include_str!("migrations/0003_outbox_plaintext.sql")),
    (4, include_str!("migrations/0004_propagation_queue.sql")),
    (5, include_str!("migrations/0005_ephemeral_ttl.sql")),
    (6, include_str!("migrations/0006_nonce_journal.sql")),
    (7, include_str!("migrations/0007_reply_quote.sql")),
    (8, include_str!("migrations/0008_read_receipts.sql")),
    (9, include_str!("migrations/0009_reactions.sql")),
    (10, include_str!("migrations/0010_rosters.sql")),
    (11, include_str!("migrations/0011_roster_posts.sql")),
    (12, include_str!("migrations/0012_edit_delete.sql")),
    (13, include_str!("migrations/0013_mls_state.sql")),
    (14, include_str!("migrations/0014_mls_groups.sql")),
    (15, include_str!("migrations/0015_group_inbox.sql")),
    (16, include_str!("migrations/0016_inbound_spool.sql")),
    (17, include_str!("migrations/0017_attachments.sql")),
    (18, include_str!("migrations/0018_roster_blocks.sql")),
    (19, include_str!("migrations/0019_known_dest_prekey.sql")),
    (20, include_str!("migrations/0020_delivery_retry.sql")),
    (
        21,
        include_str!("migrations/0021_address_width_cutover.sql"),
    ),
    (22, include_str!("migrations/0022_inbox_msg_hash.sql")),
    (23, include_str!("migrations/0023_prekey_wanted.sql")),
    (
        24,
        include_str!("migrations/0024_mls_state_marker_index.sql"),
    ),
    (25, include_str!("migrations/0025_group_prejoin.sql")),
    (
        26,
        include_str!("migrations/0026_propagation_transient_id_cutover.sql"),
    ),
    (27, include_str!("migrations/0027_hold_spools.sql")),
    (28, include_str!("migrations/0028_outbox_waiting_peer.sql")),
    (29, include_str!("migrations/0029_pending_send.sql")),
    (30, include_str!("migrations/0030_outbox_payload_kind.sql")),
    (
        31,
        include_str!("migrations/0031_known_dest_signed_prekey.sql"),
    ),
    (32, include_str!("migrations/0032_propagation_seen.sql")),
    (
        33,
        include_str!("migrations/0033_propagation_peer_cursor.sql"),
    ),
    (34, include_str!("migrations/0034_channel_archive.sql")),
    (35, include_str!("migrations/0035_channel_discovered.sql")),
    (36, include_str!("migrations/0036_channel_hosted.sql")),
    (37, include_str!("migrations/0037_channel_readers.sql")),
    (38, include_str!("migrations/0038_roster_channels_drop.sql")),
    (39, include_str!("migrations/0039_at_rest_v2_reseal.sql")),
    (40, include_str!("migrations/0040_pq_bundle_cache.sql")),
    (41, include_str!("migrations/0041_group_inbox_dedup.sql")),
    (
        42,
        include_str!("migrations/0042_group_inbox_dedup_sender_key.sql"),
    ),
    (43, include_str!("migrations/0043_pair_seen.sql")),
    (44, include_str!("migrations/0044_rollback_anchor.sql")),
];

/// Права файла БД. `messages.db` без DEK хранит тела сообщений открытым
/// текстом, а `Connection::open` создаёт файл по umask (обычно `0644`).
/// SQLite копирует режим основного файла на `-journal`-сайдкар, поэтому
/// одного `chmod` на `messages.db` достаточно.
#[cfg(unix)]
const DB_FILE_MODE: u32 = 0o600;

/// `CLI-STORE-DIR-AND-DB-WORLD-READABLE`: выставить `messages.db` права
/// `0600` сразу после создания/открытия. Делается ЗДЕСЬ, а не у каждого
/// вызывающего: файл создаёт `Store::open`, и любой обходной путь
/// (`min-cli`, `min-node`, FFI) иначе получал бы world-readable БД.
#[cfg(unix)]
fn harden_db_file_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // `:memory:` (и прочие не-файловые имена SQLite) файла не имеют —
    // тогда и прав нет; молча пропускаем.
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(());
    };
    let mut perms = meta.permissions();
    if perms.mode() & 0o777 != DB_FILE_MODE {
        perms.set_mode(DB_FILE_MODE);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn harden_db_file_mode(_path: &Path) -> Result<()> {
    Ok(())
}

/// [`Store::open_text`] for callers holding `&mut self.conn` (a transaction),
/// mirroring [`open_with`].
pub(crate) fn open_text_with(
    dek: Option<&[u8; 32]>,
    cell: Cell,
    stored: Option<Vec<u8>>,
) -> Result<Option<String>> {
    let Some(stored) = stored else {
        return Ok(None);
    };
    let plain = open_with(dek, cell, &stored)?.0;
    String::from_utf8(plain)
        .map(Some)
        .map_err(|_| StoreError::Decrypt)
}

/// META-1: `TEXT` columns sealed by [`Store::seal_text`]. Table and column
/// names are interpolated into SQL, so they live only in this whitelist.
const TEXT_SEALED_COLS: [Cell; 6] = [
    cells::INBOX_REACTION_MINE,
    cells::INBOX_REACTION_THEIRS,
    cells::INBOX_IMAGE_TYPE,
    cells::OUTBOX_REACTION_MINE,
    cells::OUTBOX_REACTION_THEIRS,
    cells::OUTBOX_IMAGE_TYPE,
];

impl Store {
    /// Открыть/создать БД по пути, прогнать миграции. `dek=Some` →
    /// чувствительные BLOB-колонки sealed at-rest (тот же device-DEK, что
    /// identity, разный HKDF-домен); `None` → legacy plaintext.
    pub fn open(path: impl AsRef<Path>, dek: Option<[u8; 32]>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(d) = dek.as_ref() {
            cipher::ensure_encrypted(path, d)?;
        }
        let conn = Connection::open(path)?;
        if let Some(d) = dek.as_ref() {
            cipher::apply_key(&conn, d)?;
        }
        harden_db_file_mode(path)?;
        Self::configure(&conn)?;
        let mut store = Self {
            conn,
            dek: dek.map(Zeroizing::new),
            locked: false,
            memory_sidecars: MemorySidecars::default(),
        };
        store.migrate()?;
        if store.dek.is_some() {
            store.reseal_v1_cells()?;
            store.reseal_plain_text_cols()?;
            store.reseal_group_inbox_plain()?;
        }
        Ok(store)
    }

    /// In-memory БД (для unit-тестов). Эфемерна → нет at-rest-угрозы →
    /// DEK не нужен (сигнатура неизменна: не раздувает blast radius тестов).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::configure_in_memory(&conn)?;
        let mut store = Self {
            conn,
            dek: None,
            locked: false,
            memory_sidecars: MemorySidecars::default(),
        };
        store.migrate()?;
        Ok(store)
    }

    /// SEC-9: ЗАБЛОКИРОВАТЬ Store (APPLOCK `lock()` flow). Обнуляет DEK
    /// (`Zeroizing` стирает heap-буфер) и поднимает флаг `locked` — все
    /// последующие `seal_col`/`open_col` вернут `Err(Locked)`. Idempotent.
    pub fn lock(&mut self) {
        // dek.take() → drop → Zeroizing::drop → keys стёрты с heap.
        let _ = self.dek.take();
        self.locked = true;
    }

    /// SEC-9: РАЗБЛОКИРОВАТЬ Store (после успешной PIN/биометрии). Принимает
    /// DEK byte-by-byte (caller обычно re-unseal'ит Keystore-обёрнутый blob).
    /// Очищает `locked`-флаг, активирует at-rest-операции.
    pub fn unlock(&mut self, dek: [u8; 32]) {
        self.dek = Some(Zeroizing::new(dek));
        self.locked = false;
    }

    /// `true`, если Store сейчас в locked-состоянии. Для FFI/UI honest-
    /// status (caller знает, надо ли просить PIN до операции).
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Запечатать чувствительную колонку под device-DEK (если задан).
    /// `dek=None && !locked` → passthrough (legacy plaintext, backward-compat).
    /// `locked=true` → `Err(Locked)` (SEC-9 anti-downgrade).
    pub(crate) fn seal_col(&self, cell: Cell, plain: &[u8]) -> Result<Vec<u8>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        Ok(seal_with(self.dek.as_deref(), cell, plain))
    }

    /// Распечатать колонку. Возвращает `(plaintext, was_legacy)`:
    /// `was_legacy=true` — строка хранилась plaintext, а DEK задан → caller
    /// мигрирует (re-seal UPDATE). Sealed-blob с битым DEK/порчей →
    /// `StoreError::Decrypt` (loud, как S2/S3 — не молчать о потере данных).
    /// `locked=true` → `Err(Locked)` (SEC-9: иначе passthrough вернул бы
    /// ciphertext-as-plaintext, а на unlock сработал бы ложный was_legacy=true
    /// и re-seal по уже-sealed данным — двойная порча, advisor).
    pub(crate) fn open_col(&self, cell: Cell, stored: &[u8]) -> Result<(Vec<u8>, bool)> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        open_with(self.dek.as_deref(), cell, stored)
    }

    /// META-1: seal a short TEXT column (reaction emoji, image MIME tag).
    /// The sealed value is a BLOB inside a `TEXT`-typed column; readers
    /// select it with `CAST(col AS BLOB)` and decode via [`Store::open_text`].
    pub(crate) fn seal_text(&self, cell: Cell, plain: Option<&str>) -> Result<Option<Vec<u8>>> {
        plain.map(|p| self.seal_col(cell, p.as_bytes())).transpose()
    }

    /// META-1: open a column written by [`Store::seal_text`]. Plain text left
    /// by rows written before META-1 passes through ([`Store::open_col`]);
    /// [`Store::reseal_plain_text_cols`] migrates it when a DEK is present.
    pub(crate) fn open_text(&self, cell: Cell, stored: Option<Vec<u8>>) -> Result<Option<String>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        open_text_with(self.dek.as_deref(), cell, stored)
    }

    /// Reseal every version-1 value of [`cells::ALL`] as version 2, once.
    ///
    /// Migration 39 leaves a row in `at_rest_reseal_pending`; the first keyed
    /// open walks the cells in one transaction and deletes it. Afterwards a
    /// keyed open only reads that the table is empty, so an open stays a read.
    /// The v1 reader is used here and nowhere else in the store: a v1 blob
    /// planted after the walk is refused, because v1 binds no place.
    fn reseal_v1_cells(&mut self) -> Result<()> {
        let pending: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM at_rest_reseal_pending)",
            [],
            |r| r.get(0),
        )?;
        if !pending {
            return Ok(());
        }
        let Some(dek) = self.dek.as_deref().copied().map(Zeroizing::new) else {
            return Ok(());
        };
        // IMMEDIATE: parallel openers each see the marker; a deferred
        // transaction would have them all hold a read lock and deadlock on
        // the upgrade. The winner walks, the rest wait and find it done.
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let still_pending: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM at_rest_reseal_pending)",
            [],
            |r| r.get(0),
        )?;
        if !still_pending {
            return Ok(());
        }
        for cell in cells::ALL {
            let (table, col) = (cell.table, cell.column);
            let legacy: Vec<(i64, Vec<u8>)> = {
                let mut stmt = tx.prepare(&format!(
                    "SELECT rowid, CAST({col} AS BLOB) FROM {table} WHERE {col} IS NOT NULL"
                ))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<(i64, Vec<u8>)>>>()?;
                rows.into_iter()
                    .filter(|(_, v)| min_crypto::at_rest::is_legacy_v1(v))
                    .collect()
            };
            for (rowid, blob) in legacy {
                let plain = min_crypto::at_rest::unseal_legacy_v1(&blob, &dek, cell.domain)
                    .map_err(|_| StoreError::Decrypt)?;
                tx.execute(
                    &format!("UPDATE {table} SET {col} = ?1 WHERE rowid = ?2"),
                    rusqlite::params![seal_with(Some(&dek), *cell, &plain), rowid],
                )?;
            }
        }
        tx.execute("DELETE FROM at_rest_reseal_pending", [])?;
        tx.commit()?;
        Ok(())
    }

    /// META-1: seal every unsealed value in the [`TEXT_SEALED_COLS`] columns.
    /// Runs on each keyed open: the cells are a few bytes, and a value the
    /// store wrote without a DEK (`DekState::Absent`) is unsealed too, so the
    /// check is `is_sealed` on the bytes rather than `typeof(...) = 'text'`.
    fn reseal_plain_text_cols(&self) -> Result<()> {
        for cell in TEXT_SEALED_COLS {
            let (table, col) = (cell.table, cell.column);
            let plain: Vec<(i64, Vec<u8>)> = {
                let mut stmt = self.conn.prepare(&format!(
                    "SELECT id, CAST({col} AS BLOB) FROM {table} WHERE {col} IS NOT NULL"
                ))?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<Vec<(i64, Vec<u8>)>>>()?;
                rows.into_iter()
                    .filter(|(_, v)| !min_crypto::at_rest::is_sealed(v))
                    .collect()
            };
            for (id, value) in plain {
                self.conn.execute(
                    &format!("UPDATE {table} SET {col} = ?1 WHERE id = ?2"),
                    rusqlite::params![self.seal_col(cell, &value)?, id],
                )?;
            }
        }
        Ok(())
    }

    /// Распечатать колонку, заведённую ПОСЛЕ SEC-1 (`STORE-ACCEPTS-UNSEALED-
    /// BLOBS`). Отличие от [`Store::open_col`] одно: при заданном DEK
    /// незапечатанный blob — это `Err(Decrypt)`, а не legacy-passthrough.
    ///
    /// Почему именно здесь и почему без развилки-настройки: legacy-plaintext
    /// в такой колонке невозможен по построению — в pre-SEC-1 БД самой колонки
    /// нет (`edit_content` появилась в v12, `image_bytes`/`file_name`/
    /// `file_bytes` в v17, обе после сшивки sealed-колонок). Значит
    /// незапечатанное там — чужая запись в файл БД, и «принять как есть»
    /// означало бы отдать наверх подложенный текст как подлинный.
    /// Для колонок, у которых legacy РЕАЛЬНО бывает (`content`/`title`/
    /// `reply_quote`/`payload`), остаётся [`Store::open_col`] с миграцией
    /// на чтении.
    ///
    /// `dek = None` (pre-SEC-1 режим) — passthrough, как и раньше: без ключа
    /// требовать печать не от чего.
    ///
    /// ⚠️ Что этот отказ ломает, названо прямо: установка, пожившая в
    /// `DekState::Absent` (законный режим, `min-ffi`) и получившая DEK потом,
    /// имеет в этих колонках открытый текст СВОЕЙ записи, и он теперь
    /// отвергается вместе с чужим. Различить их нечем: маркера «эта строка
    /// legacy» в схеме нет. Выбор — fail-closed, по стоячему решению
    /// «пользователей нет ⇒ корректность важнее страха регрессии»; если такой
    /// переход понадобится, лечение — разовая миграция при выдаче DEK, а не
    /// бессрочный приём.
    pub(crate) fn open_col_sealed_only(&self, cell: Cell, stored: &[u8]) -> Result<Vec<u8>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        if self.dek.is_some() && !min_crypto::at_rest::is_sealed(stored) {
            return Err(StoreError::Decrypt);
        }
        Ok(self.open_col(cell, stored)?.0)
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
        // busy_timeout: default 0 ⇒ writer ловит SQLITE_BUSY мгновенно, если
        // параллельное read-only соединение держит лок (`db_snapshot_bytes`
        // под `VACUUM INTO` во время `backup_export`). 5s retry-окно
        // превращает редкую гонку бэкап↔запись из ошибки в короткое ожидание.
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;\n\
             PRAGMA synchronous = NORMAL;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA foreign_keys = ON;",
        )?;
        Ok(())
    }

    fn configure_in_memory(conn: &Connection) -> Result<()> {
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        Ok(())
    }

    /// Чисто читающая проверка «мигрировать нечего»: `schema_version` уже на
    /// `LATEST_SCHEMA_VERSION` И `PRAGMA user_version` её зеркалит.
    /// Отсутствие таблицы (свежая БД) читается как версия 0.
    fn schema_is_up_to_date(&self) -> Result<bool> {
        let latest = MIGRATIONS.last().map_or(0, |&(v, _)| v);
        let current: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if current != latest {
            return Ok(false);
        }
        let user_version: i64 = self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?;
        Ok(user_version == latest)
    }

    fn migrate(&mut self) -> Result<()> {
        // `FFI-STORE-OPEN-IS-A-WRITE-TX`: `Store::open` зовёт `migrate()`
        // безусловно, а тот безусловно писал `PRAGMA user_version` и
        // коммитил ⇒ ЛЮБОЕ открытие БД было записью и требовало
        // RESERVED-lock. При `journal_mode = DELETE` чисто читающий
        // UI-вызов (`roster_posts`, `history`, `pq_bindings`) падал с
        // `SQLITE_BUSY`, стоило узлу держать транзакцию входящих.
        // Схема свежая ⇒ писать нечего, транзакцию не открываем вовсе.
        if self.schema_is_up_to_date()? {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);",
        )?;
        let current: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |r| r.get(0),
        )?;
        // Список — на уровне модуля (`MIGRATIONS`), чтобы upgrade-тесты
        // собирали «старую» БД из НЕГО, а не из копии, которая молча
        // разъедется с реальностью.
        for &(version, sql) in MIGRATIONS {
            if current < version {
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    [version],
                )?;
            }
        }
        // Зеркалим версию в `PRAGMA user_version` — внешний tooling (sqlite3
        // `.dbinfo`, бэкап-валидаторы) читает её без знания нашей таблицы
        // `schema_version`. Идемпотентно.
        let latest = MIGRATIONS.last().map_or(0, |&(v, _)| v);
        debug_assert_eq!(latest, LATEST_SCHEMA_VERSION);
        tx.pragma_update(None, "user_version", latest)?;
        tx.commit()?;
        Ok(())
    }
}

/// **ТОЛЬКО** placeholder для `mem::take` (`node_loop` Group A collapse,
/// `crates/min-node/src/node.rs`): временно вынуть `Store` из
/// `NodeLoopState`-поля, отдать owned-значение в spawn_blocking и сразу
/// положить обратно. Значение placeholder'а никогда не читается — поэтому
/// голое `Connection::open_in_memory()` БЕЗ `configure_in_memory`/`migrate`:
/// прогон миграций синхронно на executor-потоке ради выброшенного значения
/// нарушал бы правило «не блокировать асинхронный рантайм» (`open_in_memory()`
/// как раз их прогоняет — см. выше).
impl Default for Store {
    fn default() -> Self {
        Self {
            conn: Connection::open_in_memory()
                .expect("in-memory sqlite connection не может упасть"),
            dek: None,
            locked: false,
            memory_sidecars: MemorySidecars::default(),
        }
    }
}

/// FT-net4 bug-2/7: sealed inbound spool — буфер входящих, пришедших пока DEK
/// залочен (app в фоне). Хранит непрозрачные sealed-байты (шифрование
/// seal-to-self на слое node, identity-pubkey) ⇒ методы НЕ трогают `seal_col`/
/// DEK и работают при `locked=true` (в отличие от `inbox_insert`). Drain на
/// foreground расшифровывает identity-privkey'ом и переносит в inbox.
impl Store {
    /// Дописать sealed-блоб в spool. Работает при locked (raw INSERT, без DEK).
    /// `received_at` — ms-epoch (`now_ms`), для FIFO-порядка и наблюдаемости.
    pub fn spool_append(&self, sealed: &[u8], received_at: i64) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO inbound_spool (sealed, received_at) VALUES (?1, ?2)",
            rusqlite::params![sealed, received_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Все spool-записи в FIFO-порядке (по возрастанию id) как `(id, sealed)`.
    /// Raw-байты — расшифровка на слое node (identity-privkey). Работает при locked.
    pub fn spool_list(&self) -> Result<Vec<(i64, Vec<u8>)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, sealed FROM inbound_spool ORDER BY id ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(StoreError::from)
    }

    /// Удалить одну spool-запись после успешного переноса в inbox (drain).
    pub fn spool_delete(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM inbound_spool WHERE id = ?1",
            rusqlite::params![id],
        )?;
        Ok(())
    }

    /// Число записей в spool (для UI-индикатора «N недоставленных»). Работает при locked.
    pub fn spool_count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM inbound_spool", [], |r| r.get(0))?)
    }
}

#[cfg(test)]
mod sec9_lock_tests {
    use super::*;

    fn dek() -> [u8; 32] {
        [0x77; 32]
    }

    fn tmp_db_path(suffix: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-sec9-{}-{}-{suffix}",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }

    /// Открываем Store с DEK, кладём строку, lock'аем, проверяем что новая
    /// запись отклоняется (а не пишется plaintext).
    #[test]
    fn locked_store_refuses_seal_col_writes() {
        let path = tmp_db_path("locked.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        // Pre-lock: запись успешна.
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"before lock", 1_000)
            .unwrap();
        // Lock.
        store.lock();
        assert!(store.is_locked());
        // Post-lock: запись отвергнута Locked, НИЧЕГО на диск.
        let err = store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"during lock", 2_000)
            .unwrap_err();
        assert!(
            matches!(err, StoreError::Locked),
            "ожидался Locked, получено {err:?}"
        );
        // Outbox тоже:
        let err2 = store
            .outbox_insert_with_send_id("sid", [0xBB; ADDRESS_LEN], b"p", None, b"c", 3_000)
            .unwrap_err();
        assert!(matches!(err2, StoreError::Locked));
    }

    /// Чтение sealed-колонок тоже refused — иначе ciphertext-as-plaintext.
    #[test]
    fn locked_store_refuses_open_col_reads() {
        let path = tmp_db_path("locked_read.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"sealed payload", 1_000)
            .unwrap();
        store.lock();
        // inbox_list → open_col под капотом ⇒ Err(Locked).
        let err = store.inbox_list(10).unwrap_err();
        assert!(matches!(err, StoreError::Locked));
    }

    /// Unlock возвращает functional state. Sealed at-rest данные ДО lock
    /// читаются корректно.
    #[test]
    fn unlock_restores_full_functionality() {
        let path = tmp_db_path("unlock.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"pre lock", 1_000)
            .unwrap();
        store.lock();
        store.unlock(dek());
        assert!(!store.is_locked());
        let entries = store.inbox_list(10).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].content, b"pre lock");
        // Новая запись после unlock работает.
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"post unlock", 2_000)
            .unwrap();
        let entries2 = store.inbox_list(10).unwrap();
        assert_eq!(entries2.len(), 2);
    }

    /// Lock/unlock idempotent: повторный lock без unlock — no-op.
    #[test]
    fn lock_idempotent() {
        let path = tmp_db_path("idem.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store.lock();
        store.lock(); // no panic
        assert!(store.is_locked());
    }

    /// Legacy-режим (открыт без DEK) lock() не делает сильнее: dek=None
    /// был и так, locked=true просто отрубит at-rest-операции, что в legacy
    /// эквивалентно отрубить plaintext-записи. Для honest-граничного
    /// behavior: в legacy-режиме lock() = explicit «никаких записей до
    /// unlock'а», даже без DEK.
    #[test]
    fn locked_in_legacy_mode_still_refuses() {
        let mut store = Store::open_in_memory().unwrap();
        // Pre-lock: legacy passthrough работает.
        store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"legacy", 1_000)
            .unwrap();
        store.lock();
        let err = store
            .inbox_insert([0xAA; ADDRESS_LEN], None, b"after", 2_000)
            .unwrap_err();
        assert!(matches!(err, StoreError::Locked));
    }

    /// FT-net4 bug-2/7 keystone: spool пишется/читается/удаляется ПОКА Store
    /// залочен (DEK обнулён) — ровно тот случай, где `inbox_insert` даёт Locked.
    #[test]
    fn spool_works_while_locked() {
        let path = tmp_db_path("spool_locked.db");
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store.lock();
        assert!(store.is_locked());
        // inbox_insert тут упал бы Locked, а spool_append — работает.
        let id1 = store.spool_append(b"sealed-blob-1", 1_000).unwrap();
        let id2 = store.spool_append(b"sealed-blob-2", 2_000).unwrap();
        assert_eq!(store.spool_count().unwrap(), 2);
        // FIFO: list по возрастанию id.
        let rows = store.spool_list().unwrap();
        assert_eq!(
            rows,
            vec![
                (id1, b"sealed-blob-1".to_vec()),
                (id2, b"sealed-blob-2".to_vec())
            ]
        );
        // Drain: удаление по id.
        store.spool_delete(id1).unwrap();
        assert_eq!(store.spool_count().unwrap(), 1);
        assert_eq!(
            store.spool_list().unwrap(),
            vec![(id2, b"sealed-blob-2".to_vec())]
        );
    }

    /// Spool переживает рестарт (запись при locked, чтение после переоткрытия+unlock).
    #[test]
    fn spool_persists_across_reopen() {
        let path = tmp_db_path("spool_persist.db");
        {
            let mut store = Store::open(&path, Some(dek())).unwrap();
            store.lock();
            store.spool_append(b"survives-restart", 1_000).unwrap();
        }
        // Переоткрытие (миграция 0016 идемпотентна, данные на диске).
        let store = Store::open(&path, Some(dek())).unwrap();
        let rows = store.spool_list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, b"survives-restart");
    }
}

/// Удобный helper — текущее unix время в миллисекундах.
pub fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    // PROD-WIRE-TS-GUARD: `as i64` усёк бы u128 при переполнении (год ~292M —
    // практически недостижимо, но защищаемся явно): saturate, не wrap.
    i64::try_from(ms).unwrap_or(i64::MAX)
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
        assert_eq!(v, LATEST_SCHEMA_VERSION);
    }

    #[test]
    fn file_store_sets_busy_timeout() {
        // PROD-POLISH: file-DB должна иметь busy_timeout>0, иначе гонка
        // backup(VACUUM INTO)↔запись падает с SQLITE_BUSY вместо retry.
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        let store = Store::open(&tmp, None).expect("open");
        let ms: i64 = store
            .conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ms, 5000, "busy_timeout должен быть 5000ms");
        drop(store);
        let _ = std::fs::remove_file(&tmp);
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
                .inbox_insert([1u8; ADDRESS_LEN], None, b"x", 1)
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
        assert_eq!(v, LATEST_SCHEMA_VERSION);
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
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            conn.execute_batch(include_str!("migrations/0001_init.sql"))
                .unwrap();
            conn.execute("INSERT INTO schema_version (version) VALUES (1)", [])
                .unwrap();
            // Старая строка без send_id — должна выжить под NULL.
            conn.execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
                rusqlite::params![&[0x11u8; ADDRESS_LEN][..], b"legacy".as_ref(), 1000i64],
            )
            .unwrap();
        }
        // Открываем — миграция доводит до v2.
        let s = Store::open(&tmp, None).expect("re-open after v1");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION);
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
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            conn.execute_batch(include_str!("migrations/0001_init.sql"))
                .unwrap();
            conn.execute_batch(include_str!("migrations/0002_send_id.sql"))
                .unwrap();
            conn.execute_batch("INSERT INTO schema_version (version) VALUES (1), (2);")
                .unwrap();
            // Legacy v2 строка без plaintext — должна выжить под NULL.
            conn.execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
                rusqlite::params![&[0x22u8; ADDRESS_LEN][..], b"legacy".as_ref(), 2000i64],
            )
            .unwrap();
        }
        let s = Store::open(&tmp, None).expect("re-open after v2");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION);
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
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            conn.execute_batch(include_str!("migrations/0001_init.sql"))
                .unwrap();
            conn.execute_batch(include_str!("migrations/0002_send_id.sql"))
                .unwrap();
            conn.execute_batch(include_str!("migrations/0003_outbox_plaintext.sql"))
                .unwrap();
            conn.execute_batch("INSERT INTO schema_version (version) VALUES (1), (2), (3);")
                .unwrap();
            conn.execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
                rusqlite::params![&[0x33u8; ADDRESS_LEN][..], b"v3-payload".as_ref(), 3000i64],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO inbox (from_hash, content, received_at_ms) \
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![&[0x44u8; ADDRESS_LEN][..], b"v3-inbox".as_ref(), 3001i64],
            )
            .unwrap();
        }
        let s = Store::open(&tmp, None).expect("re-open after v3");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION);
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
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            conn.execute_batch(include_str!("migrations/0001_init.sql"))
                .unwrap();
            conn.execute_batch(include_str!("migrations/0002_send_id.sql"))
                .unwrap();
            conn.execute_batch(include_str!("migrations/0003_outbox_plaintext.sql"))
                .unwrap();
            conn.execute_batch(include_str!("migrations/0004_propagation_queue.sql"))
                .unwrap();
            conn.execute_batch("INSERT INTO schema_version (version) VALUES (1), (2), (3), (4);")
                .unwrap();
            conn.execute(
                "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms) \
                 VALUES (?1, ?2, 'pending', 0, ?3, ?3)",
                rusqlite::params![&[0x33u8; ADDRESS_LEN][..], b"v4-payload".as_ref(), 4000i64],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO inbox (from_hash, content, received_at_ms) \
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![&[0x44u8; ADDRESS_LEN][..], b"v4-inbox".as_ref(), 4001i64],
            )
            .unwrap();
        }
        let s = Store::open(&tmp, None).expect("re-open after v4");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION);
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

    #[test]
    fn migrate_upgrades_v13_to_v14() {
        // GROUP-FS F0.5: БД, оставленная v13-бинарником (mls_state с данными).
        // После миграции до v14 mls_state-строки выживают, появляется пустая
        // таблица mls_groups с индексом по credential_pk.
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            // Прокатать все миграции до v13 вручную.
            for (n, sql) in [
                (1, include_str!("migrations/0001_init.sql")),
                (2, include_str!("migrations/0002_send_id.sql")),
                (3, include_str!("migrations/0003_outbox_plaintext.sql")),
                (4, include_str!("migrations/0004_propagation_queue.sql")),
                (5, include_str!("migrations/0005_ephemeral_ttl.sql")),
                (6, include_str!("migrations/0006_nonce_journal.sql")),
                (7, include_str!("migrations/0007_reply_quote.sql")),
                (8, include_str!("migrations/0008_read_receipts.sql")),
                (9, include_str!("migrations/0009_reactions.sql")),
                (10, include_str!("migrations/0010_rosters.sql")),
                (11, include_str!("migrations/0011_roster_posts.sql")),
                (12, include_str!("migrations/0012_edit_delete.sql")),
                (13, include_str!("migrations/0013_mls_state.sql")),
            ] {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    rusqlite::params![n],
                )
                .unwrap();
            }
            // v13-данные: одна строка mls_state выживет после миграции.
            conn.execute(
                "INSERT INTO mls_state (credential_pk, blob, version, updated_at_ms) \
                 VALUES (?1, ?2, 1, 13000)",
                rusqlite::params![&[0x11u8; 32][..], b"v13-snap".as_ref()],
            )
            .unwrap();
        }
        let s = Store::open(&tmp, None).expect("re-open after v13");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION);
        // v13-строка mls_state НЕ выживает: миграция 21 (расширение адреса)
        // чистит mls_state целиком — entry-blob группы несёт dest_hash'и
        // участников, и со старой шириной он не декодируется. Сессия
        // пересоздаётся handshake'ом, поэтому потеря штатная.
        let mls_rows: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM mls_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mls_rows, 0, "миграция 21 чистит mls_state");
        // Новая таблица mls_groups существует и пуста.
        let n: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM mls_groups", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        // Индекс по credential_pk создан.
        let idx_count: i64 = s
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master \
                 WHERE type = 'index' AND name = 'idx_mls_groups_cred'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idx_count, 1);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn migrate_upgrades_v18_to_v19() {
        // PQ-BODY-1 P3-C: БД, оставленная v18-бинарником со строкой в
        // known_destinations (до колонки пре-ключа). После миграции до v19
        // строка выживает, новая колонка mlkem_prekey = NULL (пир анонсировался
        // до апгрейда ⇒ офлайн PQ-путь недоступен, честный None).
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for (n, sql) in [
                (1, include_str!("migrations/0001_init.sql")),
                (2, include_str!("migrations/0002_send_id.sql")),
                (3, include_str!("migrations/0003_outbox_plaintext.sql")),
                (4, include_str!("migrations/0004_propagation_queue.sql")),
                (5, include_str!("migrations/0005_ephemeral_ttl.sql")),
                (6, include_str!("migrations/0006_nonce_journal.sql")),
                (7, include_str!("migrations/0007_reply_quote.sql")),
                (8, include_str!("migrations/0008_read_receipts.sql")),
                (9, include_str!("migrations/0009_reactions.sql")),
                (10, include_str!("migrations/0010_rosters.sql")),
                (11, include_str!("migrations/0011_roster_posts.sql")),
                (12, include_str!("migrations/0012_edit_delete.sql")),
                (13, include_str!("migrations/0013_mls_state.sql")),
                (14, include_str!("migrations/0014_mls_groups.sql")),
                (15, include_str!("migrations/0015_group_inbox.sql")),
                (16, include_str!("migrations/0016_inbound_spool.sql")),
                (17, include_str!("migrations/0017_attachments.sql")),
                (18, include_str!("migrations/0018_roster_blocks.sql")),
            ] {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    rusqlite::params![n],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO known_destinations \
                 (dest_hash, identity_pub, next_hop, hops, last_seen_ms) \
                 VALUES (?1, ?2, NULL, 0, 18000)",
                rusqlite::params![&[0x22u8; ADDRESS_LEN][..], &[0x33u8; 64][..]],
            )
            .unwrap();
        }
        let s = Store::open(&tmp, None).expect("re-open after v18");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION);
        // Старая строка выжила, новая колонка = NULL (точечный lookup + load_all).
        assert!(s
            .known_dest_prekey([0x22u8; ADDRESS_LEN])
            .unwrap()
            .is_none());
        let loaded = s.known_dest_load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].dest_hash, [0x22u8; ADDRESS_LEN]);
        assert_eq!(loaded[0].identity_pub, vec![0x33u8; 64]);
        assert!(loaded[0].prekey.is_none());
        let _ = std::fs::remove_file(&tmp);
    }

    /// `PREKEY-ROTATION` S2, hard cutover (plan §3 D1): a v30 database holding a
    /// static, seed-derived prekey of a peer. After the upgrade the old key is
    /// gone from the raw column — checked by SQL, not through the API, because
    /// the API would return `None` anyway for a row without the X25519 half —
    /// and the two new columns exist and are empty, so the peer's part B
    /// `ver=3` is pulled again.
    #[test]
    fn migrate_v30_to_v31_clears_the_static_prekey_and_adds_spk_columns() {
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        let dest = [0x31u8; ADDRESS_LEN];
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 30) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    rusqlite::params![n],
                )
                .unwrap();
            }
            // The v30 INSERT shape: a bound peer with a static prekey.
            conn.execute(
                "INSERT INTO known_destinations \
                 (dest_hash, identity_pub, next_hop, hops, last_seen_ms, mlkem_prekey) \
                 VALUES (?1, ?2, NULL, 1, 30000, ?3)",
                rusqlite::params![
                    &dest[..],
                    &[0x44u8; min_identity::HYBRID_PUBLIC_LEN][..],
                    &[0x55u8; 1568][..]
                ],
            )
            .unwrap();
        }

        let s = Store::open(&tmp, None).expect("re-open after v30");
        let (static_prekey, spk_x25519, spk_valid_until): (
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<i64>,
        ) = s
            .conn
            .query_row(
                "SELECT mlkem_prekey, prekey_x25519, prekey_valid_until \
                 FROM known_destinations WHERE dest_hash = ?1",
                rusqlite::params![&dest[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("row survives and the new columns exist");
        assert_eq!(
            static_prekey, None,
            "cutover left the static prekey in place"
        );
        assert_eq!(spk_x25519, None);
        assert_eq!(spk_valid_until, None);
        assert!(s.known_dest_prekey(dest).unwrap().is_none());

        // The rest of the row is untouched: the peer stays verified.
        let row = s.known_dest_get(dest).unwrap().expect("row survives");
        assert!(row.is_pq_bound());
        assert_eq!(row.hops, 1);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn migrate_v37_to_v38_drops_channel_rosters_and_keeps_groups() {
        // The old owner-only channel is gone as a roster policy;
        // a group roster and everything under it must survive.
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        let channel = [0xC1u8; 16];
        let group = [0x61u8; 16];
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 37) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    rusqlite::params![n],
                )
                .unwrap();
            }
            for (roster, policy) in [(channel, "channel"), (group, "group")] {
                conn.execute(
                    "INSERT INTO rosters (roster_id, owner_identity, name, policy, my_role, \
                     created_at_ms, joined_at_ms) VALUES (?1, ?2, ?3, ?4, 'owner', 1, 1)",
                    rusqlite::params![&roster[..], &[1u8; 4][..], b"n".as_ref(), policy],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO roster_members (roster_id, member_identity, role, added_at_ms) \
                     VALUES (?1, ?2, 'member', 1)",
                    rusqlite::params![&roster[..], &[2u8; 4][..]],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO roster_posts (roster_id, source_hash, content, \
                     lxmf_timestamp_f64, received_at_ms) VALUES (?1, ?2, ?3, 1.0, 1)",
                    rusqlite::params![&roster[..], &[3u8; 4][..], b"post".as_ref()],
                )
                .unwrap();
            }
        }

        let s = Store::open(&tmp, None).expect("re-open after v37");
        let rows_of = |table: &str, roster: &[u8; 16]| -> i64 {
            s.conn
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE roster_id = ?1"),
                    rusqlite::params![&roster[..]],
                    |r| r.get(0),
                )
                .unwrap()
        };
        for table in ["rosters", "roster_members", "roster_posts"] {
            assert_eq!(rows_of(table, &channel), 0, "{table}: channel row left");
            assert_eq!(rows_of(table, &group), 1, "{table}: group row lost");
        }
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn migrate_upgrades_v23_to_v24_with_existing_mls_state_row() {
        // A-S1-RESTORE-SCAN-PREAUTH: БД, оставленная v23-бинарником со строкой
        // в mls_state (до колонок epoch/fingerprint). Апгрейд не должен ни
        // потерять snapshot, ни начать матчить его случайным маркером.
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        const OLD_PK: &[u8] = &[0x5Au8; 32];
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 23) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    rusqlite::params![n],
                )
                .unwrap();
            }
            // Ровно та форма INSERT'а, что была у v23 — без новых колонок.
            conn.execute(
                "INSERT INTO mls_state (credential_pk, blob, version, updated_at_ms) \
                 VALUES (?1, ?2, 3, 23000)",
                rusqlite::params![OLD_PK, &b"pre-v24-snapshot"[..]],
            )
            .unwrap();
        }

        let mut s = Store::open(&tmp, None).expect("re-open after v23");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION);

        // Snapshot и его CAS-счётчик пережили миграцию.
        let row = s.mls_state_load(OLD_PK).unwrap().expect("строка выжила");
        assert_eq!(row.blob, b"pre-v24-snapshot");
        assert_eq!(row.version, 3);

        // Индекс NULL ⇒ строка не матчится ничем (fail-closed); значения
        // salt/blinded здесь не load-bearing — NULL-индекс не даёт кандидатов
        // независимо от них (RESTORE-MARKER-UNLINKABLE, волна 4 рука N).
        assert!(s
            .mls_state_find_by_marker(
                0,
                &[0x00; mls_state::MLS_RESTORE_SALT_LEN],
                &[0x00; mls_state::MLS_FINGERPRINT_LEN]
            )
            .unwrap()
            .is_none());
        assert!(s
            .mls_state_find_by_marker(
                3,
                &[0xFF; mls_state::MLS_RESTORE_SALT_LEN],
                &[0xFF; mls_state::MLS_FINGERPRINT_LEN]
            )
            .unwrap()
            .is_none());

        // Первый же write-through после апгрейда заполняет индекс, CAS-цепочка
        // продолжается с сохранившейся version=3.
        let new_v = s
            .mls_state_save_cas(
                OLD_PK,
                b"post-v24-snapshot",
                3,
                Some(mls_state::MlsStateIndex {
                    epoch: 9,
                    fingerprint: [0x77; mls_state::MLS_FINGERPRINT_LEN],
                }),
            )
            .unwrap();
        assert_eq!(new_v, 4);
        // Load-bearing: blinded обязан быть посчитан от РЕАЛЬНОГО fingerprint'а
        // (0x77) тем же salt'ом — иначе тест перестанет проверять, что
        // write-through индекса действительно находится по маркеру.
        let salt = [0x88u8; mls_state::MLS_RESTORE_SALT_LEN];
        let blinded = {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update([0x77u8; mls_state::MLS_FINGERPRINT_LEN]);
            hasher.update(salt);
            let digest = hasher.finalize();
            let mut out = [0u8; mls_state::MLS_FINGERPRINT_LEN];
            out.copy_from_slice(&digest[..mls_state::MLS_FINGERPRINT_LEN]);
            out
        };
        assert_eq!(
            s.mls_state_find_by_marker(9, &salt, &blinded).unwrap(),
            Some(OLD_PK.to_vec())
        );
        let _ = std::fs::remove_file(&tmp);
    }

    /// `OUTBOX-PAYLOAD-KIND`: the v30 backfill classifies rows a v29 binary
    /// left behind by the SAME rules `process_outbox_row` sniffed with before
    /// the column existed.
    ///
    /// `retired_sniff` below is that sniff, copied from `min-node` at the
    /// commit that removed it, with the envelope half going through the real
    /// `parse_envelope_outer`. Every plaintext row is checked three ways: the
    /// label the corpus was built for, the retired sniff, and what the SQL
    /// wrote — so a vacuous reference sniff cannot make the comparison pass.
    /// The corpus sits on the boundaries the sniff draws (header length exact
    /// and one short, stamp tail exact and one short, unknown version, foreign
    /// dest, a prefix shorter than the address, both rules matching at once).
    ///
    /// Sealed rows are the documented loss: SQL sees ciphertext, so the
    /// backfill cannot read what they hold and marks them `Empty` (replay
    /// kills them fail-closed). The sealed row here really is a raw LXMF wire
    /// once decrypted — the scene check proves the loss is the rule, not an
    /// accident of the corpus.
    #[test]
    fn migration_backfills_payload_kind_like_the_retired_sniff() {
        use crate::outbox::PayloadKind;
        use min_crypto::propagation::{
            parse_envelope_outer, ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_HEADER_LEN,
            PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ,
            PROPAGATION_ENVELOPE_VER_PQ_STAMPED,
        };

        fn retired_sniff(dest: &[u8; ADDRESS_LEN], payload: &[u8]) -> PayloadKind {
            if payload.is_empty() {
                return PayloadKind::Empty;
            }
            if payload.get(..dest.len()) == Some(&dest[..]) {
                return PayloadKind::RawLxmf;
            }
            if parse_envelope_outer(payload)
                .map(|outer| outer.dest_hash == *dest)
                .unwrap_or(false)
            {
                return PayloadKind::PropagationEnvelope;
            }
            PayloadKind::DataPacket
        }
        fn envelope(version: u8, dest: &[u8; ADDRESS_LEN], len: usize) -> Vec<u8> {
            let mut out = vec![PROPAGATION_ENVELOPE_PREFIX, version];
            out.extend_from_slice(dest);
            out.resize(len, 0xE7);
            out
        }

        let dest: [u8; ADDRESS_LEN] = std::array::from_fn(|i| 0x10 + i as u8);
        let other: [u8; ADDRESS_LEN] = std::array::from_fn(|i| 0x80 + i as u8);
        // Both rules match: the payload starts with this dest AND parses as an
        // envelope addressed to it. The sniff checked raw LXMF first.
        let both: [u8; ADDRESS_LEN] = std::array::from_fn(|i| {
            [PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ][i % 2]
        });
        let header = PROPAGATION_ENVELOPE_HEADER_LEN;
        let stamped = header + ENVELOPE_STAMP_LEN;
        let data_packet = [&[0x00, 0x00][..], &dest[..], &[0x00], &[0xD5; 40]].concat();
        let raw_lxmf = [&dest[..], &[0xA1; 64][..]].concat();

        let corpus: Vec<(&str, [u8; ADDRESS_LEN], Vec<u8>, PayloadKind)> = vec![
            ("empty", dest, Vec::new(), PayloadKind::Empty),
            (
                "data-packet",
                dest,
                data_packet.clone(),
                PayloadKind::DataPacket,
            ),
            ("raw-lxmf", dest, raw_lxmf.clone(), PayloadKind::RawLxmf),
            (
                "envelope-v3-header-exact",
                dest,
                envelope(PROPAGATION_ENVELOPE_VER_PQ, &dest, header),
                PayloadKind::PropagationEnvelope,
            ),
            (
                "envelope-v3-one-short",
                dest,
                envelope(PROPAGATION_ENVELOPE_VER_PQ, &dest, header - 1),
                PayloadKind::DataPacket,
            ),
            (
                "envelope-v4-stamp-exact",
                dest,
                envelope(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, &dest, stamped),
                PayloadKind::PropagationEnvelope,
            ),
            (
                "envelope-v4-stamp-one-short",
                dest,
                envelope(PROPAGATION_ENVELOPE_VER_PQ_STAMPED, &dest, stamped - 1),
                PayloadKind::DataPacket,
            ),
            (
                "envelope-unknown-version",
                dest,
                envelope(PROPAGATION_ENVELOPE_VER_PQ_STAMPED + 1, &dest, stamped),
                PayloadKind::DataPacket,
            ),
            (
                "envelope-foreign-dest",
                dest,
                envelope(PROPAGATION_ENVELOPE_VER_PQ, &other, header + 8),
                PayloadKind::DataPacket,
            ),
            (
                "prefix-shorter-than-address",
                dest,
                dest[..ADDRESS_LEN / 2].to_vec(),
                PayloadKind::DataPacket,
            ),
            (
                "both-rules-match",
                both,
                envelope(PROPAGATION_ENVELOPE_VER_PQ, &both, header + 8),
                PayloadKind::RawLxmf,
            ),
        ];
        // Scene: the "both" payload really satisfies both rules.
        let (_, both_dest, both_payload, _) = &corpus[corpus.len() - 1];
        assert_eq!(&both_payload[..ADDRESS_LEN], &both_dest[..]);
        assert!(parse_envelope_outer(both_payload).is_ok_and(|o| o.dest_hash == *both_dest));
        for (name, row_dest, payload, label) in &corpus {
            assert_eq!(
                retired_sniff(row_dest, payload),
                *label,
                "корпус «{name}» не лежит там, где задуман"
            );
        }

        const DEK: [u8; 32] = [0x3D; 32];
        let sealed_raw_lxmf = seal_with(Some(&DEK), cells::OUTBOX_PAYLOAD, &raw_lxmf);
        assert!(min_crypto::at_rest::is_sealed(&sealed_raw_lxmf));

        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        let mut ids = Vec::new();
        let sealed_id;
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 29) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    rusqlite::params![n],
                )
                .unwrap();
            }
            // The v29 INSERT shape — no payload_kind column yet.
            let insert = |row_dest: &[u8; ADDRESS_LEN], payload: &[u8], status: &str| {
                conn.execute(
                    "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
                     next_attempt_at_ms) VALUES (?1, ?2, ?3, 1, 1000, 1000)",
                    rusqlite::params![&row_dest[..], payload, status],
                )
                .unwrap();
                conn.last_insert_rowid()
            };
            for (i, (_, row_dest, payload, _)) in corpus.iter().enumerate() {
                // Status must not matter to the classification.
                let status = ["pending", "in_flight", "dead"][i % 3];
                ids.push(insert(row_dest, payload, status));
            }
            sealed_id = insert(&dest, &sealed_raw_lxmf, "in_flight");
        }

        let s = Store::open(&tmp, Some(DEK)).expect("re-open after v29");
        let v: i64 = s
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION);

        let mut checked = 0;
        for ((name, row_dest, payload, _), id) in corpus.iter().zip(&ids) {
            let row = s
                .outbox_get(*id)
                .unwrap()
                .expect("строка пережила миграцию");
            assert_eq!(&row.payload, payload, "«{name}»: payload изменился");
            assert_eq!(
                row.payload_kind,
                retired_sniff(row_dest, payload),
                "«{name}»: backfill разошёлся со снятым сниффом"
            );
            checked += 1;
        }
        assert_eq!(
            checked,
            corpus.len(),
            "справка об исполнении: не все строки сверены"
        );

        let sealed = s.outbox_get(sealed_id).unwrap().unwrap();
        assert_eq!(sealed.payload, raw_lxmf, "сцена: запечатан именно raw LXMF");
        assert_eq!(
            sealed.payload_kind,
            PayloadKind::Empty,
            "запечатанную строку SQL прочитать не может — fail-closed Empty"
        );
        drop(s);
        let _ = std::fs::remove_file(&tmp);
    }

    /// `FFI-STORE-OPEN-IS-A-WRITE-TX`: открытие БД с уже актуальной схемой
    /// не имеет права брать write-lock. Прибор — второе соединение,
    /// удерживающее RESERVED (`BEGIN IMMEDIATE`): до фикса `migrate()`
    /// безусловно писал `PRAGMA user_version` и открытие висело весь
    /// `busy_timeout` (5000 мс), а затем падало `SQLITE_BUSY`.
    #[test]
    fn open_on_current_schema_takes_no_write_lock() {
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        // Первое открытие создаёт схему (запись здесь законна).
        drop(Store::open(&tmp, None).expect("create"));

        let writer = Connection::open(&tmp).unwrap();
        writer.execute_batch("PRAGMA busy_timeout = 0;").unwrap();
        writer.execute_batch("BEGIN IMMEDIATE;").unwrap(); // RESERVED-lock

        let t0 = std::time::Instant::now();
        let opened = Store::open(&tmp, None);
        let waited = t0.elapsed();

        writer.execute_batch("ROLLBACK;").unwrap();
        drop(writer);

        assert!(
            opened.is_ok(),
            "открытие при чужом write-lock'е обязано пройти, got {:?}",
            opened.err()
        );
        assert!(
            waited < std::time::Duration::from_millis(500),
            "открытие ждало write-lock: {waited:?} (busy_timeout = 5000 мс)"
        );
        // Справка об исполнении: схема на месте, а не «открылось пустое».
        let store = opened.unwrap();
        let v: i64 = store
            .conn
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, LATEST_SCHEMA_VERSION);
        drop(store);
        let _ = std::fs::remove_file(&tmp);
    }

    /// Быстрый путь не имеет права проглотить настоящую миграцию: БД с
    /// отставшей `user_version` при полном `schema_version` чинится.
    #[test]
    fn stale_user_version_is_still_repaired_on_open() {
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        drop(Store::open(&tmp, None).expect("create"));

        let conn = Connection::open(&tmp).unwrap();
        conn.pragma_update(None, "user_version", 0i64).unwrap();
        drop(conn);

        let store = Store::open(&tmp, None).expect("reopen");
        let uv: i64 = store
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(
            uv, LATEST_SCHEMA_VERSION,
            "быстрый путь пропустил восстановление user_version"
        );
        drop(store);
        let _ = std::fs::remove_file(&tmp);
    }

    /// `CLI-STORE-DIR-AND-DB-WORLD-READABLE` (половина «файл БД»):
    /// `Connection::open` создаёт файл по umask — обычно `0644`, то есть
    /// тела сообщений при `dek=None` читает кто угодно на машине.
    #[cfg(unix)]
    #[test]
    fn created_db_file_is_not_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);

        let store = Store::open(&tmp, None).expect("open");
        // Справка об исполнении: файл действительно создан этим вызовом.
        assert!(tmp.exists(), "БД не создана — сцена не та");
        let mode = std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "режим БД {mode:o}, ожидалось 600");

        // Второе открытие уже существующего файла режим не роняет.
        drop(store);
        let _ = Store::open(&tmp, None).expect("reopen");
        let mode = std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "переоткрытие сбросило режим: {mode:o}");

        let _ = std::fs::remove_file(&tmp);
    }

    /// Контрфакт режима: чужие `0644`, выставленные до нас, чинятся.
    #[cfg(unix)]
    #[test]
    fn preexisting_world_readable_db_is_hardened_on_open() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        drop(Store::open(&tmp, None).expect("create"));

        let mut perms = std::fs::metadata(&tmp).unwrap().permissions();
        perms.set_mode(0o644);
        std::fs::set_permissions(&tmp, perms).unwrap();
        assert_eq!(
            std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
            0o644,
            "сцена: файл действительно стал world-readable"
        );

        let _ = Store::open(&tmp, None).expect("reopen");
        assert_eq!(
            std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_file(&tmp);
    }

    /// Version-1 blobs as the v1 writer left them on disk, sealed under
    /// `[0x3D; 32]`. Captured from the v1 writer and opened by the reader of
    /// the commit before version 2, so the fixture does not check the new
    /// code against itself.
    const V1_STORE_BLOB: &str = "4d4e4b3101c95b341fbde8fcd7872cbc61018a9c9e4576c7e5307153b1d6c5f3b190d86f5c8585568e91763f64b83e45787407348d224bce69a74822db3d71667b6395f9c314996f00c90c8d42ada2d204f7bd631b";
    const V1_MLS_STATE: &str = "4d4e4b310190aec30698962cf39eb7045a967f68396cf71c86e9101a974dd7c19819fb13cfb421dc61c51bce7d6e34bb926113dff9155ecc097b29cb3a49e38b7539f4f09c";
    const V1_PROP: &str = "4d4e4b3101808d38901f6594a1035956054f6bb348b3358a2798db3a21a7e427315a944db8370e5f14d8904f22a6d4e5f530f052281c812bc819d0898124143e76bc849671";

    /// A v38 database holds one v1 value in each key domain. The first keyed
    /// open reseals all three as v2, clears the marker, and the rows read back
    /// through the public API. A v1 value planted after the walk is refused.
    #[test]
    fn keyed_open_reseals_version_1_values_once() {
        const DEK: [u8; 32] = [0x3D; 32];
        let v1 = |h: &str| hex::decode(h).unwrap();
        let tmp = tempdir_path();
        let _ = std::fs::remove_file(&tmp);
        let pk: &[u8] = b"credential-pk";
        let tid = [0x11u8; 16];
        {
            let conn = Connection::open(&tmp).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 38) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    rusqlite::params![n],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO inbox (from_hash, content, received_at_ms) VALUES (?1, ?2, 1)",
                rusqlite::params![&[7u8; ADDRESS_LEN][..], v1(V1_STORE_BLOB)],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO mls_state (credential_pk, blob, version, updated_at_ms) \
                 VALUES (?1, ?2, 1, 1)",
                rusqlite::params![pk, v1(V1_MLS_STATE)],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO propagation_queue (transient_id, dest_hash, payload, \
                 received_at_ms, msg_size, ingest_seq) VALUES (?1, ?2, ?3, 1, 1, 1)",
                rusqlite::params![&tid[..], &[8u8; ADDRESS_LEN][..], v1(V1_PROP)],
            )
            .unwrap();
        }

        let s = Store::open(&tmp, Some(DEK)).expect("keyed open after v38");
        let pending: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM at_rest_reseal_pending", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(pending, 0, "the walk clears its marker");
        let mut resealed = 0;
        for cell in [
            cells::INBOX_CONTENT,
            cells::MLS_STATE_BLOB,
            cells::PROPAGATION_PAYLOAD,
        ] {
            let raw: Vec<u8> = s
                .conn
                .query_row(
                    &format!("SELECT {} FROM {}", cell.column, cell.table),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(min_crypto::at_rest::is_sealed(&raw), "{}", cell.table);
            assert!(
                !min_crypto::at_rest::is_legacy_v1(&raw),
                "{} still v1",
                cell.table
            );
            resealed += 1;
        }
        assert_eq!(resealed, 3, "execution record: every cell checked");
        assert_eq!(s.inbox_list(10).unwrap()[0].content, b"v1 inbox content");
        assert_eq!(s.mls_state_load(pk).unwrap().unwrap().blob, b"v1 mls state");
        assert_eq!(
            s.propagation_body(&tid).unwrap().unwrap(),
            b"v1 prop payload"
        );

        s.conn
            .execute(
                "UPDATE inbox SET content = ?1",
                rusqlite::params![v1(V1_STORE_BLOB)],
            )
            .unwrap();
        drop(s);
        let s = Store::open(&tmp, Some(DEK)).expect("keyed re-open");
        assert!(
            matches!(s.inbox_list(10), Err(StoreError::Decrypt)),
            "a v1 value planted after the walk must not open"
        );
        drop(s);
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
