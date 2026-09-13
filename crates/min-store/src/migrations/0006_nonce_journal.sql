-- min-store schema v6: C-S3b nonce_journal — persistent дубль NonceCache.
--
-- Хранит «увиденные» 32-байт HMAC-tag'и Token-пакетов (см. C-S3a `nonce_cache`),
-- чтобы после рестарта восстановить кэш и не пропустить captured-replay в
-- окне TTL (по дефолту 1 час, `nonce_cache::DEFAULT_TTL_MS`).
--
-- Запись — async-batched fsync (C-S3c, ~500ms батч), на boot —
-- `load_recent(now - ttl)` populate'ит in-memory кэш.
--
-- Метадата (`seen_at`) plaintext: nonce — уже выход HMAC-функции, никакой
-- privacy-метки сообщения не несёт; время — порядок-инвариант для LRU.
-- Tier-2 sealing не нужен.

CREATE TABLE nonce_journal (
    nonce   BLOB PRIMARY KEY,
    seen_at INTEGER NOT NULL
);

CREATE INDEX idx_nonce_journal_seen_at ON nonce_journal(seen_at);
