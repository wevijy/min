-- min-store schema v6: C-S3b nonce_journal — persistent duplicate of NonceCache.
--
-- Stores the "seen" 32-byte HMAC tags of Token packets (see C-S3a `nonce_cache`),
-- so that after a restart the cache is restored and a captured replay is not let through
-- within the TTL window (default 1 hour, `nonce_cache::DEFAULT_TTL_MS`).
--
-- Writes are async-batched fsync (C-S3c, ~500ms batches); on boot
-- `load_recent(now - ttl)` populates the in-memory cache.
--
-- Metadata (`seen_at`) is plaintext: the nonce is already an HMAC-function output and carries no
-- message privacy marker; the time is an ordering invariant for the LRU.
-- Tier-2 sealing is not needed.

CREATE TABLE nonce_journal (
    nonce   BLOB PRIMARY KEY,
    seen_at INTEGER NOT NULL
);

CREATE INDEX idx_nonce_journal_seen_at ON nonce_journal(seen_at);
