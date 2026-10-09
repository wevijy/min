-- GROUP-FS F5 cross-restart: per-group history of application messages
-- (incoming AND outgoing — single table, `mine` discriminator).
--
-- Mirrors the `inbox` structure 1:1 (sealed plaintext under device-DEK Tier-2),
-- but indexed by `group_id` (not `from_hash`/peer). The sender is stored
-- as a raw LXMF dest_hash (ADDRESS_LEN = 24B) without sealing — it is a network address, not a secret;
-- the same model as `inbox.from_hash` / `mls_state.credential_pk`.
--
-- `plaintext` — sealed UTF-8 bytes of the application message (the same thing that
-- `Session::decrypt` returned in `GroupMessageReceived.plaintext`). The HKDF
-- domain reuses the default `min-store-col-v1` (the same as inbox/
-- outbox — the field is semantically the same).
--
-- `mine = 0` — incoming (decrypted from mls_app_msg LXMF fields);
-- `mine = 1` — outgoing (written after a successful SendGroupMessage).
--
-- Cap retention was added later, not in this migration: `Store::group_inbox_gc`
-- keeps the last N rows globally and is called from the periodic tick of node.rs
-- (PROD-STORE-RETENTION). There is still no time-based TTL — only a count cap.

CREATE TABLE IF NOT EXISTS group_inbox (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id    BLOB    NOT NULL,
    sender      BLOB    NOT NULL,
    mine        INTEGER NOT NULL DEFAULT 0,
    plaintext   BLOB    NOT NULL,
    ts_ms       INTEGER NOT NULL
);

-- Per-group time-ordered scan (UI history-by-group).
CREATE INDEX IF NOT EXISTS group_inbox_by_group_ts
    ON group_inbox (group_id, ts_ms);
