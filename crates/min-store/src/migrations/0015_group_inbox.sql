-- GROUP-FS F5 cross-restart: per-group history of application messages
-- (incoming AND outgoing — single table, `mine` discriminator).
--
-- Mirror'ит 1:1 `inbox` структуру (sealed plaintext под device-DEK Tier-2),
-- но индексируется по `group_id` (не `from_hash`/peer). Sender хранится
-- сырым LXMF dest_hash (ADDRESS_LEN = 24B) без sealing — это сетевой address, не secret;
-- та же модель что `inbox.from_hash` / `mls_state.credential_pk`.
--
-- `plaintext` — sealed bytes UTF-8 application-сообщения (то же, что
-- `Session::decrypt` отдал в `GroupMessageReceived.plaintext`). HKDF
-- domain re-используется default `min-store-col-v1` (тот же что inbox/
-- outbox — поле семантически такое же).
--
-- `mine = 0` — incoming (decrypt из mls_app_msg LXMF-fields);
-- `mine = 1` — outgoing (записываем после successful SendGroupMessage).
--
-- Cap retention сделан позже, не в этой миграции: `Store::group_inbox_gc`
-- держит последние N строк глобально и вызывается с periodic-тика node.rs
-- (PROD-STORE-RETENTION). TTL по времени по-прежнему нет — только счётный cap.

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
