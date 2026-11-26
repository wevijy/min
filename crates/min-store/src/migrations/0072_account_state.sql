-- TASK-568: what the app keeps of the account outside this database — the
-- contacts, their "verified" mark, aliases, names and the blocked — so a
-- backup, which carries this file, carries them too. The app writes a
-- snapshot here before an export and reads it after a restore; the store
-- never reads the value.
--
-- `key` names the snapshot (one per app part); `value` is a sealed cell
-- (`account_state.value`), like every message body.

CREATE TABLE account_state (
    key           TEXT    PRIMARY KEY,
    value         BLOB    NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
