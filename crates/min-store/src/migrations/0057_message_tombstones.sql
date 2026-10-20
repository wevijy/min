-- TASK-417: deleting a message erases it. The row goes, with its text,
-- attachments, reactions and the quotes other rows keep of it; what stays
-- is a tombstone that names the message and holds nothing of it.
--
-- A tombstone of a 1:1 message is keyed the way the wire names a message:
-- the peer, whose message it is (`mine`), and its LXMF timestamp. It keeps
-- a copy that arrives later from being stored again: a resend after a lost
-- ACK, a copy parked on a propagation node, or the message itself when the
-- peer's request to delete it outran it across the mesh.
--
--   - `pending` = 1: the row (if any) is still to be erased. Erasing reads
--     the text to find the quotes of it, which needs the DEK; a request
--     that arrives while the store is locked waits here for the unlock.
--   - `notify` = 1: the peer is still to be asked to delete it too. The
--     node turns it into a request on the wire and clears it; written by a
--     store-direct delete while the node is not running.
--
-- A group message is keyed by the dedup key of `group_inbox` without the
-- body MAC: a MAC of the plaintext keyed by zeros (no DEK) is a hash of a
-- short text, and would keep the message guessable.
--
-- Rows deleted the old, soft way (`deleted_at_ms`, content kept) become
-- pending tombstones, so their content is erased at the first unlocked
-- pass; the rows that have no timestamp to key one by are deleted here.

CREATE TABLE direct_tombstones (
    peer         BLOB    NOT NULL,
    mine         INTEGER NOT NULL CHECK (mine IN (0, 1)),
    lxmf_ts      REAL    NOT NULL,
    erased_at_ms INTEGER NOT NULL,
    pending      INTEGER NOT NULL DEFAULT 1 CHECK (pending IN (0, 1)),
    notify       INTEGER NOT NULL DEFAULT 0 CHECK (notify IN (0, 1)),
    PRIMARY KEY (peer, mine, lxmf_ts)
) WITHOUT ROWID;

CREATE INDEX direct_tombstones_pending ON direct_tombstones (pending) WHERE pending = 1;
CREATE INDEX direct_tombstones_notify ON direct_tombstones (notify) WHERE notify = 1;

CREATE TABLE group_tombstones (
    group_id     BLOB    NOT NULL,
    sender_key   BLOB    NOT NULL,
    msg_ts_ms    INTEGER NOT NULL,
    erased_at_ms INTEGER NOT NULL,
    PRIMARY KEY (group_id, sender_key, msg_ts_ms)
) WITHOUT ROWID;

INSERT OR IGNORE INTO direct_tombstones (peer, mine, lxmf_ts, erased_at_ms)
    SELECT from_hash, 0, lxmf_timestamp_f64, deleted_at_ms FROM inbox
    WHERE deleted_at_ms IS NOT NULL AND lxmf_timestamp_f64 IS NOT NULL;
INSERT OR IGNORE INTO direct_tombstones (peer, mine, lxmf_ts, erased_at_ms)
    SELECT dest_hash, 1, lxmf_timestamp_f64, deleted_at_ms FROM outbox
    WHERE deleted_at_ms IS NOT NULL AND lxmf_timestamp_f64 IS NOT NULL;
DELETE FROM inbox WHERE deleted_at_ms IS NOT NULL AND lxmf_timestamp_f64 IS NULL;
DELETE FROM outbox WHERE deleted_at_ms IS NOT NULL AND lxmf_timestamp_f64 IS NULL;
