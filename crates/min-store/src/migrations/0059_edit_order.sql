-- TASK-436: the edits of one message travel by the pair channel and by the
-- storage node, so they arrive in any order, and an edit may arrive before
-- its message.
--
-- `edit_ts` is the LXMF stamp of the edit applied to the row: the author's
-- clock, compared only with the author's other edits of the same message.
-- A later edit by that stamp wins, whatever order the edits came in.
-- `edit_at_ms` stays this device's time of applying, as before. Rows edited
-- before this migration get the time they were edited here: an edit made
-- earlier than that, arriving now, loses to them.
--
-- `direct_held_edits` holds an edit whose message is not here yet, one per
-- message (the latest by its stamp), until the message comes. Any verified
-- peer can send edits of stamps that never were, so the table is bounded:
--   - `expires_at_ms`: the message's stamp (or this device's time, when the
--     stamp is later) plus `HELD_EDIT_TTL_MS`, no longer than a storage node
--     keeps it; the ephemeral and retention ticks delete expired rows, and an
--     edit of a stamp already outside that window is not held at all;
--   - `HELD_EDITS_PER_PEER` and `HELD_EDITS_TOTAL` rows at most
--     (`min_store::held_edits` says which row goes); `held_at_ms` is when
--     the message's first edit was held.
-- Erasing the message, or forgetting its peer, erases its held edit.
--
-- No address-width literal here (`ADDRESS_LEN_AT_MIGRATION_*`).

ALTER TABLE inbox ADD COLUMN edit_ts REAL;

UPDATE inbox SET edit_ts = edit_at_ms / 1000.0 WHERE edit_at_ms IS NOT NULL;

CREATE TABLE direct_held_edits (
    peer         BLOB    NOT NULL,
    lxmf_ts      REAL    NOT NULL,
    edit_ts      REAL    NOT NULL,
    edit_content BLOB    NOT NULL,
    held_at_ms   INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (peer, lxmf_ts)
) WITHOUT ROWID;

CREATE INDEX direct_held_edits_expiry ON direct_held_edits (expires_at_ms);

-- The receive path asks for the edit of each message it stores, by the key
-- edits, reactions and deletes name a message by.
CREATE INDEX inbox_peer_ts ON inbox (from_hash, lxmf_timestamp_f64);
