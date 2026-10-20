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
-- message (the latest by its stamp), until the message comes. It is kept as
-- long as a tombstone is (`0057_message_tombstones.sql`): there is no GC, a
-- message may come months later from a storage node. Erasing the message
-- erases its held edit.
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
    PRIMARY KEY (peer, lxmf_ts)
) WITHOUT ROWID;

-- The receive path asks for the edit of each message it stores, by the key
-- edits, reactions and deletes name a message by.
CREATE INDEX inbox_peer_ts ON inbox (from_hash, lxmf_timestamp_f64);
