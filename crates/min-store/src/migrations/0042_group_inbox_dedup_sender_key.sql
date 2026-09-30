-- TASK-170 stage 1 (plans/pq-pair-envelope.md §5, step 4): the dedup key
-- names the sender by its key, not by the author dest of 0041.
--
-- `sender` is the dest the node shows as the author. For a member whose
-- credential it has no dest for, that is whoever carried the copy, so two
-- copies of one message from two carriers got two senders and both rows.
-- sender_key is the sender's MLS credential (its Ed25519 key), the same in
-- every copy.
--
-- Rows written before this migration carry a NULL sender_key and never
-- collide (SQLite keeps NULLs distinct in a UNIQUE index).

ALTER TABLE group_inbox ADD COLUMN sender_key BLOB;

DROP INDEX group_inbox_dedup;

CREATE UNIQUE INDEX group_inbox_dedup
    ON group_inbox (group_id, sender_key, msg_ts_ms, body_mac);
