-- TASK-537: the start reads the last messages of every chat. Without an index
-- by chat and time it read the whole table, message bodies and all.
--
-- `lxmf_timestamp_f64` is in the index for the check against
-- `direct_tombstones`, so that numbering the messages never opens a row.

CREATE INDEX inbox_chat_order ON inbox (from_hash, received_at_ms, lxmf_timestamp_f64);

CREATE INDEX outbox_chat_order ON outbox (dest_hash, created_at_ms, lxmf_timestamp_f64)
    WHERE content IS NOT NULL;
