-- TASK-433: a reply names the message it answers, the way the wire names a
-- message: whose it is and its LXMF timestamp. Seen from this device, so
-- `reply_to_mine` = 1 says the target is in `outbox`, 0 that it is in
-- `inbox`, of the same chat. Both are NULL for a message that is no reply,
-- and for a reply in the old format that carried only a snippet of text.
--
-- The quote of a reply that names its target is built from this device's
-- copy of the target, never from the text the sender put in: a deleted
-- target leaves nothing to quote, and a sender cannot put words in the
-- peer's mouth. No width comparisons here: `ADDRESS_LEN_AT_MIGRATION_*` is
-- not involved.

ALTER TABLE inbox ADD COLUMN reply_to_ts REAL;
ALTER TABLE inbox ADD COLUMN reply_to_mine INTEGER CHECK (reply_to_mine IN (0, 1));
ALTER TABLE outbox ADD COLUMN reply_to_ts REAL;
ALTER TABLE outbox ADD COLUMN reply_to_mine INTEGER CHECK (reply_to_mine IN (0, 1));

CREATE INDEX inbox_reply_to ON inbox (from_hash, reply_to_mine, reply_to_ts)
    WHERE reply_to_ts IS NOT NULL;
CREATE INDEX outbox_reply_to ON outbox (dest_hash, reply_to_mine, reply_to_ts)
    WHERE reply_to_ts IS NOT NULL;
