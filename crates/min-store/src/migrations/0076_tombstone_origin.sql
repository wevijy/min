-- TASK-646: who left a direct tombstone.
--
-- `direct_tombstones.by_peer`: 1 when the peer's delete request (or the
--   expiry of its disappearing message) left the row, 0 when the user
--   erased the message. The bounds of TASK-639 (per peer, in total, the
--   TTL) take only `by_peer = 1` rows, so a flood of a peer's requests
--   cannot push out a deletion the user made of that peer's message.
--   Rows from before this migration have no origin to read; they are kept
--   as the user's (0), never dropped.

ALTER TABLE direct_tombstones ADD COLUMN by_peer INTEGER NOT NULL DEFAULT 0
    CHECK (by_peer IN (0, 1));
