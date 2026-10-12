-- TASK-267: the order of what the air says about a found channel.
--
-- `card_issued_at` is the `issued_at` of the newest verified card recorded;
-- an older card, however well signed, does not bring back an older name or
-- policy. It stays when a new pointer clears `card`, so a card older than
-- the one already seen is still refused.
-- `heard_emitted` is the emission timestamp of the newest announce whose
-- pointer was recorded; a replayed older announce, which the path table
-- forgets across a restart, does not move the pointer back.

ALTER TABLE channel_discovered ADD COLUMN card_issued_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE channel_discovered ADD COLUMN heard_emitted INTEGER NOT NULL DEFAULT 0;
