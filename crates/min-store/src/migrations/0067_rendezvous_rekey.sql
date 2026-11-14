-- TASK-595: a pair moves off the secret of the card it was born from.
--
-- A card's secret is known to everyone who saw the card. On the first Link
-- of the pair its two ends derive a secret of their own and move to it.
--
-- `card_born`: the pair's `secret` came from a card and was not replaced
--   yet; the node replaces it on the pair's next Link.
-- `pending`: a sealed cell, the replacement this side derived and offered.
--   The node listens on its addresses; it becomes `secret` once the other
--   side is known to hold it.
-- `candidate_until_ms`: when `candidate` holds the secret the pair moved
--   off, the time it stops being listened on. A side restored from a backup
--   taken before the move still finds the pair until then. NULL: the
--   candidate is not a replaced secret and does not expire.

ALTER TABLE rendezvous_secrets ADD COLUMN card_born INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rendezvous_secrets ADD COLUMN pending BLOB;
ALTER TABLE rendezvous_secrets ADD COLUMN candidate_until_ms INTEGER;
