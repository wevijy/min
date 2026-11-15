-- TASK-595: a public contact card, one that lives until it is revoked.
--
-- `card_secrets.public`: the card is not spent by its first holder. Every
--   contact proved on its addresses gets the card's secret as the pair's and
--   the pair moves off it on that same Link (0067); the card stays.
-- `rendezvous_secrets.muted`: the pair's `secret` is that of a public card
--   revoked since. The pair still seeks its contact with it, but this node
--   no longer answers on its addresses: everyone who saw the card can
--   derive them, and a revoked card must find nobody. Cleared when the pair
--   moves to a secret of its own.

ALTER TABLE card_secrets ADD COLUMN public INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rendezvous_secrets ADD COLUMN muted INTEGER NOT NULL DEFAULT 0;
