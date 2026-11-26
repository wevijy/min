-- TASK-415: whether the peer was told its voice note was heard, apart from
-- the mark itself. A voice heard while read receipts were off keeps the
-- mark (the dot is gone) but no report; heard again once they are on, it
-- is reported then.
--
-- 0: not reported. 1: reported. A voice marked heard before this migration
-- counts as reported: whether a receipt went then is not known, and a late
-- receipt nobody asked for is the worse guess.

ALTER TABLE inbox ADD COLUMN heard_reported INTEGER NOT NULL DEFAULT 0;
UPDATE inbox SET heard_reported = 1 WHERE heard_at_ms IS NOT NULL;
