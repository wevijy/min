-- TASK-332 (plan large-files.md §8): a voice note is stated, not guessed
-- from its file name. The flag marks the one file attachment of a message as
-- voice; a resend reads it to build the same wire. Rows written before it
-- read 0: their names are sealed, so no SQL can classify them.
ALTER TABLE inbox ADD COLUMN voice INTEGER NOT NULL DEFAULT 0 CHECK (voice IN (0, 1));
ALTER TABLE outbox ADD COLUMN voice INTEGER NOT NULL DEFAULT 0 CHECK (voice IN (0, 1));
