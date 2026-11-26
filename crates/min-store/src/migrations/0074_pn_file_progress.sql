-- TASK-583: a held file's place in the quota was taken by the claim, not
-- by bytes, and an upload that never sent one kept it for the whole week
-- of `PN_FILE_TTL`. progress_at_ms: when the upload last wrote a segment
-- (NULL: none yet — the claim's created_at_ms stands for it); an upload
-- with no progress for the stall window is collected early.
ALTER TABLE pn_files ADD COLUMN progress_at_ms INTEGER;
