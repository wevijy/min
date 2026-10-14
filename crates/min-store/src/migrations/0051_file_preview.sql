-- TASK-335 (plan large-files.md §6): what a file bubble shows before the
-- download. preview: a small image, sealed like the name (cell
-- files.preview); duration_ms: a video's length, 0 for none. Both NULL when
-- the sender attached no preview.
ALTER TABLE files ADD COLUMN preview BLOB;
ALTER TABLE files ADD COLUMN duration_ms INTEGER;
