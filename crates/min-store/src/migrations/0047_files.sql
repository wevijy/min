-- TASK-331 (plan large-files.md §6): large files live beside the database,
-- sealed in MNF1 chunks; this table holds what opens them. The key, the name
-- and the type are sealed under the DEK (cells files.*). Widths of file_id and
-- content_hash are held by the Rust types ([u8; 32]), not by a CHECK here.
CREATE TABLE files (
    file_id       BLOB PRIMARY KEY NOT NULL,
    file_key      BLOB NOT NULL,
    name          BLOB NOT NULL,
    mime          BLOB NOT NULL,
    size          INTEGER NOT NULL CHECK (size >= 0),
    chunk_len     INTEGER NOT NULL CHECK (chunk_len > 0),
    content_hash  BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL
) WITHOUT ROWID;

-- A message refers to its file by this column. A file lives while a message
-- that is not deleted names it; there is no stored counter to drift.
ALTER TABLE inbox ADD COLUMN file_id BLOB;
ALTER TABLE outbox ADD COLUMN file_id BLOB;
CREATE INDEX inbox_file_id ON inbox (file_id) WHERE file_id IS NOT NULL;
CREATE INDEX outbox_file_id ON outbox (file_id) WHERE file_id IS NOT NULL;
