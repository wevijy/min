-- TASK-336 (plan large-files.md §6.1, stage S7): a propagation node holds
-- sealed files for offline recipients, beside the mail queue and apart from
-- this device's own `files` (it has no key to them and they name no
-- message).
--
-- recipient: the lxmf.delivery address allowed to pull the file.
-- uploader: the address that uploaded it; only it may resume the upload.
-- sealed_len: bytes on disk, the measure of the quota.
-- next_segment: the first segment not yet written; the partial file holds
-- exactly the segments before it.
-- complete_at_ms: the upload finished; only then is the file served.
-- served_at_ms: the recipient fetched the last segment; the file goes an
-- hour later, so a failed open can still pull again.
CREATE TABLE pn_files (
    file_id        BLOB PRIMARY KEY NOT NULL,
    recipient      BLOB NOT NULL,
    uploader       BLOB NOT NULL,
    size           INTEGER NOT NULL CHECK (size >= 0),
    chunk_len      INTEGER NOT NULL CHECK (chunk_len > 0),
    sealed_len     INTEGER NOT NULL CHECK (sealed_len >= 0),
    next_segment   INTEGER NOT NULL DEFAULT 0 CHECK (next_segment >= 0),
    created_at_ms  INTEGER NOT NULL,
    complete_at_ms INTEGER,
    served_at_ms   INTEGER
) WITHOUT ROWID;

-- The receiver: the node its sender named to hold the file, if any. A pull
-- the sender cannot answer goes there.
ALTER TABLE file_transfers ADD COLUMN holder BLOB;
