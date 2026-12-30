-- TASK-935: a file held by a storage node named both correspondents to it:
-- `pn_files.recipient` and `pn_files.uploader` were their permanent
-- addresses. The node now keeps commitments to two keys instead
-- (`min_crypto::file_hold`).
--
-- pull_commit: whoever shows the pull key it commits to is served the file.
-- put_commit: whoever shows the put key it commits to resumes the upload.
--
-- The old rows are not carried over: they hold the addresses, and nothing in
-- them says which keys to ask for. Their files are swept as rowless; the
-- senders keep their copies.
DROP TABLE pn_files;
CREATE TABLE pn_files (
    file_id        BLOB PRIMARY KEY NOT NULL,
    pull_commit    BLOB NOT NULL,
    put_commit     BLOB NOT NULL,
    size           INTEGER NOT NULL CHECK (size >= 0),
    chunk_len      INTEGER NOT NULL CHECK (chunk_len > 0),
    sealed_len     INTEGER NOT NULL CHECK (sealed_len >= 0),
    next_segment   INTEGER NOT NULL DEFAULT 0 CHECK (next_segment >= 0),
    created_at_ms  INTEGER NOT NULL,
    complete_at_ms INTEGER,
    served_at_ms   INTEGER,
    progress_at_ms INTEGER
) WITHOUT ROWID;

-- The sender's side: what the upload shows the node. Kept in the clear, so
-- an upload goes on while the store is locked; with them one can only send
-- the node segments of this file.
ALTER TABLE file_uploads ADD COLUMN put_key BLOB;
ALTER TABLE file_uploads ADD COLUMN pull_commit BLOB;
-- An upload recorded before has neither, and no node takes it: refused
-- (state 2), so the file goes from the sender directly.
UPDATE file_uploads SET state = 2 WHERE state IN (0, 4);
