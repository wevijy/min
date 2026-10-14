-- TASK-338 (plan large-files.md §6.1): storage management.
--
-- files.dropped_at_ms: the content was removed to free space (clear cache,
-- the keep-files period, "free anyway"), the row and its key kept. A file a
-- peer sent can be pulled again from the peer; one this device sent cannot.
-- Cleared when a pull makes the content whole again.
ALTER TABLE files ADD COLUMN dropped_at_ms INTEGER;

-- file_acks: the recipient said it has the whole file ("downloaded", a signed
-- receipt). A file sent to a peer stays pinned on this device until that
-- peer's row is here, or the hold period ends. The row goes with its file.
CREATE TABLE file_acks (
    file_id BLOB NOT NULL REFERENCES files (file_id) ON DELETE CASCADE,
    peer    BLOB NOT NULL,
    at_ms   INTEGER NOT NULL,
    PRIMARY KEY (file_id, peer)
) WITHOUT ROWID;
