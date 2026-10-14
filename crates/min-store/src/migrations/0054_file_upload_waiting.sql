-- TASK-336 (plan large-files.md §6.1, stage S7): an upload row is written
-- when the reference naming its node is, so a queued message rebuilt from
-- the store names the same node and keeps its bytes. Until the message goes
-- through the node (or the user taps upload) the row waits: state 4.
--
-- SQLite cannot widen a CHECK in place, so the table is rebuilt.
CREATE TABLE file_uploads_new (
    file_id       BLOB PRIMARY KEY NOT NULL
                  REFERENCES files (file_id) ON DELETE CASCADE,
    recipient     BLOB NOT NULL,
    node          BLOB NOT NULL,
    state         INTEGER NOT NULL DEFAULT 4 CHECK (state BETWEEN 0 AND 4),
    updated_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
INSERT INTO file_uploads_new (file_id, recipient, node, state, updated_at_ms)
    SELECT file_id, recipient, node, state, updated_at_ms FROM file_uploads;
DROP TABLE file_uploads;
ALTER TABLE file_uploads_new RENAME TO file_uploads;
