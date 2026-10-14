-- TASK-336 (plan large-files.md §6.1, stage S7): the sender's side of a file
-- held by a propagation node. One row per file the sender uploads for an
-- offline recipient; the node's own record is `pn_files`. The row goes with
-- its file (ON DELETE CASCADE).
--
-- recipient: the lxmf.delivery address the file went to; the node serves it
-- only to that address.
-- node: the propagation node named in the reference, by its propagation
-- address.
-- state: 0 pending (uploading or waiting to), 1 on the node, 2 refused by the
-- node, 3 cancelled (the recipient pulled it directly, or the user did).
CREATE TABLE file_uploads (
    file_id       BLOB PRIMARY KEY NOT NULL
                  REFERENCES files (file_id) ON DELETE CASCADE,
    recipient     BLOB NOT NULL,
    node          BLOB NOT NULL,
    state         INTEGER NOT NULL DEFAULT 0 CHECK (state BETWEEN 0 AND 3),
    updated_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
