-- TASK-333 (plan large-files.md §5): a file this device pulls from the peer
-- whose message referred to it. The row goes with its file (ON DELETE
-- CASCADE), so a file the GC frees takes its transfer along.
--
-- state: 0 offered (the policy has not decided yet), 1 waits for a tap,
-- 2 downloading, 3 waits for "continue" on a slow link, 4 done,
-- 5 refused (over this device's limit, or the sender will not serve it).
-- next_segment: the first segment not yet written and verified; the partial
-- file holds exactly the segments before it.
CREATE TABLE file_transfers (
    file_id       BLOB PRIMARY KEY NOT NULL
                  REFERENCES files (file_id) ON DELETE CASCADE,
    peer          BLOB NOT NULL,
    state         INTEGER NOT NULL CHECK (state BETWEEN 0 AND 5),
    next_segment  INTEGER NOT NULL DEFAULT 0 CHECK (next_segment >= 0),
    slow_accepted INTEGER NOT NULL DEFAULT 0 CHECK (slow_accepted IN (0, 1)),
    updated_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
