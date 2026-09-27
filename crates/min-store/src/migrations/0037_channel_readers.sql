-- TASK-164 (CHANNEL-APP-WIRING, from S8): the reader sketches of a node —
-- of the channels it hosts and, on an archive, of the channels it serves —
-- survive a restart. `sketch` is `min-node`'s encoded HyperLogLog sketch of
-- one week's reader tokens; the tokens themselves are not kept.

CREATE TABLE channel_readers (
    channel BLOB PRIMARY KEY,
    sketch  BLOB NOT NULL
) WITHOUT ROWID;
