-- PROP-PEER-CURSOR (plans/prop-peer-sync.md, step 4): a monotonic receipt
-- sequence on the propagation queue and one cursor per peer node, so the
-- sync to a peer can say "everything up to here was offered" with one number
-- instead of LXMF's handled/unhandled lists per message and peer.
--
-- Why not `received_at_ms`: it is the wall clock, which jumps backwards on
-- Android; a row stamped "in the past" would sit behind the cursor and never
-- be offered. Why not the bare rowid: the queue's primary key is a BLOB
-- (0004), its rowid is implicit, and without AUTOINCREMENT SQLite reuses the
-- number of a deleted maximum row, so a new row could land behind a cursor.
--
-- The next number therefore comes from a counter that only grows, kept in its
-- own one-row table and bumped in the same transaction as the insert
-- (Store::propagation_store).

ALTER TABLE propagation_queue ADD COLUMN ingest_seq INTEGER;

-- Backfill: no cursor exists before this migration (the table is created
-- below), so every existing row is after every cursor and any unique
-- numbering is correct; the rowid is unique and increasing in rowid order.
UPDATE propagation_queue SET ingest_seq = rowid;

CREATE UNIQUE INDEX idx_propq_ingest_seq ON propagation_queue(ingest_seq);

CREATE TABLE propagation_ingest_counter (
    id       INTEGER PRIMARY KEY CHECK (id = 1),
    last_seq INTEGER NOT NULL
);
INSERT INTO propagation_ingest_counter (id, last_seq)
    SELECT 1, COALESCE(MAX(ingest_seq), 0) FROM propagation_queue;

-- One row per peer: the highest `ingest_seq` already offered to it. The peer
-- address is already in the operator's config, so the row adds no provenance
-- (risk R5). No width literal here: the Rust API types the address.
CREATE TABLE propagation_peer_cursor (
    peer_dest   BLOB    PRIMARY KEY,
    through_seq INTEGER NOT NULL
) WITHOUT ROWID;
