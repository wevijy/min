-- TASK-383: the dedup key of a channel post names its author.
--
-- A post the owner relays is signed by the owner, so `source_hash` is the
-- owner for every member's post. The copy carries the author's own timestamp,
-- so a second relay of one post is the same row; the key then needs the
-- author too, or two authors who stamp one millisecond are one post.
-- `rel_from` is the author's 32 B Ed25519 key as the copy names it, empty for
-- a post the owner wrote.
--
-- The history is read in the order the posts arrived (`received_at_ms`), as
-- the live feed shows them; the author's clock is not the reader's.
--
-- SQLite cannot change a UNIQUE constraint in place, so the table is rebuilt.
-- No width comparisons here: `ADDRESS_LEN_AT_MIGRATION_*` is not involved.
CREATE TABLE roster_posts_new (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    roster_id           BLOB    NOT NULL,
    source_hash         BLOB    NOT NULL,
    content             BLOB    NOT NULL,
    lxmf_timestamp_f64  REAL    NOT NULL,
    received_at_ms      INTEGER NOT NULL,
    pending_send_id     TEXT,
    rel_from            BLOB    NOT NULL DEFAULT x'',
    UNIQUE (roster_id, source_hash, lxmf_timestamp_f64, rel_from),
    FOREIGN KEY (roster_id) REFERENCES rosters(roster_id) ON DELETE CASCADE
);
INSERT INTO roster_posts_new
    (id, roster_id, source_hash, content, lxmf_timestamp_f64, received_at_ms, pending_send_id)
    SELECT id, roster_id, source_hash, content, lxmf_timestamp_f64, received_at_ms, pending_send_id
    FROM roster_posts;
DROP TABLE roster_posts;
ALTER TABLE roster_posts_new RENAME TO roster_posts;
CREATE INDEX idx_roster_posts_roster_received ON roster_posts(roster_id, received_at_ms);
