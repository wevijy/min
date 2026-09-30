-- TASK-170 stage 1 (plans/pq-pair-envelope.md §3.0): verified PQ bundles of
-- other nodes, kept as the raw bytes that were verified, so this node can
-- hand them on to a sender that cannot reach the owner. Public keys and
-- signatures only; nothing here is secret.
--
-- valid_until only grows, except from the owner itself or an identified
-- client push (the caller says which). pushed_at is set by a client push and
-- shields the row from eviction by other clients' pushes.

CREATE TABLE pq_bundle_cache (
    dest_hash   BLOB PRIMARY KEY,
    core_pub    BLOB NOT NULL,
    part_a      BLOB NOT NULL,
    part_b      BLOB NOT NULL,
    valid_until INTEGER NOT NULL,
    last_used   INTEGER NOT NULL,
    pushed_at   INTEGER
);
CREATE INDEX pq_bundle_cache_last_used ON pq_bundle_cache (last_used);
