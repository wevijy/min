-- min-store schema v18: A-S4-group-wire S3 — per-roster block list for
-- owner-only moderation of a channel (model A).
--
-- Context: channel-post (model A) is relayed by the owner to members via
-- `prepare_relay_packets` (node.rs). D4 (decided 2026-06-30): the owner blocks
-- the author BEFORE re-fan-out. The block list is owner-side, per-roster (≠ the MLS-group
-- member-block from GROUP-ROLES S6c, which lives in the group blob: different models,
-- D1 does not merge them).
--
-- Design decisions:
--   - `blocked_identity` BLOB(32) = 32B Ed25519 verifying key of the author =
--     the canonical `rel_from` (A-S4-group-wire S2.5). prepare_relay_packets already
--     decodes rel_from into 32B Ed25519 and matches it against member_identity[32..64];
--     the block check compares the same key ⇒ zero width mismatch.
--   - PK(roster_id, blocked_identity) — idempotent block (a repeated
--     INSERT OR IGNORE is a no-op), a fast is_blocked lookup by PK.
--   - FK CASCADE on rosters — deleting a roster removes its block list (mirroring
--     roster_members / roster_posts).
--   - `blocked_at_ms` INTEGER — wallclock for the UI "blocked N ago" and
--     a potential LWW under a future admin sync (post-v1, D4).
--   - NOT sealed: blocked_identity = a public Ed25519 key (not PII beyond
--     what is already plaintext in roster_members.member_identity).

CREATE TABLE roster_blocks (
    roster_id        BLOB    NOT NULL,
    blocked_identity BLOB    NOT NULL,
    blocked_at_ms    INTEGER NOT NULL,
    PRIMARY KEY (roster_id, blocked_identity),
    FOREIGN KEY (roster_id) REFERENCES rosters(roster_id) ON DELETE CASCADE
);

CREATE INDEX idx_roster_blocks_roster ON roster_blocks(roster_id);
