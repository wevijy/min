-- TASK-170 stage 1 (plans/pq-pair-envelope.md §5, step 5): one row per group
-- message. A message may arrive more than once — live and as a catch-up, or
-- again after a restart — and a repeat must not add a row.
--
-- msg_ts_ms is the stamp the sender put into the message, the same in every
-- copy (ts_ms is clipped by the receiver's clock and differs between copies).
-- body_mac is HMAC-SHA256 of the plaintext under HKDF(DEK,
-- "min-store-group-dedup-v1"), not a plain hash: the body is sealed, and a
-- plain hash next to it would confirm a guess about it. Without a DEK the
-- key is zero, and the first keyed open takes the mac again under the DEK.
--
-- Rows written before this migration, and a post of our own still waiting
-- for a transport, carry NULLs; SQLite keeps NULLs distinct in a UNIQUE
-- index, so they never collide.

ALTER TABLE group_inbox ADD COLUMN msg_ts_ms INTEGER;
ALTER TABLE group_inbox ADD COLUMN body_mac BLOB;

CREATE UNIQUE INDEX group_inbox_dedup
    ON group_inbox (group_id, sender, msg_ts_ms, body_mac);
