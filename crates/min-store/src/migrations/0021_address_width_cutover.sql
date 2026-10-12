-- A1b: address width 16 → 24 bytes (min_identity::ADDRESS_LEN).
--
-- No schema change is needed: addresses sit in BLOB columns without a length limit.
-- length. But the ADDRESSES THEMSELVES changed: they are derived from the same keys by a different
-- SHA-256 truncation, so a row with an old address points nowhere,
-- and reading it would fail at `try_into()` into `[u8; ADDRESS_LEN]` — that is, the node
-- would not start on an old DB.
--
-- We delete EXACTLY the rows with the old width (`length(...) <> 24`), not everything
-- at once: the migration is idempotent and does nothing on a fresh DB.
--
-- What is NOT lost: identity keys (they live in files, not the DB) — the new address
-- is derived from them directly; roster membership (`roster_members.member_identity`
-- is the full identity, not an address). What is lost: conversation history, queues
-- and learned paths with old addresses. All of these are restored from the network
-- or recreated; keeping them with dead addresses is worse than not keeping them.

DELETE FROM inbox               WHERE length(from_hash)   <> 24;
DELETE FROM outbox              WHERE length(dest_hash)   <> 24;  -- proof_index is removed by ON DELETE CASCADE
DELETE FROM known_destinations  WHERE length(dest_hash)   <> 24
                                   OR (next_hop IS NOT NULL AND length(next_hop) <> 24);
DELETE FROM propagation_queue   WHERE length(dest_hash)   <> 24;
DELETE FROM group_inbox         WHERE length(sender)      <> 24;
DELETE FROM roster_posts        WHERE length(source_hash) <> 24;

-- Here the address sits inside a blob and SQL cannot see it: `inbound_spool` carries
-- source_hash in the sealed record, and the MLS group entry-blob carries dest_hash values of
-- members (`group_session::decode_entry_blob`). They cannot be filtered,
-- so we clear them entirely.
--
-- TASK-303 (STORE1-10, STORE2-7): these three deletes are irreversible and
-- take no snapshot. A pairwise session comes back by handshake, but a group
-- does not: `mls_groups` holds the membership, and the node rejoins a group
-- only through a new invite. On a fresh install the tables are empty and
-- nothing is deleted. No snapshot by decision: the cutover shipped before
-- there were users.
DELETE FROM inbound_spool;
DELETE FROM mls_state;
DELETE FROM mls_groups;
