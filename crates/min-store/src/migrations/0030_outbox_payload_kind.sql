-- OUTBOX-PAYLOAD-KIND: the outbox `payload` BLOB holds different things, and
-- until now nothing said which. The replay dispatch (`process_outbox_row`)
-- guessed from the bytes: empty, "starts with dest_hash" (raw LXMF for a
-- Resource), "parses as a propagation envelope to this dest", else a
-- replayable DataPacket. That guess was patched twice (2026-07-15, 2026-07-17),
-- both times after a form it did not know went out as a garbage broadcast.
-- From v30 the writer records the kind and the dispatch matches on it.
--
-- Values (Rust: `min_store::outbox::PayloadKind`, `PAYLOAD_KIND_*`):
--   0 Empty, 1 DataPacket, 2 RawLxmf, 3 PropagationEnvelope.
-- SQL cannot name the Rust constants; the upgrade test
-- `migration_backfills_payload_kind_like_the_retired_sniff` reads the rows
-- back through `PayloadKind::from_i64` and fails if the numbers drift.
--
-- DEFAULT 0 is forced by SQLite (a NOT NULL column added by ALTER needs one)
-- and chosen fail-closed: an INSERT that forgets the column gets Empty, which
-- replay marks dead instead of broadcasting.
ALTER TABLE outbox ADD COLUMN payload_kind INTEGER NOT NULL DEFAULT 0;

-- Backfill: the retired sniff, rule for rule and in its order, so every row
-- the old binary could read gets the kind the old binary acted on.
--
-- Sealed rows cannot be classified. With a device DEK the column holds
-- at-rest ciphertext (`min_crypto::at_rest`, prefix "MNK1"), and the sniff
-- only ever ran on the decrypted bytes. Such rows get Empty. For terminal rows
-- the kind is never read. A live row with no `msg_hash` (the only kind replay
-- sees) is marked dead on the next start with `Failed`, instead of being
-- replayed: an interrupted Resource or envelope upload would have died that
-- way anyway, a MISS row too, and an opportunistic DataPacket still awaiting
-- its PROOF is the one real loss — fail-closed, visible, once.
--
-- Widths are not literals here: the address width is taken from the row's own
-- `dest_hash`, so the rules stay consistent with the row whatever the width
-- was when it was written. The remaining numbers are the envelope layout of
-- `min_crypto::propagation` as of v30: prefix 0xC0, versions 3 and 4 (4 adds a
-- 32-byte stamp tail), header = 2 + address + 32-byte ephemeral key.
UPDATE outbox SET payload_kind = CASE
    WHEN substr(payload, 1, 4) = X'4D4E4B31' THEN 0
    WHEN payload = X'' THEN 0
    WHEN substr(payload, 1, length(dest_hash)) = dest_hash THEN 2
    WHEN substr(payload, 1, 1) = X'C0'
         AND substr(payload, 3, length(dest_hash)) = dest_hash
         AND (
             (substr(payload, 2, 1) = X'03'
              AND length(payload) >= 2 + length(dest_hash) + 32)
             OR
             (substr(payload, 2, 1) = X'04'
              AND length(payload) >= 2 + length(dest_hash) + 32 + 32)
         ) THEN 3
    ELSE 1
END;
