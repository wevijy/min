-- min-store schema v3: plaintext title/content in outbox.
--
-- outbox.payload is the encrypted LXMF wire packet; the sender CANNOT
-- decrypt it (per-message AES to the recipient's key). So that Android can
-- restore sent messages from on-device messages.db at startup,
-- we keep readable title/content alongside. BLOB, for symmetry with inbox.
-- NULL is allowed for legacy rows (schema < v3); history readback skips them
-- (filter content IS NOT NULL in outbox_list).

ALTER TABLE outbox ADD COLUMN content BLOB;
ALTER TABLE outbox ADD COLUMN title   BLOB;
