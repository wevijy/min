-- PREKEY-ROTATION S2: a peer's offline prekey is now the rotating signed
-- prekey from part B ver=3 (`min_ratchet::pq_bundle`), a pair of an X25519
-- key and an ML-KEM-1024 key plus the moment the signer stops vouching for it.
-- Until v31 the row held only the ML-KEM half, and the sender took the X25519
-- half from the identity, so a rotated key had nowhere to land.
--
-- `prekey_x25519` (32 B) and `prekey_valid_until` (unix seconds) sit next to
-- `mlkem_prekey`; the three are one key: the reader returns a prekey only when
-- all three are set.
ALTER TABLE known_destinations ADD COLUMN prekey_x25519 BLOB;
ALTER TABLE known_destinations ADD COLUMN prekey_valid_until INTEGER;

-- Hard cutover (plans/prekey-rotation.md D1): keys learnt from part B ver=2
-- are static epoch-0 keys that the new wire no longer carries. They are
-- dropped rather than paired with the identity X25519, so every sender learns
-- the current key from a fresh ver=3 part B. The row itself (path, identity)
-- survives, and the lazy pull fetches part B again on the next send.
UPDATE known_destinations SET mlkem_prekey = NULL;
