-- min-store schema v24: A-S1-RESTORE-SCAN-PREAUTH — denormalized
-- `StateFingerprint` (epoch + fingerprint) directly in `mls_state`.
--
-- Why: the responder of a Link restoration receives from the peer a 24-byte
-- `restore_marker` (epoch:8 + fingerprint:16) in an UNAUTHENTICATED
-- LinkRequest. Before v24 matching went by scanning ALL `mls_state` rows with
-- a full `unseal` + `Session::from_snapshot` on each — that is, 24 bytes from
-- any neighbour on the interface forced the node to do O(N) decryptions
-- synchronously in the `select!` arm. Measurement (N=256, on-disk + Tier-2 DEK): 742 ms
-- per such packet, exactly 256 unseal + 256 decode, with no remainder.
--
-- With these columns the lookup is one SELECT via the index; the blob is decrypted
-- ONLY on a hit, and a hit requires knowing the 16-byte fingerprint
-- (derived from `epoch_authenticator`, the group's shared secret), and it cannot be
-- guessed.
--
-- NULL in both columns = the row was written before v24, or the blob is not an
-- MLS snapshot (test data). Such a row does NOT take part in the lookup:
-- fail-closed, the initiator falls back to vanilla-LR on timeout. Write-through
-- in `persist_after_op` fills the index at the very next persist operation with
-- this peer.
--
-- `epoch` is stored as SQLite INTEGER (i64) — on write and on read the
-- same `as i64` cast is applied, so a u64 > i64::MAX from the wire
-- yields a negative value and honestly matches nothing.
ALTER TABLE mls_state ADD COLUMN epoch INTEGER;
ALTER TABLE mls_state ADD COLUMN fingerprint BLOB;

CREATE INDEX IF NOT EXISTS idx_mls_state_marker ON mls_state(epoch, fingerprint);
