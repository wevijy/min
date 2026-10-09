-- min-store schema v12: MSGR-EDITDEL — edit + delete of messages (Batch A).
--
-- The author may edit or delete their own sent messages; in outbox
-- (their own copy) and in the recipient's inbox (mirror) the change is applied via meta-msg
-- min:edit_t/_c (pair) or min:del_t (single) — the MSGR-REACT pattern.
--
-- Columns are direction-relative (identical names in both tables):
--   - edit_at_ms       — wallclock when the edit was applied (LWW tie-breaker)
--   - edit_content     — UTF-8 text after the edit (NULL = "not edited");
--                        an UPDATE of the prior `content` column would lose the original;
--                        a separate column ⇒ the UI can show an "(edited)" label
--                        without a second round-trip to disk for the original.
--   - deleted_at_ms    — wallclock when the delete was applied (NOT NULL ⇒ deleted).
--                        The row itself stays (for the UI "deleted" placeholder and
--                        proof history); `content` is NOT wiped (carry — a tombstone wipe can be
--                        done later).
--
-- LWW (last-writer-wins) tie-breaker: edit_at_ms / deleted_at_ms increase monotonically;
-- the setter accepts only values >= the existing one. A late
-- retransmission (older edit) → no-op.
--
-- An edit on a deleted row → no-op (deleted state is final).

ALTER TABLE inbox  ADD COLUMN edit_at_ms     INTEGER;
ALTER TABLE inbox  ADD COLUMN edit_content   BLOB;
ALTER TABLE inbox  ADD COLUMN deleted_at_ms  INTEGER;
ALTER TABLE outbox ADD COLUMN edit_at_ms     INTEGER;
ALTER TABLE outbox ADD COLUMN edit_content   BLOB;
ALTER TABLE outbox ADD COLUMN deleted_at_ms  INTEGER;
