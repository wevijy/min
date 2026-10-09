-- PROP-SYNC-LEGACY-TID: width of `transient_id` in the propagation queue 32 → 16.
--
-- No schema change is needed (`transient_id BLOB PRIMARY KEY`, 0004:18 — the width
-- is not constrained by SQLite, which is why both coexisted). The problem is that
-- the client sync encodes ids with a FIXED width of 16 bytes
-- (`min_node::propagation_sync::TRANSIENT_ID_LEN`), and a row of another width
-- is skipped by `Store::propagation_index_for_dest`: the protocol could not
-- address it anyway. Such a row is invisible to sync forever — it can leave
-- only through TTL gc after 30 days.
--
-- WHY THIS IS A RECOMPUTE, NOT A DELETE. Both widths are the same hash of
-- the same stored bytes:
--   live ingest  — `SHA-256(envelope)[..16]`  (min-node/propagation.rs:139-141)
--   legacy batch — `SHA-256(lxmf_wire)`       (min_lxmf::transient_id, 32 bytes)
-- i.e. the 16-byte id is EXACTLY the prefix of the 32-byte one. So recovery
-- is truncation, with no hashing in SQL and no reading of `payload` (it may be
-- sealed under device-DEK, SEC-14, and SQL cannot open it).
--
-- `UPDATE OR IGNORE` covers the case where the truncated id is already taken by a live row
-- (a 128-bit collision, or the same envelope recorded through both paths):
-- then the row stays 32-byte and the DELETE below removes it, while the payload already
-- lives in the live twin row.
UPDATE OR IGNORE propagation_queue
   SET transient_id = substr(transient_id, 1, 16)
 WHERE length(transient_id) = 32;

-- Anything that is not 16 bytes after recompute cannot be recovered: there was never
-- another width producer, there is nothing to derive a live id from, and
-- neither sync nor delete-on-proof can address such a row.
DELETE FROM propagation_queue WHERE length(transient_id) <> 16;
