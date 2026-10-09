-- min-store schema v17: MSGR-ATTACH/FILE persist, attachments survive restart.
--
-- bug-2 (FT-net3): photo/file arrive over the wire and render live, but are NOT
-- persisted: `inbox_insert`/`outbox_insert_with_send_id` wrote only
-- content+title, and `HistoryItem`/`loadHistory` did not carry them. ⇒ on reload
-- of history (VM recreation / app restart) `ChatMsg.imageBytes` = null →
-- an empty bubble (for both sender and recipient). Here: at-rest persist
-- (NOT a wire change: wire bytes `fields[0x05]`/`[0x06]` are already identical to
-- python-LXMF). One file at a time (UX takes the first; the wire list stays intact).
--
-- SEC-1 Tier-2: image/file bytes + file name = sensitive content →
-- BLOB sealed under device-DEK via `Store::seal_col`/`open_col` (same
-- pattern as content/title/reply_quote). `image_type` ("png"/"jpg") is
-- a format tag, not sensitive → plain TEXT (like lxmf_timestamp_f64).
-- NULL = no attachment. The read path decrypts + migrates legacy rows on the fly.

ALTER TABLE inbox  ADD COLUMN image_bytes BLOB;
ALTER TABLE inbox  ADD COLUMN image_type  TEXT;
ALTER TABLE inbox  ADD COLUMN file_name   BLOB;
ALTER TABLE inbox  ADD COLUMN file_bytes  BLOB;

ALTER TABLE outbox ADD COLUMN image_bytes BLOB;
ALTER TABLE outbox ADD COLUMN image_type  TEXT;
ALTER TABLE outbox ADD COLUMN file_name   BLOB;
ALTER TABLE outbox ADD COLUMN file_bytes  BLOB;
