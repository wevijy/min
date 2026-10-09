-- min-store schema v7: MSGR-REPLY-persist — quoted excerpts survive a restart.
--
-- reply_quote — a snapshot of the message fragment that this message replies to
-- (self-contained, NOT a reply-to-id). It already travels over the LXMF wire as
-- `fields[0xFD]={"min:reply": "..."}` (R1 codec, cap 120 chars / 512 bytes),
-- but until this migration it was kept only in-memory in ChatMsg → lost on UI
-- restart. This migration is the closure of MSGR-REPLY-persist (filed
-- 2026-05-18); the column below is that closure.
--
-- SEC-1 Tier-2: a fragment of someone else's message = sensitive content →
-- BLOB sealed under device-DEK via `Store::seal_col`/`open_col` (same
-- pattern as title/content). NULL = no quote (an ordinary message).
-- Read path decrypts and migrates legacy rows on the fly (as title does).

ALTER TABLE outbox ADD COLUMN reply_quote BLOB;
ALTER TABLE inbox  ADD COLUMN reply_quote BLOB;
