-- min-store schema v7: MSGR-REPLY-persist — quoted-цитаты переживают рестарт.
--
-- reply_quote — snapshot фрагмента сообщения, на которое отвечает данное
-- (self-contained, НЕ reply-to-id). Уже доходит по wire LXMF
-- `fields[0xFD]={"min:reply": "..."}` (R1 codec, cap 120 chars / 512 bytes),
-- но до этой миграции хранился только in-memory в ChatMsg → пропадал на
-- рестарт UI. Эта миграция и есть закрытие MSGR-REPLY-persist (заведён
-- 2026-05-18); колонка ниже — оно и есть.
--
-- SEC-1 Tier-2: фрагмент чужого сообщения = чувствительный контент →
-- BLOB sealed под device-DEK через `Store::seal_col`/`open_col` (тот же
-- паттерн что title/content). NULL = нет цитаты (обычное сообщение).
-- Read-path расшифровывает + legacy-row migrates на лету (как title).

ALTER TABLE outbox ADD COLUMN reply_quote BLOB;
ALTER TABLE inbox  ADD COLUMN reply_quote BLOB;
