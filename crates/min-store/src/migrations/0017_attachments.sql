-- min-store schema v17: MSGR-ATTACH/FILE persist — вложения переживают рестарт.
--
-- bug-2 (FT-net3): фото/файл доходят по wire и рисуются live, но НЕ
-- персистились — `inbox_insert`/`outbox_insert_with_send_id` писали только
-- content+title, а `HistoryItem`/`loadHistory` их не несли. ⇒ при reload
-- истории (пересоздание VM / рестарт app) `ChatMsg.imageBytes` = null →
-- пустой баббл (и у отправителя, и у получателя). Здесь — at-rest persist
-- (НЕ wire-изменение: wire-байты `fields[0x05]`/`[0x06]` уже идентичны
-- python-LXMF). Один файл за раз (UX берёт первый; wire-список цел).
--
-- SEC-1 Tier-2: байты картинки/файла + имя файла = чувствительный контент →
-- BLOB sealed под device-DEK через `Store::seal_col`/`open_col` (тот же
-- паттерн, что content/title/reply_quote). `image_type` ("png"/"jpg") —
-- format-тег, не чувствителен → plain TEXT (как lxmf_timestamp_f64).
-- NULL = нет вложения. Read-path расшифровывает + legacy-row migrates на лету.

ALTER TABLE inbox  ADD COLUMN image_bytes BLOB;
ALTER TABLE inbox  ADD COLUMN image_type  TEXT;
ALTER TABLE inbox  ADD COLUMN file_name   BLOB;
ALTER TABLE inbox  ADD COLUMN file_bytes  BLOB;

ALTER TABLE outbox ADD COLUMN image_bytes BLOB;
ALTER TABLE outbox ADD COLUMN image_type  TEXT;
ALTER TABLE outbox ADD COLUMN file_name   BLOB;
ALTER TABLE outbox ADD COLUMN file_bytes  BLOB;
