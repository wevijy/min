-- min-store schema v8: MSGR-READ — read-receipts.
--
-- Cursor read-receipt: получатель шлёт отправителю LXMF c
-- fields[0xFD]={"min:read_to": ts_f64} (sender-set wire-timestamp
-- последнего прочитанного сообщения). Отправитель помечает все
-- outbox-записи к этому пиру с lxmf_timestamp_f64 <= ts как
-- прочитанные (read_at_ms = now_ms).
--
-- lxmf_timestamp_f64 — sender-set wire-time (секунды), идентично на обеих
-- сторонах (≠ created_at_ms/received_at_ms — это локальные часы). Хранится
-- как REAL (SQLite native f64). Plaintext: cursor сам по себе не утечка
-- (только время отправки), bz не нужен и не sealed (для cmp по индексу).
-- NULL допустим (legacy-row до v8 не имеет значения — mark_read_to такие
-- строки молча пропускает).
--
-- read_at_ms — wall-clock момент применения receipt'а (для UI: статус-
-- момент «прочитано»). NULL = не прочитано.

ALTER TABLE outbox ADD COLUMN lxmf_timestamp_f64 REAL;
ALTER TABLE outbox ADD COLUMN read_at_ms          INTEGER;
ALTER TABLE inbox  ADD COLUMN lxmf_timestamp_f64 REAL;
