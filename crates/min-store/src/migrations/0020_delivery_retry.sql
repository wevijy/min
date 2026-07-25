-- min-store schema v20: MSGR-DELIVERY — надёжная доставка 1-1 (SIM-FIND-8).
--
-- Проблема: secure-путь (дефолт с PQ-BODY-1 P1b) вставлял outbox-строку с
-- `payload = &[]` как «маркер» и сразу промоутил её в in_flight. Байт для
-- повторной отправки не оставалось ⇒ сообщение, ушедшее в offline-окно
-- peer'а, гибло молча (симуляция churn_direct: 45/45 потеряно, статус
-- навсегда `Sending`). Здесь — колонки, которые делают повтор возможным.
--
-- ПОЧЕМУ НЕ sealed (в отличие от content/title/reply_quote/вложений):
-- `retry_frame` — это MLS `PrivateMessage` (выход `Session::encrypt`), то
-- есть уже шифротекст, который откроет только ratchet получателя. Sealed-
-- колонки читаются лишь при разблокированном device-DEK, а «Досылка в
-- фоне» (решение 2026-07-25) обязана работать при свёрнутом
-- приложении, когда DEK заперт. Хранение шифротекста открыто не добавляет
-- at-rest-поверхности: `dest_hash` в этой же таблице и так plain.
-- Пересборка link-обёртки (`wrap_for_ratchet`) ключа не требует — она
-- делается на актуальном Link'е в момент повтора.
--
-- `retry_flags` — wrapper-флаги (F_MLS_APP_MESSAGE) тем же байтом, что
-- едет cleartext в wrapper'е; хранить их рядом дешевле, чем реконструировать.
--
-- `msg_hash` — 16-байтовый `truncated_hash(lxmf_wire)`, ключ сопоставления
-- входящего delivery-ACK со строкой. Обе стороны считают его от одного и
-- того же подписанного LXMF-wire ⇒ передавать в ACK достаточно сам хэш.
-- НЕ переиспользуем `proof_index`: у него PROOF_TTL_MS = 5 минут, а очередь
-- живёт до 7 суток.

ALTER TABLE outbox ADD COLUMN retry_frame BLOB;
ALTER TABLE outbox ADD COLUMN retry_flags INTEGER;
ALTER TABLE outbox ADD COLUMN msg_hash    BLOB;

CREATE INDEX IF NOT EXISTS idx_outbox_msg_hash ON outbox(msg_hash);
