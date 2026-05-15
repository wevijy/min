-- min-store schema v3: plaintext title/content в outbox.
--
-- outbox.payload — зашифрованный LXMF wire-пакет; отправитель НЕ может его
-- расшифровать (per-message AES к ключу получателя). Чтобы Android мог
-- восстановить отправленные сообщения из on-device messages.db на старте,
-- сохраняем читаемые title/content рядом. BLOB — для симметрии с inbox.
-- NULL допустим для legacy строк (schema < v3); history-readback их пропускает
-- (фильтр content IS NOT NULL в outbox_list).

ALTER TABLE outbox ADD COLUMN content BLOB;
ALTER TABLE outbox ADD COLUMN title   BLOB;
