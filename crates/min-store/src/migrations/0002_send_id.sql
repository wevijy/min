-- min-store schema v2: outbox.send_id — публичный идентификатор отправки,
-- передаваемый caller'у (FFI) в момент `send_lxmf` и эмитируемый обратно
-- в `NodeEvent::SendReceipt`. NULL допустим для legacy строк, добавленных
-- до v2; UNIQUE гарантируется только для не-NULL значений.

ALTER TABLE outbox ADD COLUMN send_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_send_id
    ON outbox(send_id) WHERE send_id IS NOT NULL;
