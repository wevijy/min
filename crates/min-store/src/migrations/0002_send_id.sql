-- min-store schema v2: outbox.send_id — public send identifier
-- passed to the caller (FFI) at `send_lxmf` and emitted back
-- in `NodeEvent::SendReceipt`. NULL is allowed for legacy rows
-- added before v2; UNIQUE is enforced only for non-NULL values.

ALTER TABLE outbox ADD COLUMN send_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_send_id
    ON outbox(send_id) WHERE send_id IS NOT NULL;
