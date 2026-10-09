-- min-store schema v8: MSGR-READ — read-receipts.
--
-- Cursor read receipt: the recipient sends the sender an LXMF with
-- fields[0xFD]={"min:read_to": ts_f64} (sender-set wire-timestamp
-- of the last read message). The sender marks every
-- outbox record to this peer with lxmf_timestamp_f64 <= ts as
-- read (read_at_ms = now_ms).
--
-- lxmf_timestamp_f64 — sender-set wire time (seconds), identical on both
-- sides (≠ created_at_ms/received_at_ms — these are local clocks). Stored
-- as REAL (SQLite native f64). Plaintext: the cursor alone is not a leak
-- (only the send time); bz is not needed and not sealed (for indexed cmp).
-- NULL is allowed (a legacy row before v8 has no value — mark_read_to skips
-- such rows silently).
--
-- read_at_ms — wall-clock moment the receipt was applied (for the UI
-- "read" status moment). NULL = not read.

ALTER TABLE outbox ADD COLUMN lxmf_timestamp_f64 REAL;
ALTER TABLE outbox ADD COLUMN read_at_ms          INTEGER;
ALTER TABLE inbox  ADD COLUMN lxmf_timestamp_f64 REAL;
