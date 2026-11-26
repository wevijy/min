-- TASK-552 (class A5-HOLD): an inbound item held for its sender's card,
-- arriving while the store is locked, had no DEK to seal its mirror row
-- with, so the row was not written and a restart under the lock lost it.
-- As for held sends (0062), such a row now holds the wire sealed to the
-- node's own identity, opaque to the store; 0 = `seal_col` under the DEK,
-- 1 = to the identity. The node reseals the rows under the DEK where the
-- store is unlocked and back to the identity at the lock.
ALTER TABLE held_inbound_spool ADD COLUMN sealed_to_self INTEGER NOT NULL DEFAULT 0;
