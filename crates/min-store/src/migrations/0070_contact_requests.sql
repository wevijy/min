-- TASK-581: the pair was born when somebody took an own card of this side
-- without being its contact — a request for a conversation, until this
-- side accepts it.
--
-- Until then the node downloads none of its files without a tap, and the
-- app keeps its messages out of the chat list and sends no read receipt.
-- The mark lives on the pair's row: declining or blocking erases the row,
-- and the mark with it.
--
-- 0: no request (every pair before this migration). 1: a request.

ALTER TABLE rendezvous_secrets ADD COLUMN request INTEGER NOT NULL DEFAULT 0;
