-- TASK-751: how many attachments of an incoming message the parse dropped
-- (`LxmfMessage::attachments_dropped`: past the receive cap, or declared
-- and not delivered). The live bubble said "the attachment did not come";
-- with no column a reread history and a message drained from the spool
-- came with 0 and a row with no text showed "needs a newer version of Min".
--
-- A count, not content: kept plain, as `voice`. Every row before this
-- migration reads 0, the value it was shown with after a restart.

ALTER TABLE inbox ADD COLUMN attachments_dropped INTEGER NOT NULL DEFAULT 0;
