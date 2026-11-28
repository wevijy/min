-- TASK-618: a mailbox envelope is erased only for its recipient.
--
-- `propagation_queue.delete_commit`: the commitment a mailbox envelope
--   (versions 7 and 8) carries to a key derived from its KEM secret, which
--   only the sender and the recipient hold. The node erases the row when
--   shown a key with this commitment, never on a download proof: whoever
--   names a mailbox may download from it, and every holder of a card can
--   name the mailboxes of pairs still on the card's secret. NULL on
--   addressed rows, which still go on the proof of their proved owner.

ALTER TABLE propagation_queue ADD COLUMN delete_commit BLOB;
CREATE INDEX idx_propq_delete_commit ON propagation_queue(delete_commit)
    WHERE delete_commit IS NOT NULL;
