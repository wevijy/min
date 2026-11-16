-- TASK-594: mail filed under a contact pair's mailbox address.
--
-- `propagation_queue.mailbox`: the row's `dest_hash` is a mailbox address
--   (envelope versions 5 and 6), not a person's. Such a row is listed by a
--   prefix of that address to any visitor and handed to whoever names the
--   address whole; an addressed row (0) still goes only to its proved owner.
--   The queries of the two kinds never mix: a mailbox envelope filed under
--   somebody's real address must not open that address's mail to a stranger.
-- `propagation_ingest_counter.epoch`: names this numbering of `ingest_seq`.
--   A client keeps "seen through N" per node; a node that lost its database
--   starts from 1 again, and without the epoch the client would skip the
--   first N envelopes of the new numbering.
-- `mailbox_cursor`: the client's side — per storage node, the epoch and the
--   number through which every mailbox of this node was seen drained.

ALTER TABLE propagation_queue ADD COLUMN mailbox INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_propq_mailbox_seq ON propagation_queue(ingest_seq) WHERE mailbox = 1;

ALTER TABLE propagation_ingest_counter ADD COLUMN epoch BLOB;
UPDATE propagation_ingest_counter SET epoch = randomblob(8);

CREATE TABLE mailbox_cursor (
    node        BLOB    PRIMARY KEY,
    epoch       BLOB    NOT NULL,
    through_seq INTEGER NOT NULL
) WITHOUT ROWID;
