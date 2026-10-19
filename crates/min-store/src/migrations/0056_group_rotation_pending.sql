-- TASK-409: a restored or rolled-back file holds group states whose sender
-- generations were already spent: the next message would be sealed under a
-- message key a member has used up. This row marks that the node owes every
-- group a self-update onto a fresh epoch; the node deletes it once the
-- updates are made.
--
-- One row or none; a fresh file owes nothing.

CREATE TABLE group_rotation_pending (
    pending INTEGER PRIMARY KEY CHECK (pending = 1)
);
