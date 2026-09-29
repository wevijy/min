-- The at-rest envelope moves to version 2: XChaCha20-Poly1305 with the
-- column's place bound into the associated data. Values sealed as version 1
-- are resealed once, on the first open that holds the device key; this row
-- marks that the walk is still owed, and the walk deletes it.

CREATE TABLE at_rest_reseal_pending (
    pending INTEGER PRIMARY KEY CHECK (pending = 1)
);
INSERT INTO at_rest_reseal_pending (pending) VALUES (1);
