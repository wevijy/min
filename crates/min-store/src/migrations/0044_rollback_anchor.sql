-- TASK-177: the generation of the rollback anchor this file was last seen at.
--
-- The anchor itself lives where a file copy cannot reach it (on Android, a
-- Keystore alias per generation). The number rides here, inside the file, so
-- an old copy of the file carries an old number: if the anchor has moved past
-- it, the file was rolled back and its MLS states are spent ones.
--
-- One row; generation 0 (no row) is a file that was never anchored.

CREATE TABLE rollback_anchor (
    id         INTEGER PRIMARY KEY CHECK (id = 0),
    generation INTEGER NOT NULL
);
