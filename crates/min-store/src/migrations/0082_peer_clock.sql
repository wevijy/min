-- TASK-871: how far the contact's clock is off this phone's.
--
-- A pair's address is a function of the hour, so a contact whose clock is
-- wrong is sought by the hour its own clock shows. The contact tells its
-- clock on a direct connection or a Link of the pair; the difference is kept
-- for the next time it is out of sight.
--
-- `clock_off_secs`: the contact's clock minus this phone's, seconds. Reaches
-- this pair's addresses only: no lifetime is counted by it.

ALTER TABLE rendezvous_secrets ADD COLUMN clock_off_secs INTEGER NOT NULL DEFAULT 0;

-- What this phone's clock showed before it was set, minus what it shows now,
-- seconds. A contact that was not told of the change yet seeks this phone by
-- the old clock; the newest few are kept.
CREATE TABLE own_clocks (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    off_secs INTEGER NOT NULL
);
