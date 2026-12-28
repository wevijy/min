-- TASK-918: the secrets a contact pair moved off before the last one.
--
-- A phone restored from a backup holds the secret the backup was taken with
-- and is found on it, and the pair moves to a new one. `candidate` keeps one
-- such secret; a second restore, from the same backup or another, needs its
-- own still heard.
--
-- `earlier` is one sealed cell: per secret its deadline (8 bytes, unix ms,
-- big-endian) and the secret (32 bytes), newest first. NULL when there is
-- none.

ALTER TABLE rendezvous_secrets ADD COLUMN earlier BLOB;
