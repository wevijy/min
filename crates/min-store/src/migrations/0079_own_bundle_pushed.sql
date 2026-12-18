-- TASK-827: the client's side of the own-bundle push (TASK-170 §3.0) —
-- per storage node, the signed prekey (its X25519 half) of the bundle the
-- node proved it took. Without it the mark lived in memory, and every app
-- start pushed the same 7.3 KB again. Keyed by the prekey, not by the
-- signed bytes: part B carries a fresh random value each time it is built,
-- while the node holds the prekey until the next epoch.
--
-- Not sealed, as `mailbox_cursor` is not: a node address and a public key,
-- written while the store is locked as well.

CREATE TABLE own_bundle_pushed (
    node BLOB PRIMARY KEY,
    spk  BLOB NOT NULL
) WITHOUT ROWID;
