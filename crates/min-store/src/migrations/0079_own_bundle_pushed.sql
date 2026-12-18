-- TASK-827: the client's side of the own-bundle push (TASK-170 §3.0) —
-- per storage node, the signed prekey (its X25519 half) of the bundle the
-- node proved it took. Without it the mark lived in memory, and every app
-- start pushed the same 7.3 KB again. Keyed by the prekey, not by the
-- signed bytes: part B carries a fresh random value each time it is built,
-- while the node holds the prekey until the next epoch.
--
-- `epoch`: the node's numbering epoch (`propagation_ingest_counter.epoch`,
-- told in its news) the client knew when the push was proved; NULL until
-- the client hears one. A node that lost its database numbers afresh under
-- a new epoch, and with it the client learns the node no longer holds the
-- bundle: the mark is void and the push is owed again.
--
-- Not sealed, as `mailbox_cursor` is not: a node address, a public key and
-- the node's epoch, written while the store is locked as well.

CREATE TABLE own_bundle_pushed (
    node  BLOB PRIMARY KEY,
    spk   BLOB NOT NULL,
    epoch BLOB
) WITHOUT ROWID;
