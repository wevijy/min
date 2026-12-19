-- TASK-836: the service messages owed to peers, and the ones seen from
-- peers.
--
-- `owed_service`, the sender's side. A read cursor, a "heard" mark, a
-- reaction, a screenshot notice, a screen policy, an avatar, a "downloaded"
-- mark or a bug-report request waits here until the proof of its own
-- packet comes back. It was dropped silently with no path, or (read and
-- "heard" receipts, a bug-report request) kept in memory only.
--
-- `peer` is in the clear: a path is asked for by it, as for the held
-- sends. What the row is stays sealed in `body` (`seal_to_self`, X25519 and
-- ML-KEM-1024, no DEK, so it is written while the store is locked): the
-- kind, the slot, the stamp and the parameters.
-- `slot_tag`: the replacement key (kind and slot), keyed-hashed by the
-- node, so a newer row of a slot replaces the older one.
-- `group_tag`: the peer and the kind, keyed-hashed, so a kind that grows
-- is capped on its own.
-- `counted`: 1 for the kinds that grow (reactions, screenshots, "heard",
-- "downloaded"), which are capped; 0 for the state kinds (one row each).
-- `expires_at_ms`: when the row is given up, to the hour (a week for the
-- kinds that grow, longer for the state kinds, so the rows of a contact
-- that never comes back do not pile up).
-- `tries`, `sent`, `next_at_ms`: the row's retry ladder, kept here so a
-- restart honours it instead of sending everything again: how many
-- attempts it had, whether one ever left on the wire, and when the next
-- may go.
-- `owed_at_ms`: when the row was owed; the storage-node leg takes a row
-- unproved this long after it (CB-9).
-- `on_node`: 1 once the storage node accepted the row's envelope, so it is
-- not uploaded again; only the peer's proof of a direct copy takes the row.

CREATE TABLE owed_service (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    peer          BLOB    NOT NULL,
    slot_tag      BLOB    NOT NULL,
    group_tag     BLOB    NOT NULL,
    body          BLOB    NOT NULL,
    counted       INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    tries         INTEGER NOT NULL DEFAULT 0,
    sent          INTEGER NOT NULL DEFAULT 0,
    next_at_ms    INTEGER NOT NULL DEFAULT 0,
    owed_at_ms    INTEGER NOT NULL DEFAULT 0,
    on_node       INTEGER NOT NULL DEFAULT 0,
    UNIQUE (peer, slot_tag)
);

CREATE INDEX owed_service_by_group ON owed_service (group_tag, id);

-- `service_seen`, the receiver's side: the service messages already
-- applied, for the kinds a repeat would apply twice (a screenshot notice,
-- a bug-report request). `tag` names peer, kind and stamp, `bucket` peer
-- and kind, both keyed-hashed by the node; a bucket keeps its latest rows
-- only. No time is kept.

CREATE TABLE service_seen (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket BLOB    NOT NULL,
    tag    BLOB    NOT NULL UNIQUE
);

CREATE INDEX service_seen_by_bucket ON service_seen (bucket, id);
