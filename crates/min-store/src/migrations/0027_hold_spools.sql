-- A5-HOLD-NOT-DURABLE-ACROSS-RESTART: held items survive a node restart.
--
-- Two queues "waiting until there is something to encrypt / verify with" lived only in
-- RAM, as locals of the node loop. A restart carried off both without passing through any of the
-- four loss counters — that is, silently. An outgoing message at that point was already shown to
-- the user as `Queued` ("not sent, but not lost"), and a restart made that
-- label a lie.
--
-- There are TWO tables, not one with a discriminator column: the directions differ, the
-- expiry differs (outgoing — an hour, incoming — 480 s), and they are handled by
-- different events. One table for two wire types is exactly the approach recorded
-- in the backlog as the defect `OUTBOX-PAYLOAD-KIND`.
--
-- The address width is deliberately NOT here. The project has already twice
-- ended up with it as a literal inside SQL, which the compiler does not read, and the guard
-- (`migration_width_literal_tests`) names the guarded migrations BY NAME —
-- a new one would slip past it. The width is held by the type `[u8; ADDRESS_LEN]` in the Rust API
-- of these tables: changing the width will make the compiler enumerate the sites itself.

CREATE TABLE blocked_sends_spool (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    dest_hash BLOB    NOT NULL,
    wire      BLOB    NOT NULL,
    queued_at INTEGER NOT NULL
);

-- The order within a peer is set by `id`, not by time: two sends in the same
-- millisecond must keep their sequence. A Welcome must be processed
-- before the message it opens.
CREATE INDEX idx_blocked_sends_spool_peer ON blocked_sends_spool (dest_hash, id);

CREATE TABLE held_inbound_spool (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    sender  BLOB    NOT NULL,
    wire    BLOB    NOT NULL,
    held_at INTEGER NOT NULL
);

CREATE INDEX idx_held_inbound_spool_sender ON held_inbound_spool (sender, id);
