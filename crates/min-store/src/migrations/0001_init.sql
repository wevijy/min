-- min-store schema v1: Outbox, Inbox, PROOF index, known_destinations cache.

CREATE TABLE outbox (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    dest_hash          BLOB    NOT NULL,
    payload            BLOB    NOT NULL,
    status             TEXT    NOT NULL DEFAULT 'pending',
    attempts           INTEGER NOT NULL DEFAULT 0,
    created_at_ms      INTEGER NOT NULL,
    next_attempt_at_ms INTEGER NOT NULL,
    last_error         TEXT
);
CREATE INDEX idx_outbox_due ON outbox(status, next_attempt_at_ms);

CREATE TABLE inbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    from_hash       BLOB    NOT NULL,
    title           BLOB,
    content         BLOB    NOT NULL,
    received_at_ms  INTEGER NOT NULL,
    read            INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_inbox_received ON inbox(received_at_ms DESC);

CREATE TABLE proof_index (
    packet_hash BLOB    PRIMARY KEY,
    outbox_id   INTEGER NOT NULL,
    dest_hash   BLOB    NOT NULL,
    sent_at_ms  INTEGER NOT NULL,
    FOREIGN KEY(outbox_id) REFERENCES outbox(id) ON DELETE CASCADE
);
CREATE INDEX idx_proof_sent ON proof_index(sent_at_ms);

CREATE TABLE known_destinations (
    dest_hash    BLOB    PRIMARY KEY,
    identity_pub BLOB    NOT NULL,
    next_hop     BLOB,
    hops         INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL
);
