-- TASK-224: what each inbound pair opened, kept as long as the pair lives.
--
-- A one-packet envelope is sealed under a pair that lives for weeks, so a
-- byte copy of it opens for as long as the pair does. The nonce cache
-- (`nonce_journal`) holds an hour, and the inbox row's UNIQUE key goes with
-- the row; a copy sent later resurrected a deleted message. The key here is
-- the envelope's ephemeral X25519 point: fresh per envelope and bound into
-- its AEAD, so a copy cannot change it and still open. It travels on the wire
-- in the clear; under SQLCipher it rests sealed with the rest of the file.
--
-- expires_at is the pair's own expiry, unix seconds: once the pair is gone,
-- nothing it sealed opens, and the row has nothing left to guard.

CREATE TABLE pair_seen (
    ephemeral  BLOB PRIMARY KEY,
    expires_at INTEGER NOT NULL
);

CREATE INDEX idx_pair_seen_expires_at ON pair_seen(expires_at);
