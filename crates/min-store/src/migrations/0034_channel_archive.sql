-- CHANNEL-S3 (TASK-158, plans/channel-discovery.md §2.4): a propagation node
-- keeps channel posts as an archive. Unlike the queue, a post is not deleted
-- when served: readers pull it after a cursor for as long as the channel's
-- byte quota and the archive TTL allow.
--
-- Everything here is public already: a post is sealed under the channel
-- content key and signed, a card is signed by the channel key. The node checks
-- both signatures and never decrypts.
--
-- `id` orders posts by arrival; quota eviction drops the lowest ids of a
-- channel first.

CREATE TABLE channel_archive_posts (
    id           INTEGER PRIMARY KEY,
    channel      BLOB    NOT NULL,
    publisher    BLOB    NOT NULL,
    seq          INTEGER NOT NULL,
    post         BLOB    NOT NULL,
    stored_at_ms INTEGER NOT NULL,
    UNIQUE (channel, publisher, seq)
);

CREATE INDEX idx_channel_archive_posts_at ON channel_archive_posts(stored_at_ms);

-- The catalog: the newest card of every archived channel.
CREATE TABLE channel_archive_cards (
    channel      BLOB    PRIMARY KEY,
    card         BLOB    NOT NULL,
    issued_at    INTEGER NOT NULL,
    stored_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
