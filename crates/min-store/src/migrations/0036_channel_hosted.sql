-- TASK-164 (CHANNEL-APP-WIRING, slice A): what a node hosts or joined of the
-- new channels survives a restart.
--
-- `channel_hosted`: a channel this node hosts. `key` is the channel's private
-- identity (64 bytes); `state` is the node's snapshot of its publisher
-- counters and, for a private channel, its keys and members — opaque here,
-- encoded by `min-node`. Only in a database opened with a DEK do these rows
-- rest sealed, like every other secret of the node.
--
-- `channel_hosted_posts`: the posts a hosted channel serves, in publish
-- order; the node keeps the newest and drops the rest.
--
-- `channel_joined`: content keys of a private channel this node joined,
-- newest first, concatenated.

CREATE TABLE channel_hosted (
    channel BLOB PRIMARY KEY,
    key     BLOB NOT NULL,
    card    BLOB NOT NULL,
    state   BLOB NOT NULL
) WITHOUT ROWID;

CREATE TABLE channel_hosted_posts (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    channel BLOB    NOT NULL REFERENCES channel_hosted(channel) ON DELETE CASCADE,
    post    BLOB    NOT NULL
);

CREATE INDEX channel_hosted_posts_by_channel ON channel_hosted_posts (channel, id);

CREATE TABLE channel_joined (
    channel BLOB PRIMARY KEY,
    keys    BLOB NOT NULL
) WITHOUT ROWID;
