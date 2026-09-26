-- CHANNEL-S4 (TASK-159, plans/channel-discovery.md §4): channels this node
-- found — heard in an announce, read from a propagation node's catalog, or
-- introduced by a link. A found channel is not joined: the list only feeds
-- the discovery screen.
--
-- `introduced` = 1 once a person handed the channel over (a link or, later, a
-- forwarded post); the UI shows such a channel even when its owner is not a
-- contact (§4.2). It is never cleared by what the air says.
-- `card` and `owner_lxmf` are set only from a verified card whose hash is
-- `card_hash`; a new pointer with another hash clears them.

CREATE TABLE channel_discovered (
    channel     BLOB    PRIMARY KEY,
    kind        INTEGER NOT NULL,
    card_hash   BLOB    NOT NULL,
    name        TEXT    NOT NULL,
    introduced  INTEGER NOT NULL DEFAULT 0,
    heard_at_ms INTEGER NOT NULL,
    card        BLOB,
    owner_lxmf  BLOB
) WITHOUT ROWID;
