-- TASK-595: the secrets of this node's own contact cards that nobody has
-- used yet (`plans/unlinkable-addresses.md` §3.6).
--
-- A card carries a secret; its owner listens on the rendezvous addresses
-- derived from it. The first verified contact that arrives there takes the
-- secret as the pair's (`rendezvous_secrets`) and the row here is deleted in
-- the same transaction: a second holder of the same card finds nobody.
--
-- `secret` is a sealed cell. The table lives in this file and goes into a
-- backup: a card handed out before the backup must still find its owner
-- after a restore.

CREATE TABLE card_secrets (
    id            INTEGER PRIMARY KEY,
    secret        BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL
);
