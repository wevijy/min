-- TASK-836 (CB review item 8): a peer's reaction travels by the pair
-- channel and by the storage node, as its message does, and a sync opens
-- what the node holds in its own order: a reaction may come before its
-- message. Held as edits are (`direct_held_edits`, migration 59) until the
-- message comes, one per message, the latest by its stamp, and bounded the
-- same way (`min_store::held_reactions` says which row goes):
--   - `expires_at_ms`: the message's stamp (or this device's time, when the
--     stamp is later) plus `HELD_EDIT_TTL_MS`;
--   - `HELD_EDITS_PER_PEER` and `HELD_EDITS_TOTAL` rows at most.
-- `emoji` is sealed; NULL is a removal, which is held too so that its
-- stamp keeps the order. Erasing the message, or forgetting its peer,
-- erases its held reaction.
--
-- No address-width literal here (`ADDRESS_LEN_AT_MIGRATION_*`).

CREATE TABLE direct_held_reactions (
    peer          BLOB    NOT NULL,
    lxmf_ts       REAL    NOT NULL,
    emoji         BLOB,
    stamp_ms      INTEGER NOT NULL,
    held_at_ms    INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (peer, lxmf_ts)
) WITHOUT ROWID;

CREATE INDEX direct_held_reactions_expiry ON direct_held_reactions (expires_at_ms);
