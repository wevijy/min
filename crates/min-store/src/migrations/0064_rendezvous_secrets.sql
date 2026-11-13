-- TASK-590: the rendezvous secret of a contact pair
-- (`plans/unlinkable-addresses.md` §3.1, §0.1 P2).
--
-- The secret belongs to the contact relationship, not to a session: it is
-- born with the exchange of cards and outlives every MLS session of the
-- pair. It lives in this file, so a backup carries it and a restore keeps
-- it (`forget_restored_states` drops `mls_state`, not this table) — a
-- restored device that lost it could no longer be found by its contacts.
--
-- `secret` and `candidate` are sealed cells. `candidate` is a replacement
-- the two sides have not both confirmed yet: until then the node listens on
-- the addresses of both. Deleting or blocking the contact deletes the row.
--
-- `peer` is the contact's identity address. No width comparison here:
-- `ADDRESS_LEN_AT_MIGRATION_*` is not involved.

CREATE TABLE rendezvous_secrets (
    peer          BLOB PRIMARY KEY,
    secret        BLOB NOT NULL,
    candidate     BLOB,
    created_at_ms INTEGER NOT NULL
);
