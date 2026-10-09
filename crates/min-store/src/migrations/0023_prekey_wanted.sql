-- BUNDLE-B-LAZY-PULL: intent "I will need this peer's offline prekey."
--
-- Part B of the PQ bundle (4963 B) is needed by EXACTLY one consumer — sealing
-- an offline envelope (`known_dest_prekey` → `offline_target`). It is pulled by whoever
-- is GOING TO write; for one who only verifies an incoming signature it is never
-- needed. This table holds the "going to" intent.
--
-- Why a separate table rather than a column in `known_destinations`:
--   1. the intent appears BEFORE the peer record — QR-add carries a single
--      `dest_hash`, keys do not exist yet, and `known_destinations.identity_pub`
--      NOT NULL;
--   2. the hybrid branch of `known_dest_upsert` is `INSERT OR REPLACE`, i.e.
--      DELETE+INSERT: the column would be zeroed on EVERY bundle binding, in
--      exactly the way `mlkem_prekey` was once lost.
CREATE TABLE IF NOT EXISTS prekey_wanted (
    dest_hash    BLOB PRIMARY KEY,
    marked_at_ms INTEGER NOT NULL
);
