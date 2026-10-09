-- GROUP-FS F0.5: per-group MLS-state snapshot.
--
-- Difference from `mls_state` (per-credential): a group is addressed by `group_id` and
-- contains the epoch and a previous_membership flag for UX distinction of rejoin vs
-- fresh-join (F11). One identity may be in N groups ⇒ a separate
-- table is needed, not a composite key on top of `mls_state`.
--
-- `blob` = bytes sealed under `min-ratchet::Session::snapshot()` under Tier-2
-- device-DEK + HKDF domain `min-ratchet-group-state-v1` (separated by domain
-- from `mls_state` MLS_STATE_DOMAIN; compromise of one blob does not allow
-- reading another even under the same DEK).
--
-- `version` — monotonic CAS counter (rollback-detect, as in mls_state).
--
-- `epoch` — denormalized for fast queries without unsealing the blob
-- (e.g. "is there fresher state in the group than epoch=N?").
--
-- `previous_membership` — 0=fresh-join (never was in the group),
-- 1=left/removed (a rejoin label is needed in the UI on the next Welcome).
CREATE TABLE IF NOT EXISTS mls_groups (
    group_id            BLOB    PRIMARY KEY,
    credential_pk       BLOB    NOT NULL,
    blob                BLOB    NOT NULL,
    version             INTEGER NOT NULL,
    epoch               INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    previous_membership INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_mls_groups_cred ON mls_groups (credential_pk);
