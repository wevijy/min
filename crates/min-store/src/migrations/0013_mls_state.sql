-- A-S1-persist S2: MLS-state snapshot per credential.
--
-- `blob` = sealed bytes of `min-ratchet::Identity::serialize_state()` under
-- Tier-2 device-DEK + HKDF domain `min-ratchet-state-v1` (separated from
-- the other store blobs by cryptographic isolation under one DEK).
--
-- `version` — monotonic counter. On save it is strictly `new = current + 1`. The caller
-- may pass `expected_version` for a CAS-like atomic check (rollback-
-- detect: an attempt to overwrite v=5 from base=v=3 → reject).
--
-- `credential_pk` — Ed25519 pubkey bytes (usually 32B) → 1 row per identity.
CREATE TABLE IF NOT EXISTS mls_state (
    credential_pk BLOB PRIMARY KEY,
    blob          BLOB    NOT NULL,
    version       INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
