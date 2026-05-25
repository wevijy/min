-- A-S1-persist S2: MLS-state snapshot per credential.
--
-- `blob` = sealed bytes of `min-ratchet::Identity::serialize_state()` под
-- Tier-2 device-DEK + HKDF domain `min-ratchet-state-v1` (отделён от
-- остальных store-blob'ов криптографической изоляцией одним DEK).
--
-- `version` — monotonic counter. На save строго `new = current + 1`. Caller
-- может передать `expected_version` для CAS-like atomic check (rollback-
-- detect: попытка перезаписать v=5 с base=v=3 → reject).
--
-- `credential_pk` — байты Ed25519-pubkey (32B обычно) → 1 row per identity.
CREATE TABLE IF NOT EXISTS mls_state (
    credential_pk BLOB PRIMARY KEY,
    blob          BLOB    NOT NULL,
    version       INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
