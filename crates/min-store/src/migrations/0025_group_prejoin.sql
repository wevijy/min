-- min-store schema v25: `F4-PREJOIN-STATE-NOT-PERSISTED` — snapshot of the pre-join
-- state of `GroupRegistry` (everything that happens BEFORE joining a group).
--
-- Why. Groups that were joined survive a restart (`mls_groups` + v14), but the pre-join
-- state lived only in RAM. It is more costly than the singleton `Identity`: its
-- openmls provider holds the **private init keys** of all the
-- KeyPackages we issued. KeyPackage given out → restart → an arriving Welcome does not
-- decode ("No matching key package was found in the key store"), and
-- the invitation dies SILENTLY — the inviter has already advanced the epoch and counts us
-- as a member. Measurement before the fix: `prejoin_persist.rs` failed exactly that way.
--
-- Why a separate table rather than a row in `mls_state`. `mls_state`
-- is scanned by `mls_state_find_by_marker` on the 24-byte marker from
-- an UNAUTHENTICATED LinkRequest (see `0024`). Putting a row with
-- different semantics there would mix it into that lookup; a table of its own is
-- one row per identity and zero overlaps.
--
-- `blob` — sealed under the Tier-2 device-DEK with its own HKDF domain
-- `min-group-prejoin-v1` (isolated from `min-ratchet-state-v1` and
-- `min-ratchet-group-state-v1`: an extracted blob cannot be substituted as a snapshot
-- of another layer). `version` is monotonic, as in `mls_state`: the snapshot is written
-- write-through after every operation that produces private material.
--
-- A locked DEK (`SEC-9`) on write yields `Err(Locked)`, and this is NOT an error
-- of the caller: RAM remains the authoritative source, and persistence is
-- best-effort. See `GroupRegistry::persist_prejoin` (fail-soft).
CREATE TABLE IF NOT EXISTS group_prejoin (
    credential_pk BLOB PRIMARY KEY,
    blob          BLOB    NOT NULL,
    version       INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
