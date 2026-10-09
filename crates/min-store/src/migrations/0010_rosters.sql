-- min-store schema v10: ROSTER — owner-managed roster primitive under MSGR-CHANNEL
-- and MSGR-GROUP (collapsed into one primitive that differs by policy).
--
-- `rosters` stores each group/channel in which the device participates
-- (owned or joined). `roster_members` is the pubkey list of members with role.
--
-- Design decisions:
--   - `roster_id` BLOB 16B = `truncated_hash(owner_identity[..32_x25519] || created_at_be8)`,
--     content-addressed (same owner+moment → same id), delivered in the invite-uri.
--   - `owner_identity` / `member_identity` 64B = X25519 pub (32) || Ed25519 pub (32),
--     the full `PublicIdentity::to_bytes()`. BOTH halves are needed: Ed25519 for signatures
--     (invite-sig, MSGR-VERIFY), X25519 for per-member encryption (CHANNEL fan-out
--     LXMF to the member). Storing only Ed25519 would be wrong — the curves differ,
--     X25519 cannot be derived from it.
--   - `name` sealed (SEC-1 Tier-2): the group/channel name is PII and must not be
--     plaintext on disk after lock.
--   - `policy = channel|group` distinguishes who may post:
--     channel = only owner (fan-out broadcast), group = members_can_post (MLS).
--   - `my_role = owner|admin|member` — fast filter without a JOIN on members,
--     mirrors the current device's role in roster_members.
--   - members separate table + FK CASCADE: deleting a roster removes all members.
--
-- Role/policy whitelist via Rust enum mapping; the SQL CHECK here is a second-line
-- defence (guards against direct writes); the primary one is the caller-side enum via `as_sql`.

CREATE TABLE rosters (
    roster_id        BLOB    PRIMARY KEY NOT NULL,
    owner_identity   BLOB    NOT NULL,
    name             BLOB    NOT NULL,
    policy           TEXT    NOT NULL CHECK(policy IN ('channel', 'group')),
    my_role          TEXT    NOT NULL CHECK(my_role IN ('owner', 'admin', 'member')),
    created_at_ms    INTEGER NOT NULL,
    joined_at_ms     INTEGER NOT NULL
);

CREATE TABLE roster_members (
    roster_id        BLOB    NOT NULL,
    member_identity  BLOB    NOT NULL,
    role             TEXT    NOT NULL CHECK(role IN ('owner', 'admin', 'member')),
    added_at_ms      INTEGER NOT NULL,
    PRIMARY KEY (roster_id, member_identity),
    FOREIGN KEY (roster_id) REFERENCES rosters(roster_id) ON DELETE CASCADE
);

CREATE INDEX idx_roster_members_roster ON roster_members(roster_id);
