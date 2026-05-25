-- min-store schema v10: ROSTER — owner-managed roster primitive под MSGR-CHANNEL
-- и MSGR-GROUP (collapse в один primitive, отличающийся policy).
--
-- `rosters` хранит каждую группу/канал, в которой устройство участвует
-- (owned или joined). `roster_members` — pubkey-список членов с role.
--
-- Дизайн-решения:
--   - `roster_id` BLOB 16B = `truncated_hash(owner_identity[..32_x25519] || created_at_be8)`,
--     контент-адресуем (одинаковый owner+момент → один id), приходит в invite-uri.
--   - `owner_identity` / `member_identity` 64B = X25519 pub (32) || Ed25519 pub (32),
--     полный `PublicIdentity::to_bytes()`. ОБЕ половины нужны: Ed25519 для подписей
--     (invite-sig, MSGR-VERIFY), X25519 для per-member encryption (CHANNEL fan-out
--     LXMF к member'у). Хранить только Ed25519 было бы wrong — кривые разные,
--     X25519 не выводится.
--   - `name` sealed (SEC-1 Tier-2) — имя группы/канала это PII, не должно быть
--     plaintext на диске после lock.
--   - `policy = channel|group` различает кто может постить:
--     channel = only owner (fan-out broadcast), group = members_can_post (MLS).
--   - `my_role = owner|admin|member` — быстрый filter без JOIN на members,
--     зеркало роли текущего устройства в roster_members.
--   - members separate table + FK CASCADE — удаление roster снимает всех.
--
-- Role/policy whitelist via Rust enum mapping; SQL CHECK здесь — second-line
-- defence (защита от прямой записи), primary — caller-side enum через `as_sql`.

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
