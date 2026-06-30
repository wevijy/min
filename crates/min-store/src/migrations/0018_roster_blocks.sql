-- min-store schema v18: A-S4-group-wire S3 — per-roster block-список для
-- owner-only модерации канала (модель A).
--
-- Контекст: channel-post (модель A) ретранслируется owner'ом членам через
-- `prepare_relay_packets` (node.rs). D4 (decided 2026-06-30): owner блокирует
-- автора ДО re-fan-out. Block-список — owner-side, per-roster (≠ MLS-group
-- member-block из GROUP-ROLES S6c, который живёт в group-blob: разные модели,
-- D1 их не объединяет).
--
-- Дизайн-решения:
--   - `blocked_identity` BLOB(32) = 32B Ed25519 verifying-key автора =
--     канон `rel_from` (A-S4-group-wire S2.5). prepare_relay_packets уже
--     декодит rel_from в 32B Ed25519 и матчит против member_identity[32..64];
--     block-check сверяет тот же ключ ⇒ ноль рассогласования ширины.
--   - PK(roster_id, blocked_identity) — idempotent block (повторный
--     INSERT OR IGNORE no-op), быстрый is_blocked-lookup по PK.
--   - FK CASCADE на rosters — удаление roster снимает блок-список (зеркало
--     roster_members / roster_posts).
--   - `blocked_at_ms` INTEGER — wallclock для UI «заблокирован N назад» и
--     потенциального LWW при будущей admin-sync (post-v1, D4).
--   - НЕ sealed: blocked_identity = публичный Ed25519-ключ (не PII сверх
--     того, что уже plaintext в roster_members.member_identity).

CREATE TABLE roster_blocks (
    roster_id        BLOB    NOT NULL,
    blocked_identity BLOB    NOT NULL,
    blocked_at_ms    INTEGER NOT NULL,
    PRIMARY KEY (roster_id, blocked_identity),
    FOREIGN KEY (roster_id) REFERENCES rosters(roster_id) ON DELETE CASCADE
);

CREATE INDEX idx_roster_blocks_roster ON roster_blocks(roster_id);
