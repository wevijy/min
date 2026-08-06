-- min-store schema v11: ROSTER R-S4 — persistence channel-постов.
--
-- Цена: посты переживают рестарт (UI-4); пред-V11 они жили только в RAM
-- NodeViewModel.channelPosts, только live. Дизайн-решения:
--   - Отдельная таблица (НЕ inbox/outbox) — DM-thread их и так не должна
--     видеть (C-S2 fix); смешение схем тогда сделало бы фильтрацию
--     повсюду. Roster history живёт изолированно.
--   - `roster_id` BLOB(16) + FK CASCADE: удаление roster через
--     `roster_delete` каскадно снимет посты (зеркало roster_members).
--   - `source_hash` ADDRESS_LEN (24B) = dest_hash отправителя (=sender-verified C-S2);
--     для channel-policy всегда == owner; для group-policy (future G-S1)
--     ∈ members.
--   - `lxmf_timestamp_f64` REAL — wire-ts отправителя (для chronological
--     sort через рестарты). `received_at_ms` INTEGER — wallclock приёма
--     для UI «N сек назад».
--   - `content` sealed (SEC-1 Tier-2) — text постов = PII; те же
--     `seal_with`/`open_with` примитивы что для inbox.
--   - `lxmf_timestamp_f64`+`source_hash` UNIQUE = dedup на ретрансмиты
--     (один post fan-out'нутый дважды через разные пути не дублируется
--     в roster-view). Та же стратегия что MSGR-REACT lxmf_ts cursor.

CREATE TABLE roster_posts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    roster_id           BLOB    NOT NULL,
    source_hash         BLOB    NOT NULL,
    content             BLOB    NOT NULL,
    lxmf_timestamp_f64  REAL    NOT NULL,
    received_at_ms      INTEGER NOT NULL,
    UNIQUE (roster_id, source_hash, lxmf_timestamp_f64),
    FOREIGN KEY (roster_id) REFERENCES rosters(roster_id) ON DELETE CASCADE
);

CREATE INDEX idx_roster_posts_roster_ts ON roster_posts(roster_id, lxmf_timestamp_f64);
