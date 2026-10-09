-- min-store schema v11: ROSTER R-S4 — persistence of channel posts.
--
-- Cost: posts survive a restart (UI-4); pre-V11 they lived only in RAM
-- NodeViewModel.channelPosts, live only. Design decisions:
--   - Separate table (NOT inbox/outbox) — a DM thread must not see them
--     anyway (C-S2 fix); mixing schemas would have made filtering
--     needed everywhere. Roster history lives in isolation.
--   - `roster_id` BLOB(16) + FK CASCADE: deleting a roster via
--     `roster_delete` cascades and removes its posts (mirror of roster_members).
--   - `source_hash` ADDRESS_LEN (24B) = sender's dest_hash (=sender-verified C-S2);
--     for channel policy always == owner; for group policy (future G-S1)
--     ∈ members.
--   - `lxmf_timestamp_f64` REAL — the sender's wire ts (for chronological
--     sort across restarts). `received_at_ms` INTEGER — receive wall clock
--     for the UI "N sec ago".
--   - `content` sealed (SEC-1 Tier-2) — post text is PII; the same
--     `seal_with`/`open_with` primitives as for inbox.
--   - `lxmf_timestamp_f64`+`source_hash` UNIQUE = dedup of retransmits
--     (one post fanned out twice via different paths is not duplicated
--     in the roster view). Same strategy as the MSGR-REACT lxmf_ts cursor.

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
