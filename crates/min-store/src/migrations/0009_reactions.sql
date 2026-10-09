-- min-store schema v9: MSGR-REACT — emoji reactions (2-slot per-msg).
--
-- 1:1 chat: both participants may react to one message, and the author
-- may also self-react (Telegram parity). A single last-writer-wins slot would
-- lose one of the two reactions ⇒ two columns per table:
--   - reaction_mine_*    — this device's reaction (mine)
--   - reaction_theirs_*  — the other side's reaction (peer)
-- Direction-relative (same names on inbox+outbox; who counts as mine vs
-- theirs is decided by the direction of application, not by the table):
--   inbox.reaction_mine     = my reaction to the peer's message
--   inbox.reaction_theirs   = the peer's self-react on their own message
--   outbox.reaction_mine    = self-react on my own message
--   outbox.reaction_theirs  = the peer's reaction to my message
--
-- *_emoji TEXT — UTF-8 string (≤32B/8chars cap in min-lxmf). NULL =
-- not reacted / cleared. Wire shape (min-lxmf): pair min:react_t+react_e;
-- an empty emoji string = semantic unreact (distinguishable on the wire from no
-- reaction; the client applies it as a clearing setter). At the store level
-- unification: both never-set and cleared ⇒ NULL column.
--
-- *_at_ms INTEGER — wall-clock moment the reaction was applied (for UI: 'X
-- reacted N s ago' + LWW tie-breaker if we ever support multiple emoji per
-- slot). NULL iff *_emoji NULL.
--
-- Reactions are plaintext (like read_at_ms, lxmf_timestamp_f64): an emoji by itself
-- is not secret content; SEC-1 Tier-2 seals only title/content.

ALTER TABLE inbox  ADD COLUMN reaction_mine_emoji    TEXT;
ALTER TABLE inbox  ADD COLUMN reaction_mine_at_ms    INTEGER;
ALTER TABLE inbox  ADD COLUMN reaction_theirs_emoji  TEXT;
ALTER TABLE inbox  ADD COLUMN reaction_theirs_at_ms  INTEGER;
ALTER TABLE outbox ADD COLUMN reaction_mine_emoji    TEXT;
ALTER TABLE outbox ADD COLUMN reaction_mine_at_ms    INTEGER;
ALTER TABLE outbox ADD COLUMN reaction_theirs_emoji  TEXT;
ALTER TABLE outbox ADD COLUMN reaction_theirs_at_ms  INTEGER;
