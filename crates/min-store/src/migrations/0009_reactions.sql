-- min-store schema v9: MSGR-REACT — emoji-реакции (2-slot per-msg).
--
-- 1:1 chat: оба участника могут реагировать на одно сообщение, причём
-- автор тоже может self-react (Telegram-parity). Один слот last-writer-
-- wins потерял бы одну из двух реакций ⇒ две колонки на каждую таблицу:
--   - reaction_mine_*    — реакция текущего устройства (моя)
--   - reaction_theirs_*  — реакция другой стороны (peer)
-- Direction-relative (одинаковые имена на inbox+outbox; кто «mine» vs
-- «theirs» определяется направлением применения, а не таблицей):
--   inbox.reaction_mine     = моя реакция на сообщение peer'а
--   inbox.reaction_theirs   = self-react peer'а на собственное сообщение
--   outbox.reaction_mine    = self-react на моё собственное сообщение
--   outbox.reaction_theirs  = реакция peer'а на моё сообщение
--
-- *_emoji TEXT — UTF-8 строка (≤32B/8chars cap в min-lxmf). NULL =
-- «не реагировал/снято». Wire shape (min-lxmf): пара min:react_t+react_e;
-- пустая строка emoji = семантический unreact (по wire отличимо от «нет
-- реакции» — клиент применяет как clearing setter). На уровне store
-- унификация: и «не было», и «снято» оба ⇒ NULL колонка.
--
-- *_at_ms INTEGER — wall-clock момент применения реакции (для UI: «X
-- отреагировал N сек назад» + LWW-tie-breaker если когда-то поддержим
-- множественные emoji на слот). NULL ⇔ *_emoji NULL.
--
-- Реакции — plaintext (как read_at_ms, lxmf_timestamp_f64): emoji сам по
-- себе не secret-content; SEC-1 Tier-2 запечатывает только title/content.

ALTER TABLE inbox  ADD COLUMN reaction_mine_emoji    TEXT;
ALTER TABLE inbox  ADD COLUMN reaction_mine_at_ms    INTEGER;
ALTER TABLE inbox  ADD COLUMN reaction_theirs_emoji  TEXT;
ALTER TABLE inbox  ADD COLUMN reaction_theirs_at_ms  INTEGER;
ALTER TABLE outbox ADD COLUMN reaction_mine_emoji    TEXT;
ALTER TABLE outbox ADD COLUMN reaction_mine_at_ms    INTEGER;
ALTER TABLE outbox ADD COLUMN reaction_theirs_emoji  TEXT;
ALTER TABLE outbox ADD COLUMN reaction_theirs_at_ms  INTEGER;
