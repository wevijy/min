-- min-store schema v12: MSGR-EDITDEL — edit + delete сообщений (Batch A).
--
-- Author может редактировать/удалять свои отправленные сообщения; в outbox
-- (своя копия) и в inbox получателя (зеркало) идёт apply через meta-msg
-- min:edit_t/_c (pair) или min:del_t (single) — паттерн MSGR-REACT.
--
-- Колонки direction-relative (одинаковые имена на обеих таблицах):
--   - edit_at_ms       — wallclock когда был apply edit (LWW tie-breaker)
--   - edit_content     — UTF-8 текст после edit (NULL = «не редактировалось»);
--                        UPDATE прежней `content`-колонки бы потерял оригинал;
--                        отдельная колонка ⇒ UI может показать «(ред.)» лейбл
--                        без второго round-trip к диску за оригиналом.
--   - deleted_at_ms    — wallclock когда был apply delete (NOT NULL ⇒ удалено).
--                        Сама row остаётся (для UI «удалено» placeholder и
--                        proof-history); `content` НЕ затирается (carry — можно
--                        сделать tombstone-wipe позже).
--
-- LWW (last-writer-wins) tie-breaker: edit_at_ms / deleted_at_ms монотонно
-- возрастают; setter принимает только >= существующего. Запоздалая
-- ретрансмиссия (older edit) → no-op.
--
-- Edit на deleted-row → no-op (deleted state final).

ALTER TABLE inbox  ADD COLUMN edit_at_ms     INTEGER;
ALTER TABLE inbox  ADD COLUMN edit_content   BLOB;
ALTER TABLE inbox  ADD COLUMN deleted_at_ms  INTEGER;
ALTER TABLE outbox ADD COLUMN edit_at_ms     INTEGER;
ALTER TABLE outbox ADD COLUMN edit_content   BLOB;
ALTER TABLE outbox ADD COLUMN deleted_at_ms  INTEGER;
