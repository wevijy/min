-- The owner-only channel is no longer a
-- roster policy; channels live in `min.channel`. Rows of the old
-- policy go, and their members, posts and blocks with them (ON DELETE
-- CASCADE). Group rosters are untouched. The CHECK on `policy` keeps
-- 'channel' only because SQLite cannot alter a CHECK in place.
--
-- TASK-303 (STORE1-10): irreversible, no snapshot. The channel rosters and
-- their posts are gone for good; the decision was taken before there were
-- users, and channels were recreated in `min.channel`.

DELETE FROM rosters WHERE policy = 'channel';
