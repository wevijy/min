-- TASK-165 (CHANNEL-OLD-WIRE-RETIRE): the owner-only channel is no longer a
-- roster policy; channels live in `min.channel` (TASK-164). Rows of the old
-- policy go, and their members, posts and blocks with them (ON DELETE
-- CASCADE). Group rosters are untouched. The CHECK on `policy` keeps
-- 'channel' only because SQLite cannot alter a CHECK in place.

DELETE FROM rosters WHERE policy = 'channel';
