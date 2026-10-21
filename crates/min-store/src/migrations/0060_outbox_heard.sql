-- TASK-426: the "heard" receipt (`min:heard`). The peer names each voice
-- note of ours it started to play by its LXMF stamp; the outbox row of that
-- voice gets `heard_at_ms` = when the receipt was applied here. NULL = not
-- heard yet, which the chat shows as a dot on our voice bubble.
--
-- A column of its own, not `read_at_ms`: a chat is read without listening,
-- and the two marks clear apart. Plain INTEGER, as `read_at_ms`: the moment a
-- receipt came is no secret beside the stamp it names.

ALTER TABLE outbox ADD COLUMN heard_at_ms INTEGER;

-- Our voice notes sent before this version could never be reported heard:
-- NULL there is "unknown", not "not heard", and would put the dot on every
-- old voice of the history. They are marked; a voice sent from now on
-- starts NULL. The value is the row's own send time, not the moment of the
-- migration: nothing reads it but the NULL test, and the send time keeps
-- the migration free of a wall clock, so it marks the same rows the same
-- way on every device and in every replay.
UPDATE outbox SET heard_at_ms = created_at_ms WHERE voice = 1;

-- The other side: an incoming voice note gets `heard_at_ms` the first time
-- the user starts it (`Store::inbox_mark_heard`), and the receipt goes only
-- on that NULL → value step: the peer learns of a voice heard once, never
-- of a replay. The incoming voices stored before this version are marked
-- now: unknown counts as reported, else the first replay after the update
-- would tell the peer of a voice heard long ago. Marked by the receive time
-- for the reason above.
ALTER TABLE inbox ADD COLUMN heard_at_ms INTEGER;
UPDATE inbox SET heard_at_ms = received_at_ms WHERE voice = 1;
