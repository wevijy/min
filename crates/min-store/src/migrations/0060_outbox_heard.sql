-- TASK-426: the "heard" receipt (`min:heard`). The peer names each voice
-- note of ours it started to play by its LXMF stamp; the outbox row of that
-- voice gets `heard_at_ms` = when the receipt was applied here. NULL = not
-- heard yet, which the chat shows as a dot on our voice bubble.
--
-- A column of its own, not `read_at_ms`: a chat is read without listening,
-- and the two marks clear apart. Plain INTEGER, as `read_at_ms`: the moment a
-- receipt came is no secret beside the stamp it names.

ALTER TABLE outbox ADD COLUMN heard_at_ms INTEGER;
