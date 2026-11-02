-- TASK-553: what the user was typing, per chat, so it survives leaving the
-- screen, the app lock and the death of the process. The text and the reply
-- the draft answers are sealed cells (`drafts.text`, `drafts.reply`) inside
-- the SQLCipher file, like every message body.
--
-- `kind` names the chat family (1 = 1:1, 2 = group, 3 = channel) and `chat`
-- its address bytes, so forgetting a contact deletes its draft by key.
-- `reply` is opaque to the store: the UI encodes the quote and its target.
-- An empty draft is no row.

CREATE TABLE drafts (
    kind          INTEGER NOT NULL,
    chat          BLOB    NOT NULL,
    text          BLOB    NOT NULL,
    reply         BLOB,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (kind, chat)
);
