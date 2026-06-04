-- FT-net4 bug-2/7: sealed inbound spool.
-- Буфер входящих, пришедших пока DEK залочен (app в фоне). Хранит непрозрачные
-- sealed-байты (identity_crypto seal-to-self на слое node) ⇒ запись/чтение НЕ
-- проходят через seal_col/DEK и работают при locked=true. Drain на foreground
-- расшифровывает identity-privkey'ом и переносит в inbox.
CREATE TABLE inbound_spool (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sealed      BLOB    NOT NULL,
    received_at INTEGER NOT NULL
);
