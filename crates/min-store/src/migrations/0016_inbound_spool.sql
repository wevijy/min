-- FT-net4 bug-2/7: sealed inbound spool.
-- Buffer for inbound messages that arrived while the DEK is locked (app in background). Stores opaque
-- sealed bytes (identity_crypto seal-to-self at the node layer) ⇒ writes/reads do NOT
-- go through seal_col/DEK and work with locked=true. Drain on foreground
-- decrypts with the identity private key and moves them to inbox.
CREATE TABLE inbound_spool (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sealed      BLOB    NOT NULL,
    received_at INTEGER NOT NULL
);
