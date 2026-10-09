-- PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: dedup of incoming 1-1 by `msg_hash`.
--
-- `msg_hash` = `truncated_hash(signed LXMF-wire)` — exactly the key by
-- which the sender matches a delivery ACK to a queue row
-- (`outbox.msg_hash`). The same message arriving by two paths (direct
-- resend of a delivery tick when the ACK was lost; direct delivery + offline envelope
-- via a propagation node) yields a BYTE-IDENTICAL wire — `lxmf_timestamp`
-- is fixed once per message, and Ed25519 is deterministic — so the same
-- `msg_hash` too.
--
-- The index is partial (`WHERE msg_hash IS NOT NULL`): rows written before this
-- migration, and any future paths without a hash, stay outside dedup instead of
-- collapsing into one "NULL row".
--
-- Precedent for the same fix nearby: channel posts are deduplicated by
-- `UNIQUE(roster_id, source_hash, lxmf_ts)` + `INSERT OR IGNORE`
-- (`roster_post_insert`).

ALTER TABLE inbox ADD COLUMN msg_hash BLOB;

CREATE UNIQUE INDEX idx_inbox_msg_hash ON inbox(msg_hash) WHERE msg_hash IS NOT NULL;
