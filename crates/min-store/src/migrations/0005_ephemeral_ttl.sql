-- min-store schema v5: MSGR-EPHEMERAL, TTL for disappearing messages.
--
-- expires_at_ms is an absolute unix-ms after which the row is eligible
-- for deletion (sweep). NULL = never expires (ordinary message). Timer source
-- semantics: outbox = created_at_ms + ttl (from-send, own
-- copy), inbox = received_at_ms + ttl (from-received, recipient's copy)
-- — filled in by later slices (E1b send-path / E2 LXMF-wire).
--
-- This is lifecycle metadata, NOT sensitive content → plaintext (like
-- received_at_ms/created_at_ms), outside SEC-1 Tier-2 sealing. Secure-delete:
-- SEC-1 Tier-2 already seals content/title under the Keystore DEK, so
-- DELETE without VACUUM is correct for the threat model (free-page ciphertext
-- is unreadable without the Keystore key); VACUUM is not needed (a frequent ANR source).

ALTER TABLE outbox ADD COLUMN expires_at_ms INTEGER;
ALTER TABLE inbox  ADD COLUMN expires_at_ms INTEGER;

-- Partial indexes: sweep scans only rows with a TTL set.
CREATE INDEX idx_outbox_expiry ON outbox(expires_at_ms)
    WHERE expires_at_ms IS NOT NULL;
CREATE INDEX idx_inbox_expiry ON inbox(expires_at_ms)
    WHERE expires_at_ms IS NOT NULL;
