-- min-store schema v5: MSGR-EPHEMERAL — TTL «исчезающих» сообщений.
--
-- expires_at_ms — абсолютный unix-ms, после которого строка подлежит
-- удалению (sweep). NULL = не истекает (обычное сообщение). Семантика
-- источника таймера: outbox = created_at_ms + ttl (from-send, своя
-- копия), inbox = received_at_ms + ttl (from-received, копия получателя)
-- — заполняется в последующих слайсах (E1b send-path / E2 LXMF-wire).
--
-- Это lifecycle-метадата, НЕ чувствительный контент → plaintext (как
-- received_at_ms/created_at_ms), вне SEC-1 Tier-2 sealing. Secure-delete:
-- SEC-1 Tier-2 уже запечатал content/title под Keystore-DEK, поэтому
-- DELETE без VACUUM корректен для модели угроз (free-page-ciphertext
-- нечитаем без Keystore-ключа); VACUUM не нужен (частый ANR-источник).

ALTER TABLE outbox ADD COLUMN expires_at_ms INTEGER;
ALTER TABLE inbox  ADD COLUMN expires_at_ms INTEGER;

-- Партиал-индексы: sweep сканирует только строки с заданным TTL.
CREATE INDEX idx_outbox_expiry ON outbox(expires_at_ms)
    WHERE expires_at_ms IS NOT NULL;
CREATE INDEX idx_inbox_expiry ON inbox(expires_at_ms)
    WHERE expires_at_ms IS NOT NULL;
