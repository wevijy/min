-- min-store schema v4: LXMF Propagation Node — store-and-forward очередь.
--
-- MVP-scope (Reticulum Шаг 4.5): client→single-node delivery + client-pull.
-- Node-to-node peering требует RNS Resource (gap-G6, не реализован) → отложено;
-- поэтому handled/unhandled_peers reference-полей здесь НЕТ (они для peering).
--
-- Поля (Explore-выверено по markqvist/LXMF LXMRouter.py):
--   transient_id   — RNS.Identity.full_hash(lxmf_bytes); естественный dedup-ключ
--                    (PRIMARY KEY → INSERT OR IGNORE идемпотентен при ре-доставке).
--   dest_hash      — destination получателя (16B); per-dest группировка для pull.
--   payload        — сырые байты LXMF-сообщения (как пришли по Link).
--   received_at_ms — локальное время приёма (epoch ms; база TTL = MESSAGE_EXPIRY 30д).
--   msg_size       — размер payload в байтах (учёт лимитов; PROPAGATION_LIMIT 256KB).
--   stamp_value    — распарсенное значение stamp-PoW; NULL если stamp отсутствует.
--                    Хранится ВСЕГДА (SEC-2): enforcement = policy-флаг позже.

CREATE TABLE propagation_queue (
    transient_id    BLOB    PRIMARY KEY,
    dest_hash       BLOB    NOT NULL,
    payload         BLOB    NOT NULL,
    received_at_ms  INTEGER NOT NULL,
    msg_size        INTEGER NOT NULL,
    stamp_value     INTEGER
);
CREATE INDEX idx_propq_dest     ON propagation_queue(dest_hash);
CREATE INDEX idx_propq_received ON propagation_queue(received_at_ms);
