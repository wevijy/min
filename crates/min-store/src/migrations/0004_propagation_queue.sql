-- min-store schema v4: LXMF Propagation Node, store-and-forward queue.
--
-- MVP scope (Reticulum Step 4.5): client→single-node delivery + client-pull.
-- Node-to-node peering requires RNS Resource (gap-G6, not implemented) → deferred;
-- so there are NO handled/unhandled_peers reference fields here (they are for peering).
--
-- Fields (verified against markqvist/LXMF LXMRouter.py):
--   transient_id   — RNS.Identity.full_hash(lxmf_bytes); natural dedup key
--                    (PRIMARY KEY → INSERT OR IGNORE is idempotent on redelivery).
--   dest_hash      — recipient destination (16B); per-dest grouping for pull.
--   payload        — raw LXMF message bytes (as received over the Link).
--   received_at_ms — local receive time (epoch ms; TTL base = MESSAGE_EXPIRY 30d).
--   msg_size       — payload size in bytes (limit accounting; PROPAGATION_LIMIT 256KB).
--   stamp_value    — parsed stamp-PoW value; NULL if no stamp is present.
--                    Always stored (SEC-2): enforcement is a policy flag, later.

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
