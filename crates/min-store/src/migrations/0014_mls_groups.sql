-- GROUP-FS F0.5: per-group MLS-state snapshot.
--
-- Отличие от `mls_state` (per-credential): группа адресуется `group_id` и
-- содержит epoch + previous_membership-флаг для UX-различения rejoin vs
-- fresh-join (F11). Один identity может быть в N группах ⇒ нужна отдельная
-- таблица, а не композитный ключ поверх `mls_state`.
--
-- `blob` = sealed bytes of `min-ratchet::Session::snapshot()` под Tier-2
-- device-DEK + HKDF domain `min-ratchet-group-state-v1` (отделён доменом
-- от `mls_state` MLS_STATE_DOMAIN; компрометация одного blob'а не даёт
-- прочитать другой даже на том же DEK).
--
-- `version` — monotonic CAS counter (rollback-detect, как в mls_state).
--
-- `epoch` — денормализован для быстрых query без unseal'а blob'а
-- (например, «есть ли в группе свежее состояние чем epoch=N?»).
--
-- `previous_membership` — 0=fresh-join (никогда не был в группе),
-- 1=ушёл/исключили (нужна rejoin-метка в UI при следующем Welcome).
-- См. plans/group-fs-mls.md §UX.
CREATE TABLE IF NOT EXISTS mls_groups (
    group_id            BLOB    PRIMARY KEY,
    credential_pk       BLOB    NOT NULL,
    blob                BLOB    NOT NULL,
    version             INTEGER NOT NULL,
    epoch               INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    previous_membership INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_mls_groups_cred ON mls_groups (credential_pk);
