-- min-store schema v25: `F4-PREJOIN-STATE-NOT-PERSISTED` — снимок pre-join
-- состояния `GroupRegistry` (всё, что происходит ДО вступления в группу).
--
-- Зачем. Вступившие группы рестарт переживают (`mls_groups` + v14), а pre-join
-- состояние жило только в RAM. Дороже всех singleton-`Identity`: в её
-- openmls-провайдере оседают **приватные init-key** всех выданных нами
-- KeyPackage'ей. Отдал KeyPackage → рестарт → приехавший Welcome не
-- декодируется («No matching key package was found in the key store»), и
-- приглашение умирает МОЛЧА — приглашающий уже провернул epoch и считает нас
-- членом. Замер до правки: `prejoin_persist.rs` падал ровно так.
--
-- Почему отдельная таблица, а не строка в `mls_state`. `mls_state`
-- сканируется `mls_state_find_by_marker` по 24-байтному маркеру из
-- НЕаутентифицированного LinkRequest (см. `0024`). Класть туда строку с
-- другой семантикой значило бы подмешивать её в этот lookup; своя таблица —
-- одна строка на identity и ноль пересечений.
--
-- `blob` — sealed под Tier-2 device-DEK с собственным HKDF-доменом
-- `min-group-prejoin-v1` (изоляция от `min-ratchet-state-v1` и
-- `min-ratchet-group-state-v1`: извлечённый blob нельзя подставить как снимок
-- другого слоя). `version` — monotonic, как у `mls_state`: снимок пишется
-- write-through после каждой операции, порождающей приватный материал.
--
-- Запертый DEK (`SEC-9`) на записи даёт `Err(Locked)`, и это НЕ ошибка
-- вызывающего: RAM остаётся авторитетным источником, персистентность —
-- best-effort. См. `GroupRegistry::persist_prejoin` (fail-soft).
CREATE TABLE IF NOT EXISTS group_prejoin (
    credential_pk BLOB PRIMARY KEY,
    blob          BLOB    NOT NULL,
    version       INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
