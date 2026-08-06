-- min-store schema v24: A-S1-RESTORE-SCAN-PREAUTH — денормализованный
-- `StateFingerprint` (epoch + fingerprint) прямо в `mls_state`.
--
-- Зачем: responder восстановления Link'а получает от пира 24-байтный
-- `restore_marker` (epoch:8 + fingerprint:16) в НЕаутентифицированном
-- LinkRequest. До v24 сопоставление шло перебором ВСЕХ строк `mls_state` с
-- полным `unseal` + `Session::from_snapshot` на каждой — то есть 24 байта от
-- любого соседа по интерфейсу заставляли узел сделать O(N) расшифровок
-- синхронно в арме `select!`. Замер (N=256, on-disk + Tier-2 DEK): 742 мс
-- на один такой пакет, ровно 256 unseal + 256 decode, без остатка.
--
-- С этими колонками поиск — один SELECT по индексу; blob расшифровывается
-- ТОЛЬКО при попадании, а попадание требует знания 16-байтного fingerprint'а
-- (производная `epoch_authenticator` — общий секрет группы), угадать который
-- нельзя.
--
-- NULL в обеих колонках = строка записана до v24 либо blob не является
-- MLS-снимком (тестовые данные). Такая строка в lookup НЕ участвует:
-- fail-closed, инициатор откатится на vanilla-LR по таймауту. Write-through
-- в `persist_after_op` заполняет индекс при следующей же persist-операции с
-- этим пиром.
--
-- `epoch` хранится как SQLite INTEGER (i64) — на запись и на чтение
-- применяется один и тот же `as i64`-каст, поэтому u64 > i64::MAX с провода
-- даёт отрицательное значение и честно не матчит ничего.
ALTER TABLE mls_state ADD COLUMN epoch INTEGER;
ALTER TABLE mls_state ADD COLUMN fingerprint BLOB;

CREATE INDEX IF NOT EXISTS idx_mls_state_marker ON mls_state(epoch, fingerprint);
