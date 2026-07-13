-- min-store schema v19: PQ-BODY-1 P3-C — статический ML-KEM-1024 офлайн
-- пре-ключ пира (1568B), извлечённый из announce-профиля (v2, `profile.rs`).
-- NULL = пир объявил legacy/v1 announce (нет офлайн PQ-пути) либо ещё не
-- анонсировался. Публичный ключ: отправитель по нему запечатывает офлайн
-- PQ-конверт, приватная decapsulation-часть остаётся на устройстве получателя.
ALTER TABLE known_destinations ADD COLUMN mlkem_prekey BLOB;
