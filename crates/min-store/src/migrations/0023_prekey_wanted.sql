-- BUNDLE-B-LAZY-PULL: намерение «мне понадобится офлайн пре-ключ этого пира».
--
-- Часть Б PQ-бандла (4963 Б) нужна РОВНО одному потребителю — запечатыванию
-- офлайн-конверта (`known_dest_prekey` → `offline_target`). Тянет её тот, кто
-- СОБИРАЕТСЯ писать; тому, кто лишь проверяет подпись входящего, она не нужна
-- никогда. Эта таблица и хранит «собираюсь».
--
-- Почему отдельная таблица, а не колонка в `known_destinations`:
--   1. намерение появляется РАНЬШЕ записи о пире — QR-add несёт один
--      `dest_hash`, ключей ещё нет, а `known_destinations.identity_pub`
--      NOT NULL;
--   2. hybrid-ветка `known_dest_upsert` — `INSERT OR REPLACE`, то есть
--      DELETE+INSERT: колонка обнулялась бы при КАЖДОЙ привязке бандла,
--      ровно тем же способом, каким когда-то терялся `mlkem_prekey`.
CREATE TABLE IF NOT EXISTS prekey_wanted (
    dest_hash    BLOB PRIMARY KEY,
    marked_at_ms INTEGER NOT NULL
);
