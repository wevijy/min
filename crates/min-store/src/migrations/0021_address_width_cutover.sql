-- A1b: ширина адреса 16 → 24 байта (min_identity::ADDRESS_LEN).
--
-- Схему менять не нужно — адреса лежат в BLOB-колонках без ограничения
-- длины. Но САМИ АДРЕСА изменились: они выводятся из тех же ключей другим
-- усечением SHA-256, поэтому строка со старым адресом указывает в никуда,
-- а её чтение упало бы на `try_into()` в `[u8; ADDRESS_LEN]` — то есть узел
-- не поднялся бы на старой БД.
--
-- Удаляем РОВНО строки со старой шириной (`length(...) <> 24`), а не всё
-- подряд: миграция идемпотентна и на свежей БД не делает ничего.
--
-- Что НЕ теряется: identity-ключи (живут в файлах, не в БД) — новый адрес
-- выводится из них сам; составы ростеров (`roster_members.member_identity`
-- — полная identity, а не адрес). Что теряется: история переписки, очереди
-- и выученные пути со старыми адресами. Все они восстанавливаются из сети
-- либо пересоздаются; хранить их с мёртвыми адресами хуже, чем не хранить.

DELETE FROM inbox               WHERE length(from_hash)   <> 24;
DELETE FROM outbox              WHERE length(dest_hash)   <> 24;  -- proof_index уносится по ON DELETE CASCADE
DELETE FROM known_destinations  WHERE length(dest_hash)   <> 24
                                   OR (next_hop IS NOT NULL AND length(next_hop) <> 24);
DELETE FROM propagation_queue   WHERE length(dest_hash)   <> 24;
DELETE FROM group_inbox         WHERE length(sender)      <> 24;
DELETE FROM roster_posts        WHERE length(source_hash) <> 24;

-- Здесь адрес лежит внутри блоба и SQL его не видит: `inbound_spool` несёт
-- source_hash в запечатанной записи, а entry-blob MLS-группы — dest_hash'и
-- участников (`group_session::decode_entry_blob`). Отфильтровать нельзя,
-- поэтому чистим целиком: MLS-сессия пересоздаётся handshake'ом.
DELETE FROM inbound_spool;
DELETE FROM mls_state;
DELETE FROM mls_groups;
