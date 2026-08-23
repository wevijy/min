-- A5-HOLD-NOT-DURABLE-ACROSS-RESTART: придержанное переживает рестарт узла.
--
-- Две очереди «ждём, пока станет чем шифровать / чем проверять» жили только в
-- ОЗУ, локалями цикла узла. Рестарт уносил обе, не пройдя ни через один из
-- четырёх счётчиков потери, — то есть молча. Исходящая при этом уже показана
-- пользователю как `Queued` («не ушло, но и не потеряно»), и рестарт делал эту
-- надпись ложью.
--
-- Таблиц ДВЕ, а не одна с колонкой-дискриминатором: направления разные, сроки
-- годности разные (исходящее — час, входящее — 480 с), и разбираются они по
-- разным событиям. Одна таблица на два wire-типа — это ровно приём, заведённый
-- в бэклоге как дефект `OUTBOX-PAYLOAD-KIND`.
--
-- Ширины адреса здесь НЕТ намеренно. В проекте она уже дважды оказывалась
-- литералом внутри SQL, которого компилятор не читает, и сторож
-- (`migration_width_literal_tests`) именует охраняемые миграции ПОИМЁННО —
-- новая прошла бы мимо него. Ширину держит тип `[u8; ADDRESS_LEN]` в Rust-API
-- этих таблиц: смена ширины заставит компилятор перечислить сайты сам.

CREATE TABLE blocked_sends_spool (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    dest_hash BLOB    NOT NULL,
    wire      BLOB    NOT NULL,
    queued_at INTEGER NOT NULL
);

-- Порядок внутри пира задаётся `id`, а не временем: две отправки одной
-- миллисекунды обязаны сохранить очерёдность. Welcome должен разбираться
-- раньше сообщения, которое им открывается.
CREATE INDEX idx_blocked_sends_spool_peer ON blocked_sends_spool (dest_hash, id);

CREATE TABLE held_inbound_spool (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    sender  BLOB    NOT NULL,
    wire    BLOB    NOT NULL,
    held_at INTEGER NOT NULL
);

CREATE INDEX idx_held_inbound_spool_sender ON held_inbound_spool (sender, id);
