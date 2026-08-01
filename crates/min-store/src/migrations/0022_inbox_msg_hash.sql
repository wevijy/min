-- PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: дедуп входящих 1-1 по `msg_hash`.
--
-- `msg_hash` = `truncated_hash(подписанный LXMF-wire)` — ровно тот ключ, по
-- которому отправитель сопоставляет delivery-ACK со строкой очереди
-- (`outbox.msg_hash`). Одно и то же сообщение, доехавшее двумя путями (прямая
-- пересылка delivery-тика при потерянном ACK; прямая доставка + офлайн-конверт
-- через propagation-ноду), даёт БАЙТ-ИДЕНТИЧНЫЙ wire — `lxmf_timestamp`
-- фиксируется один раз на сообщение, а Ed25519 детерминирован, — то есть и
-- одинаковый `msg_hash`.
--
-- Индекс частичный (`WHERE msg_hash IS NOT NULL`): строки, записанные до этой
-- миграции, и любые будущие пути без хэша остаются вне дедупа, а не
-- схлопываются друг с другом в одну «NULL-строку».
--
-- Прецедент того же лечения рядом: channel-post'ы дедуплятся
-- `UNIQUE(roster_id, source_hash, lxmf_ts)` + `INSERT OR IGNORE`
-- (`roster_post_insert`).

ALTER TABLE inbox ADD COLUMN msg_hash BLOB;

CREATE UNIQUE INDEX idx_inbox_msg_hash ON inbox(msg_hash) WHERE msg_hash IS NOT NULL;
