-- PROP-SEEN-TABLE (plans/prop-peer-sync.md, step 3): the propagation node
-- remembers envelopes that left its queue by the end of their life, so the
-- same bytes coming back (a peer's echo, a replayed upload) are answered
-- `Duplicate` instead of being stored and delivered a second time.
--
-- Until now the only dedup was the live queue: once a row was deleted on the
-- recipient's proof or by the TTL-GC, nothing on the node knew it had been
-- there.
--
-- Written in exactly two places, both where a row ends its life:
--   * delete-on-proof  (Store::propagation_delete)
--   * the queue TTL-GC (Store::propagation_gc)
-- NOT on receipt (LXMF records on receipt): an envelope pushed out by the
-- queue caps is not held by the node, and remembering it would make a
-- re-upload read as accepted while the node keeps nothing.
--
-- Exactly two columns, on purpose (risk R5 of the plan): no recipient, no
-- uploader, no peer. A seized database says "this id passed here at that
-- time" and nothing about who sent it, to whom, or from which node.
--
-- Own GC by `seen_at_ms`, hence the index; the TTL lives in min-node
-- (`SEEN_TTL_MS`, twice the queue TTL).

CREATE TABLE propagation_seen (
    transient_id BLOB    PRIMARY KEY,
    seen_at_ms   INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX idx_prop_seen_at ON propagation_seen(seen_at_ms);
