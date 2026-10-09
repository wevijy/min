-- min-store schema v20: MSGR-DELIVERY — reliable 1-1 delivery (SIM-FIND-8).
--
-- Problem: the secure path (default since PQ-BODY-1 P1b) inserted an outbox row with
-- `payload = &[]` as a "marker" and immediately promoted it to in_flight. No bytes
-- for re-sending were kept ⇒ a message sent into the peer's offline window
-- was lost silently (simulation churn_direct: 45/45 lost, status
-- forever `Sending`). Here are the columns that make a retry possible.
--
-- WHY NOT sealed (unlike content/title/reply_quote/attachments):
-- `retry_frame` is an MLS `PrivateMessage` (output of `Session::encrypt`), i.e.
-- already ciphertext that only the recipient's ratchet can open. Sealed-
-- columns are readable only with the device DEK unlocked, and "Redelivery in
-- the background" (decision 2026-07-25) must work when the app is
-- minimized, when the DEK is locked. Storing ciphertext in the open adds no
-- at-rest surface: `dest_hash` in this same table is already plain.
-- Rebuilding the link wrapper (`wrap_for_ratchet`) needs no key — it is
-- done on the current Link at the moment of retry.
--
-- `retry_flags` — wrapper flags (F_MLS_APP_MESSAGE) in the same byte that
-- travels cleartext in the wrapper; keeping them alongside is cheaper than rebuilding.
--
-- `msg_hash` — 16-byte `truncated_hash(lxmf_wire)`, the key for matching an
-- incoming delivery ACK to a row. Both sides compute it from the same
-- signed LXMF wire ⇒ sending the hash itself in the ACK is enough.
-- NOT reusing `proof_index`: its PROOF_TTL_MS = 5 minutes, while the queue
-- lives up to 7 days.

ALTER TABLE outbox ADD COLUMN retry_frame BLOB;
ALTER TABLE outbox ADD COLUMN retry_flags INTEGER;
ALTER TABLE outbox ADD COLUMN msg_hash    BLOB;

CREATE INDEX IF NOT EXISTS idx_outbox_msg_hash ON outbox(msg_hash);
