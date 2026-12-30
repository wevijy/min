# Propagation nodes: store-and-forward and peer sync

Status: describes the code on `main` as of this document's commit. Where this
text and the code disagree, the code is authoritative and this text is wrong.

Related: [how Min works](../how-min-works.md) (overview),
[identity](identity.md), [link PQ upgrade](link-pq-upgrade.md).

## 1. Purpose and scope

A **propagation node** (PN) holds end-to-end-encrypted envelopes for
recipients that are offline and hands them over when the recipient appears.
Several PNs run by one operator (or by operators who trust each other) can be
configured as **peers**. Peers copy each other's queues so that a recipient
reachable through any of them gets the message.

This document specifies:

- the propagation queue, its lifetime and its eviction;
- the transient id of an envelope;
- the upload procedure and its verdict codes;
- the `seen` table, which stops re-ingest of delivered or expired envelopes;
- the per-peer cursor over a monotonic ingest sequence;
- the sender side of peer sync (side A): rounds, pages, `/offer`, body push;
- the receiver side of peer sync (side B): serving `/offer` and ingesting bodies;
- how peers are configured and learned, and the PQ channel to a peer;
- the PN announce card and the client-visible "propagation node announced"
  event;
- envelope stamps, as far as they gate storage.

Out of scope: the inner envelope cryptography (the PN never decrypts it), the
client `/get` sync protocol beyond the status codes it shares with `/offer`,
and the Link PQ upgrade itself (see [link-pq-upgrade.md](link-pq-upgrade.md)).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in
RFC 2119.

## 2. Terms

| Term | Meaning |
|---|---|
| Envelope | An opaque propagation envelope: `0xC0 ‖ version ‖ dest_hash ‖ eph_pub ‖ opaque tail [‖ delete commitment] [‖ stamp]`. The PN reads only the outer layer. |
| Mailbox | An address two people compute from the secret of their pair, a new one each day. Mail filed under it names neither of them. |
| Delete commitment | 16 bytes in a mailbox envelope: derived one-way from the key that deletes the envelope, which only its sender and its recipient know. |
| Transient id (`tid`) | The first 16 bytes of SHA-256 over the envelope bytes (section 4.1). |
| Queue | The table `propagation_queue`: envelopes held for recipients. |
| Seen table | The table `propagation_seen`: transient ids of envelopes that left the queue by delivery proof or by age. |
| `ingest_seq` | A per-node strictly increasing integer assigned to each row when it is first stored. |
| Cursor | Per peer, the highest `ingest_seq` that side A no longer needs to offer to that peer. |
| Side A | The PN that pushes its queue to a peer. |
| Side B | The PN that receives a push. Every PN plays both roles. |
| Round | One pass of side A over one page for one peer. |
| Peer session | A Link from A to B that has completed the PQ upgrade on the peer leg and whose remote end proved B's propagation identity. |
| Origin | In-memory note of which peer an envelope arrived from. |
| PN card | The `app_data` of a PN's `lxmf.propagation` announce (section 3.4). |

Addresses are 24 bytes (`min_identity::ADDRESS_LEN`).

## 3. Wire formats

All multi-byte integers are big-endian.

### 3.1 Envelope outer header (read by the PN)

| Field | Size | Meaning |
|---|---|---|
| prefix | 1 | `0xC0` (`PROPAGATION_ENVELOPE_PREFIX`) |
| version | 1 | See the table below. |
| dest_hash | 24 | The address the envelope is filed under: the recipient's own, or a mailbox. The only routing input the PN uses. |
| eph_pub | 32 | Sender's ephemeral X25519 key (opaque to the PN). |
| tail | variable | Opaque ciphertext. |
| delete commitment | 16 | Versions 7 and 8 only (`MAILBOX_DELETE_COMMIT_LEN`). |
| stamp | 32 | Versions 4 and 8 only: proof of work over all preceding bytes (section 7). |

| Version | Filed under | Stamp | Minimum length |
|---|---|---|---|
| `3` | the recipient's address | no | 58 |
| `4` | the recipient's address | yes | 90 |
| `7` | a mailbox of the pair | no | 74 |
| `8` | a mailbox of the pair | yes | 106 |

58 bytes is the fixed part before the tail
(`PROPAGATION_ENVELOPE_HEADER_LEN`). Versions `1`, `2`, `5` and `6` are retired
and MUST be rejected. A shorter buffer, a different prefix or an unknown
version MUST be rejected as `InvalidData`.

### 3.2 Upload verdict (PN to uploader)

Sent as a single Link packet encrypted under the Link's derived key, with
packet context `0x12` (`PROPAGATION_VERDICT_CONTEXT`). The context byte alone
selects the handler.

| Field | Size | Meaning |
|---|---|---|
| version | 1 | `0x01` |
| code | 1 | See table below |

The body is exactly 2 bytes (`PROP_VERDICT_LEN`). A receiver MUST ignore a
verdict whose length is not 2, whose version is not `0x01`, or whose code is
unknown. It MUST NOT guess an outcome.

| Code | Name | Meaning | Relation to LXMF |
|---|---|---|---|
| `0x01` | Accepted | Stored, or already held (duplicate). | Min-specific |
| `0x02` | QueueFull | Valid, but did not survive eviction. | Min-specific |
| `0x03` | NotAdmitted | Uploader not admitted by the admission policy. | Min-specific |
| `0xF4` | InvalidData | Envelope failed to parse. | = LXMF `ERROR_INVALID_DATA` |
| `0xF5` | InvalidStamp | Stamp missing or insufficient. | = LXMF `ERROR_INVALID_STAMP` |
| `0xF6` | Throttled | Uploader temporarily throttled. | = LXMF `ERROR_THROTTLED` |

The codes that name a condition LXMF also names use the LXMF number. Min's
own outcomes use the low range `0x01`–`0x03`, so the two ranges cannot
collide.

A node fault (a store error) produces **no verdict**. The uploader reads
silence as "retry later". A node MUST NOT send `Accepted` for an envelope it
did not store, and MUST NOT send a refusal for its own fault.

A verdict refers to the Link it arrives on, not to a transient id. The
uploader therefore MUST have at most one envelope in flight per Link.

### 3.3 `/offer` request and response (PROP-OFFER-WIRE)

`/offer` is a Reticulum request on a peer session. The path is the literal
`/offer` (`OFFER_PATH`), and the request carries the truncated SHA-256 path
hash (16 bytes), as for any RNS request.

Request:

| Field | Size | Meaning |
|---|---|---|
| version | 1 | `0x01` |
| count | 2 | Number of ids, `0 ≤ count ≤ 16` (`MAX_OFFER_IDS`) |
| ids | count × 16 | Transient ids, in page order |

Response:

| Field | Size | Meaning |
|---|---|---|
| version | 1 | `0x01` |
| status | 1 | `SyncStatus`: `0x00` Ok, `0xF0` NoIdentity, `0xF1` NoAccess, `0xF4` InvalidData, `0xF6` Throttled (`0xFD` NotFound is defined but not used by `/offer`) |
| want_mask | 2 | Present **only** if status is Ok. Bit `i` (from the least-significant bit) set means "send me the `i`-th id". |

The status codes are shared with the client `/get` protocol
(`propagation::sync::SyncStatus`) and use the LXMF peer error numbers.

Decoders MUST reject:

- a version other than `0x01`;
- a request `count` above 16;
- a truncated buffer, or any trailing bytes after the last field;
- an unknown status byte;
- any byte after a non-Ok status (a refusal carries no mask);
- a mask with any bit set at position `≥ count` of the request it answers.
  This is an error that ends the round. It is not a bit to ignore.

The mask width is 16 bits (`OFFER_MASK_BITS`). A compile-time assertion keeps
`MAX_OFFER_IDS ≤ OFFER_MASK_BITS`.

### 3.4 PN announce card (`app_data` of `lxmf.propagation`)

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0 | 1 | tag | `0x03` (`PN_APP_DATA_TAG`) |
| 1 | 1 | flags | bit 0 = propagation enabled; other bits ignored on decode, zero on encode |
| 2 | 8 | timebase | Node clock, Unix seconds |
| 10 | 4 | stamp_cost | Envelope stamp cost this PN requires |
| 14 | 8 | max_file_bytes | The largest file this PN holds for others; `0` = it holds none |
| 22 | 2 | name_len | Length of the name in bytes |
| 24 | name_len | name | UTF-8 node name (decoded lossily) |
| 24 + name_len | 8 | admission mark | Optional (`ADMISSION_MARK_LEN`): changes when the node's admission rules change, so that a client it turned away knows to try again |

The fixed part is 24 bytes (`PN_MIN_LEN`). A decoder MUST return "not a PN
card" if the buffer is shorter than 24 bytes, if the tag is not `0x03`, or if
it is shorter than `24 + name_len`. Bytes after the name that the decoder does
not know are skipped. The encoder truncates the name to 128 bytes on a UTF-8
boundary (`MAX_NODE_NAME_BYTES`). The decoder does not enforce that cap.

The card carries nothing about peering: no peer list, no peering key, no
peering cost. A test keeps the card independent of the configured peer list.

## 4. Storage model

### 4.1 Transient id

```
tid = SHA-256(envelope_bytes)[0..16]
```

The id is a function of the envelope bytes as received, and of nothing else:
not the uploader, the arrival time, the recipient or the peer. PNs relay
envelopes byte-for-byte, so every PN in a federation computes the same id for
the same envelope. This is what makes cross-node deduplication, the `seen`
table and `/offer` work without any node trusting an id supplied by another
node.

The stamp and the version byte are part of the hashed bytes. The same message
uploaded once without a stamp and once with one therefore has two different
ids.

`TRANSIENT_ID_LEN` is 16. Older stores held 32-byte ids. A store migration
truncates them to their 16-byte prefix (which equals the new id) and deletes
rows of any other width. A compile-time assertion ties the Rust constant to
the width that migration writes. Readers skip rows of a foreign width.

### 4.2 Queue

Each row holds: `transient_id` (primary key), `dest_hash`, the payload,
`received_at_ms` (local wall clock at first store), `msg_size` (plaintext
length), an optional stamp value, `ingest_seq`, whether `dest_hash` is a
mailbox, and for a mailbox row its delete commitment. The payload is sealed at
rest under the device data key with the domain label `min-store-prop-v1`.

- **Lifetime.** A row older than `PROP_TTL_MS` (30 days), counted from
  `received_at_ms`, is removed by the periodic GC. The GC records its
  transient id in the seen table in the same transaction.
- **Delivery, addressed row.** When the recipient's Resource proof for a
  delivered envelope arrives, the row is deleted and its id recorded in the
  seen table in one transaction (delete-on-proof). Only a row that existed is
  recorded.
- **Delivery, mailbox row.** Whoever names a mailbox address is handed its
  mail, so a download proves nothing and deletes nothing. The row is deleted
  only when the node is shown the key behind its delete commitment. That key is
  derived from the secret the envelope is sealed with, so only its sender and
  its recipient know it. The id is recorded in the seen table in the same
  transaction.
- **Eviction.** After each store, the queue is trimmed to fit the per-recipient
  cap (`max_queue_bytes_per_dest`, default 4 MiB) and then the total cap
  (`max_queue_bytes`, default 64 MiB). A cap `≤ 0` disables that trim. The
  victim is the row with the largest weight `max(age / 4 days, 1) × size`;
  ties are broken by transient id. Eviction does **not** write the seen table.
  An evicted envelope may therefore be accepted again later.

### 4.3 Ingest sequence

`ingest_seq` comes from a single-row counter table and is assigned inside the
insert transaction as `last_seq + 1`. The counter advances only if a row was
actually inserted. The insert uses `ON CONFLICT(transient_id) DO NOTHING`, so
a duplicate id is a no-op but a clash on `ingest_seq` still fails loudly.
`ingest_seq` has a UNIQUE index.

Why not the alternatives:

- `received_at_ms`: the wall clock can jump backwards (observed on Android),
  and the cursor would skip rows.
- The SQLite rowid: without AUTOINCREMENT, SQLite reuses the largest rowid
  after a delete, so a new row could appear behind a cursor.

### 4.4 Seen table

Two columns: `transient_id` (primary key) and `seen_at_ms`. It deliberately
records no recipient, uploader or peer. It is written only when a delivered row
is deleted and on TTL GC. It is not written on receipt or on eviction. Entries older than
`SEEN_TTL_MS` are removed by the same periodic GC.

`SEEN_TTL_MS = 2 × PROP_TTL_MS` (60 days), enforced by a compile-time
assertion. The reason: the envelope carries no creation time, so a row's age
restarts at every hop. A copy that circulates between peers can therefore live
in the federation longer than one queue lifetime. With only one queue
lifetime of memory, a delivered envelope could come back from a slower peer
after its seen entry expired and be delivered twice.

### 4.5 Per-peer cursor

Table `propagation_peer_cursor(peer_dest, through_seq)`. A missing peer reads
as `0`. An advance is `MAX(through_seq, new)`: the cursor MUST NOT move
backwards. Side A reads a page as rows with `ingest_seq > through_seq`,
ascending, up to `PEER_SYNC_PAGE_ROWS` (16).

## 5. Procedures

### 5.1 Ingest (upload from a client or a peer)

The same procedure serves a client upload and a peer's body. The steps run
cheap-before-expensive, and the first step that decides ends the procedure.

0. On the Resource path, if the uploader's verified identity is currently
   throttled, answer `Throttled` (`0xF6`) without ingesting.
1. Parse the outer header. On failure: `InvalidData`.
2. Admission. If the uploader is not admitted: `NotAdmitted`. Under
   `AllowList` admission, an uploader with no verified identity is never
   admitted. Under `Open` admission, everyone is. A client uploads with a
   stamp under a throwaway identity unless its `upload_auth` setting is
   `identify`, so a node with an `AllowList` serves only clients set to
   identify themselves.
3. `tid` already in the queue: `Duplicate`. If the lookup errors, continue
   (the insert below still deduplicates).
4. `tid` in the seen table: `Duplicate`. If the lookup errors: **node fault**,
   no verdict (fail-closed). Accepting here could deliver a delivered envelope
   twice.
5. Stamp gate, only if `enforce_stamps` is set and the uploader is not on
   `allow_unstamped_from`:
   1. spend one unit from the global stamp-work bucket; if it is empty:
      `Throttled`;
   2. validate the stamp at this node's `stamp_cost`; if it fails:
      `InvalidStamp`. An envelope without a stamp fails here.
6. Store. On error: node fault.
7. Evict to fit (section 4.2).
8. Check the row again. Absent (evicted at once): `QueueFull`. Lookup error:
   node fault.
9. Otherwise `Stored`.

`Stored` and `Duplicate` are both answered `Accepted`. Refusals are counted
per verified identity by the throttle (section 5.7).

Rule for peers and classic identities: `allow_unstamped_from` is **withheld**
from an uploader whose identity was bound by a classical `LINKIDENTIFY` if
that identity core belongs to a configured peer. Such a peer must come in over
the PQ peer session, or pay the stamp like anyone else.

### 5.2 Peer configuration and learning

- Peers are exactly the operator's `peers` list of `lxmf.propagation`
  addresses. The node drops its own address and duplicates. There is no
  auto-peering, no peer limit and no expiry.
- Each peer starts with `serving = true`. A PN card from a configured peer
  sets `serving` to the card's enabled bit and resets that peer's failure
  count and next-attempt time. Cards from non-peers still raise the client
  event (section 5.8) but change no peer state.
- A peer's public identity and path come from its own announces. Side A
  sends no path request toward a peer. If it holds no PQ-bound identity for
  the peer, the session attempt is refused locally (`PeerUnknown`), no packet
  is sent, and the attempt counts as `NoPath`.
- Backoff: after `n` consecutive failures the next attempt waits
  `min(n × 12 min, 1 h)` (`PEER_SYNC_BACKOFF_STEP_MS`,
  `PEER_SYNC_BACKOFF_MAX_MS`). A reachable session resets `n`. `Throttled`
  resets it too and sets a fixed pause (`PEER_SYNC_THROTTLE_PAUSE_MS`, 180 s).

### 5.3 PQ channel to a peer (PROP-PEER-PQ-CHANNEL)

Input: a peer address. Output: a peer session, or a refusal.

1. Resolve the peer's identity. It MUST be PQ-bound, and the
   `lxmf.propagation` address recomputed from it MUST equal the configured
   address, or the attempt is refused.
2. Open a Link and run the PQ upgrade on the **peer leg**. On this leg the
   initiator claims its own `lxmf.propagation` identity, so side B can check
   who is asking. A node without a propagation destination cannot open this
   leg.
3. While the Link is opening, bodies to send are **held**. On upgrade
   success they are released. On failure they are **dropped** (fail-closed).
   A body is never sent over a Link that has not completed the upgrade.
4. Each use re-verifies the session: the registry's verified peer for that
   Link MUST still equal the peer address, and an opening Link MUST still be
   known to the Link engine. Otherwise the session is treated as closed.

Side B recognises a peer session by the transcript signature of the upgrade:
the presented identity MUST be PQ-bound, its recomputed `lxmf.propagation`
address MUST be on B's peer list, and otherwise the session is `NotListed` or
`Unproved`.

### 5.4 Side A: sync driver

A timer fires every `tick_interval_ms(roll)` =
`24 000 − 9 600 + min(roll, 19 200)` ms, with `roll` drawn uniformly from
`[0, 19 200]` by an unseeded generator. The interval is therefore 14.4 s to
33.6 s (base `PEER_SYNC_TICK_BASE_MS`, jitter ±40 %). The jitter keeps a
passive observer from lining up PN-to-PN traffic with one fixed cadence. The
driver runs only if the peer list is non-empty.

On each tick, for each peer in configuration order:

```
if a round exists:
    past its deadline      -> offer timeout or unreachable; end round
    awaiting offer answer  -> wait
    awaiting session       -> try to acquire the session again
    (in flight: wait for the verdict)
else:
    skip unless serving and due
    page := up to 16 rows after cursor (ids not 16 bytes are dropped)
    empty page -> nothing (no Link is opened)
    trim from the FRONT of the page every row whose origin is this peer;
        advance the cursor past them
    begin round (AwaitingSession), count Started, acquire session
```

Round states: `AwaitingSession → AwaitingOffer → InFlight → AwaitingSession
→ … → done`.

- **Session ready.** Mark the peer reachable. If this round has not offered
  yet, send one `/offer` with the page's ids. A round offers **at most once**.
  If the send fails, end the round as unreachable. Otherwise push the next
  body.
- **Offer answer.** It MUST arrive while the round awaits it. An empty
  response, a decode error, a non-Ok status or a mask with out-of-range bits
  counts as `Refused` and ends the round as unreachable. Otherwise every
  unwanted row is marked declined (a missing bit means "not wanted"), and the
  driver pushes bodies. Declined rows are skipped and cleared without
  transfer.
- **Push.** Take the next row that is neither an echo nor declined. Read its
  body. If the row is gone from the queue, advance the cursor and continue. If
  the read fails, end the round. Send the body as a Resource over the peer
  session (start retried up to 3 times on a Resource hash collision), and wait
  for a verdict.
- **Verdict.** A terminal verdict (`Accepted`, or any refusal other than
  `Throttled`) clears the row: the cursor advances to its `ingest_seq`, and
  the next body is pushed. A refusal is terminal too, so the cursor does not
  stay stuck on an envelope the peer will never take. `Throttled` removes the
  round, does not advance the cursor, and pauses the peer for 180 s.
- **Deadlines.** Session 60 s, offer answer 30 s, body verdict 60 s
  (`PEER_SYNC_SESSION_DEADLINE_MS`, `PEER_SYNC_OFFER_DEADLINE_MS`,
  `PEER_SYNC_BODY_DEADLINE_MS`). A missed deadline writes the round off. The
  cursor stays where it was, so the rows are offered again next round.

Echo suppression: when an ingest over a peer session is accepted, the node
remembers `tid → peer` in memory (`PEER_ORIGIN_MEMORY`, 1024 entries). The
first origin wins, the oldest entry is evicted first, and the entry is
forgotten when the row is delivered. The origin is **not** persisted, so a
seized disk does not reveal which peer an envelope came from. The cost is
that after a restart the node may push an envelope back to the peer it came
from, which answers `Accepted` (duplicate).

### 5.5 Side B: serving `/offer`

`/offer` is routed only if propagation is enabled, the Link targets this node's
propagation destination, and the path hash matches. The checks run in this
order:

1. If the asker is throttled, answer `Throttled`. This refusal does not feed
   the throttle.
2. Gate: the Link MUST be a proven peer session (section 5.3). With no
   verified identity, answer `NoIdentity`; with an identity that is not a
   configured peer, answer `NoAccess`. The gate runs **before** the payload is
   parsed, and a refusal carries no mask, so a non-peer cannot use `/offer`
   to ask whether this PN holds a given id.
3. Decode the request. On error, answer `InvalidData`.
4. Answer `Ok` with a mask: bit `i` is set if and only if `id[i]` is in
   neither the queue nor the seen table. A store error on either lookup reads
   as "I have it" (bit clear). An error costs at most a missed copy on this
   peer, never a body the peer does not need.

Refusals at steps 2 and 3 feed the throttle.

Bodies pushed by a peer arrive on the same upload path as a client's
(section 5.1). A peer pays a stamp at **side B's** `stamp_cost` unless its
identity core is on B's `allow_unstamped_from`. Side A forwards stored bytes
unchanged and does not re-stamp. A body whose original stamp is below B's
price is therefore refused `InvalidStamp`, which is terminal, and the row is
cleared for that peer.

### 5.6 Periodic GC

On the proof-GC tick, a propagation-enabled node runs the queue GC with
`PROP_TTL_MS` (rows move to the seen table) and then the seen GC with
`SEEN_TTL_MS`.

### 5.7 Throttle and stamp-work budget

- **Throttle** (`PropagationThrottle`): counts refusals per verified identity
  core within a window of `throttle_secs` (default 60 s). It is disabled when
  `throttle_after_rejects` is 0, which is the default. An uploader with no
  verified identity is never throttled by it. The map holds at most 4096
  cores (`THROTTLE_MAP_CAP`); when full, stale windows are pruned.
- **Stamp-work budget** (`StampWorkBudget`): one global token bucket that
  bounds CPU spent on stamp validation. It allows `1000 / 16 / 3 ≈ 20.8`
  checks per second (a 1/16 CPU share at a nominal 3 ms per check) with a
  burst of 3 s. When the bucket is empty, the result is `Throttled` before any
  stamp work is done.

### 5.8 PN discovery for clients (PROP-ACK-MVP)

When an announce carries a decodable PN card, the node emits
`NodeEvent::PropagationNodeAnnounced { destination_hash, enabled, stamp_cost,
name }`. This happens **in addition to** the ordinary announce event, not
instead of it. The event is mirrored over FFI. The node does not select a PN
by itself: choosing one is left to the UI. A PN card is never mistaken for a
contact profile.

## 6. Validation rules (summary)

| Input | Rule | On failure |
|---|---|---|
| Envelope | prefix `0xC0`, version 3, 4, 7 or 8, at least the minimum length of that version (section 3.1) | `InvalidData`, not stored |
| Envelope | uploader admitted | `NotAdmitted` |
| Envelope | valid stamp at node cost when payment required | `InvalidStamp` (or `Throttled` if the work budget is empty) |
| Envelope | seen-table lookup succeeds | node fault: silence, not stored (fail-closed) |
| Verdict | length 2, version `0x01`, known code | ignored silently |
| `/offer` request | Link is a proven peer session | `NoIdentity` / `NoAccess`, no mask |
| `/offer` request | version, `count ≤ 16`, exact length | `InvalidData` |
| `/offer` response | version, known status, no mask on refusal, exact length, no bit ≥ count | round ends, peer marked unreachable |
| Peer session | PQ-upgraded peer leg; peer address matches the verified identity | body held (opening) or dropped (failed); never sent in the clear |
| PN card | tag `0x03`, length ≥ 24, length ≥ 24 + `name_len` | treated as "not a PN card" |

## 7. Stamps (PKT-F10b), as they gate storage

An envelope of version 4 or 8 ends in a 32-byte stamp (`ENVELOPE_STAMP_LEN`). The work
material is `SHA-256(envelope without the trailing 32 bytes)`. The workblock
is the concatenation of 1000 HKDF-SHA256 outputs of 256 bytes each
(`PN_ROUNDS`), each with salt `SHA-256(material ‖ msgpack(n))`. A stamp is
valid for cost `c` if `SHA-256(workblock ‖ stamp)`, read as a big-endian
integer, is `≤ 2^(256−c)`. Cost 0 always passes, and a cost above 256 always
fails.

The default node price is 10 (`DEFAULT_STAMP_COST`). A PN advertises its price
in its card. Validation costs one workblock plus one hash on the node,
against about `2^c` attempts for the sender.

## 8. Security properties

| Property | Reason |
|---|---|
| The PN stores envelopes it cannot read. | It parses only the outer header, and the payload is additionally sealed at rest under the device key. |
| Dedup ids cannot be forged across nodes. | `tid` is recomputed by each node from the bytes it holds. No node accepts an id from another. |
| A delivered envelope is not delivered twice while its id is remembered. | Deletion after delivery and GC write the seen table atomically with the delete. A seen-lookup error refuses the ingest instead of accepting it. |
| A stranger who learns a mailbox address cannot empty the mailbox. | A mailbox row is deleted only by the key behind its delete commitment. |
| The seen table outlives circulating copies. | Retention is twice the queue lifetime, because age restarts at each hop. |
| `/offer` is not a membership oracle for outsiders. | Only a peer proven by the PQ upgrade transcript gets a mask, and refusals carry none. |
| PN-to-PN bodies are never sent over a classical-only Link. | The channel is fail-closed: bodies are held while opening and dropped on failure. |
| A classical identity cannot borrow a peer's stamp exemption. | The exemption is withheld from a configured peer's core bound by classical `LINKIDENTIFY`. |
| The federation map is not broadcast. | Peers are static configuration. The PN card carries no peering data, and there is no auto-peering. |
| The disk does not record which peer sent what. | Origins are kept in memory only. Seen rows hold only an id and a time. |
| PN-to-PN timing is not a fixed beacon. | The tick is jittered ±40 % from an unseeded generator. |
| Stamp checks cannot be used to burn node CPU without limit. | They are bounded by a global work budget and ordered after the cheap checks. |

Measured effect of `/offer` in the simulator, for a full mesh of `k` PNs:
without an offer phase each envelope costs `(k−1)²` bodies; with it, `k−1`,
and duplicate ingests drop to zero. See
[measure_prop_peer_push_cost_2026-09-21.txt](../measure_prop_peer_push_cost_2026-09-21.txt)
and [measure_prop_offer_wire_2026-09-21.txt](../measure_prop_offer_wire_2026-09-21.txt).

## 9. Limits and constants

| Constant | Value |
|---|---|
| Envelope prefix | `0xC0` |
| Envelope header minimum | 58 bytes (+16 for a delete commitment, +32 for a stamp) |
| Transient id | 16 bytes |
| Verdict context / length / version | `0x12` / 2 / `0x01` |
| Queue TTL | 30 days |
| Seen TTL | 60 days (2 × queue TTL) |
| Eviction age unit | 4 days (345 600 000 ms) |
| Default queue caps | 64 MiB total, 4 MiB per recipient |
| Default stamp cost | 10 |
| Stamp workblock | 1000 rounds × 256 bytes |
| Stamp-work budget | ≈ 20.8 checks/s, burst 3 s |
| Throttle map cap | 4096 |
| Default throttle | disabled (`throttle_after_rejects = 0`), window 60 s |
| `/offer` path, version, max ids, mask bits | `/offer`, `0x01`, 16, 16 |
| Page size | 16 rows |
| Tick | 24 s ± 9.6 s |
| Deadlines: session / offer / body | 60 s / 30 s / 60 s |
| Throttle pause | 180 s |
| Backoff | 12 min per failure, capped at 1 h |
| Origin memory | 1024 entries |
| Peer send attempts | 3 |
| PN card tag / fixed length / max name | `0x03` / 24 / 128 bytes |

## 10. Known limitations and not implemented

- No auto-peering, no peering key or peering cost, no peer limit, and no
  dropping of a peer after long unreachability. Peers are static.
- The PN card carries no per-sync size limit and no stamp cost flexibility. A
  card's `stamp_cost` is not stored per peer. Side A does not adapt to B's
  price.
- No "haves" phase: side B never tells A what it holds beyond the answer to
  an offer.
- An `/offer` response is always a single packet. There is no promotion of a
  response to a Resource.
- Origins are not persisted (by design). After a restart, the node can push
  one redundant body per envelope back to the peer it came from.
- A PN does not announce its peers.
- Eviction does not record the seen table. An evicted envelope can return
  from a peer and be stored again.
- A verdict is tied to a Link, not to an id. One envelope in flight per Link
  is a requirement on the uploader.
- No test exercises the fallback in the Resource send path that rebuilds a
  missing per-Link Resource context.

## 11. Code map

| Concern | Location |
|---|---|
| Envelope outer parse, prefix, versions, stamp length | `min_crypto::propagation::{parse_envelope_outer, PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ, PROPAGATION_ENVELOPE_VER_PQ_STAMPED, PROPAGATION_ENVELOPE_VER_MAILBOX, PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED, MAILBOX_DELETE_COMMIT_LEN, ENVELOPE_STAMP_LEN, PROPAGATION_ENVELOPE_HEADER_LEN}` |
| Transient id, TTLs, ingest, verdict codec | `min_node::propagation::{transient_id_of, PROP_TTL_MS, SEEN_TTL_MS, ingest_propagation_envelope, IngestOutcome, IngestPolicy, UploadReject, UploadVerdict, decode_upload_verdict, PROPAGATION_VERDICT_CONTEXT}` |
| Admission, stamp exemption, rule for classic peer cores | `min_node::propagation::PropagationGate::for_link_uploader` |
| Throttle, stamp-work budget | `min_node::propagation::{PropagationThrottle, StampWorkBudget, STAMP_WORK_CHECKS_PER_SEC, STAMP_WORK_BURST_SECS}` |
| Stamp work | `min_node::stamp::{validate_envelope_stamp, envelope_stamp_material, stamp_workblock, stamp_valid, PN_ROUNDS, STAMP_SIZE}` |
| Queue, seen, sequence, cursor, eviction | `min_store` (`propagation_store`, `propagation_page_after`, `propagation_peer_cursor`, `propagation_peer_cursor_advance`, `propagation_delete_delivered`, `propagation_delete_mailbox`, `propagation_seen_contains`, `propagation_gc`, `propagation_seen_gc`, `propagation_evict_to_fit`); schema in `crates/min-store/src/migrations/` (propagation queue, transient-id cutover, seen, peer cursor) |
| Status codes and id width shared with `/get` | `min_node::propagation::sync::{SyncStatus, TRANSIENT_ID_LEN}` |
| `/offer` codec, mask, gate | `min_node::propagation::offer::{OFFER_PATH, MAX_OFFER_IDS, OFFER_MASK_BITS, OfferRequest, OfferResponse, want_mask, authorize_offer, offer_path_hash}` |
| Side A state, pages, echoes, origins, timing | `min_node::peer_sync::{tick_interval_ms, trim_echoes, PeerOrigins, PEER_SYNC_TICK_BASE_MS, PEER_SYNC_TICK_JITTER_MS, PEER_SYNC_PAGE_ROWS, PEER_SYNC_*_DEADLINE_MS, PEER_SYNC_THROTTLE_PAUSE_MS, PEER_ORIGIN_MEMORY}` |
| Side A driver and side B `/offer` serving (node loop) | `crates/min-node/src/node/peer_sync.rs`, `crates/min-node/src/node/prop_offer.rs` |
| Peer table, admission, backoff | `min_node::propagation::peer::{PeerTable, PropPeer, PeerAdmission, propagation_dest_of, backoff_ms, PEER_SYNC_BACKOFF_STEP_MS, PEER_SYNC_BACKOFF_MAX_MS}` |
| Peer PQ channel | `min_node::peer_channel` and `crates/min-node/src/node/peer_channel.rs` |
| PN card | `min_node::pn_announce::{encode, decode, PN_APP_DATA_TAG}` |
| Client discovery event | `NodeEvent::PropagationNodeAnnounced` in `crates/min-node/src/events.rs` |
| Configuration | `min_node::config::PropagationConfig` (`enabled`, `enforce_stamps`, `stamp_cost`, `allow_unstamped_from`, `admission`, `max_queue_bytes`, `max_queue_bytes_per_dest`, `peers`, `throttle_after_rejects`, `throttle_secs`) |
| Tests | `crates/min-node/tests/propagation_node_announced_event.rs`, `crates/min-node/tests/prop_peer_sync_driver.rs`, `crates/min-node/tests/prop_seen_after_delivery.rs`, simulator scenes `crates/min-sim/scenarios/prop_peer_*.toml` |
