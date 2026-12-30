# Signed prekey rotation

Design id: `PREKEY-ROTATION`. Status: implemented, apart from the items listed in
§11 (Not implemented).

## 1. Purpose and scope

A sender that cannot reach a recipient directly seals the message into an
offline envelope and hands it to a propagation node. The envelope is sealed to
the recipient's **signed prekey (SPK)**: a hybrid key pair made of an X25519 key
and an ML-KEM-1024 key. The envelope format and the key agreement are specified
in [identity.md §9.2](identity.md#92-one-shot-offline-form). The part B that
carries the SPK is specified in [identity.md §7.3](identity.md#73-part-b).

This document specifies:

- how a node keeps its own SPKs in a rotating store, and when it issues and
  erases them;
- which SPK part B advertises, and what `valid_until` means;
- how a receiver finds the key that opens an envelope;
- what a sender does when the recipient's SPK is missing or expired;
- the intro card cutoff, and why a stricter cutoff was rejected;
- the hard cutover from part B version 2, including store migration 0031;
- which forward-secrecy properties the design gives and which it does not.

Why rotate at all: before this design, the offline key was derived from the
identity seed and never changed. Anyone who later obtained the seed (recovery
phrase leak, device seizure) could open every envelope ever sealed to it,
including copies kept by a propagation node operator. With rotation, a slot's
private material is erased after a bounded time, and envelopes sealed to it can
no longer be opened by anyone.

## 2. Terms

| Term | Meaning |
|---|---|
| Epoch | A `u32` number identifying one SPK. It grows by 1 per rotation. |
| Epoch 0 | Reserved for the identity-derived offline key (`PREKEY_EPOCH_LEGACY`). It is never advertised, and is kept only for decryption. |
| Slot | One stored epoch: `epoch`, `issued_at`, and a 32-byte random seed from which both private halves are derived. |
| Current slot | The newest slot. It is the only one advertised in part B. |
| `T` | Rotation period, `PREKEY_ROTATION_PERIOD_SECS` = 7 days (604 800 s). |
| `G` | Grace window, `PREKEY_GRACE_SECS` = 14 days (1 209 600 s). |
| `retire_at` | `issued_at + T`. From this moment the slot is no longer current. This value is advertised as `valid_until`. |
| `accept_until` | `issued_at + T + G`. From this moment a non-current slot is erased and no longer opens anything. |
| OPK | One-time prekey. The format reserves a counter for them; the count is 0 (§11). |

All times are Unix seconds. Additions saturate at `u64::MAX`.

## 3. Key derivation

Each slot seed is 32 bytes (`PREKEY_SLOT_SEED_LEN`) from the operating system
RNG (`getrandom`). It MUST NOT be derived from the identity seed. That is the
point of the design: a leak of the identity seed or recovery phrase must reveal
nothing about any slot.

Both private halves are derived from the seed on demand. Only the seed is kept
in memory, and it is zeroized when dropped.

```
x25519_sk  = HKDF-SHA256(salt = none, ikm = seed, info = "min/prekey-slot/x25519/v1",   L = 32)
mlkem_seed = HKDF-SHA256(salt = none, ikm = seed, info = "min/prekey-slot/mlkem1024/v1", L = 32)
(mlkem_dk, mlkem_ek) = derive_static_mlkem_from_seed(mlkem_seed)
```

HKDF here is the full extract-then-expand with an empty salt. The two `info`
strings MUST differ, so that the two halves are independent.

Both halves rotate together. If only the ML-KEM half rotated, forward secrecy
would rest on ML-KEM alone. With both rotating, it survives a break of either
primitive.

The address does not commit to the SPK. The SPK is authenticated by the part B
signatures, which are bound to the address. Rotation therefore leaves the
address equation unchanged.

## 4. The rotating store

### 4.1 At-rest format

The store is serialised as a header followed by `slot_count` slot records,
oldest first. All integers are big-endian.

Header, 4 bytes:

| Field | Size | Value |
|---|---|---|
| ver | 1 | `1` (`PREKEY_STORE_FORMAT_VER`) |
| opk_count | 1 | Number of one-time prekeys; currently `0` (`PREKEY_OPK_COUNT`) |
| slot_count | 2 | Number of slot records; MUST be at least 1 |

Slot record, 44 bytes:

| Field | Size | Value |
|---|---|---|
| epoch | 4 | Epoch number, ≥ 1 |
| issued_at | 8 | Unix seconds when the slot was issued |
| seed | 32 | Private seed |

A reader MUST fail closed:

- input shorter than the header: `BadLength`;
- `ver` other than 1: `UnsupportedVersion`;
- `slot_count` = 0: `Empty`;
- total length other than `4 + 44 × slot_count`: `BadLength`.

A partial parse MUST NOT be accepted.

### 4.2 Where it is kept

The serialised store holds private seeds. It is kept in a sidecar file next to
the message database, named `<database path>-offline-prekeys`
(`OWN_PREKEYS_SUFFIX`). It is not stored inside the database, so a database
backup never contains slots. The file is not handed to a propagation node
either.

- When a data-encryption key (DEK) is configured, the file is sealed under it
  with the domain label `min-store-own-prekeys-v1` (`OWN_PREKEYS_DOMAIN`).
  Without a DEK, it is written as plaintext with mode 0600.
- While the store is locked (the DEK has been cleared), both load and save
  MUST return `Locked`. Writing at that point would downgrade a sealed file.
- A save MUST be atomic: temporary file, fsync, then rename.
- A first-time create succeeds only when no file of that name exists, so that
  two callers racing to create it cannot both succeed (§5.1). The file appears
  under its name with all its bytes already in it.

## 5. Procedures

### 5.1 First issue

When no store file exists, the node creates a store with one slot: epoch 1
(`PREKEY_EPOCH_FIRST`) and `issued_at = now`. It persists the store with the
exclusive create. The intro card export path and node boot can race to do this.
The loser MUST re-read the file and adopt the winner's epoch, so the node never
hands out a key that was not the one persisted.

### 5.2 Boot

At boot, the node loads the store. If the file cannot be read, for example
because it is sealed under another DEK or is corrupt, the node replaces it with a
fresh first epoch. Envelopes sealed to lost slots are then unrecoverable.
Envelopes sealed to epoch 0 still open (§6). The node then runs a rotation
(§5.3).

A locked store hides the file in the same way, but there the slots on disk are
not lost. The node issues a fresh epoch in memory and keeps it unsaved. On
unlock it lays the in-memory slots over the slots on disk instead of replacing
them (§5.5).

### 5.3 Rotation and pruning

`rotate_if_due(now)` performs two steps, in this order:

1. **Issue.** If `now ≥ retire_at` of the current slot, append a new slot with
   epoch `current + 1`, a fresh random seed, and `issued_at = now`. A new slot
   is also issued when the current slot's `issued_at` is more than
   `PAIR_CLOCK_SKEW_SECS` (1 day) ahead of `now`, which means the clock went
   back. Otherwise `retire_at` would put the rotation off by the whole drift,
   and part B would keep carrying a slot from the future. The old slot still
   opens until its own `accept_until`, so forward secrecy is put off by the
   drift.
2. **Prune.** Remove every slot other than the (possibly new) current one for
   which `now ≥ accept_until`. Its seed is zeroized at this point. This is the
   moment forward secrecy takes effect for that epoch.

Rules:

- The current slot MUST NOT be pruned, so the store is never empty. This is why
  issuing comes before pruning: in the other order, a lone slot whose grace had
  long expired would leave an empty store.
- The operation is idempotent: a second call with the same `now` changes
  nothing.
- The next slot's `issued_at` is the moment rotation actually ran, not the
  previous slot's `retire_at`. Epoch boundaries therefore drift later when the
  node is offline or locked.
- The grace window of an old slot is counted from that slot's own
  `issued_at + T`, not from the moment it stopped being current. After a long
  downtime, a new epoch can be issued and the old one pruned in the same call.

While the store is open, the node commits a rotation only after it has been
persisted. If the save fails, the in-memory slots stay as they were: a rotation
kept only in RAM would hand out a key that the next restart forgets. While the
store is locked, only the hourly tick rotates, and it does so in memory (§5.5).

The node calls rotation:

- at boot;
- on a periodic tick every hour (`PREKEY_ROTATION_TICK_SECS` = 3600 s);
- on unlock (§5.5);
- immediately before serving part B (§5.4), if the store is open.

**Pairs are cut with their slots.** A pair
([identity.md §8.2](identity.md#82-pair-envelope)) never outlives the slot that
carried its seed. The sender caps its outbound pair at `valid_until + G` of the
prekey it sealed the seed to. The receiver caps its inbound pair at
`accept_until` of the slot that opened the transfer. Both also cap it at
`established_at + T + G` (`PAIR_LIFETIME_SECS`). The same hourly tick erases
expired pairs on both sides. That step runs separately from the rotation,
which does nothing when no slot is due.

### 5.4 Serving part B

Serving part B about oneself MUST first run rotation (§5.3), then sign the
current slot's public key. The part B fields are:

- `valid_until = issued_at + T` (the slot's `retire_at`);
- `spk_x25519`, the slot's X25519 public key (32 bytes);
- `spk_mlkem_ek`, the slot's ML-KEM-1024 encapsulation key (1568 bytes).

The epoch number is **not** on the wire. Envelopes carry no key id either.

### 5.5 Locked device

While the device is locked, the hourly tick rotates and prunes the slots in
memory (`rotate_own_prekeys_on_tick`), because the private halves are already
there and do not depend on the DEK. A node that stays locked for longer than the
life of its slot therefore still hands out an SPK that a sender accepts (§7).
The sidecar file keeps the old slots until the unlock, so against someone who
holds both the file and its DEK, forward secrecy advances only then. Serving
part B does not rotate while the store is locked.

Slots issued while the store was locked (§5.2) exist in memory only. On unlock,
and on every tick after it until the save succeeds, the node lays them over the
slots on disk (`settle_own_prekeys`, `OfflinePrekeyStore::laid_over`). The slots
on disk come first; the in-memory slots follow as the newest, renumbered on
from the disk's current epoch. Replacing the disk slots would drop the slots
that envelopes already in flight were sealed to. Renumbering does not change
the key in a slot. The rotation that waited for the store runs right after.

Between two ticks a served `valid_until` can therefore be in the past. A peer
that stores it behaves as described in §7.

## 6. Receiving an offline envelope

The envelope does not say which key it was sealed to. The receiver MUST
trial-open it:

1. With each live slot, from newest to oldest. The first success wins, and the
   result records the epoch that opened it.
2. If every live slot fails, with **epoch 0**: the identity X25519 key and the
   identity-derived ML-KEM decapsulation key.
3. If that also fails, the envelope is dropped. The error states how many
   epochs were tried.

The receiver MUST NOT compare `valid_until` with the clock when opening. The
only gate is whether the slot is still in the store. Newest-first order means a
fresh envelope costs one attempt, and only late envelopes pay for the search.

Epoch 0 is kept for decryption so that mail sealed to the old static key before
the cutover, and still waiting on a node, is not lost. No part B advertises
epoch 0, so no new envelope is sealed to it by the offline path.
A pair transfer opened by epoch 0 is refused
([identity.md §8.2](identity.md#82-pair-envelope)), though its message is
delivered. The node's own spool of messages received while the store is locked
is sealed to the node's own epoch 0. The spool needs a key that exists while the
store is locked and that rotation never prunes.
(The identity-derived ML-KEM key is still used for other purposes; see
[identity.md §4.2](identity.md#42-derived-post-quantum-keys).)

## 7. Sending: missing and expired prekeys

The sender reads the recipient's stored SPK, which has three fields:
`prekey_x25519`, `mlkem_prekey`, and `prekey_valid_until`. The store returns a
prekey only when all three are set.

The offline path declines in this order, first match wins:

| Decline | Condition |
|---|---|
| `NoNode` | No propagation node is configured, or it is the recipient itself. |
| `NodeUnreachable` | No path to the node. |
| `NodeDeclines` | The node announced that it does not store mail. |
| `RecipientUnknown` | No identity is known for the recipient. |
| `NoPrekey` | No complete SPK is stored for the recipient, or the stored one is too old (below). |
| `NoMailbox` | The two share no meeting secret, so there is no mailbox address to file the message under ([identity.md §9.2](identity.md#92-one-shot-offline-form)). |

A decline does not drop the message. It stays in the durable outgoing queue for
direct delivery, and the decline is counted in a metric (for `NoPrekey`,
`offline_seal_no_prekey`).

**Missing prekey.** Part B is fetched lazily: when the user intends to write to
a peer, the node records the intent. If the peer's identity is already bound but
no SPK is stored, it pulls part B from the peer while the peer is reachable. If
the identity is not yet bound, the ordinary bundle pull fetches part B together
with part A. The config switch `pq_bundle_eager_prekey` (default off) makes the
node pull part B whenever part A is proved, whether or not there is an intent.

**Expired prekey.** An SPK past its `valid_until` is still used: the recipient
holds the slot until `valid_until + G`. The sender stops using it shortly before
that moment, by the rule of the pair path (`prekey_fits_pair`, §7.1): from two
days before `valid_until + G` the SPK counts as missing. The offline path then
declines with `NoPrekey`, and the next message written to the peer pulls part B
again.

When a newer verified part B arrives, it overwrites the stored SPK. Binding
part A again, or proving the identity again, keeps the stored SPK. Part B from
any source passes the future ceiling and the forward-only rule
([identity.md §7.3](identity.md#73-part-b)). Only a part B that answers the
pull's challenge, so the owner issued it after the request, replaces the stored
SPK whatever its `valid_until`.

### 7.1 Pairs

Every message to a peer goes through one funnel (`seal_for_peer`), which picks
the first option that applies:

1. A confirmed pair younger than `T` seals a one-packet envelope
   ([identity.md §8.2](identity.md#82-pair-envelope)).
2. Otherwise the message carries a pair seed in an offline envelope to the
   peer's SPK. This is the seed of an unconfirmed pair if one is pending, or
   else a new one.
3. If no SPK is fit to carry a pair, a confirmed pair that is older than `T`
   but still live seals the message.
4. Otherwise the message waits for the peer's bundle (`NeedsBundle`). Part B is
   pulled from the owner, then from the storage node, then from a group member
   ([identity.md §7.5](identity.md#75-cache-answer-and-bundles-of-other-nodes)).

An SPK is fit to carry a pair only if all of these hold:

- `now + PAIR_MIN_LIFE_SECS < valid_until + G − PAIR_EXPIRY_MARGIN_SECS`
  (`prekey_fits_pair`; both values are 1 day), so a new pair gets at least a
  day of life;
- it is not epoch 0, that is, its X25519 half differs from the identity X25519
  key;
- its ML-KEM key is well-formed;
- it has not been found stale (below).

A cache hands out a part B only while it is fit by the same rule, so a cache
never serves something a sender would refuse, and no loop of pulls follows.

**Dead SPK.** A carrying envelope has no packet to prove; the pair ack proves
it. The SPK is found stale when a number of transfers on it stay unacked past
`PAIR_PROOF_WAIT` (30 s) and the peer has shown life since they were sent. A
sign of life is a live packet or Link message from the peer, or an announce
whose stamp is newer than any seen before the send. A stale SPK means the peer
lost the slot while a cache still serves its part B (counter
`pair_spk_stale`).

- The threshold starts at 2 transfers (`PAIR_SPK_SUSPECT_AFTER`).
- A stale SPK is unfit, so the transfers are sent again once a fit SPK arrives,
  and part B is pulled meanwhile.
- The suspicion ends only with part B from the owner itself: a direct pull, or
  a cache answer whose part B answers the pull's challenge.
- If the owner gives the same SPK again, the peer's threshold doubles, up to 8
  (`PAIR_SPK_SUSPECT_MAX`), so lost acks do not pull part B in a loop.

**Dead pair.** A message sent under a pair that stays unproven past its wait
while the peer has shown life since means the peer lost the pair. The wait
grows with the distance (`pair_proof_wait`): 6 s per hop, at least 10 s
(`PAIR_PROOF_WAIT_NEAR`) and at most `PAIR_PROOF_WAIT`, which is also the wait
when the distance is unknown. The sender drops the pair and sends again what it
keeps for a resend (counters `pair_dead`, `pair_resent`). The next resend to the
same peer backs off, starting at `PAIR_PROOF_WAIT` and doubling up to 1 hour
(`PAIR_RESEND_BACKOFF_MAX`). Silence without a sign of life does not count as
a verdict: the peer may simply be offline.

## 8. Intro card cutoff

An intro card ([identity.md §7.4](identity.md#74-intro-card)) is an
out-of-band carrier, such as NFC, a file or a QR code. It may be read days or
weeks after it was made. Unlike a live exchange, its part B was not rotated just
before it was signed.

After part B verifies, the receiver MUST reject the card with `Expired` when

```
now > valid_until + G          (PREKEY_GRACE_SECS)
```

and MUST write nothing. That moment is exactly when the issuer prunes the slot
(§5.3), so storing such a key would produce messages that can never be opened.
To the user, that would look like "sent, never arrived", with no sign of the
reason. A card whose SPK is past `valid_until` but still within the grace window
MUST be accepted.

### 8.1 Why a stricter cutoff was rejected

An earlier proposal was to reject cards older than a fixed age, `T + G`
(21 days). It was rejected. At that time the card carried the identity-derived
key, which never expired. A card-age cutoff would have rejected cards whose key
was still perfectly usable, which is a pure regression with no security gain.

The cutoff above was introduced only once part B version 3 carried the rotating
key. It is tied to the actual death of the key, `valid_until + G`, not to how
old the card is.

The same argument is why the receiver (§6) does not look at `valid_until` when
it opens an envelope, and why a sender (§7) goes on using an SPK past
`valid_until` until shortly before the slot is erased: a stricter check would
reject keys that still work.

## 9. Hard cutover from version 2

The move to rotating keys is a hard cutover with no grandfathering:

- **Part B.** Version 3 (`PQ_BUNDLE_PART_B_VER`) is the only version accepted.
  A version-2 part B, which is 4963 bytes, fails the length check. A version-2
  part B padded to 5003 bytes fails the version check. `ver` is the first
  signed byte, so a signature over version-2 material does not verify as
  version 3. Version 3 adds `valid_until` (8 bytes) and `spk_x25519`
  (32 bytes), giving 5003 bytes.
- **Intro card.** Version 2 was the first card to embed a version-3 part B. The
  current version is 4 (`INTRO_CARD_VER`); a card of any other version MUST be
  rejected ([identity.md §7.4](identity.md#74-intro-card)).
- **Store migration 0031** (`0031_known_dest_signed_prekey.sql`):
  - adds the columns `prekey_x25519 BLOB` and `prekey_valid_until INTEGER` to
    `known_destinations`;
  - sets `mlkem_prekey = NULL` in every row.

  The ML-KEM keys learned from version-2 part B are static epoch-0 keys that the
  new wire no longer carries. They are dropped, not paired with the identity
  X25519 key, so every sender learns the current key from a fresh version-3
  part B. The row itself (path and identity) survives, and the lazy pull (§7)
  fetches part B again on the next send.
- A `valid_until` above `i64::MAX` is stored as `i64::MAX`, because SQLite
  `INTEGER` is signed 64-bit.

## 10. Security properties

**Forward secrecy covers** envelopes sealed to an epoch, once that epoch's slot
has been pruned (after `accept_until`), against:

- later disclosure of the identity seed or recovery phrase, because slot seeds
  are random and not derived from it;
- later seizure of the device, because pruned seeds are zeroized;
- a propagation node operator who kept a copy of the envelope, because the node
  never receives slots.

Restoring from a backup loses only the envelopes not yet fetched. This is
already true of snapshot backups, because slots are never in the backup.

**Forward secrecy does not cover:**

- the grace window: until `accept_until`, the slot still opens its envelopes;
- the time the device stays locked, against someone who has the sidecar file and
  its DEK (§5.5);
- plaintext kept locally after opening, or the sender's copy;
- envelopes not yet opened: they are only as safe as the slot that opens them;
- metadata: an envelope between two people carries the mailbox address of the
  day in the clear, and one addressed to a node or a group member carries the
  recipient's address ([identity.md §9.2](identity.md#92-one-shot-offline-form));
- epoch 0: its key is derived from the identity seed and is kept, so envelopes
  sealed to it before the cutover have no forward secrecy.

**No one-time prekeys.** With OPK count 0, all envelopes sealed within one epoch
share a key. Their secrecy against a leak of that slot is only as fine-grained
as the epoch. OPKs were deferred on cost: each OPK adds 1600 bytes to every
introduction. The counter byte is kept in the store format so that raising the
count does not require a format change.

## 11. Not implemented

- **Early refresh.** A sender does not pull a newer SPK when the stored one is
  past `valid_until` but still fit (§7), even if the peer is reachable.
- **Degradation counter.** No metric counts envelopes sealed to an overdue key.
- **One-time prekeys.** No OPK pack (a separate part with its own prefix and an
  SPK id) exists; `PREKEY_OPK_COUNT` is 0.
- **Retiring epoch 0.** Epoch 0 is still tried on every envelope that no live
  slot opens. There is no cutoff after which it is dropped.
- **Stored epoch number.** The peer record has no epoch column, and the epoch is
  not on the wire. Peers order keys by `valid_until`.
- **Measured cost of trial decryption.** It has not been measured. As long as
  the clock does not go back, there are at most three live slots (the current
  one plus two in grace): each epoch is issued at least `T` after the previous
  one, and the call that issues it also prunes any slot issued `T + G` or more
  earlier (§5.3). No test asserts this bound.

## 12. Constants

| Name | Value |
|---|---|
| `PREKEY_ROTATION_PERIOD_SECS` (T) | 604 800 (7 days) |
| `PREKEY_GRACE_SECS` (G) | 1 209 600 (14 days) |
| `PREKEY_OPK_COUNT` | 0 |
| `PREKEY_SLOT_SEED_LEN` | 32 |
| `PREKEY_EPOCH_LEGACY` | 0 |
| `PREKEY_EPOCH_FIRST` | 1 |
| `PREKEY_STORE_FORMAT_VER` | 1 |
| Store header / slot record | 4 / 44 bytes |
| Slot HKDF info (X25519) | `min/prekey-slot/x25519/v1` |
| Slot HKDF info (ML-KEM) | `min/prekey-slot/mlkem1024/v1` |
| `OWN_PREKEYS_SUFFIX` | `-offline-prekeys` |
| `OWN_PREKEYS_DOMAIN` | `min-store-own-prekeys-v1` |
| `PREKEY_ROTATION_TICK_SECS` | 3600 |
| `PQ_BUNDLE_PART_B_VER` | 3 |
| `PQ_BUNDLE_PART_B_WIRE_LEN` | 5003 |
| `VALID_UNTIL_LEN` / `SPK_X25519_LEN` | 8 / 32 |
| `INTRO_CARD_VER` | 4 |
| `PAIR_CLOCK_SKEW_SECS` | 86 400 (1 day) |
| `PAIR_LIFETIME_SECS` | `T + G` = 1 814 400 (21 days) |
| `PAIR_MIN_LIFE_SECS` / `PAIR_EXPIRY_MARGIN_SECS` | 86 400 / 86 400 |
| `PAIR_SPK_SUSPECT_AFTER` / `PAIR_SPK_SUSPECT_MAX` | 2 / 8 |

## 13. Code map

| What | Where |
|---|---|
| Store, slots, rotation, pruning, trial-open, at-rest codec | `min_ratchet::prekey_rotation` (`OfflinePrekeyStore`, `rotate_if_due`, `open_offline_envelope`, `LegacyEpochZero`, `PrekeyPublic`, `PrekeyStoreError`, `RotationOutcome`) |
| T, G, OPK count, seed length, epochs, format version | `min_ratchet::prekey_rotation::{PREKEY_ROTATION_PERIOD_SECS, PREKEY_GRACE_SECS, PREKEY_OPK_COUNT, PREKEY_SLOT_SEED_LEN, PREKEY_EPOCH_LEGACY, PREKEY_EPOCH_FIRST, PREKEY_STORE_FORMAT_VER}` |
| ML-KEM key from seed | `min_ratchet::pqxdh::derive_static_mlkem_from_seed` |
| Part B version 3 and its fields | `min_ratchet::pq_bundle::{PqBundlePartB, SignedPrekey, PQ_BUNDLE_PART_B_VER, PQ_BUNDLE_PART_B_WIRE_LEN, VALID_UNTIL_LEN, SPK_X25519_LEN}` |
| Sidecar file, sealing, atomic and exclusive save | `min_store::own_prekeys` (`OWN_PREKEYS_SUFFIX`, `own_prekeys_load`, `own_prekeys_save`, `own_prekeys_save_new`); sealing domain `OWN_PREKEYS_DOMAIN` in `min_store::cells` |
| First issue, boot, persisted rotation, serving part B | `min_node::pq_bundle_session::{load_own_prekeys, boot_own_prekeys, settle_own_prekeys, rotate_own_prekeys, rotate_own_prekeys_on_tick, serve_own_part_b}` |
| Intro card and its cutoff | `min_node::pq_bundle_session` (`INTRO_CARD_VER`, `IntroCardError::Expired`) |
| Hourly tick | `min_node::node` (`PREKEY_ROTATION_TICK_SECS`), `min_node::node::ticks::on_prekey_rotation` |
| Receiver trial-open | `min_node::node::recv_resource` |
| Sender declines, lazy top-up | `min_node::node` (`OfflineDecline`, `offline_target_inner`, `plan_prekey_top_up`) |
| Decline metric | `min_node::node::metrics` (`offline_seal_no_prekey`) |
| Peer SPK storage | `min_store::known_dest` (`known_dest_prekey`) |
| Migration | `crates/min-store/src/migrations/0031_known_dest_signed_prekey.sql` |
| Locked-boot slots laid over the disk on unlock | `min_ratchet::prekey_rotation::OfflinePrekeyStore::laid_over`, `min_node::pq_bundle_session::settle_own_prekeys` |
| Pair lifetime and fit prekey | `min_ratchet::pair_secret::{PAIR_LIFETIME_SECS, PAIR_MIN_LIFE_SECS, pair_expires_at, prekey_accept_until, prekey_fits_pair}`; prune `min_ratchet::pair_registry::PairRegistry::prune`, `min_node::node::ticks::on_pair_prune` |
| Seal funnel | `min_node::pair::send::{seal_for_peer, PeerSeal}` |
| Dead SPK, dead pair | `min_node::pair::proof` (`ProofWait`, `PAIR_PROOF_WAIT`, `PAIR_SPK_SUSPECT_AFTER`, `PAIR_SPK_SUSPECT_MAX`, `PAIR_RESEND_BACKOFF_MAX`); `fit_prekey`, `note_part_b_from_owner` in `min_node::node` |
| Spool seal to epoch 0 | `min_node::spool::seal_to_self` |
| Tests | `crates/min-ratchet/tests/prekey_rotation.rs`; part B cutover tests in `min_ratchet::pq_bundle`; intro card cutoff tests in `min_node::pq_bundle_session` |
