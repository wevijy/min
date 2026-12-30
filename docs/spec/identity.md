# Identity and addressing

Status: describes the code as it is. Where the code and older design notes
disagree, this document follows the code.

## 1. Purpose and scope

This document specifies how a Min node builds and checks its identity and its
addresses. It covers:

- key pairs and how they are derived from a recovery phrase;
- the identity hash and the destination hash (the address);
- announces;
- the PQ bundle (parts A and B) and the intro card;
- hybrid signatures;
- the wire crypto suites;
- the PQXDH-style key agreement, as far as the code implements it;
- key storage at rest, in brief.

Signed prekey rotation (what part B carries and when it changes) has its own
document, [prekey-rotation.md](prekey-rotation.md). The link handshake upgrade
is specified in [link-pq-upgrade.md](link-pq-upgrade.md). For an overview of the
whole system, see [../how-min-works.md](../how-min-works.md).

Min is derived from Reticulum (python-rns). Where a construction differs from
python-rns, the difference is named in §11. Min is **not** wire-compatible with
python-rns.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 2. Terms

| Term | Meaning |
|---|---|
| core keys | The classical pair: an X25519 public key followed by an Ed25519 public key (64 bytes). |
| ML-DSA key | The identity's ML-DSA-65 verification key (1952 bytes). |
| hybrid identity / bound identity | Core keys plus the ML-DSA key (2016 bytes). Only a bound identity has an address. |
| core-only identity | Core keys without the ML-DSA key. It is a routing hint, not an authenticated identity. |
| identity hash | `SHA-256(core keys ‖ ML-DSA key)` truncated to `ADDRESS_LEN`. |
| name hash | `SHA-256(hashing name)` truncated to `NAME_HASH_LEN`. |
| destination hash, address | `SHA-256(name hash ‖ identity hash)` truncated to `ADDRESS_LEN`. |
| part A, part B | The two halves of the PQ bundle. Part A carries the ML-DSA key. Part B carries the signed prekey. |
| signed prekey | An X25519 key plus an ML-KEM-1024 key, signed with both identity signature keys, used to seal offline mail. |
| hybrid | Both halves must hold. A hybrid signature is valid only when **both** the Ed25519 and the ML-DSA-65 signature verify. A hybrid key agreement feeds **both** the X25519 and the ML-KEM shared secrets into one KDF. |

## 3. Key material

| Key | Algorithm | Public size | Source |
|---|---|---|---|
| Encryption key | X25519 | 32 | Random, or derived from the recovery phrase (§4) |
| Signing key | Ed25519 | 32 | Random, or derived from the recovery phrase (§4) |
| PQ signing key | ML-DSA-65 | 1952 | Always derived from the Ed25519 seed (§4) |
| Identity KEM key ("epoch 0") | ML-KEM-1024 | 1568 (encapsulation key) | Always derived from the Ed25519 seed (§4). Not advertised in part B; see §4.2 for where it is still used |
| Signed prekey | X25519 + ML-KEM-1024 | 32 + 1568 | Random per epoch, not derived from the identity ([prekey-rotation.md](prekey-rotation.md)) |

Only the two 32-byte classical private keys are stored. Everything else is
recomputed from them, except the signed prekeys, which are stored separately.

### 3.1 Hybrid signature

A hybrid signature is the pair `Ed25519 signature (64) ‖ ML-DSA-65 signature
(3309)`. Both signatures cover the same message. A verifier:

1. MUST verify the Ed25519 signature with strict verification (`verify_strict`,
   which rejects non-canonical encodings and small-order keys).
2. MUST verify the ML-DSA-65 signature with an empty context string.
3. MUST reject the object if either check fails.

ML-DSA-65 signing is deterministic (no randomness) and uses an empty context.
ML-DSA verification is fail-closed: a key or signature that does not parse
counts as a failed verification, not as an error that can be skipped.

The code signs with both keys in these places:

- part B of the PQ bundle (§7.3);
- the link upgrade handshake (see [link-pq-upgrade.md](link-pq-upgrade.md));
- the opt-in PQXDH link (§9.1);
- channel cards, channel posts and private-channel invites and joins
  (`min_node::channel::{card, post, member}`). Their layouts
  are outside this document.

An announce carries an Ed25519 signature only (§6).

### 3.2 X25519 low-order points

- A received X25519 public key MUST be rejected when a probe Diffie-Hellman
  with a fixed scalar produces the all-zero output (`DegenerateX25519`). This
  catches the low-order points.
- Every X25519 shared secret MUST be checked before use, and an all-zero
  output MUST be rejected (the non-contributory check).

Both checks are fail-closed.

## 4. Seed derivation

### 4.1 From the recovery phrase

The recovery phrase is a BIP39 English mnemonic of 24 words (`PHRASE_WORDS`),
which carry 32 bytes of entropy (`PHRASE_ENTROPY_LEN`). A phrase of any other
length MUST be rejected, a valid 12-word one included.

The BIP39 checksum is checked. The BIP39 PBKDF2 seed and passphrase are **not**
used. The entropy itself is the key material:

```
prk       = HKDF-SHA256-Extract(salt = "min-identity-mnemonic-v1", ikm = entropy)
sign_seed = HKDF-Expand(prk, info = "min-ed25519-seed-v1", L = 32)   -> Ed25519 secret seed
enc_seed  = HKDF-Expand(prk, info = "min-x25519-seed-v1",  L = 32)   -> X25519 secret scalar
```

The derivation is device-independent. The same phrase gives the same identity
on every device.

### 4.2 Derived post-quantum keys

Both PQ keys of the identity are derived from the Ed25519 secret seed:

```
mldsa_seed = HKDF-SHA256(salt = none, ikm = ed25519_seed, info = "min/mldsa65/v1",   L = 32)
             -> ML-DSA-65 key generation from seed
mlkem_seed = HKDF-SHA256(salt = none, ikm = ed25519_seed, info = "min/mlkem1024/v1", L = 32)
d ‖ z      = HKDF-SHA256(salt = none, ikm = mlkem_seed,   info = "min/mlkem1024/keygen/v1", L = 64)
             -> ML-KEM-1024 key generation from (d, z)
```

Consequences:

- The address (§5) can be rebuilt from the recovery phrase alone.
- The identity ML-KEM key can also be rebuilt from the phrase, so nothing
  sealed to it has forward secrecy. It is therefore no longer used for
  offline mail: part B advertises a random, rotating prekey instead, and the
  identity key stays only as a decrypt-only fallback there ("epoch 0",
  [prekey-rotation.md](prekey-rotation.md)).
- It is still used, for sealing as well, in one other place: a private-channel
  join carries the requester's identity ML-KEM key, and the channel host
  seals the content-key grant to it (`min_node::channel::member`).

## 5. Identity hash and destination hash

### 5.1 Identity hash

```
identity_hash = SHA-256( X25519_pub(32) ‖ Ed25519_pub(32) ‖ ML-DSA-65_pub(1952) )[0 .. ADDRESS_LEN]
```

A hash computed over the 64 core bytes alone is not an address. Code MUST NOT
use it where an address is expected.

### 5.2 Name hash and destination hash

```
hashing_name = app_name [ "." aspect ]*
name_hash    = SHA-256( UTF-8(hashing_name) )[0 .. NAME_HASH_LEN]
dest_hash    = SHA-256( name_hash ‖ identity_hash )[0 .. ADDRESS_LEN]
```

- The application name and each aspect MUST NOT contain a `.`. Construction
  fails otherwise.
- A GROUP destination's address is computed exactly as a SINGLE one.
- The single implementation of the address equation is
  `compute_destination_hash_from_name_hash`. Every verifier (announce, part A,
  part B, intro card) calls it.

Because the ML-DSA key is inside the identity hash, **the address authenticates
the ML-DSA key**. Anyone who knows the address and the core keys can check a
claimed ML-DSA key without any signature. To substitute a different ML-DSA key
under the same address, an attacker would need a SHA-256 second preimage on the
truncated output.

### 5.3 Why 24 bytes

`ADDRESS_LEN` is 24. The collision resistance of an N-byte truncated hash is
about 2^(4N):

- 16 bytes (python-rns) gives 2^64;
- 24 bytes gives 2^96.

32 bytes was not chosen because of the packet size. When the width was fixed, a
relayed packet carried two addresses: a 128-byte payload made a 179-byte packet
at 24 bytes, which fits in one BLE fragment, and a 195-byte packet at 32, which
needs two. A relay no longer adds its own address, and the width stayed.

Other truncated hashes stay 16 bytes (`TRUNCATED_HASH_LEN`, the python-rns
width), for example link ids and request ids. The code asserts at compile time
that `ADDRESS_LEN > TRUNCATED_HASH_LEN`.

### 5.4 Public identity encodings

| Form | Size | Content |
|---|---|---|
| core | `CORE_PUBLIC_LEN` = 64 | `X25519_pub ‖ Ed25519_pub` |
| stored hybrid | `HYBRID_PUBLIC_LEN` = 2016 | `X25519_pub ‖ Ed25519_pub ‖ ML-DSA-65_pub` |

A decoder:

- MUST reject a core encoding that is not exactly 64 bytes;
- MUST reject an invalid Ed25519 point;
- MUST reject a degenerate X25519 key (§3.2).

The stored form MUST be exactly 64 or exactly 2016 bytes. Any other length is
rejected.

## 6. Announce

An announce advertises the core keys and a route. It is a slim, Min-specific
layout.

| Field | Size | Meaning |
|---|---|---|
| flags | 1 | `0x01`: header type 1, packet type ANNOUNCE, destination SINGLE. `0x51` when relayed: header type 2 and the transport bit |
| hops | 1 | Hop count |
| dest_hash | 24 | The announced address |
| context | 1 | `0x00` (NONE) or `0x0B` (PATH_RESPONSE) |
| public_key | 64 | Core keys: `X25519_pub ‖ Ed25519_pub` |
| name_hash | 10 | Name hash of the destination |
| random_hash | 10 | 5 random bytes ‖ 5 low bytes of Unix seconds, big-endian |
| signature | 64 | Ed25519 over the signed data |
| app_data | 0..512 | Profile data (`MAX_APP_DATA_LEN`) |

The minimum length is 175 bytes (`MIN_ANNOUNCE_LEN_HEADER1`). A relayed copy has
the same length: header type 2 says only that the packet was relayed, and the
`transport_id` python-rns puts there is not on the wire.

The Ed25519 signature covers:

```
signed = dest_hash ‖ public_key ‖ name_hash ‖ random_hash ‖ app_data
```

**The announce carries no ML-DSA key, no ML-DSA signature, and no prekey.** An
earlier layout that did was retired to save airtime.

**Who announces.** A person's node does not announce its delivery address, and
it does not answer a path request, a link request or a single packet sent to
that address: any answer would tell whoever holds the address that its owner is
in reach. Its contacts reach it at the meeting addresses of their pairs
([../how-min-works.md](../how-min-works.md), §7). A listening node and a storage
node announce and answer (`AnnounceConfig::{personal, answers_permanent}`; both
are off by default and are not read from the config file).

A receiver MUST reject an announce in these cases:

- it is too short, or the context-flag bit is set;
- the destination type is not SINGLE, or the packet type is not ANNOUNCE;
- the context byte is not NONE or PATH_RESPONSE;
- app_data is longer than 512 bytes;
- the core keys do not parse (§5.4);
- the Ed25519 signature fails.

If the receiver already holds the ML-DSA key for that address, it MUST recompute
the address from the announced core keys, that ML-DSA key and the announced
`name_hash`. It MUST reject the announce on a mismatch (`DestinationMismatch`).

If the receiver does not hold the ML-DSA key, the result is a **core-only**
identity. It is only an unverified path hint, and it becomes an identity only
after part A is verified (§7.2).

Core-key pinning (in `min-node`): if an address already has stored core keys,
the node ignores an announce for that address that carries different core keys.
It does not update the route. This prevents a neighbour from hijacking the route
of a peer that is known only by its core keys.

## 7. PQ bundle

The ML-DSA key and the signed prekey do not fit in an announce. A node fetches
them on demand over a Link, carried in a Resource transfer: from the peer
itself, or, when the peer cannot be reached, from a node that holds a copy of
its bundle (§7.5).

The bundle is split into two parts:

- **Part A** proves the identity. A node pulls part A for any peer it needs to
  verify.
- **Part B** carries the signed prekey. It is pulled only when the node intends
  to send to that peer (the lazy pull), unless `pq_bundle_eager_prekey` is set.
  That setting defaults to `false`.

### 7.1 Request

| Field | Size | Value |
|---|---|---|
| prefix | 1 | `0xC2` (`PQ_BUNDLE_REQUEST_PREFIX`) |
| ver | 1 | `3` (`PQ_BUNDLE_REQUEST_VER`) |
| want | 1 | `0x01` = part A (verify), `0x02` = part B (prekey), `0x03` = the whole bundle (`Cached`, §7.5) |
| dest_hash | 24 | The address whose bundle is requested |
| challenge | 10 | Random bytes chosen by the asker, fixed for the whole pull (`FRESHNESS_LEN`) |

The request is 37 bytes in total (`PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN`). It is
sealed with the Link key. The request version is separate from the version of
the parts it asks for (`PQ_BUNDLE_SPLIT_VER`, still 2).

A decoder MUST reject a request with:

- a length other than 37;
- a wrong prefix;
- a version other than 3;
- an unknown `want` code.

A node answers for its own addresses:

- its delivery address answers all three `want` codes;
- its propagation address answers part A only.

When the owner answers part B, or the whole bundle, about itself, it puts a value
derived from the asker's challenge into part B's `freshness` field (§7.3):

```
pull_freshness = HKDF-SHA256(salt = none, ikm = challenge, info = "min/pq-bundle/pull-freshness/v1", L = 10)
```

The challenge itself MUST NOT go there: the asker chooses it, and could have the
owner sign the commitment of a contact card (§7.4) in its place. A request with
`want = 0x03` for an address that is not the node's own is answered from the
node's bundle cache when the node has the right to answer (§7.5). Every other
request for a foreign address is ignored. A request that is within the right
but past the node's serve limits is answered "busy" (§7.5).

Pull timing is controlled by two timeouts:

- `PQ_BUNDLE_PULL_TTL`: 30 s of silence since the last progress;
- `PQ_BUNDLE_PULL_HARD_TTL`: 120 s in total.

### 7.2 Part A

| Field | Size | Value |
|---|---|---|
| prefix | 1 | `0xC3` |
| ver | 1 | `2` |
| mldsa_public | 1952 | ML-DSA-65 verification key |
| name_hash | 10 | Name hash of the destination |

Part A is 1964 bytes in total (`PQ_BUNDLE_PART_A_WIRE_LEN`). It carries no
signature: the address equation (§5.2) authenticates it.

To verify part A, the receiver needs the requested address and the peer's core
keys, which come from the announce or the stored record. The receiver:

1. MUST reject a length other than 1964, a prefix other than `0xC3`, or a
   version other than 2.
2. MUST build the hybrid identity from the core keys and `mldsa_public`. It
   MUST reject the part if the key is invalid.
3. MUST recompute `dest_hash` from `name_hash` and that identity. If the result
   is not the requested address, it MUST reject the part with
   `AddressMismatch`.

On success, the node stores the 2016-byte bound identity. It keeps any prekey
already stored for the peer. On `AddressMismatch`, the node removes an
unverified (core-only) record for that address.

### 7.3 Part B

Part B has version 3 (`PQ_BUNDLE_PART_B_VER`). The version-2 layout, which
carried a static identity-derived prekey, is no longer accepted.

| Offset | Field | Size | Value |
|---|---|---|---|
| 0 | prefix | 1 | `0xC4` |
| 1 | ver | 1 | `3` |
| 2 | name_hash | 10 | |
| 12 | freshness | 10 | `pull_freshness` of the asker's challenge (§7.1) when the owner answers a request about itself; 10 random bytes in the bundle pushed to a storage node (§7.5); the commitment to the card's secret and name in an intro card (§7.4) |
| 22 | valid_until | 8 | Unix seconds, big-endian |
| 30 | spk_x25519 | 32 | X25519 half of the signed prekey |
| 62 | spk_mlkem_ek | 1568 | ML-KEM-1024 encapsulation key of the signed prekey |
| 1630 | signature | 64 | Ed25519 over the signed data |
| 1694 | mldsa_signature | 3309 | ML-DSA-65 over the signed data |

Part B is 5003 bytes in total (`PQ_BUNDLE_PART_B_WIRE_LEN`).

Signed data (both signatures cover the same bytes):

```
ver(1) ‖ dest_hash(24) ‖ mldsa_public(1952) ‖ name_hash(10) ‖ freshness(10)
       ‖ valid_until(8, BE) ‖ spk_x25519(32) ‖ spk_mlkem_ek(1568)
```

- `dest_hash` is signed but not transmitted. The verifier MUST supply the
  address it is checking, so a part B lifted from another exchange cannot be
  attached to a different address.
- `ver` is the first signed byte, so a signature over version-1 or version-2
  material does not verify as version 3.

The receiver MUST check part B in this order, and MUST reject it at the first
failure:

1. The length is exactly 5003 (`BadPartBLength`), the prefix is `0xC4`
   (`BadPrefix`), and the version is 3 (`UnsupportedPartBVersion`).
2. The peer is already bound, meaning part A was verified. Otherwise it MUST
   reject with `PeerNotBound`. Without the ML-DSA key there is nothing to check
   the second signature against.
3. The address recomputed from the received `name_hash` and the bound identity
   equals the expected address. Otherwise it MUST reject with `AddressMismatch`.
4. The Ed25519 signature verifies. Otherwise it MUST reject with `BadSignature`.
5. The ML-DSA-65 signature verifies. Otherwise it MUST reject with
   `BadMldsaSignature`.

After the signatures, the node checks the prekey's age against what it holds.
Part B may come from a node other than the owner (§7.5), so these checks apply
to every source:

6. `valid_until` is not later than `now + T + 1 day`, where `T` is the rotation
   period (`PREKEY_ROTATION_PERIOD_SECS`) and 1 day is the clock skew
   (`PAIR_CLOCK_SKEW_SECS`). Otherwise it MUST reject with `Future`. An honest
   owner cannot have issued a later one. The owner's own answer is checked as
   well.
7. If `freshness` equals `pull_freshness` of this pull's challenge, the owner issued part B
   after the request. It replaces the held prekey whatever its `valid_until`.
8. Otherwise, a `valid_until` older than the held one MUST be rejected with
   `Rollback`. An equal one changes nothing.

On success, the node stores the signed prekey in the peer record: `spk_x25519`,
`spk_mlkem_ek`, and `valid_until`. The meaning of `valid_until` is specified in
[prekey-rotation.md](prekey-rotation.md).

Parts are told apart by prefix, not by length.

### 7.4 Intro card

The intro card is a container for out-of-band carriers such as NFC, a file, or
a link. It is **not** a network packet. It lets a peer be bound in one step,
without waiting for an announce.

| Field | Size | Value |
|---|---|---|
| magic | 1 | `0xC5` (`INTRO_CARD_MAGIC`) |
| ver | 1 | `4` (`INTRO_CARD_VER`) |
| dest_hash | 24 | The card's address |
| core keys | 64 | |
| part A | 1964 | As in §7.2 |
| part B | 5003 | As in §7.3, but both signatures cover `"min-intro-card-v1/"` followed by the signed data, so a part B from the wire is not a card's and the reverse; its `freshness` is `card_commitment(secret, display_name)` |
| secret | 32 | The secret of the first contact (`RENDEZVOUS_SECRET_LEN`) |
| name_len | 1 | 0..64 (`INTRO_CARD_NAME_MAX`) |
| display_name | name_len | UTF-8, cut on a character boundary; signed by the owner through part B's commitment |

`card_commitment` (`min_crypto::rendezvous`) is HKDF over the secret with info
`"min/rendezvous/card-commit/v2" ‖ display_name`, 10 bytes. The owner signs the
secret and the name the card carries; the name is the owner's claim, not a fact
about the person.

The receiver MUST reject a card in these cases:

- it is shorter than the fixed part;
- it has the wrong magic;
- it has a version other than 4 (version 2 has no secret, version 3 no signed name);
- its length does not match `name_len`;
- the name is not valid UTF-8;
- the core keys are invalid;
- part A fails verification against the card's own address;
- part B fails verification against the identity that part A bound;
- part B's `freshness` is not `card_commitment(secret, display_name)` of the card;
- the prekey is expired past its grace window ([prekey-rotation.md](prekey-rotation.md)).

Nothing is written unless every check passes. A carrier anyone can hand over
(a pasted link) is checked without writing (`intro_card_peek`) and taken in only
once the user confirms it.

### 7.5 Cache answer and bundles of other nodes

A bundle is self-verifying: part A closes the address equation over the core
keys, and part B is signed by the identity part A binds. So a node can hand
out another node's bundle without being trusted, and an asker can reach a peer
that is offline or has no path. A request with `want = 0x03` (§7.1) asks for
the whole bundle in one answer:

| Field | Size | Value |
|---|---|---|
| prefix | 1 | `0xC9` (`PQ_BUNDLE_CACHED_PREFIX`) |
| core_pub | 64 | Core keys of the owner; the asker may never have heard its announce |
| len_a | 2 | Length of part A, big-endian; MUST be 1964 |
| part_a | 1964 | As in §7.2 |
| part_b | 5003 | As in §7.3 |

The answer is 7034 bytes in total (`PQ_BUNDLE_CACHED_WIRE_LEN`) and travels as
a Resource on the Link the request came on. The owner answers `want = 0x03`
about itself in the same layout, with `pull_freshness` of the asker's challenge
in part B.

The asker takes a cache answer only for a question it asked on that Link.
It MUST reject the answer:

- with a length other than 7034, a prefix other than `0xC9`, or `len_a` other
  than 1964;
- if the core keys are invalid;
- if part A does not verify against the requested address over `core_pub`
  (§7.2);
- if part B fails any check of §7.3, including the future ceiling and the
  forward-only rule.

A peer known by nothing but its address is bound by such an answer as well.

**Busy answer.** A request that the node has the right to answer, but that is
past its serve limits, gets `0xCA ‖ retry_after(2, BE)`, 3 bytes
(`PQ_BUNDLE_BUSY_PREFIX`, `PQ_BUNDLE_BUSY_WIRE_LEN`). It is Link data in the
request's own context. `retry_after` is the number of seconds to the end of
the current serve window, at least 1. The request is not counted as served on
that Link, so the asker may repeat it.

**What is kept.** A node keeps every bundle it has verified and bound, from a
direct pull or from a cache answer, in the table `pq_bundle_cache` (migration
`0040`). The table holds public keys and signatures only. It is not sealed and
works on a locked store. A row records its source:

| Source | Meaning | Rule |
|---|---|---|
| `Owner` | The owner answered about itself (part B answers this pull's challenge) | Replaces the held row whatever its `valid_until` |
| `ClientPush` | A client pushed its own bundle onto its storage node | Replaces the held row whatever its `valid_until` |
| `Relayed` | Any other source | Forward only: an older `valid_until` is refused, an equal one changes nothing |

The table holds at most 1024 rows on a phone (`BUNDLE_CACHE_MAX_PHONE`) and
8192 in the propagation role (`BUNDLE_CACHE_MAX_NODE`). A new row evicts the
least recently used one. In the propagation role a row that a client pushed
within the rotation period `T` is not evicted; when the table is full of such
rows, a new push is refused (`bundle_cache_refused_full`).

**Push.** A client pushes its own bundle onto its storage node as a Resource
on the sync Link, once that Link is post-quantum. It pushes again only when
part B changes; what was pushed is remembered in memory, so a restart pushes
again. The storage node keeps a push only:

- on a sync Link whose verified peer is the client;
- if the bundle verifies for that client's address;
- if part B is not past the future ceiling (§7.3 step 6).

**Who is answered.** A node answers `want = 0x03` about an address that is not
its own only when it has the right:

- a node in the propagation role answers about its clients, from the rows they
  pushed, to anyone with a Link;
- any node answers from its cache about a member of a group it shares with
  the asker, when the Link identified the asker.

In both cases a row is handed out only while a sender would still take its
part B ([prekey-rotation.md](prekey-rotation.md) §7). Without the right, the
node stays silent: a "busy" answer would tell a stranger who is in a group
with whom. One Link gets one answer per address and `want`.

**Serve limits.** Once the right is settled, the answer spends a budget. The
budget is section `[bundle_serve]` of the node config. Its window is fixed, not
sliding: it opens on the first request that reaches the limits after the
previous window ended. The
budget is spent when the answer is decided, before the Resource starts.

| Key | Default | Bounds |
|---|---|---|
| `window_secs` | 600 (`DEFAULT_BUNDLE_SERVE_WINDOW_SECS`) | The window |
| `self_per_hop` | 16 | Answers about the node's own address, per previous hop |
| `answers_per_link` | 16 | Answers about clients per Link, to an asker the Link did not identify |
| `client_bytes` | 8 000 000 | Bytes about clients, per identified asker |
| `node_bytes` | 64 MiB | Bytes about clients, in all |
| `member_answers_per_link` | 16 | Answers about group members, per Link |
| `member_answers` | 64 | Answers about group members, in all |

Answers about the node's own address have a budget of their own, so questions
about others never use up the owner's direct answer. An identified asker gets
an equal share of `node_bytes` less what the unidentified askers spent, at
most `client_bytes`. The unidentified askers share a pool of a quarter of
`node_bytes` (`ANON_SHARE_DIVISOR`), in equal parts per previous hop.

**Where the asker looks.** A node waiting for a peer's bundle asks, in order:

1. the owner, directly (§7.1);
2. its storage node, over its live sync Link, with `want = 0x03`. It does so
   when there is no path to the owner, when the direct pull made no progress
   for `PQ_BUNDLE_PULL_TTL`, or when the owner answered "busy". One address is
   asked at most once per `CACHED_ASK_WINDOW` (10 minutes), or again when a
   "busy" answer said;
3. a member of a group it shares with the peer, the nearest one with a path.
   This happens when the first two sources have not answered. The Link goes
   to the member's delivery destination and is raised post-quantum from the
   start (`ClientLeg::BundlePull` over `PqLeg::Delivery`). A member that stays
   silent is not asked about that peer again within the window. A member that
   answered "busy" is asked again when it said, and the next member is asked
   meanwhile.

Counters: `bundle_cached_asked`, `bundle_cached_bound`, `bundle_member_asked`,
`bundle_busy_sent`, `bundle_busy_heard`, `bundle_part_b_future`,
`bundle_part_b_rollback`, `bundle_cache_refused_full`.

## 8. Wire crypto suites

The suite tags are defined in one module, `min_crypto::suite`.

| Tag | Name | Status |
|---|---|---|
| `0x02` | XChaCha20-Poly1305 AEAD | The only live wire suite |
| `0x01` | Classic RNS (AES-256-CBC + HMAC-SHA256) | Reserved so that it can be named and **rejected** (`LegacyRejected`) |
| other | | Rejected (`Unknown`) |

The cutover was hard: the wire does not negotiate a classic suite.

The tag names the AEAD, not the key agreement behind its key. Some keys come
from a hybrid X25519 + ML-KEM-1024 agreement (the offline envelope, §9.2; an
upgraded Link, [link-pq-upgrade.md](link-pq-upgrade.md)). The one-packet pair
envelope (§8.2) combines a fresh X25519 exchange with a pair secret that
travelled once under ML-KEM-1024. A Link that is not upgraded rests on X25519
alone.

AES-256-CBC + HMAC-SHA256 (the RNS "Token") is not a wire suite, and the
version 1 at-rest format built on it is refused too (§10).

A Resource stream is additionally XORed with an XChaCha20 keystream under a
key derived from the Link key and a nonce taken from the resource hash. That
layer adds no bytes and no MAC; every part is still sealed by the XChaCha
link layer.

### 8.1 AEAD envelope

```
wire = suite_tag(1) ‖ nonce(24) ‖ ciphertext ‖ tag(16)
AAD  = suite_tag ‖ aad_context ‖ nonce
```

- The nonce is 24 random bytes from the OS RNG.
- The minimum wire length is 41 bytes (`AEAD_MIN_WIRE_LEN`).
- `open` MUST reject an unknown or legacy suite tag before any cryptographic
  work.
- `open` MUST reject input shorter than the minimum, and any authentication
  failure.

Because the suite tag is also the first byte of the AAD, rewriting the tag
breaks authentication. This blocks downgrade by rewriting the tag.

The HKDF helper is HKDF-SHA256. A missing or empty salt is replaced by 32 zero
bytes.

### 8.2 Pair envelope

A single packet to a peer is sealed under a *pair*: a 32-byte secret
(`PAIR_SEED_LEN`) that the sender chose for that one recipient and handed over
once, under ML-KEM-1024.

```
wire = eph_x25519_pub(32) ‖ hint(8) ‖ AEAD wire (§8.1)

pair_id  = HKDF(pair_seed, info = "min-pair-id-v1", L = 8)
x_ss     = X25519(eph, recipient identity X25519)             -- MUST be contributory
hint     = pair_id XOR HKDF(x_ss, info = "min-pair-hint-v1", L = 8)
pair_key = HKDF(pair_seed, info = "min-pair-key-v1", L = 32)
key      = HKDF(ikm = x_ss ‖ pair_key, salt = recipient identity hash,
                info = "min-pair-envelope-v1" ‖ pair_id, L = 32)
aad_context = eph_x25519_pub ‖ hint
```

- The envelope adds 81 bytes (`PAIR_ENVELOPE_OVERHEAD`;
  `min_packet::mtu::SINGLE_ENVELOPE_OVERHEAD`), so one packet carries 391
  bytes of plaintext (`ENCRYPTED_MDU`).
- The key needs both halves. Breaking X25519 yields `x_ss` but not
  `pair_key`.
- The hint is masked with a fresh `x_ss`, so two envelopes of one pair do not
  share a visible identifier.

**Pair transfer.** The seed travels inside an offline envelope (§9.2) to the
recipient's signed prekey. The envelope body is a pair body instead of plain
LXMF:

```
pair_body = 0xC8 ‖ ver = 1 ‖ established_at(8, BE) ‖ pair_seed(32) ‖ bind_sig(64) ‖ lxmf_wire
bind_sig  = Ed25519_sender("min-pair-bind-v1" ‖ recipient_dest ‖ established_at ‖ SHA-256(pair_seed))
```

The recipient delivers the message either way. It takes the pair only if all
of these hold:

- the envelope was opened by a prekey slot, not by epoch 0
  (`pair_refused_legacy_epoch`);
- the LXMF message that rode along verifies as its sender's. The pair waits
  with the message while the sender's bundle is fetched;
- `bind_sig` verifies under that sender's key for this destination;
- `now − PAIR_LIFETIME_SECS < established_at ≤ now + PAIR_CLOCK_SKEW_SECS`;
- the sender is not blocked;
- the inbound pair registry has room: at most 4096 pairs (`INBOUND_PAIR_MAX`),
  a quarter of them from strangers, and 2 per sender
  (`INBOUND_PAIRS_PER_SENDER`).

**Pair ack.** The recipient answers
`pair_id ‖ HKDF(pair_seed, info = "min-pair-ack-v1", L = 16)`, 24 bytes
(`PAIR_ACK_LEN`), under context `CONTEXT_PAIR_ACK` (`0x14`). The ack holds no
secret and cannot be forged without the seed.

- If the transfer came over a Link whose verified peer is the sender, the ack
  is sealed with that Link's key.
- Otherwise it goes open, as a single Data packet to the sender's delivery
  address.
- A repeated transfer of a pair already held is acked at most once per
  `PAIR_REACK_MIN_MS` (5 s) per peer.
- An upgraded Link that proves the peer repeats the acks of its live pairs.

The sender seals single packets under a pair only after its ack.

**Alive receipt.** A recipient that opened a transfer but takes no pair from
it — it cannot verify the sender yet, or refused the pair — answers
`pair_id ‖ HKDF(ikm = pair_seed, salt = spk, info = "min-pair-alive-v1",
L = 16)`, where `spk` is the X25519 public key of the prekey slot that opened
the envelope. It has the ack's length, context and route, and confirms no
pair. The sender takes it as proof that this SPK lives: transfers on it stop
counting toward a stale SPK. It goes at most once per `PAIR_REACK_MIN_MS` per
sender, never to a sender blocked in any group, and never for epoch 0.

**Lifetime.** A pair expires at
`min(established_at + PAIR_LIFETIME_SECS, accept_until)`. `PAIR_LIFETIME_SECS`
is `T + G` ([prekey-rotation.md](prekey-rotation.md) §2), and `accept_until`
belongs to the prekey slot that opened the transfer. An expired pair opens
nothing. Both sides erase expired pairs on the hourly prekey tick. When and to
which prekey a sender carries a new pair is in
[prekey-rotation.md](prekey-rotation.md) §7.

**Receiving a single packet.** A Data packet to the node's delivery
destination opens only as a pair envelope under a live inbound pair. The
receiver:

1. MUST reject an envelope shorter than 81 bytes and a non-contributory
   `x_ss`.
2. Unmasks the hint and looks the pair up. If it holds no such pair, it MUST
   drop the packet (`pair_envelope_unknown_pair`).
3. MUST reject an authentication failure.
4. Checks the 24-byte nonce against the replay cache, after the open. The
   nonce is recorded under domain byte `0x02`, apart from the Link nonces.
5. MUST drop the message if its LXMF `source_hash` is not the pair's sender
   (`pair_envelope_source_mismatch`). A pair id is public once acked, so the
   hint alone names nobody.

The classic identity envelope (`eph ‖ AEAD` under
`"min-identity-envelope-aead-v2"`, X25519 only) left the wire, and its module
`min_crypto::identity_crypto` was removed (2026-10-05); the receiver has no
path that opens it.

### 8.3 Link encryption

Link frames are `flags(1) ‖ AEAD wire`, with:

- key = HKDF(link session key, info = `"min-link-aead-v2"`, L = 32);
- `aad_context = link_id(16) ‖ direction(1) ‖ flags(1) ‖ context(1)`;
- direction `0` for the initiator and `1` for the responder;
- `context` is the context byte of the packet that carries the frame, so a
  sealed packet relabelled with another context does not open.

How the link key becomes hybrid is specified in
[link-pq-upgrade.md](link-pq-upgrade.md).

## 9. PQXDH-style key agreement

`min_ratchet::pqxdh` implements an X25519 + ML-KEM-1024 agreement. It is
PQXDH-like, but it is not Signal's PQXDH: there are no one-time prekeys and no
identity DH terms.

All uses combine the two shared secrets with one KDF:

```
key = HKDF-SHA256(salt = none, ikm = x25519_ss ‖ mlkem_ss, info = context ‖ info_tag, L = 32)
```

Both halves always enter the KDF. An attacker must break both X25519 and
ML-KEM-1024 to recover the key.

### 9.1 Interactive (link) form

- Initiator bundle: `ver(1) = 0x02 ‖ x25519_eph(32) ‖ mlkem_ek(1568)`, 1601
  bytes (`PQXDH_BUNDLE_WIRE_LEN`).
- Response: `ver ‖ x25519_eph(32) ‖ mlkem_ct(1568)`, 1601 bytes.
- `info_tag` = `"min-pqxdh-v1"`.
- `context = link_id(16) ‖ suite_tag(1) ‖ SHA-256(link request wire)(32)`, 49
  bytes.
- Every DH output is checked as contributory (§3.2).

Version `0x01`, the ML-KEM-768 form, is legacy.

This path is implemented and tested, but it is **not on the automatic
connection path**. Automatic links are established classically and then
upgraded as described in [link-pq-upgrade.md](link-pq-upgrade.md).

### 9.2 One-shot (offline) form

The sender seals to the recipient's signed prekey without a round trip:

```
mlkem_ct, mlkem_ss = ML-KEM-1024.Encaps(spk_mlkem_ek)
x25519_ss          = X25519(eph, spk_x25519)            -- MUST be contributory
key = HKDF(ikm = x25519_ss ‖ mlkem_ss, info = dest_hash ‖ "min-offline-seal-v1", L = 32)
```

Envelope:

```
0xC0 ‖ ver(1) ‖ dest_hash(24) ‖ eph_x25519_pub(32) ‖ mlkem_ct(1568) ‖ AEAD wire (§8.1) [ ‖ delete_commit(16) ] [ ‖ stamp(32) ]
aad_context = eph_x25519_pub ‖ mlkem_ct
```

| `ver` | `dest_hash` holds | Tail |
|---|---|---|
| 3 | The recipient's address | none |
| 4 | The recipient's address | A 32-byte proof-of-work stamp (`ENVELOPE_STAMP_LEN`) |
| 7 | A mailbox address of the pair, new every day (`min_crypto::rendezvous::mailbox_addr`) | A 16-byte delete commitment (`MAILBOX_DELETE_COMMIT_LEN`) |
| 8 | As version 7 | The delete commitment, then the stamp |

- Versions 1, 2, 5 and 6 are burned: a decoder MUST reject them, and they are not
  reused.
- A message left on a storage node for a contact goes as version 7 or 8, so the
  node does not learn whose mail it holds. Without a shared secret there is no
  mailbox, and nothing is left on the node.
- For versions 7 and 8 the KDF `info` takes the mailbox address as `dest_hash`.
- The delete commitment binds the envelope to a key that only its sender and its
  recipient can derive from the envelope's KEM secret:

  ```
  delete_key    = HKDF(ikm = key,        info = "min-mailbox-delete-key-v1",    L = 16)
  delete_commit = HKDF(ikm = delete_key, info = "min-mailbox-delete-commit-v1", L = 16)
  ```

  The storage node erases the envelope only for whoever shows `delete_key`.
- The `info` tag `"min-offline-seal-v1"` differs from the link tag, so a
  ciphertext cannot be replayed across the two protocols.
- Tampering with `mlkem_ct` changes the decapsulated secret through ML-KEM's
  implicit rejection. The AEAD open then fails.

Which key the envelope is sealed to, and how the receiver finds it, is specified
in [prekey-rotation.md](prekey-rotation.md).

## 10. Key storage at rest (brief)

- **Identity file**: 64 bytes, `X25519_priv ‖ Ed25519_priv`. This is the
  python-rns order.
  - The file is written with mode `0600`, in a `0700` directory, with fsync.
  - It is not overwritten without an explicit force flag.
- **Sealed blobs**: `"MNK1" ‖ version(1) = 2 ‖ AEAD wire`, where the AEAD is
  XChaCha20-Poly1305 (§8.1). The AAD binds the header, the domain and the
  place (a table and column, or a file role) the blob lives in.
  - The key is HKDF(DEK, salt = domain, info = `"min-at-rest-v2-key"`, L = 32).
  - The DEK is 32 bytes.
  - Version 1 (a Token: AES-256-CBC + HMAC-SHA256 with a 64-byte key) is not
    read; `unseal` rejects it as an unsupported version.
  - Domains keep uses apart, for example `"min-identity-at-rest-v1"` for the
    identity, `"min-store-blob-v1"` for store columns, and
    `"min-store-own-prekeys-v1"` for the prekey sidecar.
- **Message database**: with a DEK the whole `messages.db` is also encrypted by
  SQLCipher, under a key derived from the DEK (domain
  `"min-store-sqlcipher-v1"`). Without a DEK it is plain SQLite.
- **Android**: a random 32-byte DEK is wrapped by an AES-256-GCM key in
  AndroidKeyStore. That key is non-exportable and does not require user
  authentication.
  - This protects against offline extraction of the app's files.
  - It does not protect against code running with the app's privileges on a
    live device.

## 11. Differences from python-rns

| Aspect | python-rns | Min |
|---|---|---|
| Address width | 16 bytes | 24 bytes (`ADDRESS_LEN`) |
| Identity hash input | `X25519_pub ‖ Ed25519_pub` | also the ML-DSA-65 key |
| Announce | Carries public key, optional ratchet key, signature | Slim layout (§6). No ratchet key, no PQ material. A person's node does not announce at all |
| Announce with changed key for known address | Rejected | Route not updated (core-key pinning). With a known ML-DSA key the address is recomputed and a mismatch is rejected |
| Identity encryption | AES-CBC Token (+ AES-128 fallback) | Single packets go under the pair envelope (§8.2): XChaCha20-Poly1305 under suite tag `0x02`, keyed by a fresh X25519 exchange and a pair secret carried once under ML-KEM-1024; classic removed |
| Destination ratchets (`RATCHET_*`) | Present | Not ported. Forward secrecy comes from MLS sessions, from signed prekey rotation, and from pairs that expire with the prekey slot that carried them (§8.2) |
| Recovery | Identity file only | BIP39 phrase → HKDF → keys (§4) |
| Private key file | 64 bytes | Same 64 bytes, same order |
| Truncated hash for other ids | 16 bytes | 16 bytes (unchanged) |

## 12. Known limitations and not implemented

- **Hybrid authentication is static only on the automatic path.** ML-DSA-65
  is checked on part A, part B, the intro card and the link upgrade. The
  opt-in PQXDH link (§9.1) is not used automatically.
- **Core-only trust window.** Before part A is verified, a peer known only by
  its core keys is a trust-on-first-use hint. The announce's Ed25519 signature
  is its only authentication.
- **Display names** in announces are not authenticated; in an intro card the
  name is signed by the card's owner, so it is the owner's claim and nobody
  else's.
- **Identity-derived PQ keys.** The ML-DSA key and the identity ML-KEM key are
  derived from the recovery phrase. Leaking the phrase leaks both. For
  offline mail the ML-KEM key is decrypt-only; the private-channel key grant
  still seals to it (§4.2), so a leaked phrase opens recorded grants.
- **Profile codec residue.** The announce profile format still has an ML-KEM
  prekey field. Senders always leave it empty, and receivers do not use it. A
  1568-byte key would not fit in the 512-byte app_data limit anyway.

## 13. Code map

| Item | Location |
|---|---|
| Address width, hash widths, key sizes | `min_identity::{ADDRESS_LEN, TRUNCATED_HASH_LEN, NAME_HASH_LEN, X25519_PUB_LEN, ED25519_PUB_LEN, ED25519_SIG_LEN, ML_DSA_65_PUB_LEN, ML_DSA_65_SIG_LEN, CORE_PUBLIC_LEN, HYBRID_PUBLIC_LEN}` |
| Identity types, hash, stored form, ML-DSA derivation and verify | `min_identity::{PrivateIdentity, PublicIdentity, mldsa_verify}` in [crates/min-identity/src/lib.rs](../../crates/min-identity/src/lib.rs) |
| X25519 checks | `min_identity::x25519_shared_is_contributory`; degenerate-key check in `PublicIdentity::from_bytes` |
| Address equation | `min_identity::{Destination, compute_destination_hash_from_name_hash}` |
| Recovery phrase | `min_identity::mnemonic::{PHRASE_ENTROPY_LEN, PHRASE_WORDS, derive_seeds}` in [crates/min-identity/src/mnemonic.rs](../../crates/min-identity/src/mnemonic.rs) |
| Identity file | [crates/min-identity/src/storage.rs](../../crates/min-identity/src/storage.rs) |
| Suite tags | `min_crypto::suite::{SUITE_TAG_XCHACHA_PQ_HYBRID, SUITE_TAG_CLASSIC_RNS_CBC, CryptoSuite}` |
| AEAD | `min_crypto::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AEAD_MIN_WIRE_LEN}` |
| HKDF | `min_crypto::hkdf_kdf` |
| Pair envelope | `min_crypto::pair_envelope::{PAIR_SEED_LEN, PAIR_ID_LEN, PAIR_ENVELOPE_OVERHEAD, PAIR_ACK_LEN, seal, open, pair_ack}`; budget `min_packet::mtu::{SINGLE_ENVELOPE_OVERHEAD, ENCRYPTED_MDU}` |
| Pair transfer, lifetime, registry | `min_ratchet::pair_secret::{PAIR_BODY_MAGIC, PAIR_BODY_VER, PAIR_CLOCK_SKEW_SECS, PAIR_LIFETIME_SECS, prekey_fits_pair}`; `min_ratchet::pair_registry::{INBOUND_PAIR_MAX, INBOUND_PAIRS_PER_SENDER}` |
| Pair on the node | `min_node::pair::send` (seal funnel), `min_node::pair::intake` (taking a transfer), `open_under_pair` in [crates/min-node/src/handlers/data.rs](../../crates/min-node/src/handlers/data.rs) |
| Link encryption | `min_crypto::link` |
| At-rest sealing | `min_crypto::at_rest::DEK_LEN`, [crates/min-crypto/src/at_rest.rs](../../crates/min-crypto/src/at_rest.rs); prekey sidecar domain `min_store::cells::OWN_PREKEYS_DOMAIN` |
| Announce | `min_packet::announce::{MIN_ANNOUNCE_LEN_HEADER1, MAX_APP_DATA_LEN, CONTEXT_NONE, CONTEXT_PATH_RESPONSE}` in [crates/min-packet/src/announce.rs](../../crates/min-packet/src/announce.rs) |
| Core-key pinning | `pinned_core_key` in [crates/min-node/src/handlers/announce.rs](../../crates/min-node/src/handlers/announce.rs) |
| PQ bundle wire | `min_ratchet::pq_bundle::{PQ_BUNDLE_REQUEST_PREFIX, PQ_BUNDLE_REQUEST_VER, PQ_BUNDLE_SPLIT_VER, PQ_BUNDLE_PART_A_PREFIX, PQ_BUNDLE_PART_B_PREFIX, PQ_BUNDLE_PART_A_WIRE_LEN, PQ_BUNDLE_PART_B_VER, PQ_BUNDLE_PART_B_WIRE_LEN, PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN, FRESHNESS_LEN, VALID_UNTIL_LEN, SPK_X25519_LEN, PQ_BUNDLE_CACHED_PREFIX, PQ_BUNDLE_CACHED_WIRE_LEN, PQ_BUNDLE_BUSY_PREFIX, PQ_BUNDLE_BUSY_WIRE_LEN, PqBundleWant, PqBundleCached}` |
| PQ bundle on the node, intro card | `min_node::pq_bundle_session::{PQ_BUNDLE_PULL_TTL, PQ_BUNDLE_PULL_HARD_TTL, own_bundle_dest, bind_verified_part_a, bind_verified_part_b, INTRO_CARD_MAGIC, INTRO_CARD_VER, INTRO_CARD_NAME_MAX, bind_verified_intro_card}` |
| Eager part B switch | `min_node::config::DEFAULT_PQ_BUNDLE_EAGER_PREKEY` |
| Part B ceiling and forward-only, cache answer bind | `min_node::pq_bundle_session::{part_b_ceiling, bind_verified_part_b, bind_verified_cached, serve_own_cached}` |
| Bundle cache | `min_store::bundle_cache` ([crates/min-store/src/bundle_cache.rs](../../crates/min-store/src/bundle_cache.rs)); limits `min_node::bundle_relay::{BUNDLE_CACHE_MAX_PHONE, BUNDLE_CACHE_MAX_NODE, CACHED_ASK_WINDOW}` |
| Serve limits | `min_node::bundle_serve`; defaults `min_node::config::DEFAULT_BUNDLE_SERVE_*` |
| Asking a group member | `min_node::member_pull`; node side in [crates/min-node/src/node/bundle_relay.rs](../../crates/min-node/src/node/bundle_relay.rs) |
| PQXDH | `min_ratchet::pqxdh::{PQXDH_INFO, PQXDH_WIRE_VERSION, PQXDH_BUNDLE_WIRE_LEN, PQXDH_RESPONSE_WIRE_LEN, LINK_HANDSHAKE_CONTEXT_LEN, OFFLINE_SEAL_INFO, OFFLINE_MLKEM_KEYGEN_INFO, derive_static_mlkem_from_seed}` |
| Offline envelope | `min_ratchet::offline_envelope`; `min_crypto::propagation::{PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ, PROPAGATION_ENVELOPE_VER_PQ_STAMPED, PROPAGATION_ENVELOPE_VER_MAILBOX, PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED, ENVELOPE_STAMP_LEN, MAILBOX_DELETE_COMMIT_LEN}` |
| Tests | `crates/min-identity/src/lib.rs` (tests module), `crates/min-ratchet/src/pq_bundle.rs` (layout and cutover tests), `crates/min-node/src/pq_bundle_session.rs` (intro card tests) |
