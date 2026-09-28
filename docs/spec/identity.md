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
  (`min_node::channel_card`, `channel_post`, `channel_member`). Their layouts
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

The recovery phrase is a BIP39 English mnemonic:

- 12 words (`ENTROPY_LEN` = 16 bytes of entropy) by default;
- 24 words (`ENTROPY_LEN_HS` = 32 bytes) for the high-security option.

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
  seals the content-key grant to it (`min_node::channel_member`).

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

32 bytes was not chosen because a relayed packet carries the address twice. A
128-byte payload makes a 179-byte packet at 24 bytes, which fits in one BLE
fragment. At 32 bytes it makes a 195-byte packet, which needs two fragments.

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
| flags | 1 | `0x01`: header type 1, packet type ANNOUNCE, destination SINGLE |
| hops | 1 | Hop count |
| transport_id | 24 | Present only with header type 2 (relayed) |
| dest_hash | 24 | The announced address |
| context | 1 | `0x00` (NONE) or `0x0B` (PATH_RESPONSE) |
| public_key | 64 | Core keys: `X25519_pub ‖ Ed25519_pub` |
| name_hash | 10 | Name hash of the destination |
| random_hash | 10 | 5 random bytes ‖ 5 low bytes of Unix seconds, big-endian |
| signature | 64 | Ed25519 over the signed data |
| app_data | 0..512 | Profile data (`MAX_APP_DATA_LEN`) |

The minimum length is 175 bytes (`MIN_ANNOUNCE_LEN_HEADER1`). Header type 2 adds
24 bytes.

The Ed25519 signature covers:

```
signed = dest_hash ‖ public_key ‖ name_hash ‖ random_hash ‖ app_data
```

**The announce carries no ML-DSA key, no ML-DSA signature, and no prekey.** An
earlier layout that did was retired to save airtime.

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
them on demand from the peer over a classic Link, carried in a Resource
transfer.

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
| ver | 1 | `2` (`PQ_BUNDLE_SPLIT_VER`) |
| want | 1 | `0x01` = part A (verify), `0x02` = part B (prekey) |
| dest_hash | 24 | The address whose bundle is requested |

The request is 27 bytes in total (`PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN`). It is
sealed with the Link key.

A decoder MUST reject a request with:

- a length other than 27;
- a wrong prefix;
- a version other than 2;
- an unknown `want` code.

A node answers only for its own addresses:

- its delivery address answers both parts;
- its propagation address answers part A only.

Requests for any other address are ignored.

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
| 12 | freshness | 10 | 5 random bytes ‖ 5 low bytes of Unix seconds, big-endian |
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
| ver | 1 | `2` (`INTRO_CARD_VER`) |
| dest_hash | 24 | The card's address |
| core keys | 64 | |
| part A | 1964 | As in §7.2 |
| part B | 5003 | As in §7.3 |
| name_len | 1 | 0..64 (`INTRO_CARD_NAME_MAX`) |
| display_name | name_len | UTF-8, cut on a character boundary; **not authenticated** |

The receiver MUST reject a card in these cases:

- it is shorter than the fixed part;
- it has the wrong magic;
- it has a version other than 2 (a version-1 card embeds a retired part B);
- its length does not match `name_len`;
- the name is not valid UTF-8;
- the core keys are invalid;
- part A fails verification against the card's own address;
- part B fails verification against the identity that part A bound;
- the prekey is expired past its grace window ([prekey-rotation.md](prekey-rotation.md)).

Nothing is written unless every check passes.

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
upgraded Link, [link-pq-upgrade.md](link-pq-upgrade.md)); others from X25519
alone (the identity envelope, §8.2; a Link that is not upgraded).

AES-256-CBC + HMAC-SHA256 (the RNS "Token") still exists in the code in one
role, and it is not a wire suite: at-rest sealing (§10).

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

### 8.2 Identity envelope

This is one-shot encryption to an identity's X25519 key:

```
wire = eph_x25519_pub(32) ‖ AEAD wire (§8.1)
key  = HKDF-SHA256(ikm = X25519(eph, recipient), salt = recipient identity hash,
                   info = "min-identity-envelope-aead-v2", L = 32)
aad_context = eph_x25519_pub
```

The receiver MUST reject a non-contributory DH result and an envelope that is
too short.

This envelope is classical: it has no ML-KEM half. The hybrid one-shot
construction is the offline envelope (§9.2).

### 8.3 Link encryption

Link frames are `flags(1) ‖ AEAD wire`, with:

- key = HKDF(link session key, info = `"min-link-aead-v2"`, L = 32);
- `aad_context = link_id(16) ‖ direction(1) ‖ flags(1)`;
- direction `0` for the initiator and `1` for the responder.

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
0xC0 ‖ ver(1) ‖ dest_hash(24) ‖ eph_x25519_pub(32) ‖ mlkem_ct(1568) ‖ AEAD wire (§8.1)
aad_context = eph_x25519_pub ‖ mlkem_ct
```

- `ver` is 3, or 4 when a 32-byte proof-of-work stamp is attached.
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
- **Sealed blobs**: `"MNK1" ‖ version(1) = 1 ‖ Token`, where Token is
  AES-256-CBC + HMAC-SHA256 with a 64-byte key.
  - The key is HKDF(DEK, salt = domain, info = empty).
  - The DEK is 32 bytes.
  - Domains keep uses apart: `"min-identity-at-rest-v1"` for the identity,
    `"min-store-blob-v1"` for store columns, and `"min-store-own-prekeys-v1"`
    for the prekey sidecar.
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
| Announce | Carries public key, optional ratchet key, signature | Slim layout (§6). No ratchet key, no PQ material |
| Announce with changed key for known address | Rejected | Route not updated (core-key pinning). With a known ML-DSA key the address is recomputed and a mismatch is rejected |
| Identity encryption | AES-CBC Token (+ AES-128 fallback) | XChaCha20-Poly1305 under suite tag `0x02`; classic removed |
| Destination ratchets (`RATCHET_*`) | Present | Not ported. Forward secrecy comes from MLS sessions and from signed prekey rotation |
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
- **Display names** in announces and intro cards are not authenticated.
- **Identity-derived PQ keys.** The ML-DSA key and the identity ML-KEM key are
  derived from the recovery phrase. Leaking the phrase leaks both. For
  offline mail the ML-KEM key is decrypt-only; the private-channel key grant
  still seals to it (§4.2), so a leaked phrase opens recorded grants.
- **Profile codec residue.** The announce profile format still has an ML-KEM
  prekey field. Senders always leave it empty, and receivers do not use it. A
  1568-byte key would not fit in the 512-byte app_data limit anyway.
- **At-rest suite.** At-rest sealing still uses AES-256-CBC + HMAC-SHA256, not
  the wire AEAD.

## 13. Code map

| Item | Location |
|---|---|
| Address width, hash widths, key sizes | `min_identity::{ADDRESS_LEN, TRUNCATED_HASH_LEN, NAME_HASH_LEN, X25519_PUB_LEN, ED25519_PUB_LEN, ED25519_SIG_LEN, ML_DSA_65_PUB_LEN, ML_DSA_65_SIG_LEN, CORE_PUBLIC_LEN, HYBRID_PUBLIC_LEN}` |
| Identity types, hash, stored form, ML-DSA derivation and verify | `min_identity::{PrivateIdentity, PublicIdentity, mldsa_verify}` in [crates/min-identity/src/lib.rs](../../crates/min-identity/src/lib.rs) |
| X25519 checks | `min_identity::x25519_shared_is_contributory`; degenerate-key check in `PublicIdentity::from_bytes` |
| Address equation | `min_identity::{Destination, compute_destination_hash_from_name_hash}` |
| Recovery phrase | `min_identity::mnemonic::{ENTROPY_LEN, ENTROPY_LEN_HS, derive_seeds}` in [crates/min-identity/src/mnemonic.rs](../../crates/min-identity/src/mnemonic.rs) |
| Identity file | [crates/min-identity/src/storage.rs](../../crates/min-identity/src/storage.rs) |
| Suite tags | `min_crypto::suite::{SUITE_TAG_XCHACHA_PQ_HYBRID, SUITE_TAG_CLASSIC_RNS_CBC, CryptoSuite}` |
| AEAD | `min_crypto::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AEAD_MIN_WIRE_LEN}` |
| HKDF | `min_crypto::hkdf_kdf` |
| Identity envelope | `min_crypto::identity_crypto` |
| Link encryption | `min_crypto::link` |
| At-rest sealing | `min_crypto::at_rest::DEK_LEN`, [crates/min-crypto/src/at_rest.rs](../../crates/min-crypto/src/at_rest.rs); prekey sidecar domain `min_store::own_prekeys::OWN_PREKEYS_DOMAIN` |
| Announce | `min_packet::announce::{MIN_ANNOUNCE_LEN_HEADER1, MAX_APP_DATA_LEN, CONTEXT_NONE, CONTEXT_PATH_RESPONSE}` in [crates/min-packet/src/announce.rs](../../crates/min-packet/src/announce.rs) |
| Core-key pinning | `pinned_core_key` in [crates/min-node/src/handlers.rs](../../crates/min-node/src/handlers.rs) |
| PQ bundle wire | `min_ratchet::pq_bundle::{PQ_BUNDLE_REQUEST_PREFIX, PQ_BUNDLE_SPLIT_VER, PQ_BUNDLE_PART_A_PREFIX, PQ_BUNDLE_PART_B_PREFIX, PQ_BUNDLE_PART_A_WIRE_LEN, PQ_BUNDLE_PART_B_VER, PQ_BUNDLE_PART_B_WIRE_LEN, PQ_BUNDLE_SPLIT_REQUEST_WIRE_LEN, FRESHNESS_LEN, VALID_UNTIL_LEN, SPK_X25519_LEN, PqBundleWant}` |
| PQ bundle on the node, intro card | `min_node::pq_bundle_session::{PQ_BUNDLE_PULL_TTL, PQ_BUNDLE_PULL_HARD_TTL, own_bundle_dest, bind_verified_part_a, bind_verified_part_b, INTRO_CARD_MAGIC, INTRO_CARD_VER, INTRO_CARD_NAME_MAX, bind_verified_intro_card}` |
| Eager part B switch | `min_node::config::DEFAULT_PQ_BUNDLE_EAGER_PREKEY` |
| PQXDH | `min_ratchet::pqxdh::{PQXDH_INFO, PQXDH_WIRE_VERSION, PQXDH_BUNDLE_WIRE_LEN, PQXDH_RESPONSE_WIRE_LEN, LINK_HANDSHAKE_CONTEXT_LEN, OFFLINE_SEAL_INFO, OFFLINE_MLKEM_KEYGEN_INFO, derive_static_mlkem_from_seed}` |
| Offline envelope | `min_ratchet::offline_envelope`; `min_crypto::propagation::{PROPAGATION_ENVELOPE_PREFIX, PROPAGATION_ENVELOPE_VER_PQ, PROPAGATION_ENVELOPE_VER_PQ_STAMPED, ENVELOPE_STAMP_LEN}` |
| Tests | `crates/min-identity/src/lib.rs` (tests module), `crates/min-ratchet/src/pq_bundle.rs` (layout and cutover tests), `crates/min-node/src/pq_bundle_session.rs` (intro card tests) |
