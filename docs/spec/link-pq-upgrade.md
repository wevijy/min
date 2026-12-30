# Link post-quantum upgrade

Status: describes the code as it is. Where the code and older design notes
disagree, this document follows the code.

## 1. Purpose and scope

A Reticulum-style Link is set up by a classical handshake: a `LinkRequest`
(LR) from the initiator and a `LinkProof` (LP) from the responder, keyed by
X25519 and authenticated by Ed25519. This document specifies
**LINK-PQ-UPGRADE**, a second handshake that runs *inside* such a Link, right
after it is established. When the upgrade finishes:

- the Link key is replaced by one that depends on both the classical key and
  an X25519 + ML-KEM-1024 hybrid secret;
- each side has proved a PQ-bound identity (Ed25519 and ML-DSA-65) and the
  address that identity hashes to;
- the transcript of the classical handshake is bound into the new key.

It also specifies where the node runs the upgrade: **LINK-PQ-ALL-LEGS** (every
Link to a propagation node) and **LINK-PQ-DELIVERY-LEGS** (Links to a
recipient's `lxmf.delivery` destination). Finally, it explains why the older
pre-authentication PQ Link responder is disabled (§12).

Out of scope: the classical Link handshake itself, the PQ bundle and identity
format ([identity.md](identity.md)), prekey rotation
([prekey-rotation.md](prekey-rotation.md)), and what the propagation peers
exchange once a Link is up ([prop-peer-sync.md](prop-peer-sync.md)). For an
overview of the whole system, see [../how-min-works.md](../how-min-works.md).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 2. Terms

| Term | Meaning |
|---|---|
| I, R | Initiator and responder of the Link. The upgrade keeps these roles. |
| pair Link | A Link whose LR named a rendezvous address of a contact pair: an address both contacts derive from the 32-byte secret they share, new every hour. |
| `dest_R` | R's permanent address (24 bytes): the one the LR named or, on a pair Link, R's `lxmf.delivery` address, which I knows and which does not travel. |
| `base_classic` | The 64-byte Link session key from the classical handshake (§4.3). On a pair Link the pair's secret goes into it too. |
| `base'` | The 64-byte Link session key after the upgrade. |
| `TB` | Transcript binding: canonical fields of the classical handshake (§4.1). |
| `ctx` | The PQXDH context of the upgrade (§4.2). |
| `k_hs` | 32-byte key that seals M3 (§4.3). |
| `k_rs` | 32-byte key that seals the end of M2 on a pair Link (§4.3). |
| core keys | X25519 public key followed by Ed25519 public key, 64 bytes. |
| part A | PQ bundle part A: `0xC3 ‖ ver ‖ ML-DSA-65 key ‖ name_hash`, 1964 bytes. |
| PQ-bound identity | Core keys plus an ML-DSA-65 key. Only such an identity has an address. |
| leg | Which pair of destinations an upgraded Link connects (§9). |
| lane ticket | A 16-byte value R issues after an upgrade, so a returning I gets a larger budget (§8.4). |
| `0x13` packet | A Link data packet with context `CONTEXT_LINK_PQ_UPGRADE`. |

## 3. Messages and wire formats

### 3.1 Flow

All messages travel on the established Link. Short messages are single Link
packets with context `0x13`. Large messages are carried by a Link Resource.

| # | Direction | Message | Carrier | Sealed under |
|---|---|---|---|---|
| 1 | I → R | `ANNOUNCE` | `0x13` packet | `base_classic` |
| 2 | R → I | `ANNOUNCE_ACK` | `0x13` packet | `base_classic` |
| 3 | I → R | M1 `UPG_INIT` | Resource | `base_classic` |
| 4 | R → I | M2 `UPG_RESP` | Resource | `base_classic`; on a pair Link its end is inside an AEAD under `k_rs` |
| 5 | I → R | M3 `UPG_FIN` | Resource | `base_classic`, and inside it an AEAD under `k_hs` |
| 6 | R → I | M4 `UPG_DONE` | `0x13` packet | `base'` |

A `0x13` packet is sealed like any Link packet
(`min_crypto::seal_link`): `flags(1) ‖ suite_tag(1) ‖ nonce(24) ‖ ct ‖
tag(16)`, key = HKDF(Link key, info `"min-link-aead-v2"`, 32 bytes), AAD =
`suite_tag ‖ link_id(16) ‖ dir(1) ‖ flags(1) ‖ context(1) ‖ nonce`, where
`dir` is the sender's role (`0` initiator, `1` responder) and `context` is
the packet's context byte: a packet relabelled to another context does not
open.

Every resend of a `0x13` packet MUST be sealed afresh. A receiver records the
nonce in its replay tracker before it acts on the packet; a byte-for-byte
copy is a replay and is dropped.

### 3.2 Header and versions

Every upgrade message starts with a 3-byte header:

| Field | Size | Value |
|---|---|---|
| magic | 1 | `0xC7` |
| ver | 1 | see below |
| type | 1 | `0x00` ANNOUNCE, `0x01` UPG_INIT, `0x02` UPG_RESP, `0x03` UPG_FIN, `0x04` UPG_DONE, `0x05` ANNOUNCE_ACK, `0x06` UPG_REFUSED, `0x07` PAIR_REKEY, `0x08` PAIR_REKEY_ACK, `0x09` PAIR_CLOCK |

`ANNOUNCE`, `ANNOUNCE_ACK` and M1 always carry the negotiation version `1`.
M2, M3 and M4 carry the version R selected.

A **version set** is one byte: version `v` is bit `v − 1`, for `v` in
`1..=8`. The code knows exactly one version, `1`. R selects the highest
version in (I's offered set ∩ R's accepted set ∩ known versions). An empty
intersection is `NoCommonVersion`.

### 3.3 ANNOUNCE and ANNOUNCE_ACK (5 bytes each)

| Field | Size |
|---|---|
| header | 3 |
| `m1_len` | 2, unsigned big-endian |

`ANNOUNCE` tells R the exact length of the M1 that will follow. The ACK echoes
it. Example: `ANNOUNCE` for `m1_len = 1606` is `C7 01 00 06 46`.

A parser MUST check, in order: total length exactly 5, header (magic and
type), version equal to `1`.

### 3.4 M1 `UPG_INIT`

| Field | Size | Notes |
|---|---|---|
| header | 3 | ver = 1 |
| flags | 1 | see below |
| supported_versions | 1 | I's version set |
| initiator bundle | 1601 | `0x02 ‖ x25519_eph(32) ‖ ML-KEM-1024 ek(1568)` |
| peer claim (optional) | 88 | `claim_addr(24) ‖ σ_claim(64, Ed25519)` |
| lane ticket (optional) | 16 | |

Lengths: 1606 plain, 1694 with a claim, 1622 with a ticket.

M1 flags:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `WANT_RESPONDER_PART_A` | I has only R's core keys; R MUST attach its part A to M2. |
| 1 | `PEER_CLAIM` | A peer claim follows the bundle. |
| 2 | `LANE_TICKET` | A lane ticket follows the bundle. |
| 3 | — | Critical, unknown: the message MUST be rejected. |
| 4–7 | — | Ignorable. They are still hashed into the transcript, because T1 covers the M1 bytes as received. |

The critical mask is `0x0F`. A claim and a ticket together are malformed.

### 3.5 M2 `UPG_RESP` (version 1)

| Field | Size | Notes |
|---|---|---|
| header | 3 | ver = selected |
| responder response | 1601 | `0x02 ‖ x25519_eph(32) ‖ ML-KEM-1024 ct(1568)` |
| flags | 1 | bit 0 `PART_A_ATTACHED`, bit 1 `SEALED`; bits 0–3 critical |
| part A (optional) | 1964 | R's part A |
| σR.ed | 64 | Ed25519 |
| σR.mldsa | 3309 | ML-DSA-65 |

Lengths: 4978, or 6942 with part A. The **unsigned part** `M2_unsigned` is
everything before the final 3373 bytes of signatures.

On a pair Link R sets `SEALED` and sends everything after the flags inside an
AEAD:

```
M2          = header(3) ‖ responder response(1601) ‖ flags(1) ‖ AEAD_seal(suite 0x02, key = k_rs, aad_context, [part A] ‖ σR.ed ‖ σR.mldsa)
aad_context = link_id(16) ‖ 0x01 ‖ header(3)             -- 20 bytes; 0x01 = responder
```

The seal adds 41 bytes: 5019, or 6983 with part A. `M2_unsigned` is the same as
without the seal. Whoever dials a rendezvous address without the pair's secret
cannot open R's signatures or its part A, and so cannot learn whose address it
is.

### 3.6 M3 `UPG_FIN` (version 1)

```
M3 = header(3) ‖ AEAD_seal(suite 0x02, key = k_hs, aad_context, plaintext)
aad_context = link_id(16) ‖ 0x00 ‖ header(3)             -- 20 bytes; 0x00 = initiator
plaintext   = flags3(1) ‖ core_I(64) ‖ partA_I(1964) ‖ σI.ed(64) ‖ σI.mldsa(3309)   -- 5402 bytes
```

The AEAD envelope is `suite_tag(1) ‖ nonce(24) ‖ ciphertext ‖ tag(16)`
(XChaCha20-Poly1305; its own AAD is `suite_tag ‖ aad_context ‖ nonce`), so it
adds 41 bytes. M3 is 5446 bytes. No `flags3` bit is defined; bits 0–3 are
critical, and I sends `flags3 = 0`.

M3 is encrypted twice: by the Link (classical) and by `k_hs` (hybrid). The
second layer hides I's identity from anyone who breaks only the classical
layer.

### 3.7 M4 `UPG_DONE` (version 1)

M4 is the 3-byte header alone, sent as a `0x13` packet sealed under `base'`.
Because it opens under `base'`, it proves that R derived the same key.

### 3.7.1 `UPG_REFUSED` (version 1, 4 bytes)

`header ‖ reason(1)`, a Link packet with context `0x13` under `base'`, sent
by R **in place of** M4 when the M3 is valid but R will not keep the Link.
R does not switch the Link and closes it after sending. The message is sent
once.

| reason | Meaning |
|---|---|
| `0x01` | The Link was opened on a rendezvous address whose secret came from a contact card, and the card serves another contact. |

`base'` is held only by I and by the responder that M2 proved, so I takes the
word as R's own. I in `AwaitDone` that opens such a packet fails the upgrade
and closes the Link. A refusal with an unknown reason, another length or
another version is not recognised: I drops it like any other packet that is
not an M4. On a pair Link, reason `0x01` marks the pair's secret as refused:
the next verified card of that contact replaces it.

### 3.7.2 `PAIR_REKEY` and `PAIR_REKEY_ACK` (version 1, 3 bytes each)

The 3-byte header alone, Link packets with context `0x13` under the upgraded
key, on a pair Link. Besides them an upgraded Link carries in `0x13` packets
only M4 resends and `PAIR_CLOCK` (§3.7.3).

A pair whose rendezvous secret came from a contact card is known to everyone
who saw the card. On such a Link I, once upgraded, offers the pair a secret
of its own:

`next = HKDF-SHA256(ikm = secret, salt = base', info = "min/rendezvous/rekey/v1" ‖ addr_I ‖ addr_R)`

where `secret` is the rendezvous secret the Link was opened with and `addr_*`
are the identity addresses of the two ends. Nothing but the header travels:
both ends derive `next`.

- I stores `next` as pending, listens on its addresses, and sends
  `PAIR_REKEY` (I→R). It offers while its current secret for the pair is the
  Link's and came from a card, and on a Link opened with the secret it keeps
  beside its current one (the restore case below).
- R, on `PAIR_REKEY` for a pair that holds the Link's secret, moves to `next`
  at once and answers `PAIR_REKEY_ACK` (R→I). The replaced secret stays
  listened on for 30 days.
- I moves on `PAIR_REKEY_ACK`, or when R is proved on a Link opened on an
  address derived from the pending secret. The replaced secret stays listened
  on for 30 days.
- Crossed offers (each end dialled the other): the end with the lower
  identity address ignores the other's offer while its own is unanswered; the
  other end accepts and drops its own.

Either message may be lost: each end sends on a secret the other is known to
listen on, and the next Link of a pair still on a card's secret offers anew.

An end restored from a backup taken before the pair moved holds the replaced
secret alone. It reaches the other end on it for as long as that end listens
(30 days), offers, and the pair moves anew. The other end learns nothing from
a path answer — a relay gives one from its table — so the verdict is the
Link: when a `LinkRequest` on an address of the current secret gets no
`LinkProof`, the next path request and `LinkRequest` for that contact go to
the address of the replaced secret, and after another silence back, in turn.
A Link whose upgrade proves the contact returns the seeker to the current
secret; a `LinkProof` alone does not, since the key of an address of a card's
secret is known to everyone who saw the card. The Link raised on
the replaced secret is that secret's: I offers on it as above.
A message in the wrong direction, of another length or version, or on a Link
that is no pair's is ignored.

A public card is one secret every holder may use until its owner revokes it.
Each initiator proved on a Link to one of its addresses becomes a pair on the
card's secret, born of a card, and moves off it as above; an initiator that
already has a pair keeps what it holds. The card's addresses stay the card's:
nobody is refused on them. Once revoked, the owner answers nothing on any
address derived from the card's secret — no path answer, no `LinkProof`, no
`UPG_REFUSED` — whether a pair kept that secret beside its own or still has
it as current; such a pair is still sought with the secret, and moves at the
first Link the owner raises.

### 3.7.3 `PAIR_CLOCK` (version 1, 11 bytes)

`header ‖ unix_secs(8, unsigned big-endian)`, a Link packet with context `0x13`
under the upgraded key, on a pair Link. I sends its clock right after the
switch; R answers with its own. Rendezvous addresses change by the hour, so two
contacts whose clocks differ look for each other on different addresses. The
told clock moves only the addresses the node looks for that contact on: no
message, key or lifetime is judged by it.

### 3.8 Part A

`0xC3 ‖ 0x02 ‖ mldsa_public(1952) ‖ name_hash(10)`, 1964 bytes. It is checked
against an address `dest` and core keys by building the identity
(core ‖ ML-DSA key), recomputing the destination hash from `name_hash` and the
identity hash, and requiring it to equal `dest`. The format is defined in
[identity.md](identity.md).

## 4. Transcript and key schedule

### 4.1 Transcript binding `TB` (136 bytes)

```
TB = link_id(16) ‖ dest_R(24) ‖ lr.initiator_x25519(32) ‖ lr.initiator_ed25519(32) ‖ lp.responder_x25519(32)
```

These are the canonical **field values** of the classical handshake, not the
LR wire bytes: a relay rewrites the `hops` byte of the LR, so a hash of the
wire would differ between I and R.

### 4.2 Context

```
T1  = "min-link-pq-upgrade-v1" ‖ TB ‖ M1          -- M1 exactly as sent / received
ctx = link_id(16) ‖ 0x02 ‖ SHA-256(T1)            -- 49 bytes; 0x02 is the hybrid suite tag
```

This is computed by `link_upgrade_context`. It is intentionally a different
function from `pqxdh::link_handshake_context`, which hashes the LR wire
including `hops` and still serves the pre-auth handshake of §12.

### 4.3 Keys and hashes

The classical handshake gives

```
base_classic = HKDF-SHA256(salt = link_id, ikm = x25519_ss, info = "", L = 64)
```

and on a pair Link, where `secret` is the pair's secret, `listener` is R's
identity address and `period` is the number of the hour of the address
(8 bytes, big-endian):

```
pair_psk     = HKDF-SHA256(salt = none, ikm = secret, info = "min/rendezvous/link-psk/v1" ‖ listener(24) ‖ period(8), L = 32)
base_classic = HKDF-SHA256(salt = link_id, ikm = x25519_ss ‖ pair_psk, info = "min/link/pair-session/v1", L = 64)
```

The upgrade derives

```
hyb   = HKDF-SHA256(salt = none, ikm = x25519_ss ‖ mlkem_ss, info = ctx ‖ "min-pqxdh-v1", L = 32)
TH2   = SHA-256(ctx ‖ M2_unsigned)
TH3   = SHA-256(TH2 ‖ σR.ed ‖ σR.mldsa ‖ flags3 ‖ core_I ‖ partA_I)
TH4   = SHA-256(TH3 ‖ σI.ed ‖ σI.mldsa)
k_hs  = HKDF-SHA256(salt = TH2, ikm = hyb, info = "min-link-pq-upgrade-v1/hs-initiator", L = 32)
base' = HKDF-SHA256(salt = TH4, ikm = hyb ‖ base_classic, info = "min-link-pq-upgrade-v1/link-base", L = 64)
lane_ticket = HKDF-SHA256(salt = none, ikm = base', info = "min-link-pq-upgrade-v1/lane-ticket", L = 16)
```

and on a pair Link also

```
TH2h  = SHA-256(ctx ‖ header ‖ responder response ‖ flags)          -- M2 up to its seal
k_rs  = HKDF-SHA256(salt = TH2h, ikm = hyb ‖ secret, info = "min-link-pq-upgrade-v1/hs-responder", L = 32)
pair_lane_ticket = HKDF-SHA256(salt = link_id, ikm = secret, info = "min-link-pq-upgrade-v1/pair-lane-ticket", L = 16)
```

A low-order (non-contributory) X25519 result MUST abort the upgrade with
`DegenerateX25519`.

`base'` takes `base_classic` as input, so the new key is at least as strong as
the classical one. It takes `hyb`, so an attacker must also break ML-KEM-1024.

The 1:1 ratchet handshake on the chat Link draws its MLS pre-shared key from
`base'` too (`min_ratchet::handshake::link_psk`), salted with the
16-byte nonce of its `BUNDLE_REQUEST`:

```
psk = HKDF-SHA256(salt = nonce, ikm = base', info = "min-ratchet-handshake-v2/link-psk", L = 32)
```

### 4.4 Signatures

Every upgrade signature is over a 64-byte message `label(32) ‖ digest(32)`:

| Signature | Label | Digest | Algorithms |
|---|---|---|---|
| σR | `"min-link-pq-upgrade-v1/responder"` | TH2 | Ed25519 and ML-DSA-65 |
| σI | `"min-link-pq-upgrade-v1/initiator"` | TH3 | Ed25519 and ML-DSA-65 |
| σ_claim | `"min-link-pq-upgrade-v1/peerclaim"` | SHA-256(TB) | Ed25519 only |

A hybrid signature is valid only if **both** halves verify. An identity with
no ML-DSA key MUST fail closed.

### 4.5 Signature domains of the identity key

The identity's Ed25519 key signs many formats. A signature made for one of
them MUST NOT be accepted as another. The test
`crates/min-ratchet/tests/link_upgrade_signature_domains.rs` pins the
complete list. It fails if a signing call has no entry in the list, or an
entry has no call.

| # | Format | Algorithms |
|---|---|---|
| 1 | Classical LinkProof, and its restore refusal: the same fixed-length transcript followed by `"min-restore-refused-v1"` | Ed25519 |
| 2 | LINKIDENTIFY | Ed25519 |
| 3 | LXMF message | Ed25519 |
| 4 | Channel author (group channel message) | Ed25519 |
| 5 | Group message | Ed25519 |
| 6 | Announce | Ed25519 |
| 7 | Delivery proof | Ed25519 |
| 8 | PQ bundle part B | Ed25519 and ML-DSA-65 |
| 9 | Pre-auth PQ LinkProof (§12) | Ed25519 and ML-DSA-65 |
| 10 | Roster invite | Ed25519 |
| 11 | BLE authentication | Ed25519 |
| 12 | Role certificate — **retired**; its label MUST NOT be reused | — |
| 13 | MLS (the seed is handed to openmls) | Ed25519 |
| 14 | σR | Ed25519 and ML-DSA-65 |
| 15 | σI | Ed25519 and ML-DSA-65 |
| 16 | σ_claim | Ed25519 |
| 17 | Channel owner binding (`"min-channel-card-v1/"`) | Ed25519 and ML-DSA-65 |
| 18 | Channel post (`"min-channel-post-v1/"`) | Ed25519 and ML-DSA-65 |
| 19 | Channel invite (`"min-channel-member-v1/"`) | Ed25519 and ML-DSA-65 |
| 20 | Channel join (`"min-channel-member-v1/"`) | Ed25519 and ML-DSA-65 |
| 21 | Pair binding (`"min-pair-bind-v1"`) | Ed25519 |
| 22 | Contact card part B (`"min-intro-card-v1/"`, then the material of format 8) | Ed25519 and ML-DSA-65 |

That is 22 Ed25519 formats (one retired) and 9 ML-DSA sites. Signatures by
other keys are not in the list: a channel's own key, ephemeral BLE keys,
IFAC, TLS self-signed certificates, and the raw identity primitives.

The upgrade's three labels are separated from all other formats in two ways:
each is exactly 32 bytes and starts with `"min-link-pq-upgrade-v1/"`, and the
three are distinct. The same test checks that `0x13` is the only packet
context with that value and that `0xC7` is the only prefix or magic byte with
that value.

## 5. Initiator procedure

I starts with the responder's key in one of two forms:

- **Bound**: a PQ-bound identity and the `name_hash` of the target aspect. It
  MUST recompute to `dest_R`, or the upgrade fails with
  `ResponderAddrMismatch`.
- **NeedsBundle**: only the core keys. I sets `WANT_RESPONDER_PART_A`.

Steps:

1. **Start.** Intersect the configured supported versions with the known
   versions. If the intersection is empty, fail with `NoCommonVersion`
   (before any Link is opened; see §9). Check that I's own destination belongs
   to its identity (on the peer leg it MUST be I's `lxmf.propagation`).
   Otherwise the error is `WrongLocalDestination`, a caller bug that is
   reported as `Codec` and logged as an error. Build M1, and compute `ctx`
   from `TB` and the M1 bytes.
2. **ANNOUNCE.** Send `ANNOUNCE(m1_len)` and enter `AwaitAck`. Resend it
   every resend period (§8.1) until an ACK arrives.
3. **ACK.** If the ACK echoes a different `m1_len`, fail with `AckMismatch`
   and close the Link. Otherwise send M1 as a Resource, and set the Resource
   gate (§7) to the M2 lengths I can accept: the union over its offered
   versions, with or without part A according to its flag, sealed on a pair
   Link.
4. **M2.** Parse M2 (§6.2). On a pair Link, finish PQXDH first and open the
   seal under `k_rs`, or fail with `BadResponderSig`. With NeedsBundle, verify
   R's part A against
   `dest_R` and the known core keys, or fail with `ResponderAddrMismatch`.
   Verify σR over TH2, or fail with `BadResponderSig`. Finish PQXDH, derive
   `k_hs`, build and sign M3 with `flags3 = 0`, derive TH4 and `base'`. Send M3
   and enter `AwaitDone`. The Link key is not changed yet.
5. **M4.** In `AwaitDone`, a `0x13` packet is first opened under the pending
   `base'`. If it opens and is M4 of the selected version, the Link switches
   to `base'`. If it opens and is an M4 of another version, the upgrade fails.
   If it opens and is `UPG_REFUSED`, see §3.7.1. If it opens and is neither, it
   is dropped and the state is kept. If it
   does not open under `base'`, it is opened under `base_classic` and treated
   as a late ACK.

## 6. Responder procedure and validation

### 6.1 Admission of an ANNOUNCE

R MUST admit an `ANNOUNCE` only if every condition holds, checked in this
order. The first failure is logged, counted as `announce_not_admitted`, and
the packet is ignored. The Link is **not** closed.

1. R is the Link's responder.
2. The Link's destination is one that upgrades: R's `lxmf.propagation`
   (only if R runs a propagation node), R's `lxmf.delivery` or a rendezvous
   address of one of R's pairs. A channel destination never upgrades, because
   fetching a channel card is public. Nor does the temporary address a person
   shows to people nearby: R would sign M2 with the identity that address
   hides.
3. The upgrade is enabled (`accepted_versions` is not empty).
4. The Link was built by the classical handshake, so `TB` exists.
5. The Link is still classical.
6. The Link has carried no payload. Any context other than keepalive, RTT,
   `LINKCLOSE` and `0x13` sets this, `LINKIDENTIFY` included.
7. No `LINKIDENTIFY` has bound an identity to the Link.
8. No Resource is in flight on the Link.
9. `m1_len` is 1606, 1694 or 1622.

After admission, R sends the ACK, sets the Resource gate to exactly
`m1_len`, starts the deadline and enters `AwaitInit`.

### 6.2 MUST-reject rules

Each rule below is fail-closed: the upgrade fails, the Link is closed (§8.3),
and the named counter is incremented. The exceptions are marked "not fatal".

| Message | Check (in order) | Result on failure |
|---|---|---|
| ANNOUNCE | length exactly 5; magic and type; ver = 1 | ignored, counted as `announce_not_admitted` (not fatal) |
| ACK | length exactly 5; magic and type; ver = 1 | dropped as `quarantine_drops` (not fatal) |
| ACK | echoed `m1_len` equals the announced one | `ack_mismatch` |
| M1 | length ≥ 1606 | `codec` |
| M1 | magic `0xC7`, type `0x01` | `codec` |
| M1 | ver = 1 | `codec` |
| M1 | no unknown flag in bits 0–3 | `codec` |
| M1 | not both claim and ticket | `codec` |
| M1 | exact length for the flags | `codec` |
| M1 | initiator bundle parses | `codec` |
| M1 | offered ∩ accepted ∩ known is not empty | `no_common_version` |
| M1 | budget allows it (§8.4) | `budget_*` |
| M2 | magic, type | `codec` |
| M2 | version is in I's offered set | `codec` |
| M2 | exact length for the part-A request | `codec` |
| M2 | no unknown critical flag | `codec` |
| M2 | `PART_A_ATTACHED` equals I's request; `SEALED` is set exactly on a pair Link | `codec` |
| M2 | the response parses | `codec` |
| M2 | on a pair Link: the seal opens under `k_rs` | `bad_responder_sig` |
| M2 | part A parses | `codec` |
| M2 | part A recomputes to `dest_R` (NeedsBundle only) | `responder_addr_mismatch` |
| M2 | σR: both halves over TH2 | `bad_responder_sig` |
| M2 | X25519 result is contributory | `degenerate_x25519` |
| M3 | magic, type, version = selected | `codec` |
| M3 | exact length 5446, checked **before** the AEAD | `codec` |
| M3 | AEAD opens under `k_hs` | `aead` |
| M3 | plaintext is 5402 bytes; no unknown critical `flags3` bit | `codec` |
| M3 | part A and identity parse | `codec` |
| M3 | if M1 carried a claim: `addr_I` equals the claimed address | `claim_mismatch` |
| M3 | σI: both halves over TH3 | `bad_initiator_sig` |
| M3 | on a pair Link: `addr_I` is the pair's contact or, on an address of a card, the card still takes one | the Link is closed and counted as `pair_peer_mismatch`; I is told with `UPG_REFUSED` (§3.7.1) |
| M4 | exact length, header, version = selected | wrong version: failure; anything else: dropped (not fatal) |
| Resource | ADV and assembled length (§7) | dropped as `quarantine_drops` (not fatal); a lost reception is `resource_rx` |

The M3 length is checked before decryption so that a message of the wrong
size is reported as a format error, not an AEAD error.

`addr_I` is the destination hash recomputed from M3's core keys, the ML-DSA
key and the `name_hash` in part A. R never takes an address from I on trust.

### 6.3 Responding to M1

After M1 passes the Resource gate, R runs, in order:

1. Parse M1 (§6.2).
2. If there is a peer claim, compute its verdict (§8.5).
3. If there is a lane ticket, look it up; on a pair Link, compare it with
   `pair_lane_ticket` of the pair. A known ticket selects the known budget. An
   unknown ticket is counted (`ticket_unknown`) and falls through.
4. Choose the budget and take one unit from it. A refusal fails the upgrade.
5. Select R's own destination for the Link.
6. Select the version, run PQXDH, attach part A if asked, sign TH2 with both
   keys. This runs on a blocking worker, not on the async runtime.
7. Set the Resource gate to the exact M3 length, enter `AwaitFin`, send M2.

### 6.4 Responding to M3

R opens and checks M3 (§6.2), derives TH4 and `base'`, and switches the Link
key to `base'` **after** it has sent the Resource proof for M3 and **before**
it sends M4. R then sends M4 under `base'` and resends it at most 5 times,
each period twice the one before (§8.1), so the resends outlast a short
break of the Link's path. The first packet from I that opens under `base'`
stops the resends.

## 7. Resource gate

While a Link is upgrading, a Resource is admitted only if it looks exactly
like the next upgrade message. The gate reads the advertisement (ADV) and
rejects, in this order:

1. flag byte not exactly `0x01` (encrypted only; no compression, no split);
2. a request id is present;
3. segment index `i ≠ 1` or segment count `l ≠ 1`;
4. data length `d` is not one of the expected lengths;
5. stream length `t ≠ upgrade_stream_len(d)`;
6. part count `n ≠ ⌈t / sdu⌉`, where `sdu` is the part size of the Link: 438
   bytes at the smallest MTU, more on a Link that settled on a larger one;
7. after assembly, the payload length is not the matched `d`.

```
upgrade_stream_len(L) = L + 4     -- random prefix; the stream cipher adds no bytes
```

| Message | `d` | `t` | `n` at 438 |
|---|---|---|---|
| M1 | 1606 | 1610 | 4 |
| M1 with claim | 1694 | 1698 | 4 |
| M1 with ticket | 1622 | 1626 | 4 |
| M2 | 4978 | 4982 | 12 |
| M2 with part A | 6942 | 6946 | 16 |
| M2, sealed | 5019 | 5023 | 12 |
| M2 with part A, sealed | 6983 | 6987 | 16 |
| M3 | 5446 | 5450 | 13 |

The 1606 row is pinned by a unit test; the other rows follow from the same
formula. Upgrade messages are always sent uncompressed.

The node applies the gate per Link:

- Only the first ADV in a stage is admitted. A repeated ADV of the same
  Resource hash passes.
- Resource data parts pass. Requests, proofs and sender cancels MUST name an
  outgoing Resource; hashmap updates and receiver cancels MUST name the
  incoming one.
- Everything else is dropped and counted as `quarantine_drops`. The upgrade
  then waits for its deadline.
- The gate runs before the node-wide Resource budget. If that budget refuses
  the ADV, the admission is withdrawn.
- A lost incoming upgrade Resource fails the upgrade with `resource_rx`.
- The sender of an upgrade message repeats its advertisement up to
  `MAX_RETRIES` times, backing off past the four of RNS, so that it outlives
  the upgrade's silence window. If it gives up before the peer answered the
  message, the upgrade fails with `resource_tx`.

The gate bounds R's work before M1: an attacker who has not been admitted
cannot make R receive, decrypt or parse anything larger than the announced
M1.

## 8. Node state machine

### 8.1 Timers

| Timer | Value |
|---|---|
| Silence | 60 s since the last step forward: a stage entered after its check, or a new part of an upgrade Resource. A copy or a resent part is not a step. |
| Whole upgrade | 180 s. For I, from the first ANNOUNCE to M4. For R, from admission to M3. |
| ANNOUNCE resend period | `max(2 · rtt, 1 s)` |
| M4 resend period | `max(2 · rtt, 1 s)`, doubled after each resend, at most 5 resends (31 s at the floor) |
| Tick | every 1 s |

When either runs out in `AwaitAck`, the failure is `announce_unacked`; in any
other stage it is `timeout`. The finished state never expires.

### 8.2 Quarantine

While a Link is upgrading:

- keepalive, `LINKCLOSE`, RTT and Resource contexts pass (Resource contexts
  then go through the gate of §7);
- `0x13` packets go to the stage handler;
- everything else MUST be dropped. It is counted as `quarantine_drops` only if
  the Link key opens it, so that noise does not inflate the counter.

In the stage handler:

- At R in `AwaitInit`, a duplicate ANNOUNCE is ACKed again; one with a
  different `m1_len` is counted as `m1_len_conflict` and ignored.
- In later stages, late copies of earlier messages are counted as
  `stale_duplicate`, conflicting ones as `m1_len_conflict`, and other packets
  as `quarantine_drops`.

After the switch:

- Resource contexts pass as usual.
- A packet that `base'` does not open is counted as `unopened_after_switch`
  and dropped.
- A late M4 at I is counted as `stale_duplicate`.

### 8.3 Switch and failure

On success each side replaces the Link key in its Link registry and rebuilds
the Resource context under `base'`. The Link then carries a verified peer: the
address and PQ-bound identity the upgrade proved.

Events:

- I emits `LinkEstablished { role: Initiator }` and then `LinkPqUpgraded`.
  `LinkEstablished` is held back until the upgrade succeeds.
- R emits `LinkPqUpgraded`.
- On failure, I emits `LinkPqUpgradeFailed { dest, link_id, reason }` and R
  emits `LinkPqInboundUpgradeFailed`.

On failure a node MUST:

1. report the failure and count it;
2. fail the pending work of the leg (§9);
3. close the Link with `LINKCLOSE` under the Link key. If I is in `AwaitDone`,
   it also sends `LINKCLOSE` under the pending `base'`, because R may already
   have switched;
4. forget all state tied to the Link.

### 8.4 Budgets

R spends real CPU on each admitted M1 (ML-KEM encapsulation and an ML-DSA-65
signature). Before that work it takes one unit from a sliding-window budget:

| Budget | Key | Limit |
|---|---|---|
| Anonymous | previous hop (see below) | 8 per 1 s |
| Anonymous, node-wide | — | 32 per 1 s |
| Peer | claimed `lxmf.propagation` address | 2 per 60 s |
| Known | the initiator address a lane ticket names | 16 per 1 s |
| Known, node-wide | — | 64 per 1 s |

Budget selection:

- **Known**: M1 carries a lane ticket R issued and that has not expired. The
  per-address limit is checked first, then the node-wide one.
- **Peer**: M1 carries a claim whose verdict is `Verified`, and
  `separate_peer_budget` is true.
- **Anonymous** in every other case. The per-hop limit is checked first, then
  the node-wide one.

The anonymous key of a TCP neighbour is its host: an IPv4 address, or the /64
prefix of an IPv6 address (IPv4-mapped IPv6 addresses are treated as IPv4). On
other transports the key is the hop address. Idle keys are swept once a budget
holds 1024 keys.

Lane tickets:

- After a successful upgrade, I always stores the ticket derived from
  `base'`. R stores (issues) it only if I is related to R: a configured peer,
  R's own node, a propagation destination R lists, or a recipient with
  messages waiting in R's outbox. A store error counts as "not related".
- A ticket lives 24 hours. At most 4096 tickets are held. At the cap, expired
  tickets are evicted first, then the one closest to expiry.
- Tickets are held in memory only. A restart forgets them.
- A ticket MAY be reused within its lifetime; lookup does not consume it.
- On a pair Link I shows `pair_lane_ticket` instead. Both ends derive it from
  the pair's secret and the `link_id`, so it needs no storage, is good for one
  Link and ties no two Links of the pair together.
- On a Link opened under a throwaway identity (§9.1) I neither shows a ticket
  nor keeps one: it would tie that Link to those opened under I's own name.

### 8.5 Peer claims

A peer claim says "I am the propagation node at `claim_addr`". R checks it
only against an identity it has already **proved** for that address (from
its path table or its store). The verdict is:

- `Unverifiable` if R has no such identity, if the identity is not PQ-bound,
  or if its `lxmf.propagation` address is not `claim_addr`;
- `Bad` if the Ed25519 signature over `LABEL_PEER_CLAIM ‖ SHA-256(TB)` does not
  verify;
- `Verified` otherwise.

`Bad` and `Unverifiable` are counted (`claim_bad`, `claim_unverifiable`) but
MUST NOT fail the upgrade. Both lead to the anonymous budget. If they failed
the upgrade, an outsider could learn whether R has proved a given address.

A claim only selects a budget. It is not proof of identity: M3 MUST still
prove the claimed address, or the upgrade fails with `claim_mismatch`.

## 9. Legs

### 9.1 Which Links upgrade

| Leg | I's destination | R's destination | Claim |
|---|---|---|---|
| Peer | I's `lxmf.propagation` | R's `lxmf.propagation` | yes |
| Client | I's `lxmf.delivery` | R's `lxmf.propagation` | no |
| Delivery | I's `lxmf.delivery` | R's `lxmf.delivery` | no |

LINK-PQ-ALL-LEGS covers the peer and client legs. LINK-PQ-DELIVERY-LEGS covers
the delivery leg.

| Use | Leg |
|---|---|
| Peer sync between propagation nodes | Peer |
| Message sync from a propagation node | Client |
| Upload to a propagation node | Client |
| A file put on a propagation node, or taken from it | Client |
| Propagation node delivering to a recipient | Delivery |
| Chat Link carrying PQXDH → MLS ratchet frames | Delivery |
| A file taken from its sender | Delivery |
| Asking a group member for other members' bundles | Delivery |

On the client leg I may act under a **throwaway identity**: a hybrid identity
made for this one Link, whose `lxmf.delivery` address goes into M3 in place of
I's own. The node then learns nothing about who came. It is used for a sync by
a node that does not answer on its permanent address (the app; §6 of
[identity.md](identity.md)), for an upload of an envelope or a file that is
paid for with a stamp, and for taking a file from a node.

### 9.2 Before the LinkRequest

Before sending any LR, I looks up R's key:

- No key at all: count `peer_unknown` and send **no** LR.
- A Bound key MUST recompute to the target destination with the leg's aspect,
  or the attempt fails with `responder_addr_mismatch`.
- Core keys only: M1 asks for part A (counted as `responder_key_inline`).

If `accepted_versions` is empty, I fails with `no_common_version` before
opening any Link.

### 9.3 Behaviour on these Links

- No `LINKIDENTIFY` is sent. R learns I's identity from M3.
- I sends no leg traffic before the upgrade finishes: its `LinkEstablished`
  event is held back until then (§8.3).
- At most one chat Link per destination may be upgrading at a time.
- A ratchet frame on a Link that is not upgraded is dropped
  (`classic_ratchet_drop`). No ratchet session binds to a classical Link.
- A message sent as a plain LXMF Resource on a Link that is not upgraded is
  dropped (`classic_lxmf_drop`): its own signature is Ed25519 only.
- A peer-sync request is answered only on an upgraded Link whose verified
  peer passes the peer table's admission check.
- A Link restored from a marker is resumed only after the upgrade. If the
  proved peer differs from the one the marker named, the node counts
  `restore_peer_mismatch` and closes the Link.
- When a classical `LINKIDENTIFY` binds the core keys of a configured peer,
  that Link does **not** get the unstamped-upload allowance
  (`link_identify_peer_core_classic`). Admission is unchanged.
- When R has to drop a Link to stay under its cap, the Links on which nothing
  has arrived go first. An upgraded Link is never one of them.

### 9.4 Failure is fail-closed

No leg falls back to a classical Link:

| Use | On failure |
|---|---|
| Sync | a failed-sync event |
| Upload | the attempt fails; the outbox entry is kept |
| Delivery by a propagation node | the envelope is kept; retry after 1 s, doubling, at most 240 s |
| Chat | a secure-session-failed event |
| Peer sync | the pending bodies are dropped |

## 10. Counters

All are node metrics. Failure counters are `link_pq_failed_<reason>`.

| Counter | Meaning |
|---|---|
| `link_pq_upgrade_started` | I sent its first ANNOUNCE; R admitted one. |
| `link_pq_upgrade_ok` | The Link switched to `base'`. |
| `link_pq_announce_not_admitted` | R refused an ANNOUNCE (§6.1). |
| `link_pq_announce_resent` | I resent an ANNOUNCE. |
| `link_pq_failed_announce_unacked` | Deadline in `AwaitAck`. |
| `link_pq_failed_ack_mismatch` | ACK echoed another `m1_len`. |
| `link_pq_failed_timeout` | Deadline in any other stage. |
| `link_pq_failed_resource_rx` | Reception of an upgrade Resource failed. |
| `link_pq_failed_resource_tx` | The sender of an unanswered upgrade message gave up. |
| `link_pq_failed_codec` | A message did not parse (also caller bugs). |
| `link_pq_failed_no_common_version` | No common version. |
| `link_pq_failed_claim_mismatch` | M3 proved an address other than the claim. |
| `link_pq_failed_bad_responder_sig` | σR invalid, or on a pair Link the seal of M2 did not open. |
| `link_pq_failed_responder_addr_mismatch` | R's key does not recompute to `dest_R`. |
| `link_pq_failed_bad_initiator_sig` | σI invalid. |
| `link_pq_failed_aead` | M3 did not open under `k_hs`. |
| `link_pq_failed_degenerate_x25519` | Low-order X25519 result. |
| `link_pq_failed_budget_anon`, `_peer`, `_known`, `_anon_global`, `_known_global` | Budget refused (§8.4). |
| `link_pq_failed_link_closed` | The Link closed during the upgrade. |
| `link_pq_peer_unknown` | I had no key of R; no LR was sent. |
| `link_pq_responder_key_inline` | I asked for R's part A. |
| `link_pq_claim_unverifiable`, `link_pq_claim_bad` | Claim verdicts (§8.5). |
| `link_pq_ticket_known`, `link_pq_ticket_unknown` | Lane ticket lookup. |
| `link_pq_quarantine_drops` | Packets or Resources refused by quarantine or the gate. |
| `link_pq_unopened_after_switch` | A packet `base'` did not open. |
| `link_pq_classic_ratchet_drop` | Ratchet frame on a classical Link. |
| `link_pq_classic_lxmf_drop` | Plain LXMF Resource on a classical Link. |
| `link_pq_pair_peer_mismatch` | A pair Link proved a peer the pair does not name. |
| `link_pq_restore_peer_mismatch` | Restored peer ≠ proved peer. |
| `link_pq_stale_duplicate` | Honest late copy of a passed stage. |
| `link_pq_m1_len_conflict` | ANNOUNCE/ACK with another `m1_len` where it decides nothing. |
| `link_identify_peer_core_classic` | Unstamped allowance withheld (§9.3). |
| `pq_link_responder_disabled` | A pre-auth PQ LR went unanswered (§12). |

## 11. Configuration: `[link_pq]`

Unknown keys are rejected. Both keys have defaults.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `accepted_versions` | list of integers | `[1]` | Versions R accepts; at I, the versions it offers. Values outside `1..=8` are ignored with a warning (for example, `[0, 2, 9]` yields `{2}`). An empty list disables the upgrade: R admits no ANNOUNCE, and I fails every upgrading leg with `no_common_version` before opening a Link. |
| `separate_peer_budget` | bool | `true` | If `false`, every M1 is charged to the anonymous budget, even with a verified claim. |

## 12. The pre-auth PQ Link responder is disabled

An older design put the PQXDH exchange into the LR and LP themselves
(`crates/min-node/src/pq_link.rs`). Nothing in production initiates such a
Link. Its responder, however, answered **before any authentication**. For
each such LR it did an ML-KEM-1024 encapsulation and signed with Ed25519 and
ML-DSA-65, up to 8 answers per second. Each answer was about 5.2 KB in 11
fragments, roughly three times the size of the request. On UDP the source
address is chosen by the sender, so this was a CPU sink and a traffic
amplifier aimed at any victim.

The node therefore runs with the responder disabled. A complete pre-auth PQ
LR addressed to the node gets no LP and costs no PQ work; it is counted as
`pq_link_responder_disabled`. Links are protected by the in-Link upgrade
instead, whose work is bounded by the admission rules of §6.1, the gate of
§7 and the budgets of §8.4. The code of the old handshake still exists; its
LinkProof signature is format 9 in §4.5. Its fragments are point-to-point and
are not relayed (see [../memo-pq-link-unwired.md](../memo-pq-link-unwired.md)).

## 13. Security properties

- **Hybrid secrecy.** `base'` depends on `base_classic`, X25519 and ML-KEM-1024
  together. Breaking any one of them does not recover `base'`.
- **Mutual PQ authentication.** Each side signs the transcript with Ed25519
  and ML-DSA-65, and each address is recomputed from the proved identity. A
  quantum attacker who forges Ed25519 still has to forge ML-DSA-65.
- **Binding to the classical Link.** `TB` enters `ctx`, so an upgrade cannot be
  moved to another Link or spliced with another classical handshake. The
  `link_id` also enters the M3 AAD and the Link AEAD.
- **Transcript integrity.** σR covers `ctx` and all of `M2_unsigned`; σI covers
  σR and everything I adds. Changing any byte of M1–M3 changes a signed hash.
- **Initiator identity hiding.** I's keys travel only inside the `k_hs` layer
  of M3, so an attacker who breaks only the classical Link key does not learn
  who I is.
- **A pair Link tells a stranger nothing.** M1, M2 and M3 travel under a key
  that takes the pair's secret as well as X25519, and R's keys and signatures
  are under `k_rs`. Whoever dials the address without the secret cannot tell
  whose it is.
- **Key confirmation.** M4 opens only under `base'`; I switches only after it
  has seen that.
- **Bounded pre-authentication work.** Before M1, R does nothing
  cryptographically expensive. After M1, its work is limited by the budgets.
- **No oracle on claims.** A bad claim and an unverifiable claim behave the
  same (§8.5).
- **Fail-closed legs.** No leg falls back to classical traffic (§9.4).

## 14. Known limitations and not implemented

- **Maximum Link age.** A constant `LINK_PQ_MAX_AGE` (24 h) is defined for
  rekeying long-lived upgraded Links, but no code enforces it. A Link keeps
  `base'` for as long as it lives. Not implemented.
- **Removing the pre-auth PQ Link code.** The responder is disabled (§12), but
  the code is still in the tree. Not implemented.
- **Only one version.** Version `1` is the only known version; the negotiation
  has never been exercised with a second one.
- **Lane tickets are not PQ-protected in transit.** Except on a pair Link, a
  ticket travels in M1, which is sealed only under the classical Link key. An
  attacker who breaks that layer can read a ticket and spend that initiator's
  known budget until it expires. This does not let the attacker impersonate
  the initiator, because M3 still requires σI. No test covers this case.
- **Lane tickets do not survive a restart** (§8.4).
- The CPU cost of the node-wide budget ceilings on phone-class hardware has not
  been measured.
- Not analysed: whether R also holds back its own unsolicited traffic on a
  Link that may still be upgraded, beyond the restore-marker case in §9.3.

## 15. Code map

| Item | Location |
|---|---|
| Codec, transcript, key schedule, ADV gate | `crates/min-ratchet/src/link_upgrade.rs` |
| Packet context `0x13` | `min_ratchet::link_upgrade::CONTEXT_LINK_PQ_UPGRADE` |
| Magic `0xC7` | `min_ratchet::link_upgrade::LINK_PQ_UPGRADE_MAGIC` |
| Versions | `LINK_PQ_NEGOTIATION_VER`, `LINK_PQ_UPGRADE_V1`, `LINK_PQ_MAX_VERSION`, `LINK_PQ_KNOWN_VERSIONS`, `select_version` |
| Message types | `MSG_ANNOUNCE`, `MSG_UPG_INIT`, `MSG_UPG_RESP`, `MSG_UPG_FIN`, `MSG_UPG_DONE`, `MSG_ANNOUNCE_ACK`, `MSG_UPG_REFUSED` (`REFUSAL_CARD_TAKEN`, `REFUSED_V1_LEN`), `MSG_PAIR_REKEY`, `MSG_PAIR_REKEY_ACK`, `MSG_PAIR_CLOCK` |
| Lengths | `HEADER_LEN`, `ANNOUNCE_LEN`, `ANNOUNCE_ACK_LEN`, `M1_LEN`, `M1_WITH_CLAIM_LEN`, `M1_WITH_TICKET_LEN`, `LANE_TICKET_LEN`, `M2_V1_LEN`, `M2_V1_WITH_PART_A_LEN`, `M2_V1_SEALED_LEN`, `M2_V1_SEALED_WITH_PART_A_LEN`, `M3_V1_LEN`, `M4_V1_LEN`, `is_m1_len` |
| Flags | `M1_FLAG_WANT_RESPONDER_PART_A`, `M1_FLAG_PEER_CLAIM`, `M1_FLAG_LANE_TICKET`, `M2_FLAG_PART_A_ATTACHED`, `M2_FLAG_SEALED`, `FLAGS_CRITICAL_MASK` |
| Labels and infos | `LABEL`, `LABEL_RESPONDER`, `LABEL_INITIATOR`, `LABEL_PEER_CLAIM`, `SIGNED_MESSAGE_LEN`, `HS_INITIATOR_INFO`, `HS_RESPONDER_INFO`, `LINK_BASE_INFO`, `LANE_TICKET_INFO`, `PAIR_LANE_TICKET_INFO`, `K_HS_LEN` |
| `TB`, `ctx` | `Tb::new`, `TB_LEN`, `link_upgrade_context`, `LINK_UPGRADE_CONTEXT_LEN` |
| Timers | `LINK_PQ_UPGRADE_DEADLINE`, `LINK_PQ_UPGRADE_HARD_CAP`, `LINK_PQ_ANNOUNCE_RESEND_FLOOR`, `LINK_PQ_DONE_RESEND_FLOOR`, `LINK_PQ_DONE_RESENDS`, `LINK_PQ_MAX_AGE` (unused) |
| Budgets | `LINK_PQ_ANON_BUDGET_PER_WINDOW`, `LINK_PQ_ANON_BUDGET_WINDOW`, `LINK_PQ_ANON_GLOBAL_PER_WINDOW`, `LINK_PQ_PEER_BUDGET_PER_WINDOW`, `LINK_PQ_PEER_BUDGET_WINDOW`, `LINK_PQ_KNOWN_BUDGET_PER_WINDOW`, `LINK_PQ_KNOWN_GLOBAL_PER_WINDOW`, `LINK_PQ_KNOWN_BUDGET_WINDOW` |
| Lane tickets | `LANE_TICKET_TTL`, `LANE_TICKETS_MAX`, `lane_ticket`, `pair_lane_ticket` |
| Pair secret: addresses, `pair_psk`, `next` | `crates/min-crypto/src/rendezvous.rs` (`rendezvous_addr`, `rendezvous_link_psk`, `rendezvous_rekey`), `min_crypto::link::derive_pair_session_key` |
| Resource geometry | `RESOURCE_SDU`, `RESOURCE_RANDOM_PREFIX_LEN`, `RESOURCE_ADV_FLAGS_ENCRYPTED_ONLY`, `upgrade_stream_len`, `upgrade_parts`, `adv_gate`, `check_assembled_len` |
| Procedures | `crates/min-ratchet/src/link_upgrade/machine.rs` (`initiator_start`, `initiator_on_m2`, `initiator_on_m4`, `responder_respond`, `responder_respond_on_pair_link`, `responder_on_m3`); `verify_peer_claim` and `parse_m1` in `link_upgrade.rs` |
| PQXDH | `crates/min-ratchet/src/pqxdh.rs` (`PQXDH_INFO`, `PQXDH_HYBRID_SECRET_LEN`, `PQXDH_BUNDLE_WIRE_LEN`, `PQXDH_RESPONSE_WIRE_LEN`, `MLKEM1024_EK_LEN`, `MLKEM1024_CT_LEN`, `PQXDH_WIRE_VERSION`) |
| Part A | `crates/min-ratchet/src/pq_bundle.rs` (`PqBundlePartA`, `PQ_BUNDLE_PART_A_PREFIX`, `PQ_BUNDLE_SPLIT_VER`, `PQ_BUNDLE_PART_A_WIRE_LEN`) |
| AEAD and Link sealing | `min_crypto::aead::AEAD_MIN_WIRE_LEN`, `min_crypto::link::{seal_link, LINK_DIR_INITIATOR, LINK_DIR_RESPONDER, LINK_SESSION_BASE_LEN}` |
| Signature-domain pin | `crates/min-ratchet/tests/link_upgrade_signature_domains.rs` |
| Admission, budgets, failures, counters | `crates/min-node/src/link/pq.rs` (`admission`, `budget_of`, `resend_period`, `LinkPqFailure`, `LinkPqCounter`) |
| Node driver | `crates/min-node/src/node/pq_upgrade.rs`, `crates/min-node/src/node/pq_upgrade/messages.rs` |
| Resource gate in the node | `crates/min-node/src/resource_session.rs` |
| Link security state | `crates/min-node/src/link/state.rs` (`LinkSecurity`) |
| Legs and delivery retry | `crates/min-node/src/client_channel.rs`, `crates/min-node/src/node/client_channel.rs`, `crates/min-node/src/peer_channel.rs` |
| Config | `crates/min-node/src/config.rs` (`LinkPqConfig`, `DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS`) |
| Pre-auth PQ Link (disabled) | `crates/min-node/src/pq_link.rs` |
| Tests | `crates/min-node/tests/link_pq_upgrade.rs`, `crates/min-node/tests/link_upgrade_adv_gate.rs`, `crates/min-node/tests/pq_link_2node_e2e.rs` |
