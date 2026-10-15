# How Min works

This is an overview for a first-time reader. It walks through Min from the
radio or socket at the bottom, up to the chat screen. Then it follows a single
message all the way out and back. Every number in the text comes from a named
constant in the code, and the constant's path is given next to the number.
When code and prose disagree, the code wins. The normative wire rules are in
the specs under [`docs/spec/`](spec/), listed at the end.

## 1. What Min is

Min is a civilian end-to-end encrypted mesh messenger. There are no servers
that must exist. Phones and small nodes reach each other directly over TCP,
over the local network, or over Bluetooth Low Energy (BLE). When no direct
path exists, they relay for each other or leave mail with a store-and-forward
node.

The protocol is derived from [Reticulum](https://reticulum.network/) and its
messaging layer LXMF. The concepts are Reticulum's: destinations, announces,
paths, Links, Resources, Channels and propagation nodes. The implementation
is Min's own Rust, written from the protocol description and the reference
Python code, which was read as a specification. No code from third-party Rust
ports of Reticulum is used.

Min is **not wire-compatible** with Reticulum. It made a hard cutover in
three places:

- **Wider addresses.** An address is 24 bytes
  (`min_identity::ADDRESS_LEN`), where Reticulum uses 16.
- **Post-quantum identities.** An identity carries an ML-DSA-65 key next to
  its X25519 and Ed25519 keys.
- **One wire cipher.** Everything sealed on the wire uses XChaCha20-Poly1305
  under a suite tag. Reticulum's AES-CBC suite is refused on receipt.

The post-quantum hybrid is the baseline, not an option. Wherever Min uses a
PQ primitive, it is paired with a classical one: X25519 with ML-KEM-1024,
and Ed25519 with ML-DSA-65. An attacker has to break both halves.
Section 7 lists the places where only the classical half is used today.

## 2. Crate map

The Rust workspace has 14 member crates (`Cargo.toml`, `[workspace] members`).
They are listed bottom-up.

| Crate | What it holds |
|---|---|
| `min-identity` | Keys (X25519, Ed25519, ML-DSA-65); identity, name and destination hashing. |
| `min-crypto` | Wire AEAD and suite tags, HKDF, the one-packet pair envelope, Link key derivation, at-rest sealing, the `n1` obfuscation handshake. |
| `min-packet` | Packet formats: headers, announces, path requests, Link request/proof, Resource and Channel envelopes, HDLC framing, MTU arithmetic. |
| `min-path` | Path table: the next hop, the hop count and the expiry for each known destination. |
| `min-transport` | Interfaces: TCP client/server, AutoInterface (LAN multicast), BLE fragmentation, IFAC, the `n1`/`t1` wrappers, and the fan-out `MultiTransport`. |
| `min-channel` | Reticulum Channel/Buffer: sequenced, windowed messages over a Link. Sans-io. |
| `min-resource` | Reticulum Resource: transfers of arbitrary size over a Link, with windowed ARQ and a proof. Sans-io. |
| `min-lxmf` | LXMF message build/parse/sign, and Min's application fields. |
| `min-ratchet` | MLS (`openmls`), PQXDH, the split PQ bundle, prekey rotation, LINK-PQ-UPGRADE crypto, the offline envelope, the group role registry. |
| `min-store` | SQLite persistence: outbox, inbox, MLS state, known destinations, propagation queue, channels. |
| `min-node` | The node: one event loop that ties everything together, plus sans-io engines for each feature. |
| `min-cli` | The desktop/server binary (`clap`). |
| `min-ffi` | The UniFFI bridge that exposes `min-node` to Kotlin. |
| `min-sim` | A deterministic network simulator. Every behavioural measurement is taken here. |

**Android.** The Android side lives in `android/`:

- `android/app` is the Compose UI and the foreground service.
- `android/min-core` ships `libmin_ffi.so` and the Kotlin bindings, which
  UniFFI generates in proc-macro mode from `crates/min-ffi/src/lib.rs`.

The BLE radio itself is driven from Kotlin (`BleRadioManager.kt`). The Rust
side only fragments and reassembles.

## 3. Layers, bottom-up

### 3.1 Transports

Every interface implements `min_transport::Transport`. The node loop is
generic over it. `MultiTransport` fans one logical transport out to many
interfaces, so the node sees one `T` whatever is attached.

**TCP** (`tcp_client.rs`, `tcp_server.rs`) carries HDLC-framed packets on a
plain stream. The client reconnects with backoff between
`RECONNECT_BACKOFF_MIN` (500 ms) and `RECONNECT_BACKOFF_MAX` (30 s).

**AutoInterface** (`auto_iface/`) finds peers on the local network the way
Reticulum does, with IPv6 link-local multicast:

- discovery on `DEFAULT_DISCOVERY_PORT` 29716;
- data on `DEFAULT_DATA_PORT` 42671;
- group id `DEFAULT_GROUP_ID` `"reticulum"`;
- an announce every `ANNOUNCE_INTERVAL` (1.6 s);
- a peer is dropped after `PEERING_TIMEOUT` (22 s) of silence;
- at most `MAX_PEERS` (256) peers.

**BLE** (`ble/`) splits each packet into GATT-sized fragments with a 5-byte
header (`ble::fragment::HEADER_SIZE`) and START/CONTINUE/END types. The
default ATT MTU is `DEFAULT_BLE_MTU` (185), clamped to `MIN_BLE_MTU`..
`MAX_BLE_MTU` (23..517). The node keeps at most `MAX_BLE_PEERS` (32) peers.
Reassembly is bounded:

- `MAX_REASSEMBLY_BYTES` (64 KiB);
- `MAX_PARTIAL_BUFFERS` (64) in total, and `MAX_PARTIAL_BUFFERS_PER_PEER` (8);
- a `PARTIAL_BUFFER_TTL` of 30 s per partial packet;
- an `INTER_FRAGMENT_TIMEOUT` of 2 s between fragments.

**IFAC** (`ifac.rs`) is Reticulum's interface access code. A network name and
passphrase key a per-packet authentication tag. Packets without a valid tag
are dropped before parsing. The port is byte-exact with the reference. The
one deviation is that Min compares the tag in constant time. Verification is
rate-limited per `IFAC_VERIFY_BUDGET_WINDOW` (60 s): 1000 frames that fail
the check (`IFAC_VERIFY_BUDGET_CAPACITY`) and 60 000 that pass it
(`IFAC_PASSED_BUDGET_CAPACITY`), so honest traffic does not spend the budget
that bounds a stranger's flood.

**Wrappers `n1` and `t1`** hide that a TCP connection to a node is Min at all.
The payload is already encrypted. What they remove is the
recognisable shape of the stream: the HDLC flag byte and packet sizes that
repeat Reticulum's.

- **`n1`** (`min_crypto::obfs`, `min_transport::obfs`) is a handshake keyed by
  the node's static X25519 key, which the client learns from the node's link
  string `w=n1.<pub>.<ranges>`.
  - Nothing on the wire is a constant or a length in the clear.
  - A hello that does not open gets silence: the node reads and drops bytes
    for a random while, and does not answer or close.
  - Hellos are accepted within `CLOCK_WINDOW_SECS` (600 s) of the node's
    clock, with a replay cache.
  - The handshake times out after `HANDSHAKE_TIMEOUT` (20 s).
- **`t1`** (`tls.rs`, `tls_client.rs`, built with the `tls` feature) runs
  `n1` inside TLS.
  - The client pins the node's certificate key (SPKI).
  - A non-Min client gets an ordinary HTTP answer (`http_decoy.rs`) rather
    than silence, because a TLS server that never answers is itself unusual.

**Pre-authentication guard.** Anything reassembled before a peer is
authenticated is bounded per source. `preauth_guard::DEFAULT_MAX_PER_SOURCE`
(4) pending handshakes are allowed per source, with a `DEFAULT_TTL` of 5 s
from the first fragment.

### 3.2 HDLC framing

On stream interfaces each packet is one HDLC-like frame (`min_packet::hdlc`):
`FLAG` 0x7E delimits the frame, and `ESC` 0x7D escapes a flag or escape byte
inside the frame by XOR with `ESC_MASK` 0x20. There is no CRC. Integrity comes
from the packet layer and from IFAC where it is configured. A TCP client
buffers at most `MAX_PENDING_FRAME` (64 KiB) of an unfinished frame.

### 3.3 Packets, addresses, announces and paths

**Sizes.** The protocol MTU is `min_packet::link::RNS_MTU` (500 bytes). The
usable payload sizes derive from it in `min_packet::mtu`:

- `MDU` is 448 for a single packet;
- `ENCRYPTED_MDU` is 367 inside the one-packet pair envelope;
- `LINK_MDU` is 414 inside a Link.

A relay grows a packet by one address (`RELAY_GROWTH` = `ADDRESS_LEN`) when
it rewrites the header to the two-address form. The originator is therefore
held to `ORIGINATOR_WIRE_MAX` (475), so the relayed packet still fits.

**Identities and addresses** (`min-identity`):

- The public key is X25519 ‖ Ed25519 (`CORE_PUBLIC_LEN`, 64 bytes) plus an
  ML-DSA-65 key (`ML_DSA_65_PUB_LEN`, 1952 bytes).
- The identity hash is SHA-256 over all three keys, truncated to
  `ADDRESS_LEN` (24 bytes).
- A destination (an address) is SHA-256(`name_hash` ‖ identity hash),
  truncated to 24 bytes. `name_hash` is SHA-256 of the dotted aspect name
  (`lxmf.delivery`, `lxmf.propagation`, `min.channel`), truncated to
  `NAME_HASH_LEN` (10 bytes).

**Announces** (`min_packet::announce`) are "slim": they carry the core key
only.

- The layout is: flags, hops, destination (24), context, public key (64),
  `name_hash` (10), a random hash (10: 5 random bytes and a 5-byte big-endian
  timestamp), an Ed25519 signature (64), and `app_data`.
- Without `app_data` that is `MIN_ANNOUNCE_LEN_HEADER1` (175 bytes).
- `app_data` is limited to `MAX_APP_DATA_LEN` (512).
- The ML-DSA key is not in the announce, so an announce alone cannot prove
  its address. `AnnouncePacket::verify(None)` returns a *core-only* identity
  that is good enough to remember a path, and nothing more.
- Once the peer's ML-DSA key is known, from part A of its PQ bundle
  (section 3.7), `verify(Some(key))` recomputes the address. From then on an
  announce for that address with other core keys fails verification.

A node announces its own `lxmf.delivery` destination every
`DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS` (240 s). As in Reticulum, announce
traffic is rate-capped at `DEFAULT_ANNOUNCE_RATE_CAP_PERCENT` (2%) of a
configured capacity, `DEFAULT_ANNOUNCE_CAPACITY_BPS` (1 Mbit/s) by default.

**Path table** (`min-path`). Each entry holds the next hop, the hop count and
an expiry of `DEFAULT_PATH_TTL` (7 days). The table holds at most
`MAX_KNOWN_DESTINATIONS` (4096) entries.

When a sender has no path, it sends a path request to
`PATH_REQUEST_FULL_NAME` (`rnstransport.path.request`), carrying a
`TAG_LEN` (16) tag. Any node that knows a path answers.

**Relaying** (`min_node::relay`) is off by default: `TransportMode::Off`
(`config.rs`). With `transport.mode = "on"`, a node forwards announces, path
requests and packets:

- it increments hops and drops beyond `MAX_HOPS` (128);
- it rewrites the header to carry its own transport id;
- it deduplicates path requests by (target, tag).

A phone that only chats does not carry other people's traffic unless its
owner turns this on.

### 3.4 The wire cipher and the pair envelope

`min_crypto::suite` defines the suite tag byte. It is the first byte of every
AEAD envelope and the first field of its AAD, so it cannot be downgraded
without breaking the tag.

- `SUITE_TAG_XCHACHA_PQ_HYBRID` (0x02) is the only suite emitted.
- `SUITE_TAG_CLASSIC_RNS_CBC` (0x01) is recognised only in order to reject
  it.
- Unknown tags fail closed.
- The nonce is 24 bytes (`AEAD_NONCE_LEN`) and the tag 16 (`AEAD_TAG_LEN`).

The **pair envelope** (`min_crypto::pair_envelope`) encrypts one packet to a
peer under a *pair*: a 32-byte secret the sender chose for that recipient.

```text
ephemeral_x25519_pub(32) ‖ hint(8) ‖ suite_tag(1) ‖ nonce(24) ‖ ciphertext ‖ tag(16)
```

- The key is HKDF over a fresh ephemeral X25519 exchange with the
  recipient's identity key **and** a key derived from the pair secret, under
  the info string `min-pair-envelope-v1`.
- The pair secret travelled once, inside an offline envelope to the
  recipient's signed prekey, so under X25519 ∧ ML-KEM-1024. Breaking X25519
  alone does not open the packet.
- The 8-byte hint is the pair id masked with the fresh exchange. The
  recipient uses it to find the pair without a trial per pair.
- The recipient acknowledges a new pair with a 24-byte ack. The sender uses
  the pair for single packets only after that ack. Until then, and for a pair
  older than the rotation period, the message itself rides in an offline
  envelope that carries a pair secret.
- A pair expires with the prekey slot that carried it, at most 21 days
  (`PAIR_LIFETIME_SECS`).

It is used for every single packet to a peer that goes without a Link:
direct messages, group fan-out and group control (section 3.8). The format
and the receive rules are in
[spec/identity.md §8.2](spec/identity.md#82-pair-envelope). The classic
X25519-only identity envelope (`min-identity-envelope-aead-v2`) is no longer
built or opened.

### 3.5 Links

A Link is Reticulum's encrypted, bidirectional session to a destination
(`min_node::link_state`, `min_crypto::link`, `min_packet::link`).

1. The initiator sends a Link request (LR) with an ephemeral X25519 and an
   Ed25519 key.
2. The responder answers with a Link proof (LP), signed by the destination's
   Ed25519 key.
3. Both sides derive a 64-byte session key: HKDF-SHA256 over the X25519
   shared secret, with salt = the 16-byte `link_id` (`derive_session_key`).
4. The AEAD key is derived from the session key under `LINK_AEAD_INFO`
   (`min-link-aead-v2`).

Every Link packet is sealed as follows:

```text
flags(1) ‖ suite_tag(1) ‖ nonce(24) ‖ ciphertext ‖ tag(16)
AAD = suite_tag ‖ link_id(16) ‖ direction(1) ‖ flags(1) ‖ nonce
```

The direction byte (`LINK_DIR_INITIATOR` 0, `LINK_DIR_RESPONDER` 1) stops a
packet from being reflected back to its sender.

A keep-alive goes every `KEEPALIVE` (360 s); a Link is stale after
`STALE_TIME` (`KEEPALIVE` × `STALE_FACTOR`, 720 s) without traffic.

**LINK-PQ-UPGRADE.** The LR/LP exchange above is classical. Min makes it
post-quantum *in place*, before the Link carries anything
(`min_ratchet::link_upgrade`, node engine `min_node::link_pq` and
`node/pq_upgrade.rs`). The upgrade runs on packets of context
`CONTEXT_LINK_PQ_UPGRADE` (0x13):

1. Both sides exchange hybrid key material; the large first message goes as
   a Resource.
2. Each side signs a transcript with Ed25519 **and** ML-DSA-65. The
   transcript binds the `link_id`, the responder's destination and the LR/LP
   keys.
3. The Link's base key is replaced by `base'`, derived from the hybrid secret
   and the old base key under `LINK_BASE_INFO`
   (`min-link-pq-upgrade-v1/link-base`).

An upgrade MUST finish within `LINK_PQ_UPGRADE_DEADLINE` (60 s); an upgraded
Link lives at most `LINK_PQ_MAX_AGE` (24 h); a responder rate-limits anonymous
and known initiators separately.

The upgrade is used on three kinds of leg (`PqLeg`):

- **Peer**: propagation node to propagation node;
- **Client**: a client to a propagation node, for upload and sync;
- **Delivery**: to a person's `lxmf.delivery`. This covers a propagation node
  delivering, and **the chat Link of a 1:1 conversation**. Before the LR, the
  initiator checks that it holds the peer's verified PQ key
  (`pq_upgrade::responder_facts`); if not, nothing is sent.

Failure is closed: an upgraded leg never falls back to a classical Link.

The spec is [link-pq-upgrade.md](spec/link-pq-upgrade.md).

### 3.6 Resource and Channel/Buffer

**Resource** (`min-resource`, sans-io) moves anything larger than one Link
packet: long messages, attachments, PQ bundles, group Welcomes, channel cards
and posts.

- The sender advertises a hashmap of parts.
- The receiver requests windows of parts, starting at `WINDOW` (4) and
  growing up to `WINDOW_MAX` (75) on fast links.
- A final proof closes the transfer.
- The part size is `SDU` = `min_packet::mtu::LINK_MDU`.
- A transfer is capped at `MAX_EFFICIENT_SIZE` (1 MiB − 1).
- A part is retried up to `MAX_RETRIES` (16) times.

**Channel/Buffer** (`min-channel`, sans-io) is a port of Reticulum's
`RNS.Channel` and `RNS.Buffer`: sequenced envelopes on Link context
`CHANNEL_CONTEXT` (0x0E), with stream ids up to `STREAM_ID_MAX` (0x3FFF).
The crate is complete and tested. `min-node` lists it as a dependency but does
not call it yet (see Known limitations). The product feature called
"channels" (section 3.11) is a different thing and does not use this crate.

### 3.7 LXMF and the 1:1 session

**LXMF** (`min-lxmf`) is the message format:

```text
destination(24) ‖ source(24) ‖ Ed25519 signature(64) ‖ msgpack[ts, title, content, fields]
```

The signature covers destination ‖ source ‖ payload ‖ SHA-256 of those.
Min's own fields ride in `fields[0xFD]`. Examples:

- a message TTL;
- a reply quote;
- the delivery acknowledgement `min:ack`, which carries a 16-byte message
  hash (`DELIVERY_ACK_LEN`).

**The PQ bundle** is how a peer's post-quantum keys are learned. The bundle
is requested with prefix `PQ_BUNDLE_REQUEST_PREFIX` (0xC2) and comes in two
parts (`min_ratchet::pq_bundle`).

- **Part A** (`0xC3`, `PQ_BUNDLE_PART_A_WIRE_LEN` = 1964 bytes) is the ML-DSA
  public key and the name hash. It has no signature, because the address
  equation authenticates it: recompute the address from the core key and this
  ML-DSA key, and it must match.
- **Part B** (`0xC4`, version `PQ_BUNDLE_PART_B_VER` 3,
  `PQ_BUNDLE_PART_B_WIRE_LEN` = 5003 bytes) is the offline prekey:
  - a signed prekey with X25519 and ML-KEM-1024 halves;
  - its validity (`valid_until`);
  - an Ed25519 **and** an ML-DSA-65 signature. These commit to part A, so
    part B cannot be checked without it or replayed onto another identity.

Prekeys rotate every `PREKEY_ROTATION_PERIOD_SECS` (7 days). An old prekey
stays usable for `PREKEY_GRACE_SECS` (14 days)
([prekey-rotation.md](spec/prekey-rotation.md)).

**The 1:1 session** is MLS (`openmls`) with ciphersuite `BASELINE_CIPHERSUITE`
(`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`). It is made hybrid by
PQXDH (`min_ratchet::pqxdh`), which uses X25519 plus ML-KEM-1024
(`MLKEM1024_EK_LEN` = 1568). The handshake runs only on a Link that has
passed LINK-PQ-UPGRADE, whose base comes from an ephemeral PQXDH under
Ed25519 and ML-DSA-65 signatures. MLS takes an external pre-shared key
derived from that base (`min_ratchet::handshake::link_psk`), so the session
key depends on both halves.

The handshake runs over that Link on context `CONTEXT_RATCHET` (0x10), in
three steps (`min_ratchet::handshake`):

1. `BUNDLE_REQUEST` (`BUNDLE_REQUEST_WIRE_LEN` = 41 bytes): the initiator's
   address and a fresh nonce that salts the PSK;
2. the PSK id together with an MLS KeyPackage;
3. the MLS Welcome.

When both sides start at once, the lower destination hash wins. An
unfinished handshake is dropped after `RATCHET_PENDING_TTL` (30 s).

With LINK-PQ-UPGRADE on the chat Link, a live 1:1 session is post-quantum in
three ways:

- in transport (the upgraded Link);
- in authentication (ML-DSA in the upgrade transcript);
- in content (the PSK inside MLS, derived from the upgraded Link).

Identity and bundle rules: [identity.md](spec/identity.md).

### 3.8 Groups

Groups are MLS groups of two or more members (`min_node::group_session`,
`GroupRegistry`), with the same MLS ciphersuite. Joining follows the usual MLS
pattern:

1. The inviter sends a KeyPackage request.
2. The invitee answers with a KeyPackage.
3. The inviter commits an Add and sends a Welcome.
4. Existing members receive the commit (`fan_out_group_commit`).

A group message is encrypted once under the group's MLS epoch key. The same
ciphertext goes to each member as a signed LXMF inside a pair envelope
(`send_opportunistic`, section 3.4). Group control that does not fit one packet goes as a
Resource over a Link when one is up. Otherwise it is cut into signed
fragments (`send_group_meta_segmented`).

**Sending before the PQ bundle arrives.** Before a member's PQ bundle has
arrived, sends to that member are held in `blocked_sends`, at most
`MAX_BLOCKED_SENDS_PER_PEER` (8) per member and `MAX_BLOCKED_SEND_PEERS` (64)
members, while the bundle is pulled. Incoming messages from an unbound
sender are held in `held_inbound::HeldInbound` until the sender's bundle is
bound, and are then parsed again.

**Roles** are not part of MLS. They live in a GroupContext extension of type
`ROLE_REGISTRY_EXTENSION_TYPE` (0xFF50) (`min_ratchet::role_registry`):

- the roles are owner, admin and heir;
- a group has at most `MAX_CO_OWNERS` (2) co-owners and at most
  `MAX_ROLE_REGISTRY_ENTRIES` (16) entries;
- the owner is also bound by an owner-binding extension (0xFF4D);
- the registry changes only through a GroupContextExtensions commit, which
  every member validates before merging.

The authorisation policy (`min_node::roles`, `can`) maps a role and an action
to allow or deny. Anyone who is not in the registry is a plain member. See
[group-roles.md](spec/group-roles.md).

### 3.9 Propagation nodes

A propagation node (PN) holds mail for recipients who are offline. When the
recipient cannot be reached, the sender uploads an **offline envelope**
instead of a Link session (`min_ratchet::offline_envelope`):

```text
0xC0 ‖ ver ‖ dest(24) ‖ eph_x25519(32) ‖ mlkem_ct(1568) ‖ aead_wire
```

The key is a hybrid of X25519 and ML-KEM-1024 against the recipient's current
prekey from part B. The version is `PROPAGATION_ENVELOPE_VER_PQ` (3), or
`PROPAGATION_ENVELOPE_VER_PQ_STAMPED` (4) with a 32-byte proof-of-work stamp
appended (`ENVELOPE_STAMP_LEN`).

**What the PN sees.** The PN cannot open the envelope. It routes by the outer
destination, deduplicates by the first 16 bytes of SHA-256 of the envelope,
and checks the stamp over the envelope bytes, not over plaintext
(`min_node::propagation`). The stamp protects the PN's storage, not the
radio. Stored envelopes expire after `PROP_TTL_MS` (30 days).

**Finding a node.** A PN announces its `lxmf.propagation` address with a node
card in `app_data` (`min_node::pn_announce`, tag `0x03`): an enabled flag,
the node's timebase, its stamp cost and a name. The node raises
`PropagationNodeAnnounced` for it, separately from a contact's announce, and
the app lists the nodes it has heard (`PropagationNodeStore`). The user picks
one by tapping it; the first node heard is never chosen automatically,
because that would hand the role to whoever answers fastest.

**Upload verdict.** The PN answers an upload with a verdict packet on context
`PROPAGATION_VERDICT_CONTEXT` (0x12). An accepted upload moves the sender's
outbox row to `stored_on_node`. That is not "delivered": the sender never
learns whether the recipient has collected it.

**Collecting mail.** A recipient pulls its mail on its own initiative
(`min_node::propagation_sync`), over an upgraded Client Link:

- it asks on `SYNC_PATH` (`/get`) for a list, then for bodies;
- each request asks for at most `MAX_SYNC_IDS` (16) ids;
- one session makes at most `MAX_SYNC_ROUNDS` (8) rounds;
- bodies come as Resources, and the PN deletes a record when the Resource
  proof arrives.

**Peer sync** between PNs ([prop-peer-sync.md](spec/prop-peer-sync.md)):

- A PN syncs only with neighbours the operator has allowed (`PeerTable`).
- Side A walks its queue page by page after the peer's cursor. It first
  offers the page's ids on `/offer` (`min_node::prop_offer`); the peer answers
  with a bitmask of the ones it wants, and only those bodies are pushed, one
  at a time, over the same upload path a client uses. The peer's own queue
  and seen table still catch any duplicate (`min_node::peer_sync`).
- Every peer Link is upgraded (`PqLeg::Peer`). Nothing is sent to a peer over
  a Link that has not been upgraded (`peer_channel`).
- Rounds run every `PEER_SYNC_TICK_BASE_MS` (24 s) plus jitter. After a
  failure the node backs off in steps of `PEER_SYNC_BACKOFF_STEP_MS` (12 min),
  up to `PEER_SYNC_BACKOFF_MAX_MS` (1 h).

### 3.10 Channels (broadcast)

A *channel* is a one-to-many feed (design `CHANNEL-DISCOVERY`,
`min_node::node/channel.rs`, `channel_card.rs`, `channel_post.rs`,
`channel_member.rs`).

**Hosting.** A host announces the channel's `min.channel` address with a
`CHANNEL_APP_DATA_TAG` (0x04) pointer. Readers open a Link to it and use
three request paths:

- `CARD_PATH` (`/card`) returns the channel card. The card is hybrid-signed,
  and the card, not the announce, proves the address.
- `POSTS_PATH` (`/posts`) returns posts after the reader's cursor. Nothing is
  pushed.
- A PN that archives channels also answers `CATALOG_PATH` (`/catalog`) with
  the cards it holds.

**Posts.** Each post is sealed once under the channel content key with suite
0x02 and signed with Ed25519 and ML-DSA-65 by the channel key or a listed
publisher. Every reader gets the same bytes.

**Archives.** The host can upload posts to a PN archive, which serves the
same requests on its `lxmf.propagation` Links.

**Private channels.**

- A named, hybrid-signed invite is redeemed by a join sent over the channel
  Link.
- The host answers with the content keys, inside an offline envelope to the
  joiner (X25519 and ML-KEM-1024).
- Removing a member rotates the key, and the host also rotates it every
  `KEY_ROTATION_SECS` (7 days). There is no per-post forward secrecy.

**Limits and persistence.** The channel Link itself stays classical: it
carries only public, signed bytes and sealed posts. A node hosts at most
`MAX_HOSTED_CHANNELS` (16) channels. A card fetch must finish within
`CARD_FETCH_TTL` (30 s). Hosted channels, posts and joined keys are stored
and restored at node start.

### 3.11 Attachments and compression

**Attachments ride inside the signed LXMF.** `min_lxmf::build_with_attachments`
puts an image in the reserved field `0x06` as `(type, bytes)` and files in
field `0x05` as `[(filename, bytes), …]`. Both go through the same
`encode_payload` path as the text, so the Ed25519 signature covers them. A
message with an attachment is too large for a packet and goes as a Resource
over a Link.

**Resource compression is zstd, and conditional** (`min_resource::compress`).
The sender compresses only when the data is at most `AUTO_COMPRESS_MAX_SIZE`
and the result is strictly smaller; JPEG, WebP, Opus and archives therefore
travel raw. The advertisement's `c` flag keeps its RNS meaning, but the
algorithm behind it is zstd, not bz2, so compressed Resources are not
byte-compatible with python-rns (part of the WIRE-CRYPTO-2 cutover).

**Encoding happens on the phone** (`android/app/.../ImageAttachment.kt`,
`ui/chat/VoiceRecorder.kt`). A photo is scaled to at most 1024 px on the
long side, encoded both as WebP and JPEG at quality 75, and the smaller one
is sent. A voice note is recorded as Opus in Ogg at 16 kbit/s; a device whose
firmware refuses every Opus profile falls back to AAC in MP4.

## 4. One message, tap to wire and back

This section follows a 1:1 text message from Alice to Bob. The names are the
code's.

### 4.1 Sending

1. **UI → FFI.** The Compose screen calls `nodeRepository.sendLxmf(...)`. That
   reaches `NodeApi::send_lxmf` in `min-ffi`, which returns a `send_id` at
   once and posts `NodeCommand::SendLxmf` to the node loop. Progress comes
   back later as `NodeEvent::SendReceipt { send_id, status }`.

2. **Routing.** `node_loop` intercepts every 1:1 `SendLxmf` (no
   `channel_id_hex`) and hands it to `handle_send_lxmf_secure_routed`. The
   1:1 body always goes over the MLS session. There is no opportunistic
   fallback for it.

3. **Persist first.** The message is written to the `outbox` table
   (`min_store::outbox`) and promoted to `in_flight` before anything is sent,
   so a crash cannot lose it. The derived fields (title, TTL, reply,
   attachment) sit in their own columns for the UI history.

4. **Session.** If Alice already has an Established MLS session with Bob,
   `handle_send_secure` encrypts and sends at once. If not, the message goes
   into `pending_secure_send[bob]`, and the first queued item starts the
   session:
   - With a path in the table, `initiate_ratchet_link` raises the chat Link.
     The LR is followed by the LP, then LINK-PQ-UPGRADE, then the MLS
     handshake. The link attempt is tracked in `pending_ratchet_links`. Its
     upgrade is tracked in `client_legs`.
   - Without a path, a path request goes out, and the destination is noted
     in `pending_secure_establish`. Path lookups in progress live in
     `pending_path`.
   - If Bob's PQ bundle is missing, it is pulled over the Link
     (`bundle_pulls`).
   - `secure_flush_tick` (every `SECURE_FLUSH_TICK_MS`, 250 ms) sends what is
     queued once the session is Established.

5. **Size decides the carrier.**
   - A body up to `min_node::sender::SECURE_BODY_LXMF_MAX` (268 bytes of LXMF,
     the packet budget minus the MLS overhead, so the packet still crosses a
     relay) goes as one Link packet carrying the MLS ciphertext.
   - A larger body goes as a Resource over the same Link, with the same MLS
     ciphertext.
   - Beyond `MAX_EFFICIENT_SIZE` the send fails honestly.

6. **Waiting for the ACK.** The row stays `in_flight` with a deadline of
   `DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS` (30 s). The stored MLS ciphertext is
   kept, so a resend does not need the plaintext.

### 4.2 Retrying: `delivery_tick`

Every `DEFAULT_OUTBOX_TICK_INTERVAL_SECS` (10 s), `delivery_tick` takes up to
`DELIVERY_TICK_BATCH` (32) overdue `in_flight` rows. For each row it picks one
of these branches:

1. **TTL passed.** The queue TTL is `DEFAULT_OUTBOX_QUEUE_TTL_SECS`, 7 days.
   The row becomes `dead`, and the UI gets `Failed`.
2. **Offline handoff.** This branch applies after
   `DEFAULT_OUTBOX_OFFLINE_HANDOFF_AFTER_ATTEMPTS` (1) attempt, when no
   upload is already running and the store is unlocked. The body is sealed as
   an offline envelope and uploaded to Alice's propagation node. On the PN's
   `Accepted` verdict the row becomes `stored_on_node`.
3. **No session.** The row is postponed with backoff, and the peer is
   returned to the caller, which raises the session again.
4. **Session present.** The stored frame is resent, rewrapped for the
   current Link, and the deadline moves.

Backoff (`min_store::retry`) doubles from `BASE` (30 s) up to `MAX` (1 h),
plus up to `JITTER` (10 s). After `MAX_ATTEMPTS` (10) the row is `dead`.

### 4.3 On the wire and at Bob

On an interface the packet is Link-sealed (section 3.5), HDLC-framed, and
optionally IFAC-tagged and `n1`/`t1`-wrapped. Relays with transport on move
it hop by hop along the path table.

At Bob, the handlers in `node/recv_*.rs` run in this order:

1. strip the interface layers;
2. find the Link by `link_id` and open the Link seal;
3. decrypt the MLS application message;
4. verify the LXMF signature against Alice's bound identity;
5. store the message in the inbox and emit a `NodeEvent` to the UI.

Bob's node then sends `min:ack` with the message hash back inside the same
MLS session. When Alice's node receives it, the row becomes `delivered_lxmf`,
and the UI shows "delivered".

If Bob's store is locked (the device key is not yet unlocked), incoming
bodies wait in `inbound_spool`, weighted and capped by `MAX_SPOOL_ROWS` (500).
They are drained on unlock (`handle_dek_unlock`).

### 4.4 Outbox states

The states are defined in `min_store::outbox::Status`:

| State | Meaning |
|---|---|
| `pending` | Built, waiting for its `next_attempt_at_ms`. |
| `in_flight` | Sent (or being established); waiting for an ACK or a deadline. |
| `delivered_packet` | A transport-level proof arrived. |
| `delivered_lxmf` | The recipient's application acknowledged it: final "delivered". |
| `stored_on_node` | A propagation node accepted the offline envelope. This is not delivery. |
| `dead` | TTL or attempts exhausted. |
| `local` | A note to self; it never went on the wire. |
| `awaiting_transport` | Written while no transport was running. The startup drain sends it. |

The UI-facing `SendStatus` is a separate enum: `Queued`, `Resolving`,
`Sending`, `WaitingForPeer`, `StoredOnNode`, `Delivered`, `Failed`.

**Two event lanes.** `EventSink` (`node/event_sink.rs`) has two lanes. Send receipts go on an
unbounded lane, so a receipt is never dropped. All other events go on a
bounded lane, sized by
`min_ffi::EVENTS_BUFFER` (256) in the app.

## 5. Storage

`min-store` keeps one SQLite database per identity at
`<config_dir>/<name>/messages.db`.

- **Schema.** The schema is versioned with SQL migrations in
  `crates/min-store/src/migrations/`.
- **Journal mode** is `DELETE`, not WAL, so no plaintext `-wal` file
  lingers.
- **Column sealing.** Sensitive columns are sealed under a 32-byte device DEK
  (`min_crypto::at_rest`: HKDF by domain, then XChaCha20-Poly1305 behind an
  `MNK1` magic and version byte; the associated data binds the domain and the
  cell's place). The former version 1 envelope (the RNS Token, AES-256-CBC
  with HMAC-SHA256) is refused.
- **Whole-file encryption (Android).** On Android, `messages.db` is also
  encrypted as a whole with SQLCipher (`min-store/src/cipher.rs`). The page
  key is derived from the same DEK under its own domain
  (`min-store-sqlcipher-v1`), so addresses, timestamps and membership are
  dark on disk as well. The Android build links
  `libsqlite3-sys/bundled-sqlcipher-vendored-openssl`. A store opened
  without a DEK (tests, the CLI without a sealed identity) stays plain
  SQLite.

On Android the DEK itself is sealed by the platform Keystore. That part is
Kotlin-side and is not described here.

## 6. The simulator and how behaviour is measured

`min-sim` runs real `min_node::node_loop` instances over `SimInterface`, which
implements `Transport`. No node or transport code changes for simulation.
The simulation runs on virtual time: paused tokio on a current-thread
runtime, with the node's clock injected as `min_node::Clock`.

**Invariant.** All blocking work on the node path MUST go through
`spawn_blocking`; otherwise virtual time jumps silently (`tests/clock_hazard.rs`).

**The medium model** (`medium.rs`) includes airtime, CSMA, collisions,
half-duplex and finite transmit queues. Without it the model could not
degrade under load.

**Scenarios** are TOML files in `crates/min-sim/scenarios/`: announce storms,
BLE crowds, churn, line convergence, lossy lines and others. They are run by
`examples/run_scenario.rs`. `examples/run_campaign.rs` sweeps seeds and one
parameter and reports the median and spread. The outputs are versioned JSON
traces and reports.

**Determinism has a ceiling.** The crypto layer draws from `OsRng` by design,
and `HashMap` order varies, so two runs with the same seed differ slightly.
Every before/after claim is therefore a campaign over many seeds. Counters
are published rather than tail percentiles.

**The method.** To show that a mechanism causes an effect, run a
counterfactual arm with that mechanism switched off, on a fixed scene.
Measure on the side where the mechanism lives.

## 7. Known limitations

- **PQ Link request not wired.** Links open with a classical LR/LP and are
  then made post-quantum by LINK-PQ-UPGRADE. A variant with a post-quantum LR
  from the first packet exists (`min_node::pq_link`) and is tested, but only
  a test sends `InitiatePqLink`. See
  [memo-pq-link-unwired.md](memo-pq-link-unwired.md).
- **Group MLS is classical in key agreement.** Group MLS uses the X25519
  ciphersuite with no PQXDH pre-shared key, so the MLS epoch key itself has
  no post-quantum half. The per-recipient envelope around it is hybrid:
  KeyPackage requests, Welcomes, group messages, channel posts, edits,
  deletions and leaving a group go in the pair envelope (section 3.4), whose
  key needs the pair secret carried under ML-KEM-1024. The ML-DSA key still
  gates who is recognised as a member. A PQ-protected Welcome over a Link is
  not implemented. What stays classical is listed in
  [`SECURITY.md`](../SECURITY.md).
- **LXMF is signed with Ed25519 only.** ML-DSA signatures cover PQ bundle
  part B, channel cards, posts and invites, and the LINK-PQ-UPGRADE
  transcript, but not individual LXMF messages.
- **Channel/Buffer is unused.** `min-channel` is complete, but the node does
  not use it yet.
- **Stored on a node is not delivered.** An offline message handed to a
  propagation node shows as stored. There is no return path that tells the
  sender when the recipient has collected it.
- **No per-post forward secrecy in channels.** A private channel rotates its
  content key on removal and weekly, not per post.
- **Relaying is opt-in.** By default a node does not relay. A mesh needs
  some nodes with transport on.
- **No NAT traversal.** Over the internet a node reaches another only through
  a node with a reachable address (a TCP server it is configured with).
  There is no hole punching, STUN, relay discovery or DHT; a rendezvous
  design exists but is not built.
- **Tail latency in simulation is not published.** It sits on the 30-second
  bundle-pull timeout and swings between runs. Delivery ratios and counters
  are the measured quantities.

## 8. Deliberate deviations from Reticulum

These are decisions, not bugs. Do not "fix" them without revisiting the
decision.

- **IFAC tag compared in constant time.** `min_transport::ifac::unwrap_inbound`
  compares the IFAC tag with `subtle::ConstantTimeEq`; the reference uses a
  plain `==`. Accept and reject decisions and the bytes are identical; only
  the timing side channel on the MAC check is gone.
- **Header bit 7 is reserved for IFAC.** As in Reticulum, bit 7 of the
  flags byte is the IFAC flag (`min_transport::ifac::IFAC_WRAPPED_BIT`), and
  `PacketFlags::pack` never sets it. A node with an IFAC segment strips it in
  `unwrap_inbound`; any frame that still carries it when it reaches
  `min_transport::tcp_client::try_parse_packet` belongs to a foreign segment
  and is dropped before parsing, on TCP, AutoInterface and BLE alike. Because
  of that gate, `PacketFlags::unpack` reading bits 7–6 as a two-bit
  `header_type` never sees bit 7 set. The pre-Link handshake fragment marker
  (`PREAUTH_FRAG_MARKER` = `0x0A`) carries no bit 7 either.
- **An exhausted retry fails the message, not the Link.** In `min-channel`
  the default `RetryExhaustedAction` is `FailMessageKeepLink`: the channel
  emits `DeliveryFailed(id)` and drops only that envelope, and the Link and
  the other messages in flight live on. The reference tears the whole Link
  down (`TeardownLink`), which fails every message in flight and forces a new
  handshake. Reticulum parity is still available through
  `Channel::with_retry_policy`.

## 9. Where to read next

- [spec/identity.md](spec/identity.md): identities, addresses, the PQ bundle.
- [spec/prekey-rotation.md](spec/prekey-rotation.md): signed prekeys and rotation.
- [spec/link-pq-upgrade.md](spec/link-pq-upgrade.md): the in-place Link upgrade.
- [spec/group-roles.md](spec/group-roles.md): the group role registry.
- [spec/prop-peer-sync.md](spec/prop-peer-sync.md): sync between propagation nodes.
- [threat-model-and-defense-layers.md](threat-model-and-defense-layers.md): threat model.
- [SECURITY.md](../SECURITY.md) and [README.md](../README.md).
