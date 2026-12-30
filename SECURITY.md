# Security Policy

Русская версия: [SECURITY.ru.md](SECURITY.ru.md)

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Use **GitHub's private vulnerability reporting**: the **Security** tab of this
repository → **Report a vulnerability**. The report is visible only to the
maintainers. That is the channel — there is no security mailing address, and
none is planned.

Please include: what you found, how to reproduce it, which version you tested,
and what an attacker gains. A proof of concept helps more than a description.

The targets are an acknowledgement within **7 days** and an assessment within
**30 days**. Min is a small pre-release project maintained in spare time; these
are honest targets, not an SLA.

## Scope

In scope: the Rust crates under `crates/`, the Android app under `android/`,
the wire protocol, key handling, and anything that lets an attacker read,
forge, or correlate messages.

Out of scope: findings that require a rooted or already-compromised device,
denial of service against a node the attacker already relays for (mesh nodes
are inherently reachable), and the deliberate limitations documented in
`docs/threat-model-and-defense-layers.md`.

## Known limitations — please read before reporting

Min has **not been audited externally**. An internal pre-release audit ran in
October 2026; the findings from it that are still open and that a reporter would
otherwise rediscover are listed here with the older ones. Several weaknesses are
already known, documented, and tracked; reporting them again is not useful, but
improving on the analysis is:

- **Group traffic is distinguishable from one-to-one traffic, and this is
  accepted for v1.** A relay can tell the two apart without any key material
  and without measuring a single length: the frame class sits in bits 2-3 of
  the flags byte — byte `[0]` of every packet — where a conversation is
  `(Link, CONTEXT_RATCHET)` and group metadata is `(Single, CONTEXT_NONE)`.
  What a relay learns is only that a conversation is a group one; it does not
  learn the members, the group id, or any content. Padding cannot fix this (it
  can only lengthen a packet and does not touch byte `[0]`); the fix is to move
  group metadata onto Resource-over-Link. An earlier revision of this file said
  that cost "roughly 14× the packet count for a six-member group" and called it
  measured; it was neither measured nor right. Measurement on the group scene
  puts Resource at **0.64–0.93×** of the current slicing — cheaper, because
  slicing pays a per-message overhead on every fragment and Resource pays it
  once. The limitation stands for v1, but not for the reason once given here:
  the cost argument has been withdrawn, and the decision is open to revisit.
  Tracked as `GROUP-META-SIZE-CLASS-VISIBLE`.
- **Link handshakes are classical unless upgraded.** Every Link starts with the
  classical handshake (X25519, a proof signed with Ed25519). These Links are
  then upgraded in place before they carry anything: a node's Links to its
  propagation-node peers; its Links to its own storage node, to upload an
  envelope or to fetch its mail; a storage node's Link to the recipient it
  delivers to; the Links over which a file is downloaded from its sender or
  from a storage node, or uploaded to one; and the Links that carry chat
  sessions, restore included. A
  hybrid X25519 + ML-KEM-1024 exchange replaces the Link key, and both sides
  sign the transcript with Ed25519 and ML-DSA-65 keys bound to their
  addresses. The upgrade is fail-closed: what waits for that Link is held
  until the upgrade completes and never goes over the classical Link if it
  does not; a storage node whose address is not bound to an ML-DSA key is
  given nothing; a chat session frame on a Link that was not upgraded is
  dropped, and a stored chat session is resumed only when the upgrade proved
  the peer it belongs to. A Link between two contacts who share
  a pair secret mixes that secret into its key together with the X25519 share,
  before any upgrade: a pull of the other's key bundle there is not opened by
  breaking X25519 alone. The secret comes with a contact card and is replaced
  on the pair's first upgraded Link; until then whoever saw the card knows it.
  On the Links that are left the Link layer rests on classical cryptography
  alone — a bundle pull from someone met nearby without a card, and a Link to
  a channel: an attacker able to break X25519 and
  Ed25519 can read and inject that Link's traffic. Three kinds of content do not depend on the Link layer at all:
  one-to-one message bodies,
  which travel inside PQXDH → MLS; store-and-forward envelopes,
  which are sealed to the recipient with a hybrid KEM; and single packets in
  the pair envelope (below). A bundle
  pull without a pair secret stays classical by design decision, not as
  unfinished work: the bundle is public keys, and what an attacker learns is
  whose bundle was asked for.
- **Group MLS has no post-quantum half; the envelope around it does.** MLS
  groups run the X25519 ciphersuite and, unlike one-to-one sessions, mix in
  no post-quantum pre-shared key, so the group's own keys are classical. On
  the wire that layer is never alone. Every single packet to a peer without a
  Link — group messages, commits, Welcomes, fragments of group metadata,
  channel posts (relayed and with attachments included), edits, deletions and
  leaving a group — travels in the one-packet pair envelope
  (`docs/spec/identity.md` §8.2). Its key needs a pair secret that went to
  the recipient once inside a store-and-forward envelope, under X25519 ∧
  ML-KEM-1024. Group metadata too large for one packet rides a Resource only
  over an upgraded Link (`GROUP-META-RESOURCE-CLASSIC-LINK`), otherwise it is
  cut into pair-enveloped fragments. A storage node delivers over an
  upgraded Link, and the local send queue (`spool`) is sealed to the node's
  own hybrid prekey. The X25519-only identity envelope is no longer built or
  opened.
  Replacing group MLS with per-sender keys handed out only over hybrid paths
  is decided and not built yet.
- **Some traffic still rests on classical key agreement alone:** what the
  Links with neither an upgrade nor a pair secret carry (above). A
  recording of such a Link opens once X25519 falls ("harvest now, decrypt
  later"), unless the content brings its own hybrid layer, as the
  envelope that hands a peer its first pair does.
- **Routes can be forged; messages cannot.** An announce is signed with
  Ed25519 only: the post-quantum key (an ML-DSA-65 signature is 3309 B) does
  not ride the periodic announce, to keep it at two BLE fragments. For an
  address a node has not verified yet, an announce is an unchecked hint that
  "the path goes through me", and anyone can send one today. For a verified
  peer, the announce must match its address and keys, so forging it takes
  breaking Ed25519 — within reach of a future quantum attacker. Either way,
  a forged route lets the attacker drop or delay messages and observe
  metadata — who talks to whom, when, and how much. It does not let them
  read or alter content, nor pass as the peer: messages travel under the
  hybrid pair envelope or an upgraded Link, and a peer's keys come in a
  bundle signed with Ed25519 and ML-DSA-65. A plain LXMF Resource, signed
  with Ed25519 alone, is taken only over an upgraded Link; over one that was
  not upgraded the receiver drops it (`LINK-RESOURCE-LXMF-ON-CLASSIC-LINK`).
  Any relay on the path can drop and observe the same way. A one-to-one message without a proof of
  delivery is retried, through a propagation node among other paths.
  Tracked as
  `SLIM-ANNOUNCE-PQ-SIGNATURE`; refused for now on size.
- **The message database is encrypted only when a device key exists.** On
  Android the whole `messages.db` is encrypted with SQLCipher under a key
  derived from the device key that the Android Keystore protects. A store
  opened without that key — the CLI without a sealed identity, and tests —
  is plain SQLite.
- **An old copy of the message database is not refused everywhere.** Neither
  SQLCipher nor sealing tells an old but genuine `messages.db` from the
  current one, and an old copy carries spent MLS states. Measured
  (`crates/min-ratchet/tests/state_rollback.rs`): a rolled-back sender seals
  its next message under a message key it already used, with nonces kept
  apart only by the 32-bit MLS reuse guard; a rolled-back receiver opens
  again messages it had opened, so whoever holds the old copy gets deleted
  keys back. Two things limit this. A peer ends a rolled-back one-to-one
  session at the first reused key and starts a new handshake. On Android the
  database carries a generation number that must match a key held in the
  Keystore, moved on at every node start; a copy older than the last start
  is caught and its one-to-one states are dropped before the node runs.
  What remains: on Android, a copy taken and put back between two node
  starts, or by an attacker who also rolls back the Keystore's own storage;
  group states are counted but not healed; and the CLI, desktop and storage
  nodes have no anchor at all — a filesystem snapshot, a backup or a
  hosting provider can roll their whole store back unnoticed. Analysed as
  `AT-REST-ROLLBACK`. The pair registry, kept in a sidecar file next to the
  database, carries no generation of its own: on Android it is dropped
  together with the one-to-one states when the database is caught rolled
  back, and its senders recover by a resend. The device's own prekeys lie in
  another sidecar, which that reset does not touch. An old genuine sidecar put back
  while the database stays current still brings back pair seeds that were
  already erased, undoing the forward secrecy of pairs; elsewhere the
  sidecar shares the database's lack of an anchor
  (`PAIR-SIDECAR-NO-ROLLBACK-ANCHOR`).
- **A storage node learns less about the recipient, not nothing.** The app and the command-line client no longer send the
  announce with the permanent address and the display name unasked, and no
  longer answer on that address: a path request, a Link request and a
  single packet sent there get nothing back
  (`UNLINK-4-NO-PERSONAL-ANNOUNCE`). A sensor near a doorway that only
  listens does not recognise a person by it, and a former contact who
  holds the address cannot knock on it to learn that the person is near.
  Mail between contacts made through a card lies on a storage node under
  a per-pair mailbox address that changes daily, and the phone collects it
  over a Link raised under a throwaway identity
  (`UNLINK-6-MAILBOX-TAGS-ON-STORAGE-NODE`): the node sees neither the
  recipient's address nor its keys. The envelope leaves the node only when
  its recipient shows a key derived from the envelope's own secret
  (`MAILBOX-DELETE-NEEDS-THE-RECIPIENT`): anyone else who names the
  mailbox (while the pair is still on its card's secret, every holder of
  the card) can download the envelope, but can neither open it nor have it
  erased. What stays: the node sees which
  envelopes one visitor took in one visit, so that they belong to one
  person (a visit asks what is new after a mark rounded down to a step of
  64 envelopes, so the mark does not tie a visitor's visits by an exact
  number, but visits close together can still be told); a sender that pays for leaving an envelope with its name instead
  of a stamp (`upload_auth = identify`, the only way onto a node that
  admits listed uploaders alone) still proves its identity to the node,
  while one that pays with a stamp (the default) uploads under a throwaway
  identity, and a node's refusal does not make it name itself
  (`UNLINK-6B-STORAGE-NODE-REMAINDERS`); over a direct TCP connection the
  node sees the connection's address. A file left on a storage node names
  nobody either (`PN-FILE-NAMES-BOTH-CORRESPONDENTS`): it is uploaded and
  downloaded over Links raised under throwaway identities, its place is paid
  for with a stamp, and the node hands it to whoever shows a key made
  for this one upload, which travels sealed in the message. The node
  keeps no address and cannot open the file. It does see how big the file
  is, when it was uploaded and fetched, and from which connections: with
  direct TCP connections those can tell it which two sides exchanged it. A
  sender set to pay with its name shows it here too. The app leaves files on
  the node by default whenever one is chosen and Bluetooth is not its only
  connection; Settings → Network → "Files through a node" → "Never" turns it
  off, and a file then arrives only while the sender is online. A node that announces itself and answers on its permanent
  address (a server, a node run from the library defaults) still collects
  by name. A contact who holds only the bare address shares no meeting
  secret, so it files no mail on a storage node at all: the message waits
  for a direct path (`UNLINK-6B-STORAGE-NODE-REMAINDERS`), and no setting
  files it under the permanent address (`DROP-FILE-WITHOUT-MAILBOX-LEVER`). Mail filed under
  the permanent address by an older client or another implementation is
  accepted by the node but is not collected by the app, which no longer
  asks for it. A contact of a pair can tell that
  the person is in reach on the pair's addresses until the contact is
  deleted. A listening server node and a storage node announce themselves
  and answer as before. Contacts next to each other learn it from
  per-connection tags (`UNLINK-5-CONTACTS-SCREEN-AND-NEARBY-MARK`): a
  stranger sees a fixed-size set of random-looking tags, new on each
  connection. Recognition needs the pair's secret on both sides, so a
  contact deleted or blocked on either side stops it both ways. A pair still on the secret of the
  card it met by is not marked until it moves to a secret of its own in its first session: anyone
  who saw the card, every holder of a public link among them, knows that secret. When the two are
  next to each other, that session comes up before either writes: the node asks its direct Wi-Fi and
  Bluetooth neighbours for the contact, so the owner of a card in the same room learns who took it —
  a public link's owner too — while one further away learns it only from the first message. A relay that carries the
  exchange between two distant phones would make them see each other as
  near. An honest relay marks the answer it passes on, and a marked one raises no session; a
  neighbour that strips the mark can still have the first session with a distant card owner come
  up before the first message. Someone who took the card is a request until
  the owner accepts it: no chat in the list, no notification, no read mark
  (`MESSAGE-REQUESTS-FOR-STRANGERS`). This change has had no full review pass;
  it was compared point by point with the published protocol specifications
  of Briar.
- **The holder of a public link sees whether you are online** and can write to
  you, until you revoke the link. A one-time link, the default, stops working
  once its first user takes it, or after 7 days.
- **A seized phone gives away the past addresses of its pairs.** The secret a
  pair's addresses come from is kept unchanged for as long as the contact
  exists. Whoever takes it from an unlocked phone or an opened backup can work
  out every past meeting and mailbox address of that pair and recognise the
  two in recorded traffic. It does not open the messages. Tracked as
  `PAIR-SECRET-NEVER-MOVES-ON`.
- **Being near still tells something.** Bluetooth advertising carries Min's
  constant service UUID, so any scanner can tell that a phone runs Min
  (`BLE-ADVERT-SERVICE-UUID-REVEALS-MIN`). The app has no switch for this:
  with Bluetooth off in the phone's settings the signal stops, but Min then
  shows only a request to turn it back on. The phone's Bluetooth address
  changes: in a 35-minute measurement of two phones none was held longer than
  11 minutes (`BLE-ADVERT-ADDRESS-ROTATION-ON-PHONE`). But whoever stays in
  range can join the old address to the new one by the continuity of the
  signal, and a transmitter's radio fingerprint is out of an app's reach. A
  relay close to a pair that writes without a pause across the change of the
  hour can join its two addresses by timing
  (`UNLINK-PERIOD-BOUNDARY-TIMING-LINKAGE-SCENE`).
- **Key material crossing the Kotlin/Rust FFI boundary as a `String` cannot be
  zeroed.** Several FFI entry points take or return sensitive material as
  `String` — the recovery mnemonic, wrap/unwrap passphrases, backup export and
  import passphrases, and, when Min installs a node on a server, that
  server's password, private key and its passphrase, and the sudo password. `java.lang.String` is immutable and owned by the garbage
  collector: nothing on the Kotlin side can actively wipe it, unlike
  `ByteArray`, which every Kotlin call site now zeroes right after the FFI call
  returns. Rust's own half of this boundary already wraps the equivalent
  material in `Zeroizing`. This is a JVM platform property, not an
  implementation gap — closing it would mean rewriting these FFI signatures to
  carry `ByteArray` end to end, a protocol-level change, not a Kotlin-side fix.
  Tracked as `KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE`.
- **A network passphrase can be guessed offline from recorded frames.** The
  interface access code (IFAC) key comes from the network name and passphrase
  through hashing and one HKDF, with no slow key stretching
  (`derive_ifac_key`, `crates/min-transport/src/ifac.rs`). Whoever records
  frames from a protected interface can test candidate passphrases offline at
  hashing speed. Reticulum derives the key the same way. A long random
  passphrase is the defence. IFAC decides who may use an interface; message
  content does not rest on it.

The internal audit's findings about denial of service against the TCP server
and against bundle serving are fixed. Reliability defects without a
confidentiality or authenticity impact are not listed here.

The current list is tracked as GitHub issues.

## Supported versions

None yet. There has been no release; only `main` is maintained.

