# Min — Roadmap

Русская версия: [ROADMAP.ru.md](ROADMAP.ru.md)

> **This file says where the project is going and why.** It is *not* a task
> tracker. Open work is tracked internally until publication; from then on,
> GitHub Issues are the single source of truth for what is open.
> Closed work from before publication is summarised in `CHANGELOG.md`; from
> the first public commit on, it lives in the git log.

## Vision

A messenger that keeps working when the internet is cut off, and that does not
quietly cost its users their privacy for the privilege. Telegram-grade user
experience on top of a mesh that needs no carrier, no server, and no account.
Encryption always on; metadata minimised, and where it cannot be minimised,
documented honestly.

## Where we are — 2026-12-24

The foundation is built and tested end to end: the Reticulum protocol
(identity, packet, transport, Link, AutoInterface, IFAC, propagation nodes,
Channel/Buffer, Resource), forward secrecy through MLS for 1:1 and groups,
key-at-rest in three tiers, BLE and Wi-Fi transports, and an Android messenger:
chats, attachments, voice, ephemeral messages, reactions, blocking, backup.
**v0.1 is one-to-one conversations** (decision of 2026-11-17): groups and
channels work in the core and are hidden in the app until their addressing is
rebuilt.

The v1 release cut was worked through as a closed loop of 18 units in
August 2026, and the last of them shipped avatars over the wire. **What
remains before the release is the human acceptance run on real phones, the
release signing key, and a short list of open items.**

Internally, every open line carries a milestone label (`→v0.1` / `→v0.2` /
`→v0.3` / `→v1.0` / `→post-v1`), so the split below is checked against the
backlog name by name instead of inferred.

There is no git remote and no public repository yet, and that is a decision
rather than an omission: the project goes public when its basic quality is
something to stand behind. **This paragraph owns that fact**; its discriminator
is `git remote -v` (empty on 2026-09-01). The day it stops being empty, every
document repeating it turns false at once, so the push checklist includes
`grep -rn 'git remote\|no public repository\|CI will run' *.md docs/` and
fixing what that lists — starting here.

Honest limits as of today: no external audit, no published build, no field
validation beyond the author's own phones, and group traffic distinguishable from one-to-one traffic — by the
frame class in byte `[0]`, not by packet size. The earlier wording here ("by
packet size alone") was wrong, and it is corrected rather than quietly
dropped: 189-byte and 388-byte frames fall in the same class, so length is not
the discriminator and padding alone would never have closed it.

**Unlinkable addresses — built for one-to-one conversations.** A sensor in
radio range could recognise a person by the permanent address and name a node
announced, and a former contact could do the same. The design that removes this
is `plans/unlinkable-addresses.md`: contacts made through a
card look for each other on per-pair addresses that change hourly; the Links
and the single packets between them name those addresses and are proved with
keys derived from the pair's secret; the secret is erased with the contact.
The app and the command-line client no longer announce their name and
permanent address unasked, and a phone pulls its mail from a storage node
when a neighbour connects instead of waiting to be pushed.
The app and the client do not answer on the permanent address either: a path
request, a Link request and a single packet sent there get nothing back.
Mail between such contacts lies on a storage node under a per-pair mailbox
address that changes daily. **Not built:** group members and contacts added by
a bare address have no per-pair address, so they are not reached at all. What
stays visible is listed in `SECURITY.md`.

## Milestones

**Sequencing decision (2026-08-19):** publication comes *after* basic quality
confidence, not before it (the state of the remote itself is stated once,
above). Releasing a messenger whose users would immediately meet a known
data-loss defect would cost more trust than an early launch could buy.
The gates that catch regressions run locally in the meantime.

### v0.1 — Acceptance on the bench

*Goal: two phones and a node run the whole scenario list without a developer
in the loop.*

1. ~~**`SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`**~~ — **done** (`296ac12`).
   With no transport enabled the node never started, and a sent message was
   stored nowhere at all while the UI promised it would go later. A message
   now lands in the outbox as a row without a frame and is re-issued under the
   same send id once transport starts.
2. ~~**`GROUP-BURST-SORTS-RECIPIENTS`**~~ — **done.** An add-member burst now
   sends every recipient the same payload, so the role is read by the
   recipient rather than inferred by an observer from packet counts.
3. **`GROUP-META-SIZE-CLASS-VISIBLE` — accepted for v1**, not fixed. A relay
   can still tell group traffic from one-to-one traffic, by the frame class in
   byte `[0]` rather than by length. Moving group metadata onto
   Resource-over-Link was estimated at roughly 14× the packets for a six-member
   group. ⚠️ **That estimate has been refuted by measurement, and it was wrong
   in sign rather than in precision.** Both arms now exist and were run on the
   group scene: Resource costs **0.64–0.93×** of the slicing arm — cheaper, not
   14× dearer, across eight readings on two scenes. The mechanism is
   structural: slicing makes every fragment a separate signed LXMF message and
   pays 167 bytes of overhead on each, while Resource pays that once. The 14×
   was a calculation that was never checked, and it stood in this document as
   if it had been measured. What is left is therefore a design question, not a
   cost one, and the acceptance for v1 has to be restated on its own grounds
   rather than inherited from a number that no longer holds.
4. **Bench acceptance** — the scenario list from the v1 cut, run by a human on
   two devices plus a node.
5. ~~**`UI-TELEGRAM-POLISH-V1`**~~ — **done**: the final pass over the
   screens moved the app onto the project's visual system.

### v0.2 — Basic quality

*Goal: enough confidence that the thing is correct to consider showing it to
other people. This is the milestone that gates publication.*

- **A local pre-push gate** — written and in place: `.githooks/pre-push` runs
  `scripts/gate.sh rust` (`fmt`, module check, SPDX headers, task files,
  licenses, secret scan, `clippy -D warnings`, `test --workspace`), then
  `scripts/gate.sh supply`. It has never fired: `git remote -v` is
  empty, so the hook waits on exactly the remote CI waits on. What is left of
  this item is `.github/workflows/**` (`PROD-CI-GATE`), not the local gate.
- **Supply-chain checks locally** — partly done. `deny.toml` is in place and
  `scripts/gate.sh deny` / `supply` run `cargo deny` and the Maven CVE check;
  the secret scan runs on every commit, and `.gitleaks.toml` is verified to
  distinguish a real secret from the project's own test vectors. RustSec
  advisories are checked against `Cargo.lock` on every `scripts/gate.sh rust`
  run (`cargo deny check advisories`, since 2026-11-13); the advisories judged
  not to apply are listed with their reasons in `deny.toml`. `deny` and
  `supply` are wired into `pre-push`.
- **Depth of the protocol** — the reliability layer stops being shallower than
  the reference:
  - ~~**`PKT-F2`**~~ — port `cache_request`: **closed as not applicable**
    (`f77ce3d0`). `cache_request` is addressed by the hash of a packet the
    requester has not received, and neither available mechanism (LRRTT,
    LINKIDENTIFY) supplies that hash, so the port would serve neither of the
    two consumers named in the backlog line.
  - ~~**`PKT-F13`**~~ — **done**: `min-channel` is wired to the Link
    (`a1c5bfce`); no feature opens a channel yet.

  `PROP-PEER-SYNC-ABSENT` is closed: propagation nodes now peer and push their
  queue to configured peers over a post-quantum-upgraded Link
  (`docs/spec/prop-peer-sync.md`).

  `PKT-F3`, `PKT-F17` and `PKT-F1b` were listed here until 2026-08-24 and are
  closed — the adaptive-window constants came alive with `PKT-F3`.
  `GROUP-WIRE-RESOURCE-CUT` was listed here until 2026-09-08 and is closed —
  group text past the single-packet ceiling now leaves segmented (or, once a
  Link is already up, over a Resource transfer), the same fix that landed for
  oversized group metadata.
- **AutoInterface interop** — `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED` (the gates that drop such a frame drop
  it without a counter, so "the frame died at gate X" is indistinguishable from
  "there was no frame"; four gates gained counters in `bfecc85`, four silent
  drops remain).
  `IFACE-AUTO-SINGLE-INTERFACE-ONLY` is closed: AutoInterface now serves every
  adopted interface from shared receive sockets.
  `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` closed in `d2ff9ff`. It was measured
  first: a node without a segment did not merely parse a segmented neighbour's
  frame, it **relayed it onward** — about 7% of such frames parsed, and with
  `transport.mode = on` the node forwarded them into its own network stripped of
  the IFAC wrapper. The amplification factor was then measured and turned out
  **linear in the number of nodes**, which decided defect over dust. The cure is
  one comparison: `wrap_outbound` forces bit 7 of the leading byte
  unconditionally and no legal `flags` byte carries it (exhaustive enumeration
  of all 128 legal combinations), so the bit is the signature. One gate suffices
  because `IncomingPacket` is constructed in exactly one function, which also
  covers BLE — a third receive path the original brief had missed. Parsing fell
  6.99% → 0.83% and relayed `Data` 610 → 0; the remainder is `PreauthFragment`,
  which is never relayed.
  `IFAC-SEGMENT-CHOSEN-AT-RANDOM` closed in `707c5fc`: a config naming two
  IFAC segments is now refused by name rather than settled by a coin flip
  (20 runs of one binary split 8/12 before the fix, 20/20 byte-identical
  refusal after). The refusal fires on the CLI. On Android the node still
  falls back to defaults, but the fallback is no longer silent: config errors
  are typed (`ConfigError::{Read, Malformed, Unsupported}`), and `min-ffi`
  reports the fallback to the UI (`ConfigFallback`), which shows it as a
  banner.
  `IFACE-AUTO-REVERSE-PORT` closed in `81c606d`;
  `IFACE-AUTO-IFAC-NOT-PER-IFACE` split into three lines, all now closed.
- **Instrument debt** — several gates are load-sensitive. The group-shaped
  hole in the simulator is closed (`SIM-GROUP-SCENE`, `d4bdfa5`, 2026-08-23);
  it is kept here only for its lesson — the work was named in this document
  and in no backlog line until 2026-08-24, i.e. the backlog entry postdated
  its own fix by a day. A gate that goes green
  because nothing ran is worse than no gate. Two such gates were repaired on
  2026-08-24: a timeout that a helper read as a drop, which turned three of
  five assertions in one file into no assertion at all (`a0705a3`), and a drop
  scene that was assumed rather than checked (`776d54e`).
- **What the mesh can actually carry** — on a network whose packet carries a
  few hundred bytes, sending media as the camera or microphone wrote it is not
  slow delivery: it is a promise the interface cannot keep. A photo is now
  downscaled to 1024 px and re-encoded (WebP or JPEG, whichever is smaller)
  before it leaves the phone, unless the user chooses to send the original. A
  voice note is recorded as Opus at 16 kbps, checked between two phones on
  2026-12-25: a minute weighs about 207 KB, because the container adds two
  fifths to the sound (TASK-905).

### v0.3 — Meeting people without a computer in the middle

*Goal: two strangers can start talking with nothing but their phones.*

- ~~**`ONBOARD-1`**~~ — **done**: an intro card (`min://intro`, by NFC or a
  shared link) carries the prekey bundle, so "show, walk away, write later"
  works. The plain contact QR still carries only an address and a name.
  Since card format 3 (2026-11) a card also carries a secret of the first
  contact: the two sides find each other on addresses derived from it instead
  of on the permanent address. A card link is one-shot — its first user takes
  it — and the owner can also make one public link that works until revoked.
- ~~**`ONBOARD-1-NFC`**~~ — **done**: exchange by tapping phones, both ways at
  once, checked on two phones on 2026-11-29.
- ~~**`ONBOARD-2`**~~ — **withdrawn as a task** by decision. Meeting
  through a propagation node needs the recipient's ML-KEM prekey, and that
  only travels in a bundle from a live peer; the case "one side is attached to
  a node, the other is not, and a stranger can still write" is out of scope.
  No mainstream messenger does it either, and Min's "offline" is narrower
  still, because BLE already covers the nearby case.
- ~~**`ONBOARD-3`**~~ — **done**: joining by link sends a signed join request,
  and the owner adds the joiner.
- **`NET-RENDEZVOUS`** — there is still no discovery across an L2 boundary;
  long-distance means adding a node by hand, as a `host:port` or a shared
  `min://node` link whose node id is verified.
- ~~**`PREKEY-ROTATION`**~~ — **done**: signed prekeys rotate on a periodic
  tick (`docs/spec/prekey-rotation.md`).

### v1.0 — Audited, proven, and released

*Only at this point does the project become public.*

- ~~**`AUDIT-PRE-RELEASE`**~~ — **done internally** (October 2026): supply chain,
  a fuzz smoke run of the wire parsers, an `unsafe`/panic sweep, the threat model. The
  external cryptography review is not planned for now (decision of
  2026-10-09), so "audited" in this milestone's name means by ourselves.
- **Field validation** — BLE radio behaviour, battery cost, and mesh
  convergence measured on real devices rather than in the simulator.
- ~~**`WIRE-CRYPTO-2` remainder**~~ — **done**: the hybrid post-quantum suite
  verified between two phones on 2026-12-20, one-to-one conversations only.
- **Publication** — a git remote (`OPS-1`, also the answer to the current
  bus-factor risk of a repository that exists on one machine), CI running the
  same gate contributors run, and a first tagged release.

### After 1.0

Linked devices (`MSGR-MULTIDEV`), an incognito privacy framework
(`MSGR-INCOGNITO`) and social recovery of an identity (`IDEXPORT #2`).
Public channel discovery and its anti-spam measures (`META-SPAM-MVP`) are
no longer here: both are done before 1.0. Codecs that buy bytes with
computation belong here too, and they arrive with a rule: a decoder may lose
detail, but it may never invent it. Each is a design question before it is a
coding one.

## Red lines

These do not move without an explicit decision, recorded with a date.

- **Zero-Beechat.** A Rust Reticulum stack already exists, but it comes from a
  vendor whose products are aimed in part at military use (the Kaonic tactical
  mesh radio). A messenger for civilians should not be built on it, so Min
  implements the protocol itself — no Beechat code, no dependency (verified:
  zero hits in `Cargo.lock`), no interface to their hardware, no patches
  upstream. Detail: `docs/threat-model-and-defense-layers.md`.
- **Relaying is never silent.** A phone carries other people's traffic by
  default and cannot read it; the app says so at first launch and lets the
  owner limit it by battery and mobile data. Until 2026-12-07 this line read
  "relaying is opt-in"; it was changed by an explicit decision, because a mesh
  whose phones do not relay does not connect people.
- **No military, surveillance, tactical, or AI-training features.** No
  telemetry.
- **Wire changes are not done without golden vectors.**
- **The post-quantum hybrid is the cryptographic baseline**, not an option and
  not a roadmap item: X25519 ∧ ML-KEM-1024 for key agreement, Ed25519 ∧
  ML-DSA-65 for signatures, under an XChaCha20-Poly1305 AEAD suite.
  One-to-one message bodies and offline envelopes are on the hybrid, and so
  are the Links that carry chats, storage-node traffic and node-to-node sync:
  they are upgraded after the handshake and fail closed
  (`docs/spec/link-pq-upgrade.md`). Group conversations, channel posts, edits
  and deletions travel in the hybrid one-packet pair envelope
  (`PQ-GROUPS-CHANNELS`); group MLS itself has no post-quantum half yet, and
  the Links left classical by design are listed in `SECURITY.md`. An earlier
  red line forbade PQ primitives on the wire; it was flipped by an explicit
  decision on 2026-06-22, trading RNS interoperability for resistance —
  recorded rather than drifted into. Proposals to drop back to a
  classical-only wire for compatibility are declined.

## Not planned

- **Voice and video calls.** LoRa and BLE bandwidth cannot carry them
  honestly, and a call feature that works only on Wi-Fi is a lie about what
  the product is.
- **Link previews.** They tell a third-party server what the recipient reads
  and when.
- **Codecs that reconstruct rather than record.** Generative compression can
  put a photograph into a hundred bytes or a voice note into a few kilobytes,
  and it does so by having the decoder invent plausible detail — faces, text,
  numbers that were never sent. A decoder here may lose detail; it may not
  make it up. Ordinary lossy codecs are unaffected: losing precision is not
  the same as inventing content.
