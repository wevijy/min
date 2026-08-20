# Min — Roadmap

Русская версия: [ROADMAP.ru.md](ROADMAP.ru.md)

> **This file says where the project is going and why.** It is *not* a task
> tracker: the single source of truth for what is open is `CONTINUITY.md` →
> §Open backlog. Closed work lives in the git log.

## Vision

A messenger that keeps working when the internet is cut off, and that does not
quietly cost its users their privacy for the privilege. Telegram-grade user
experience on top of a mesh that needs no carrier, no server, and no account.
Encryption always on; metadata minimised, and where it cannot be minimised,
documented honestly.

## Where we are — 2026-08-19

The foundation is built and tested end to end: the Reticulum protocol
(identity, packet, transport, Link, AutoInterface, IFAC, propagation nodes,
Channel/Buffer, Resource), forward secrecy through MLS for 1:1 and groups,
key-at-rest in three tiers, BLE and Wi-Fi transports, and an Android messenger
with the full feature set — chats, groups, channels, attachments, voice,
ephemeral messages, reactions, blocking, backup.

The v1 release cut was worked through as a closed loop of 18 units in
August 2026, and the last of them shipped avatars over the wire. **What
remains before v1 is not more features.** It is three defects and a human
acceptance run on real hardware.

There is no git remote and no public repository yet, and that is a decision
rather than an omission: the project goes public when its basic quality is
something to stand behind.

Honest limits as of today: no external audit, no published build, no field
validation, and group traffic distinguishable from one-to-one traffic by
packet size alone.

## Milestones

**Sequencing decision (2026-08-19):** publication comes *after* basic quality
confidence, not before it. There is deliberately no git remote yet and no
public repository. Releasing a messenger whose users would immediately meet a
known data-loss defect would cost more trust than an early launch could buy.
The gates that catch regressions run locally in the meantime.

### v0.1 — Acceptance on the bench

*Goal: two phones and a node run the whole scenario list without a developer
in the loop.*

1. **`SEND-WITHOUT-TRANSPORT-NOT-PERSISTED` (P1, data loss).** With no
   transport enabled the node never starts, and a sent message is stored
   nowhere at all while the UI promises it will go later. This is the one
   blocking defect that loses user data; it goes first.
2. **`GROUP-META-SIZE-CLASS-VISIBLE` (P2).** Move group metadata onto
   Resource-over-Link so packet size stops announcing that a conversation is a
   group.
3. **`GROUP-BURST-SORTS-RECIPIENTS` (P2).** Merge the Commit with the
   welcome relay so a burst stops telling a relay who is new and who is not.
4. **Bench acceptance** — the scenario list from the v1 cut, run by a human on
   two devices plus a node.
5. **`UI-TELEGRAM-POLISH-V1`** — a deliberate final pass over the screens,
   held until the end on purpose.

### v0.2 — Basic quality

*Goal: enough confidence that the thing is correct to consider showing it to
other people. This is the milestone that gates publication.*

- **A local pre-push gate** — `fmt` + `clippy -D warnings` + `test --workspace`
  running automatically, so a regression cannot reach the branch by being
  forgotten. No remote is needed for this.
- **Supply-chain checks locally** — `cargo audit`, `cargo deny`, and the secret
  scan (`.gitleaks.toml` is in place and verified to distinguish a real secret
  from the project's own test vectors).
- **Depth of the protocol** — the reliability layer stops being shallower than
  the reference:
  - **`PKT-F2`** — port `cache_request`: today, when an expected packet does
    not arrive, the only remedy is repeating the whole request.
  - **`PKT-F3`** — adaptive Resource window (the reference scales 4 → 75; we
    sit at 10 forever, leaving six constants dead).
  - **`PKT-F17` / `PKT-F1b`** — RTT adaptation that survives only the first
    window, and a proof echo that answers any duplicate part.
  - **`PKT-F13`** — `min-channel` is byte-exact against the reference and
    wired to nothing.
  - **`GROUP-WIRE-RESOURCE-CUT`** — group text longer than ~63 bytes leaves as
    one oversized packet.
- **AutoInterface interop** — `IFACE-AUTO-REVERSE-PORT` (reverse announce does
  not work with `rnsd` in either direction) and `IFACE-AUTO-IFAC-NOT-PER-IFACE`
  (an IFAC meant for TCP silently wraps Wi-Fi, so neighbours are visible but
  traffic does not flow).
- **Instrument debt** — the simulator cannot express groups as a class at all,
  and several gates are load-sensitive. A gate that goes green because nothing
  ran is worse than no gate.

### v0.3 — Meeting people without a computer in the middle

*Goal: two strangers can start talking with nothing but their phones.*

- **`ONBOARD-1`** — decide what a contact card carries. Today the QR holds only
  an address and a name, so "show the QR, walk away, write later" does not
  work.
- **`ONBOARD-1-NFC`** — exchange by tapping phones. Code-complete since
  2026-08-05, waiting on two devices with NFC hardware to verify.
- **`ONBOARD-2`** — meeting through a propagation node is currently
  **impossible by design**: the offline envelope needs the recipient's ML-KEM
  prekey, and that only travels in a bundle from a live peer. This needs a
  design decision, not code.
- **`ONBOARD-3`** — open channels: joining by link does not send a join request
  to the owner, so a joiner sees the channel and receives none of its posts.
- **`NET-RENDEZVOUS`** — there is no mechanism to reach across an L2 boundary;
  long-distance means typing a `host:port` by hand.
- **`PREKEY-ROTATION`** — unblocked, design written.

### v1.0 — Audited, proven, and released

*Only at this point does the project become public.*

- **`AUDIT-PRE-RELEASE`** — supply chain, fuzzing of the wire parsers, an
  external cryptography review, an `unsafe`/panic sweep of the hot path, and a
  refresh of the threat model.
- **Field validation** — BLE radio behaviour, battery cost, and mesh
  convergence measured on real devices rather than in the simulator.
- **`WIRE-CRYPTO-2` remainder** — the hybrid post-quantum suite verified
  on-device between two phones.
- **Publication** — a git remote (`OPS-1`, also the answer to the current
  bus-factor risk of a repository that exists on one machine), CI running the
  same gate contributors run, SPDX headers, and a first tagged release.

### After 1.0

Linked devices (`MSGR-MULTIDEV`), an incognito privacy framework
(`MSGR-INCOGNITO`), anonymous admission and rate limiting for public
communities (`META-SPAM-MVP`), social recovery of an identity
(`IDEXPORT #2`), and public channel discovery. Each is a design question
before it is a coding one.

## Red lines

These do not move without an explicit decision, recorded with a date.

- **Zero-Beechat, and the reason matters.** A Rust Reticulum stack already
  exists, published by Beechat Network Systems, and Min deliberately does not
  build on it. That stack is developed alongside tactical mesh hardware — the
  same vendor ships the Kaonic radio crates and an interface for them — and the
  ecosystem around it carries MAVLink and ATAK/CoT integrations. The scenario
  Min exists to prevent is a civilian installing a chat app, their phone
  joining the mesh, and command-and-control traffic for an armed operation
  transiting the same network. So: no Beechat code, no Beechat dependency
  (verified: zero hits in `Cargo.lock`), no interface to their hardware, no
  patches upstream. The protocol itself is public domain and is implemented
  from the specification, with python-rns read as a spec rather than copied.
  Full reasoning: `docs/threat-model-and-defense-layers.md`.
- **Relaying is opt-in.** A user's phone does not carry other people's traffic
  by default.
- **No military, surveillance, tactical, or AI-training features.** No
  telemetry.
- **Wire changes are not done without golden vectors.**
- **The post-quantum hybrid is the cryptographic baseline**, not an option and
  not a roadmap item: X25519 ∧ ML-KEM-1024 for key agreement, Ed25519 ∧
  ML-DSA-65 for signatures, under an XChaCha20-Poly1305 AEAD suite. An earlier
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
