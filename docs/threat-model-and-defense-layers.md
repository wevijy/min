# Protection Against Military Use — Threat Model and Defense Layers

> How Min keeps its network and its code out of military, intelligence,
> surveillance and other harmful uses, what its Bluetooth radio gives away,
> and what stands against a censor. The binding list of open weaknesses is
> `SECURITY.md` §Known limitations; the protocols are specified in
> `docs/spec/`.

---

## 1. What we are protecting

**The main scenario we avoid:**
A civilian user installs the app → their phone becomes part of the mesh network → command-and-control traffic passes through this same network (for example, a UAV with MAVLink-over-Reticulum) → the user has become an unwitting link in a strike network aimed at themselves or their surroundings.

**Additional scenarios:**
- Use of our code/protocol for surveillance of civilians
- Use of the network to coordinate force operations
- Use of the identity system for deanonymization
- Use of the infrastructure for AI/ML training datasets

**What we CANNOT prevent technically:**
If an attacker deliberately forks our code, changes it and uses it, we will not stop that. Open source code is reusable by definition. Protection against **deliberate** military use is a job for public reputation, not for code.

**What we CAN prevent:**
Accidental or incidental use of our network and infrastructure for non-peaceful purposes. The defense layers below are aimed at this.

**A second adversary: the censor.** Everything above describes
someone who wants to **use** the network for something it was not meant for.
There is an opposite one: someone who wants to **prevent it from being used**.
This adversary blocks node addresses, identifies the protocol on the wire and
cuts off delivery of the app itself. The layers below do not work against this
adversary on any point, so it is covered in a separate section ("The censor as
an adversary"), not added as another layer.

---

## 2. Defense layers

Each layer works independently. The principle is defense in depth: if one layer is broken, the others keep the protection.

### Layer 1 — IFAC (Interface Access Code)

**What it is:** A built-in Reticulum feature, ported in `crates/min-transport/src/ifac.rs`. A filter at the interface level. Each packet carries a short authentication code made with a key derived from a network name and a passphrase. Packets without a correct code are **dropped at the interface**, before they reach the transport layer.

It is **off unless the owner of a node turns it on** for an interface in the node's configuration file; the app has no setting for it:
```toml
[interface.eth0]
mode = "full"
network_name = "my-circle"
passphrase = "a long random passphrase"
```

**What it protects:**
- ✅ A group of nodes with its own passphrase is closed to every other node, Min's own included

Reticulum nodes and the devices built on Reticulum are kept out without it, by
the wire format itself: they cannot parse a 24-byte address or open Min's
cipher suite `0x02`.

**What it does not protect:**
- ❌ Whoever learns the passphrase can join. It can also be guessed offline from recorded frames, so it has to be long and random (`SECURITY.md`).

---

### Layer 2 — Relaying: off in the library, on with limits in the app

**What it is:** `[transport] mode` (`TransportMode`, `crates/min-node/src/config.rs`) says whether a node passes on other people's packets. The library and the command-line client default to `off`: such a node routes only its owner's packets. A server node (`min serve`, `deploy/install.sh`) relays: that is what it is for.

**In the Android app relaying is on for everyone.** A mesh whose phones do not relay does not connect people. The app says so at first launch and gives limits instead of a switch: relaying stops when the battery falls to a threshold the owner sets (20 % by default, not applied while charging), and what goes to a node over a metered network stops at a daily allowance (50 MB by default; `crates/min-node/src/power.rs`). A relaying phone cannot read what it passes on.

**What it protects:**
- ✅ What a phone relays is Min's own traffic only. No Reticulum node, and no equipment built on Reticulum, speaks Min's wire format, so a foreign network cannot use Min's phones as its relays

**What it does not protect:**
- ❌ A relaying phone does not know whose traffic it carries. Someone who runs a modified Min inside the same network is relayed like anyone else

---

### Layer 3 — No bridge to Reticulum networks

A Min node and a Reticulum node do not understand each other's packets: addresses are 24 bytes instead of 16, and the classic cipher suite is refused (`min_crypto::suite`). There is no bridge between the two networks, and none is planned: it would need a translator of the wire format. Isolation from the public Reticulum network is a property of the wire, not a setting.

---

### Layer 4 — Featureset prohibitions (what we never build)

**What it is:** The features below are **not accepted** into the main repository. `README.md` §Non-goals and `CONTRIBUTING.md` say the same in short.

**Explicitly prohibited integrations:**
- ❌ A MAVLink bridge or any integration with UAV protocols
- ❌ ATAK / WinTAK / iTAK plugins and integrations
- ❌ Cursor on Target (CoT) message support
- ❌ HopSync / frequency-hopping / anti-jamming layers
- ❌ Tactical command-and-control extensions
- ❌ Integration with tactical mesh hardware (Kaonic, RAJANT, Persistent Systems, etc.)
- ❌ Integration with fire-control systems / weapon systems

**Explicitly prohibited feature areas:**
- ❌ Surveillance/tracking features (location broadcast beyond the user's control)
- ❌ Network analysis tooling for deanonymizing participants
- ❌ Telemetry/analytics that sends data to project servers
- ❌ Backdoors, kill switches, key escrow
- ❌ AI/ML training data collection

**What it protects:**
- ✅ If a PR arrives with one of these features, it is rejected at review
- ✅ If a feature appears in a fork, it is **their fork**, clearly distinct from our project
- ✅ A public signal of values for users and the community

**What it does not protect:**
- ❌ It does not prevent forks. If someone takes our code and adds an ATAK plugin, that is their problem and their repository.

---

### Layer 5 — The license is not a defense layer

Min is under **Apache-2.0** (`LICENSE`, third-party inventory in `NOTICE`). It forbids no kind of use, military use included. The work of this document is done by the other layers, not by the license.

---

### Layer 6 — Brand and identity separation

**What it is:** A clear separation, in name, look and words, from Beechat and any defense-aligned actors.

**What it includes:**
- Our own project name (no Beechat/Kaonic/RNS in the name) and our own visual identity
- A clear position in `README.md`: a messenger for civilians, with its own implementation of the public-domain Reticulum protocol
- No partnership badges with defense-related companies

**What it protects:**
- ✅ Outwardly the project does not look like a Beechat derivative
- ✅ A journalist who digs deeper will find a clear public position

**What it does not protect:**
- ❌ It does not change the code. But there is nothing to change: there is no Beechat lineage in the code (Layer 7).

---

### Layer 7 — Code independence

**What it is:** The independence of the codebase from Beechat.

The stack is our own: 15 crates (`members` in `Cargo.toml`), not one dependency
on `reticulum`, `Reticulum-rs`, `kaonic-*`, `rns-vpn-rs` or `rns-tun-rs`, and
zero Beechat hits in `Cargo.lock`. Reticulum is taken as a protocol (public
domain) and implemented from the specification; `python-rns` (markqvist) is
read as a specification, not copied. No patches are sent to Beechat's
repositories, and there is no interface to their hardware.

The reason is what those products are for, not their license: their crates are
permissive and could legally be used.

**What it does not protect:**
- ❌ It does not stop a third party from building a bridge to such equipment on its own. That is outside our control.

---

## 3. What is **not** protection (although it looks like it)

So we do not waste time on illusions:

### A different wire format

Min's packets are incompatible with Reticulum's, but the reason was post-quantum
strength (the suite tag and the 24-byte address), not defense. Incompatibility
**does not prevent** military use: someone can fork Min together with its
format. That Reticulum networks stay apart (Layer 3) is a side effect.

### Self-hosted-only mode

**The idea:** Forbid users from connecting to public relays.

**Why it does not work:**
- Users may want a relay for reliability (when a BLE/Wi-Fi mesh is out of reach)
- There is no public relay to forbid: Min has no built-in nodes, and each circle runs its own

### Mandatory identity verification

**The idea:** Do not let anyone into the network without identity verification (KYC-style).

**Why it does not work:**
- It destroys the privacy-first nature of the project
- It creates a single point of trust (our verification server)
- It makes a true mesh without internet impossible

### Blacklist of known military identifiers

**The idea:** Maintain a list of known military identities and block them.

**Why it does not work:**
- They are ephemeral: they are generated anew
- It requires constant maintenance of the list
- It can be used against civilians (false positives)
- It creates an infrastructure of centralized control

---

## 4. The state of each layer

| Layer | State |
|---|---|
| 1. IFAC | works; the owner of a node turns it on per interface |
| 2. Relaying | off in the library and the command-line client; on, with limits, in the app; on in a server node |
| 3. No bridge to Reticulum | holds: the wire formats differ |
| 4. Featureset prohibitions | hold |
| 5. License | not a layer: Apache-2.0 forbids no use |
| 6. Brand separation | done |
| 7. Code independence | done |

---

## 5. Honest limitations

So we do not create illusions:

1. **We will not stop a deliberate attacker** who forks our code and uses it for their own purposes. Open source = reusable. This is the price of openness.

2. **We will not stop a state.** No license and no list of prohibited features binds an army or an intelligence service.

3. **Protection against "accidental" use — yes, protection against targeted use — no.** The main task is not to be an **infrastructure** that can be used "out of the box" for non-peaceful purposes.

---

## Bluetooth — what it adds to the model

BLE is a second transport alongside TCP and the local network: phones find each
other and exchange frames directly, without the internet. The implementation is
`crates/min-transport/src/ble/`, with the Android radio in
`BleRadioManager.kt` and the Linux one in `ble/bluez/`.

**What BLE does NOT change.** The layers above apply to it as to any interface:
IFAC sits on the interface, not on the carrier; a phone relays over Bluetooth
as well; a Reticulum device nearby is not understood; the featureset
prohibitions do not depend on the carrier at all.

**What BLE adds — physical locality.** The radio gives away presence to anyone
who is physically nearby, and no encryption cures this fact. Three
consequences, which we accept and name out loud:

1. **Presence is observable.** A device that advertises is visible to any
   scanner in range. The advertisement is **minimal**: no device name, only a
   service UUID (`setIncludeDeviceName(false)`). But this UUID itself is the
   sign "Min runs here". We cannot hide the fact of using the app from someone
   standing nearby, and we do not promise to.
2. **Direction finding is not part of our model.** Direction and distance to
   the source are obtained by the receiver, not by the protocol. The only
   working measure is to switch the radio off where its presence is itself
   dangerous. **The app has no switch for that:** Bluetooth is a condition of
   using Min. With Bluetooth turned off in the phone's settings the radio is
   silent, and Min shows only a request to turn it back on.
3. **The BLE link layer itself is not encrypted.** The characteristics are
   declared `PERMISSION_READ`/`PERMISSION_WRITE`, not `*_ENCRYPTED`, and the
   phones are not paired: pairing leaves a record in the system settings of
   both. What goes over the link is Min's packets: Min encrypts what is
   inside them itself, while their headers are open to a receiver nearby.
   Before any of them passes, both sides prove possession of a key pair in one
   exchange (`SEC-BLE-SYMMETRIC-AUTH`). The pair is a **one-time** one made for
   this connection (`BLE-ANON-LINK`, `crates/min-transport/src/ble/auth.rs`),
   so the proof says "the same party on both ends of this link", not "this
   person". The identity characteristic, readable by anyone who connects, holds
   a label made for this connection, not an address. Contacts recognise each
   other above this layer, by tags that only the two of them can compute and
   that are new on each connection (`SECURITY.md`).

**What follows for the user.** BLE is a mode for meeting in person and for
working without a network; it is not a mode for stealth.

---

## The censor as an adversary — blocking, fingerprint, distribution

**This is a different adversary than in §1, and the layers above do not work
against it on any point.** The adversary of §1 wants to **use** the network. The
censor wants to **prevent it from being used**, and no layer looks in its
direction: IFAC drops a foreign packet only after it has arrived, while the DPI
box stands earlier and decides not "is this my packet" but "should this flow be
let through at all". So the censor is the **second axis of the model**.

**The environment this section is written for is the Russian Federation.** The
adversary there already stands on the channel at the operators (Xue et al.,
"TSPU: Russia's Decentralized Censorship System", ACM IMC 2022 — over a million
endpoints in 650 ASes behind TSPU devices; Government Decree No. 1667, October
2025, gave Roskomnadzor (RKN) direct blocking by DPI).

A caveat for the whole section: **the external measurements were not made by
us.** We did not reproduce them and did not check them on our own traffic. They
are carried over from the named publications together with their dates and go
stale with those same dates.

### Arm 1 — blocking of known addresses

Long-range connectivity is built on the scheme "each circle has its own node":
a person receives the node address as a link and adds it by hand (there is no
other way to find a node yet — `NET-RENDEZVOUS`, `ROADMAP.md`). From this
follows a strength of the model: **a set of addresses that can be blocked all
at once does not exist** — we have no shared pool of public relays whose list is
obtained with one request, by construction.

The weak side of the same property: **a node that becomes known is lost together
with its circle.** Replacing a node is a manual action of the owner, not a
property of the protocol, and the cost of a mistake falls on the whole circle.

Two external facts set the design boundaries here:

- **A volume threshold for a foreign IP.** In one TCP connection to an address
  abroad, about **16 KB / 25 packets** pass, and then the connection is cut
  ([Cloudflare, 2025-06-26](https://blog.cloudflare.com/russian-internet-users-are-unable-to-access-the-open-internet/),
  [OONI, 2026-03-30](https://explorer.ooni.org/findings/96225549500)). For us
  this is a limit not on a library but on **the very idea of a persistent
  connection**: a node abroad is doomed to disconnects, while a node inside the
  RF does not have this limit.
- **Residual censorship.** A blocked 4-tuple stays blocked for
  **420 s, and every following packet extends the timer**
  ([FOCI 2026](https://www.petsymposium.org/foci/2026/foci-2026-0010.pdf),
  measurements March–April 2026). For a messenger with automatic reconnection
  this is **worse than an honest drop**: the client, by its own attempts, keeps
  its own block open, and "retry more often since it is not answering" is exactly
  the wrong reaction. **Min does not hold to this yet:** the pause between its
  attempts grows from half a second to 30 s and no further, and at most three
  connections a minute go to one node
  (`crates/min-transport/src/tcp_client.rs`, `tcp_client/connect_budget.rs`).

The same measurement says that TSPU parses QUIC Initial and extracts the SNI
from it: QUICv1 is censored, QUICv2 passes. QUIC as a class is not blocked.

The flip side of the choice "a node inside the RF" is named honestly: an operator
inside the country can be found and questioned, whereas a foreign VPS is out of
reach. This is a tradeoff in the "people run their own servers" model, not a win
for either side, and it is decided by whoever sets up the node.

### Arm 2 — protocol fingerprint

**A bare TCP connection is recognised by one byte.** It starts with the constant
`0x7E` (`FLAG`, `crates/min-packet/src/hdlc.rs`), **the same across the whole
network**. This is the HDLC framing of Reticulum itself: the reference
implementation frames the same way, the protocol is public, and its signature is
known to anyone who has read the specification.

**So a node's link carries a wrapper that replaces the framing entirely.** A
node set up with `deploy/install.sh` gives out links with the `t1` profile, and a
connection made by such a link is TLS on the wire
(`crates/min-transport/src/tls.rs`, `tls_client.rs`):

- the client accepts only the node whose key fingerprint is in the link;
- both sides end the handshake on the hybrid group `X25519MLKEM768`, the one
  browsers offer, or not at all;
- whoever connects without knowing the node's key is answered the way a web
  server would answer;
- inside TLS runs Min's own handshake (`n1`, `obfs.rs`) with padding, junk
  records and cover traffic whose ranges are written in the node's link, so
  they differ from node to node.

A bare connection, with `0x7E` on the wire, remains for an address entered as
`host:port` and for a node set up with `--plain`.

**We do not take a ready-made obfuscator, and this is a decision, not a lack of
choice.** RKN announced the blocking of the Shadowsocks protocol in November 2023
([Kommersant](https://www.kommersant.ru/doc/6337671)), and what is described as
working today is SS **with an obfuscation plugin**, not the protocol itself.
The conclusion is wider than one protocol: **what works is not the protocol but
per-installation parameters.** The confirmed working example in this environment
is AmneziaWG, and its mechanism is not in the cryptography: junk packets before
the handshake, changed headers, and the parameters are set by the server owner —
that is, the signature is different for each installation. Hence the ranges in
Min's link belong to the node, not to the project.

**TLS camouflage can have the opposite effect.** The blocking of TLS by the JA3
fingerprint of the Rust library `ring` on 2026-06-05 broke Delta Chat
([analysis, 2026-06-15](https://habr.com/ru/articles/1047442/)). On the
phone Min's TLS client is therefore not a Rust library but Conscrypt, the one
Android's own TLS is built on; whether its greeting stands out has not been
checked. ECH would have been the obvious way to hide the
server's name and was **blocked on 5 November 2024** — within 30 days after
Cloudflare turned it on by default (ACF/FBK report "Access Denied", March 2026).

**A stream that looks random is not a shelter either.** Entropy detection
(popcount over the first bytes of the stream) is documented for the **Chinese** GFW
([Wu et al., USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi));
for the RF we have no published measurement either way. So `n1` without TLS,
which is such a stream, is switched off: a node does not give out such links, and
a client refuses them.

**The honest ceiling.** Home-made obfuscation is a known way to fool yourself:
it is caught not by entropy but by packet sizes, timings, and the server's
reaction to active probes. A realistic goal is "we are not trivially classified",
not "indistinguishable from legitimate traffic". The second requires a permanent
operational race, which is not a competence of the project, and we will not
promise it.

### Arm 3 — app distribution

This arm is mandatory, not optional: a network that cannot be reached is no
better than a blocked one. The app must reach the user even when the store or the
site is cut off.

**One channel: GitHub Releases, starting with the beta `v0.1.0`** (`ROADMAP.md`).
One site is one address to block, so this is an open gap in the model, and here
it is named before it is closed.

**What works for this arm already:**

- **Release signing.** The release APK is signed with the project's own keys
  (`android/app/build.gradle.kts`, `scripts/apk-keys.sh`). Outside a store, the
  signature is the only thing that distinguishes an APK from a forgery, so it is
  a precondition of any mirror.
- **Build identification.** The "About" screen shows the commit the app was built
  from (`BuildConfig.GIT_SHA`). A user who took an APK from a third-party mirror
  can name it.

**What is missing:**

- app updates carried by the mesh itself, without the internet — the only channel
  a censor could not block centrally;
- mirrors, and a way to learn about them when the main site is already blocked;
- a reproducible build, without which a third-party mirror has to be taken on
  faith: the signature proves "built with the same key", but not "built from this
  source";
- F-Droid and its repository as a channel; the license (Apache-2.0) does not
  stand in the way;
- publishing the signing-key fingerprint so that it can be verified **not**
  through the same blocked site.

### What the censor gets for free — named so as not to create illusions

- **The first byte of a bare TCP connection is the same across the whole
  network** — a node reached without the wrapper costs the censor one byte to
  block by signature.
- **The very fact of using Min is visible to anyone nearby over BLE** (section
  above): the service UUID is a sign of the app, and payload encryption does not
  hide it.
- **A circle's node sees the IPs of those who connected to it.** This is a
  property of the "own node per circle" scheme and of a direct TCP connection,
  not a defect; the model does not promise anonymity from one's own node.
- **The presence of a connection is observable even when the content is not.**
  None of the three arms promises to hide from whoever stands on the channel the
  very fact of a connection; they promise only that this fact makes it hard to
  identify **which** protocol it is and **whom** the address belongs to.

---

## Internal audit (October 2026) — what it adds to the model

The sections above face outward: someone who wants to use the network for
harm, and a censor who wants to stop it from being used. The project's own
audit looked at the code itself and added three adversaries. An external
cryptographic review has not been done. The binding list of open weaknesses is
`SECURITY.md` §Known limitations; this section only places them in the model.

**A quantum adversary who breaks Ed25519 in real time.** Private messages are
hybrid by design (X25519 ∧ ML-KEM-1024, Ed25519 ∧ ML-DSA-65), so this adversary
should gain nothing from breaking the classical half alone. The audit found one
carrier where it still did: a plain LXMF Resource over a Link that was not
upgraded was accepted on Ed25519 alone. Since
`LINK-RESOURCE-LXMF-ON-CLASSIC-LINK` the receiver drops it. Announces signed
only with Ed25519 stay a deliberate, documented limit.

**The holder of a disk image or an old copy of the device's storage.** This is
the adversary that at-rest sealing exists for: root, a forensic extraction, a
filesystem snapshot, a backup. The audit found two gaps. The recovery blob
sat in preferences unsealed (`RECOVERY-BLOB-UNSEALED-IN-PREFS`) — **closed**:
it is in the sealed set (`MinApp.kt`, `SEALED_PREF_KEYS`). The
pair registry has no rollback anchor, so an old copy brings erased pair seeds
back (`PAIR-SIDECAR-NO-ROLLBACK-ANCHOR`) — narrowed on Android, where the
registry is dropped together with a rolled-back database; **the remainder is
open** and described in `SECURITY.md`.

**A storage node that keeps what it carried.** A propagation node is trusted
to deliver, not to forget. One that keeps envelope bytes can replay them after
the message expired or the contact was forgotten, and the message came back
(`OFFLINE-ENVELOPE-REPLAY-RESURRECTS`) — **closed**: an opened envelope is
remembered for 60 days (`open_offline_envelope_once`,
`crates/min-node/src/node/recv_resource.rs`).

**What the audit did not find.** No input crashed a parser: a deterministic
smoke test fed 42 public wire and file parsers 5 661 684 inputs without a
panic (`crates/min-node/tests/fuzz_smoke_parsers.rs`), and coverage-guided
fuzzing (`fuzz/`, cargo-fuzz) ran five targets for ten minutes each —
326 361 894 executions, no crash. The cryptographic
constructions match references that share no code with the project
(`crates/min-crypto/tests/kat_external.rs`: RFC 5869, the XChaCha20-Poly1305
draft, python-rns).

---

## In short

- The layers protect against **accidental** use of the network for military and
  harmful purposes: a wire format no Reticulum equipment speaks, a passphrase a
  group of nodes can set, a list of features we never build, and code and a name
  of our own. The license forbids nothing, and a deliberate fork cannot be
  stopped.
- Bluetooth adds physical locality: anyone nearby can tell that a phone runs Min.
- Against a censor the layers do not work. What does: no list of nodes to block,
  a TLS wrapper with parameters of each node's own, and signed releases. What is
  missing: a longer reconnect pause and a second way to get the app.
- What remains open is listed in `SECURITY.md`. An external cryptographic review
  has not been done.
