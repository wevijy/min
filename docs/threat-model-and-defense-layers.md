# Protection Against Military Use — Threat Model and Defense Layers

> ⚠️ **PARTLY CORRECTED IN PLACE (2026-08-26).** The document was written in
> May 2026, and two of its layers described plans that did not happen. Both are
> **rewritten in the text below**, not just marked:
> · **Layer 7** promised a transition period with a `Reticulum-rs` fork and
>   Beechat lineage in the code until v1.0. There was no such period. The stack
>   has been our own from the start (14 crates, zero Beechat hits in the tree);
> · **Layer 5** prescribed a custom anti-military license. The project is under
>   Apache-2.0, and that license was never introduced.
> **Deadlines removed on 2026-09-01** (`THREAT-MODEL-SCHEDULE-IS-FICTION`):
> wordings such as "month N" and the tie of the open beta to v0.2 counted down a
> schedule that does not exist. The document no longer has its own deadlines.
> There are four milestones: v0.1 → v0.2 → v0.3 → v1.0. Publication happens at
> **v1.0** (v0.2 only gates it), and the state of each layer is read from the
> tracker. Instrument:
> the whole document was reviewed (380 lines at the time of the edit), 7
> calendar mentions and 1 mention of the beta were removed; to recount, run
> `grep -ci 'month\|beta' docs/threat-model-and-defense-layers.md`,
> and everything it finds today lives in this paragraph.
> **Corrected on 2026-11-10** against the code at `c60c2bfd`: Min is no longer
> wire-compatible with Reticulum (24-byte addresses, suite tag `0x02` only,
> `min_crypto::suite`), so **Layer 3 (a bridge to mainline) cannot be built**
> and "we do not fork the wire format" is no longer true; the relay "auto
> mode" was removed; TLS and obfuscation wrappers exist; two of the three
> at-rest gaps of the pre-release audit are closed; proximity tracking over
> the announce is named in the BLE section. Each place is corrected below.
> **Still valid:** §1 (military-use scenarios), Layers 1, 2, 4 and 6, and the
> **reason** for zero-Beechat: positioning, not licensing.
> Current → `ROADMAP.md` §Red lines and §Milestones.

> Lists all mechanisms by which the project protects itself against the use of its network and code in military, intelligence, surveillance and harm-related applications. Date: May 2026.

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
If an attacker deliberately forks our code, changes it and uses it, we will not stop that. Open source code is reusable by definition. Protection against **deliberate** military use is a job for the license and public reputation, not for code.

**What we CAN prevent:**
Accidental or incidental use of our network and infrastructure for non-peaceful purposes. The defense layers below are aimed at this.

**A second adversary, added 2026-09-03: the censor.** Everything above describes
someone who wants to **use** the network for something it was not meant for.
There is an opposite one: someone who wants to **prevent it from being used**.
This adversary blocks node addresses, identifies the protocol on the wire and
cuts off delivery of the app itself. The seven layers below do not work against
this adversary on any point, so it is covered in a separate section ("The
censor as an adversary"), not added as an eighth layer.

---

## 2. Seven defense layers

Each layer works independently. The principle is defense in depth: if one layer is broken, the others keep the protection.

### Layer 1 — IFAC (Interface Authentication Code) by default

**What it is:** A built-in Reticulum feature. An HMAC filter at the interface level. Each packet is signed with a key derived from `networkname + passphrase`. Packets without a correct signature are **dropped at the interface**, before they reach the transport layer.

**Default app config:**
```toml
[[interfaces.AutoInterface]]
networkname = "lumen-mesh-v1"
passphrase = "<baked-in-secret>"
ifac_size = 16
```

**What it protects:**
- ✅ Beechat devices with the default configuration → rejected (they do not have our IFAC key)
- ✅ Any mainline Reticulum node (Sideband, Columba, public relays) → rejected
- ✅ Military deployments with their own IFAC → mutually isolated

Since the wire cutover, the first two are rejected by the wire format itself,
with or without IFAC: a Reticulum node cannot parse a 24-byte address or open
suite `0x02`. IFAC is Min's own port (`crates/min-transport/src/ifac.rs`), not
"zero custom code".

**What it does not protect:**
- ❌ Someone reverse-engineers our APK, extracts the passphrase → can join the network. Protection against this is Layer 4 (transport off) and Layer 7 (lineage).

**Implementation priority:** **CRITICAL.** The document has no deadline: the milestone is taken from
`ROADMAP.md`, the state from the tracker. Cost: hours
(configuration). Today IFAC is **opt-in per interface**, not the default:
`InterfaceConfig::ifac_enabled` (`min-node/src/config.rs`) is true only when
`network_name` or `passphrase` is set. Both are `Option` and default to `None`.
Instrument: `grep -n 'fn ifac_enabled' -A 3 crates/min-node/src/config.rs`.

---

### Layer 2 — Transport mode off by default

> **Changed on 2026-12-07 (decision, TASK-579): in the Android app this
> layer no longer holds.** The app sets `mode = "on"` for everyone, says so at
> onboarding and offers limits instead of an off switch: battery charge and
> megabytes a day over mobile data. The library and CLI default is still `off`.
> What stands against a foreign network using our phones as relays is IFAC
> (Layer 1) and the wire format, which no Reticulum node speaks. The text below
> describes the default the library keeps.

**What it is:** `[transport] mode = "off"` by default (`TransportMode`, `crates/min-node/src/config.rs`). The user routes **only their own** packets, not other people's.

**UX consequence:** A "Help neighbors" toggle in settings (default: off; removed on 2026-12-07), with the description:
> "Your phone will relay other users' messages through itself. This helps people who have no internet and are out of range of the person they are talking to. Extra battery use: ~5-10%."

**Conditions instead of an auto mode.** `mode = "auto"` was removed; the modes are `off` and `on`. With relaying on, a phone still relays only while a battery condition holds, judged per outgoing interface (`crates/min-node/src/power.rs`): charging, or above a threshold the owner sets (50 % by default); over TCP also only on an unmetered network unless the owner allows mobile data. The app asks about relaying once, at onboarding.

**What it protects:**
- ✅ Even **inside** our network (with the correct IFAC) the user is not, by default, a link for other people's traffic
- ✅ If a malicious node appears in the network, it cannot use our users as unwitting relays

**What it does not protect:**
- ❌ Users who deliberately enabled transport mode. They become relays for all the traffic of their network (but still only within the IFAC network)

**Implementation priority:** **CRITICAL.** The document has no deadline; the milestone comes from
`ROADMAP.md`. The "off by default" half is **done**: the variant
`TransportMode::Off` is marked `#[default]`. Instrument:
`grep -n 'enum TransportMode' -A 5 crates/min-node/src/config.rs`.

---

### Layer 3 — Bridge to mainline Reticulum only as an opt-in advanced setting

> ❌ **SUPERSEDED (2026-11-10).** This layer was never built and cannot be
> built as described: since the wire cutover (`WIRE-CRYPTO-2`, 24-byte
> addresses) a Min node and a Reticulum node do not understand each other's
> packets, so "a second interface without IFAC" connects to nothing. A bridge
> would need a translator of the wire format, and none is planned. Isolation
> from the public Reticulum network is now a property of the wire, not a
> setting. The text below is kept as history.

**What it is:** The ability to connect to the public Reticulum network **exists**, but is **hidden in advanced settings** and requires explicit consent:

```
Settings → Advanced → Experiments
[ ] Connect to the public Reticulum network

⚠️ Warning: when enabled, your phone will see and be visible
   to users of other Reticulum apps (Sideband, Columba).
   Your messages may pass through nodes that we do not control
   and cannot verify. Enable only if you want to talk
   to specific contacts outside our network.
```

**Technically:** A second interface in the Reticulum config without IFAC, activated by a flag from the settings.

**What it protects:**
- ✅ By default the user **does not intersect** with the public Reticulum infrastructure at all
- ✅ Conscious consent to the risk, not "smooth onboarding into a dangerous network"
- ✅ Most users will never enable it, which means most of the network is isolated

**What it does not protect:**
- ❌ Those who enabled the bridge. They are in the ordinary Reticulum network with all its risks. But that is **their choice**, with informed consent.

**Implementation priority:** →v0.3, does not block the MVP. The document has no deadline of its own.

---

### Layer 4 — Featureset prohibitions (what we never build)

**What it is:** The README, the code of conduct and the contribution guidelines **explicitly state** that the following features are **not accepted** into the main repository:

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

**Implementation priority:** **From the very first commit.** This is a document, not code.

---

### Layer 5 — License with anti-harm + anti-AI + anti-military clauses

⚠️ **THIS LAYER IS NOT IMPLEMENTED AND IS CANCELLED.** The project is licensed under
**Apache-2.0** (`LICENSE`, third-party inventory in `NOTICE`). This was the
decision of 2026-08-19; before that the license was proprietary. A custom
anti-military license never existed. The text below is kept as a **record of the
reasoning**: why this option was considered, and what it would have cost. It
cannot be read as a description of the current license. The line "we are NOT
under MIT, which allows everything" is false today, and the anti-military work
is carried by Layers 1–4, 6 and 7, not by the license.

**What it was:** A custom license based on Mark Qvist-style restrictions, plus an explicit military/intelligence clause:

```
Permission is granted to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, subject to the following
conditions:

- The Software shall not be used in any kind of system which includes
  amongst its functions the ability to purposefully do harm to human beings.

- The Software shall not be used, directly or indirectly, in the creation of
  an artificial intelligence, machine learning or language model training
  dataset, or in the training of such models.

- The Software shall not be used by military forces, intelligence services,
  or law enforcement agencies of any state, nor by private contractors
  working primarily for such entities, nor in the development of products
  intended for use by such entities.

- The Software shall not be used for mass surveillance, targeted surveillance
  of individuals or groups based on protected characteristics, or for any
  purpose that violates internationally recognized human rights.
```

**Possible bases:** Hippocratic License 3.0 as a fallback, or our own wording.

**What it protects:**
- ✅ A legal instrument for public pressure on violators
- ✅ A trust signal for users: "we are NOT under MIT, which allows everything"
- ✅ Makes our project unsuitable for defense procurement (lawyers at defense companies steer clear of such licenses)
- ✅ Mark Qvist-style choice: we sacrifice DFSG compliance for ethics

**What it does not protect:**
- ❌ It has no jurisdiction over state actors (the FSB or the CIA will ignore any license)
- ❌ It may not hold up in court (as a FOSDEM talk about the Reticulum License noted)
- ❌ It blocks Debian/F-Droid main, like the original Reticulum License

**Implementation priority:** **CRITICAL — first commit** with the correct `LICENSE` file.

---

### Layer 6 — Brand and identity separation

**What it is:** A clear visual, textual and reputational separation from Beechat and any defense-aligned actors.

**What it includes:**
- Our own project name (no Beechat/Kaonic/RNS in the name)
- Our own domain, our own branding, our own visual identity
- A clear positioning statement in the README: *"Privacy-first mesh messenger for civilians. Built on the public-domain Reticulum protocol. Independent of Beechat Network Systems and any defense-related entities."*
- No mentions of Beechat in marketing materials
- No partnership badges with defense-related companies
- A transparent contributor list, with no contributors from the defense industry
- Code of Conduct: a ban on coordination with the military/intelligence for the project

**What it protects:**
- ✅ Outwardly the project does not look like a Beechat derivative
- ✅ A journalist who digs deeper will find a clear public position
- ✅ It is legally easier to prove independence (important under Russian jurisdiction)

**What it does not protect:**
- ❌ It does not change the code. But there is nothing to change: there is no Beechat lineage in the code (Layer 7).

**Implementation priority:** **From the first commit** — name, README, domain, license.

---

### Layer 7 — Code independence (achieved)

**What it is:** The independence of the codebase from Beechat.

⚠️ **The previous edition of this section described a transition period — a
`Reticulum-rs` fork at v0.2, a gradual rewrite by v1.0, "Beechat lineage is
present in the code". There was no such period.** The plan was cancelled before
it began: the stack was written by our own hands from the start, and no fork was
made for a single day.

**How it is today:** 14 crates of our own (`members` in `Cargo.toml`), not
one dependency on `reticulum`, `Reticulum-rs`, `kaonic-*`, `rns-vpn-rs`,
`rns-tun-rs`, and zero Beechat hits in the tree (measurement: `README.md` §Reticulum).
Reticulum is taken as a protocol (Public Domain) and implemented from the specification;
`python-rns` (markqvist) is read as a specification, not copied. No PRs are sent
upstream.

**What it protects:**
- ✅ The project is code-independent from Beechat — not "by v1.0", but now
- ✅ There is no intermediate state that would have to be explained to the user
- ✅ Nothing to clean up: the question is closed at the level of the decision, not a migration

**What it does not protect:**
- ❌ It does not stop a third party from building a Beechat-compatible bridge itself. This is
  outside our control and is covered by Layer 3 (the bridge is opt-in only).

---

## 3. What is **not** protection (although it looks like it)

So we do not waste time on illusions:

### Magic bytes / wire-format fork

**The idea:** Change the magic bytes in Reticulum packets so that our network is wire-incompatible with standard Reticulum.

**Why it does not work as protection:**
- IFAC (Layer 1) **already gives cryptographic isolation** without modifying the wire format
- Wire incompatibility **does not prevent** military use. Someone forks our fork with our magic bytes and uses it. A "replace the symbols" defense is not protection against a targeted attack.
- **It breaks the optional bridge (Layer 3)**: users lose the ability to talk to the larger Reticulum
- **Extra code to maintain**: technical debt

**Verdict at the time:** not needed as a *defense*. That verdict still holds — incompatibility is not protection against a targeted fork.

> **What happened since (2026-11-10):** the wire format *was* forked, for a
> different reason: post-quantum strength (`WIRE-CRYPTO-2`, the suite tag and
> the 24-byte address). Isolation from Reticulum networks came as a side
> effect and is not counted as a defense layer here.

### Self-hosted-only mode

**The idea:** Forbid users from connecting to public relays.

**Why it does not work:**
- Users may want a relay for reliability (when a BLE/Wi-Fi mesh is out of reach)
- The solution through Layer 3 (an opt-in advanced toggle) is better: it gives control, not a ban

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

## 4. Implementation priority in the project

What to do when:

The table no longer has a "when" column: it carried a calendar that did not
exist. The milestone is taken from `ROADMAP.md`, and whether a layer is open or
closed from the tracker (GitHub Issues, after the repository is published).

| Layer | Stage | Cost | State |
|---|---|---|---|
| ~~**5. Anti-harm/AI/military license**~~ | **cancelled** | — | license = Apache-2.0 |
| **6. Brand separation** | first commit | 0 (documentation) | **done** |
| **4. Featureset prohibitions** | first commit | 0 (documentation) | **done** |
| **1. IFAC by default** | before publication | hours (config) | opt-in per interface, not the default (`InterfaceConfig::ifac_enabled`) |
| **2. Transport off by default** | done | hours (config) + UI | `TransportMode::Off` is marked `#[default]` |
| **3. Opt-in mainline bridge** | — | — | **superseded**: impossible after the wire cutover |
| **7. Code independence** | — | 0 (the stack was our own from the start) | **done** |

**No defense layer requires breaking the architecture.** All of them are either documentation, features inherited from Reticulum and ported here, or UX decisions.

---

## 5. Transparency for users

All these measures must be **visible and understandable** to users. In the app and on the site:

### In the README:
```
## Our commitments
- No military integrations. Ever.
- No AI/ML training datasets from your traffic.
- No surveillance, no telemetry, no backdoors.
- The license is Apache-2.0. It does not forbid any use; the
  commitments above are about what we build, not about a licence term.
- A transparent roadmap toward full code independence.
```

### On the settings screen:
```
ℹ️ About the app
   This app works in an isolated network.
   Your phone does not relay other users' messages
   without your consent. It does not connect to the public
   Reticulum network: the two do not understand each other.
   
   Learn more → link to the threat model
```

### Threat model document (this file):
Published in the repository as `docs/threat-model-and-defense-layers.md`. It was originally written in Russian and has since been translated into English in place.

---

## 6. Honest limitations

So we do not create illusions:

1. **We will not stop a deliberate attacker** who forks our code, changes the license and uses it for their own purposes. Open source = reusable. This is the price of openness.

2. **We will not stop a state apparatus** that ignores our license. The FSB, the CIA, the MOD of any country do not obey GitHub licenses.

3. **Protection against "accidental" use — yes, protection against targeted use — no.** The main task is not to be an **infrastructure** that can be used "out of the box" for non-peaceful purposes.

4. ⚠️ **This item is cancelled together with Layer 5.** It said: "the price of protection is losing Debian/F-Droid main, our license is not DFSG-compliant". The project is under **Apache-2.0**, which is DFSG-compliant, and this price does not exist. The reverse side is also real: the license is no longer an anti-military signal, and all of that work is carried by Layers 1–4, 6 and 7.

5. ⚠️ **This item is cancelled together with Layer 7.** It said: "during the transition period (v0.2 → v1.0) the code has Beechat lineage". There was no transition period, and there is no lineage.

---

## BLE arm (Step 6) — what it adds to the model

> The section is intentionally **unnumbered**: "Layer 7" in this same document is
> already taken (Code independence), and a second numbering axis would read as a
> third.

> Added 2026-09-01 (`BLE-DESIGN-DOC-MISSING`). Before that, BLE was not mentioned
> in the document in any substantive way — one incidental hit in 398 lines — and a
> reader could reasonably conclude that the second radio arm is not part of the
> threat model. It is. The implementation is `crates/min-transport/src/ble/` and the
> Android half is in `android/app/.../service/` (`BleRadioManager.kt`); a Linux
radio through BlueZ is in `crates/min-transport/src/ble/bluez/`.

BLE is a second transport alongside TCP/AutoInterface: nodes find each other and
exchange frames directly, without the internet and without a relay. For §1 this
matters twice.

**What BLE does NOT change.** Layers 1–4 and 6 apply to it as to any interface:
IFAC (Layer 1) sits on the interface, not on the carrier; a phone relays by
default since 2026-12-07 (Layer 2), a foreign node nearby included if it speaks
Min's wire format; there is no bridge to mainline over any carrier (Layer 3 is superseded);
the featureset prohibitions (Layer 4) do not depend on the carrier at all.
Zero-Beechat is intact: the port is clean-room from an MIT reference, and there
is no interface to their hardware and there will not be.

**What BLE adds — physical locality.** The radio gives away presence to anyone
who is physically nearby, and no payload encryption cures this fact. Three
consequences, which we accept and name out loud:

1. **Presence is observable.** A device that advertises is visible to any
   scanner in range. Our advertising packet is **minimal**: it has no device
   name, only a service UUID
   (`android/.../service/BleRadioManager.kt:499-500`,
   `setIncludeDeviceName(false)`). But this UUID itself is the sign "Min runs
   here". We cannot hide the fact of using the app from someone standing
   nearby, and we do not promise to.
2. **Direction finding is not part of our model.** Direction and distance to
   the source are obtained by the receiver, not by the protocol. This is exactly
   the class of risk for which §1 exists, and the only working measure here is
   a user one: turn off the BLE arm where its presence is itself dangerous. The
   switch must be obvious and must turn off the radio, not only the logic.
3. **The BLE link layer is not protected in our stack, and this is an open
   gap, not a decision.** There is no link-layer encryption and no bonding: the
   characteristics are declared `PERMISSION_READ`/`PERMISSION_WRITE`, not
   `*_ENCRYPTED`
   (`android/.../service/BleRadioManager.kt:462-512`), and bonding is not
   requested anywhere. Measurement across the tree: 171 Kotlin files reviewed,
   `createBond`/`setEncryptionRequired`/`PERMISSION_*_ENCRYPTED` appear
   **once**, and it is a test comment that records exactly
   the absence of encryption. Some GATT characteristics are readable without any
   authentication: the Identity characteristic hands out the claimed address via
   `PROPERTY_READ` to anyone who connects (`:480-483`), and this is deliberate:
   it has the rights of a business card.
   ✅ **Peer authentication is mutual since 2026-09-01** (`SEC-BLE-SYMMETRIC-AUTH`;
   the earlier edition of this item said "one direction only". That was
   true for the original Ed25519 challenge/response implementation
   (`df84dfb`/`0787ac8`) and is now outdated). Both sides prove possession of
   a key pair in one exchange — since `BLE-ANON-LINK` a **one-time** pair made
   for this connection (`crates/min-transport/src/ble/auth.rs`), so the proof
   says "the same party on both ends of this link", not "this identity":
   when answering the challenge, the peripheral puts its own counter-nonce in the tail of
   the NOTIFY, the central must sign it and return it in a second WRITE
   (`BleRadioManager.kt`, the second WRITE of the central), and only after this proof is verified
   does the peripheral move to `Authed`
   (`BleChallengeStateMachine.kt:284-324`; entering the state is possible only from
   `AwaitingPeerProof`, `:286`). Until `Authed`, everything from the peer is dropped.
   ⚠️ What this does **not** close: for an unknown peer there is nothing to check the address against,
   and it is accepted without verifying the binding of the key to the address, with the same rights
   as an unknown business card. This is an accepted assumption, recorded by a test
   (`BleSymmetricAuthTest.kt`), not a hole, but it is also not "peer verified".
   `UNCONFIRMED`: the mechanism was read in the code and is covered by unit tests, but was not
   checked on two real devices. The BLE field check is listed in
   `ROADMAP.md` §v1.0.
   What exactly is still open, how it is cured and at what cost — see the `BLE-*` tasks in the tracker;
   **the mechanism is not carried over here while they
   are open** (`SEC-DOCS-CARRY-OPEN-RECIPES`). The cost of curing the remainder —
   link-layer encryption — is a bonding requirement, and this is a decision at the
   threat-model level, not a one-line fix: bonding leaves a trace in the
   system settings of both devices.

**What follows for the user.** BLE is a mode for meeting in person and for
working without a network; it is not a mode for stealth. The promise of anonymity
given by the rest of the stack does not hold at the radio level.

---

## The censor as an adversary — blocking, fingerprint, distribution

> This section, like the BLE arm above, is intentionally **unnumbered**: the
> "Layer N" numbering in this document belongs to the seven anti-military layers,
> and the censor is not an eighth one of them.

> Added 2026-09-03 (`CENSORSHIP-NOT-IN-THREAT-MODEL`) on the decision:
> "the censor as one of the main adversaries of the network needs to be added to
> the threat model". Before this edit there was no network censorship in the
> document at all. Instrument:
> `grep -ic 'DPI\|блокиров\|цензур\|ТСПУ\|РКН'` over the Russian original before the edit gave
> **1 hit in 458 lines**, and that one was about blocking military identifiers
> (§3), that is, about us as the blocker, not about us as the blocked.
> The scope of the section was named by the user in the same place and consists of
> three arms: blocking of known addresses, protocol fingerprint, app distribution.

**This is a different adversary than in §1, and the seven layers do not work
against it on any point.** The adversary of §1 wants to **use** the network. It
is stopped by cryptographic isolation (Layer 1), the refusal to be a relay by
default (Layer 2), and the feature prohibitions (Layer 4). The censor wants to
**prevent it from being used**, and no layer looks in its direction: IFAC drops
a foreign packet only after it has arrived, while the DPI box stands earlier and
decides not "is this my packet" but "should this flow be let through at all".
So the censor is not an eighth layer but the **second axis of the model**.

**The target environment is the Russian Federation.** The adversary here is not
hypothetical and not future: it already stands on the channel at the operators
(Xue et al., "TSPU: Russia's Decentralized
Censorship System", ACM IMC 2022 — over a million endpoints in 650 ASes behind
TSPU devices; Government Decree No. 1667, October 2025, gave Roskomnadzor (RKN)
direct blocking by DPI).

A caveat for the whole section, without which the numbers below lie: **the
external measurements were not made by us.** We did not reproduce them and did
not check them on our own traffic. They are carried over from the named
publications together with their dates and go stale with those same dates. Our
own claims are only those that carry a coordinate in the tree.

### Arm 1 — blocking of known addresses

Long-range connectivity is built on the scheme "each circle has its own node":
a person receives the node address as a link and enters it by hand (there is no
rendezvous mechanism yet — task `NET-RENDEZVOUS`, milestone in `ROADMAP.md`
§v0.3). From this follows a property of the model that is worth naming out loud
as a strength: **a set of addresses that can be blocked all at once does not
exist** — we have no shared pool of public relays whose list is obtained with
one request, by construction.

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
  the wrong reaction. The requirement for reconnect follows directly: the backoff
  must be able to wait longer than 420 s.

The same measurement **weakens** the earlier argument "in the RF direct UDP
connections will come down to a relay anyway": TSPU parses QUIC Initial and
extracts the SNI from it, QUICv1 is censored, QUICv2 passes (same source, FOCI
2026). QUIC as a class is not blocked, and planning the network on the opposite
assumption is no longer possible.

The flip side of the choice "a node inside the RF" is named honestly: an operator
inside the country can be found and questioned, whereas a foreign VPS is out of
reach. This is a tradeoff in the "people run their own servers" model, not a win
for either side, and it is decided by whoever sets up the node. So it must be
spelled out in the operator's instructions, not chosen for them by default.

### Arm 2 — protocol fingerprint

**Today, to a classifier, Min is an "unidentified protocol", and this is
measurable at this commit.** This paragraph describes a bare TCP connection,
the default. (Corrected 2026-11-10: wrappers now exist — the `t1` TLS profile
on OpenSSL, `crates/min-transport/src/tls.rs`, and the `n1` obfuscation
profile, `obfs.rs`; `Cargo.lock` at `c60c2bfd` has 373 packages, `openssl`
among them and still no `rustls`/`ring`/`native-tls`. A node link carrying
`w=` uses a wrapper and does not start with `0x7E`.) On a bare connection
the first byte is the constant `0x7E`
(`crates/min-packet/src/hdlc.rs:16`); framing is applied in
`crates/min-transport/src/tcp_client.rs:96` and
`crates/min-transport/src/tcp_server.rs:491`. This is enough for a classifier:
a signature one byte long, **the same across the whole network**.

⚠️ **`0x7E` is not our invention, and naming it here costs nothing.** It is the
HDLC framing of Reticulum itself: the reference implementation frames the same way
(`python-rns`, `RNS/Interfaces/TCPInterface.py:45` — `FLAG = 0x7E`, line
323 — `FLAG + escape(data) + FLAG`; checked against a locally installed
`rns 1.2.5`, not against our own comment). The protocol is public, and
its signature is known to anyone who has read the specification.

"Remove the constant" was the wrong problem statement, and the wrapper was
built instead: **the wrapper replaces the framing entirely** — `0x7E`
disappears inside a wrapper profile and stays on the bare path. (An earlier
edition justified keeping `0x7E` by RNS interop; that interop is no longer
maintained — the classic suite is refused, `min_crypto::suite`.)

**We do not take a ready-made obfuscator, and this is a decision, not a lack of
choice.** Shadowsocks was rejected (decision of 2026-08-21, based on
practice): RKN announced the blocking of the protocol in November 2023
([Kommersant](https://www.kommersant.ru/doc/6337671)), and what is described as
working today is SS **with an obfuscation plugin**, not the protocol itself.
The conclusion is wider than one crate: **what works is not the protocol but
per-installation parameters.** The only confirmed working example in the target
environment is AmneziaWG, and its mechanism is not in the cryptography: junk
packets before the handshake, changed headers, and the parameters are set by the
server owner — that is, the signature is different for each installation. For us
this translates into a requirement: **the wrapper parameters are a property of
the node**, which travels in the link to it, not the name of a ready-made
protocol shared by the whole network.

**TLS camouflage can have the opposite effect.** The blocking of TLS by the JA3
fingerprint of the Rust library `ring` on 2026-06-05 broke Delta Chat
([analysis, 2026-06-15](https://habr.com/ru/articles/1047442/)). The fingerprint
is determined by the set and order of extensions, so changing the crypto provider
does not change it completely. The move "let's add rustls and look like HTTPS" is
**weakened, not confirmed**, by this measurement. Likewise ECH: it would have been
the obvious way to hide the SNI and was **blocked on 5 November 2024** — within
30 days after Cloudflare turned it on by default (ACF/FBK report
"Access Denied", March 2026).

⚠️ **Here we have an absence of data, not knowledge.** Entropy detection
(popcount over the first bytes of the stream) is documented for the **Chinese** GFW
([Wu et al., USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi));
for the RF it is **not documented**. All that follows is that a "random stream"
(obfs4, SS-2022) in the RF *may* turn out safer than TLS camouflage, and it does
**not** follow that entropy detection does not exist in the RF. `UNCONFIRMED`. The
conclusion of the section is built so as not to depend on the answer: the wrapper
is made **swappable**, and the profile is declared by the node, not by the project
for everyone at once.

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

**How it is today: there is not a single distribution channel.** This is a state,
not a plan: the repository is not published, there are no builds, and the site
says so in plain text ("Download APK — after v1.0", `site/index.html:700`).
`ROADMAP.md` §v1.0 describes publication as git remote + CI + SPDX headers + the
first tag; **no delivery channel is named in the milestone**. This is an open
gap in the model, and here it is named before it is closed.

**What is already in the tree and works for this arm:**

- **Release signing** — `signingConfigs` in `android/app/build.gradle.kts:147`,
  the release variant is signed with our own key (`:181`). Outside a store, the
  signature is the only thing that distinguishes an APK from a forgery, so it is
  a precondition of any mirror, not a build detail.
- **Build identification** — `BuildConfig.GIT_SHA`
  (`android/app/build.gradle.kts:137`) is visible on the "About" screen.
  A user who took an APK from a third-party mirror can name the exact commit it
  was built from.
- **Update distribution through the mesh itself** — already recorded as a
  consequence of content-addressed storage (`docs/killer-features-decisions.md`,
  `KF-FILE-FUNDAMENT`: "distribution of app updates without the internet,
  critical during shutdowns, when Google Play is unavailable"). This is the only
  channel in the project that the censor has no way to block centrally, and it is
  **not built**.

**What is missing and will have to be decided explicitly** (`UNCONFIRMED` — none
of the decisions has been made):

- mirrors, and a way to learn about them when the main site is already blocked;
- a reproducible build, without which a third-party mirror has to be taken on
  faith: the signature proves "built with the same key", but not "built from this
  source";
- F-Droid and its repository as a channel — the license no longer gets in the way
  (Apache-2.0, DFSG-compliant; see §6, item 4), but the channel does not appear
  by itself because of that;
- publishing the signing-key fingerprint so that it can be verified **not**
  through the same blocked site.

### What the censor gets for free — named so as not to create illusions

- **The first byte of a bare TCP connection is the same across the whole
  network** — a node reached without a wrapper profile (`w=` in its link)
  costs the censor one byte to block by signature.
- **A person's presence is recognisable to anyone nearby.** The announce
  hands every direct neighbour the permanent address and the display name in
  the clear, so a sensor in radio range can tell *who* is there, at every
  meeting, not only that Min is in use (`BLE-CONNECT-HANDS-OUT-CARD`,
  `ADDRESS-ROTATION-FOR-STRANGERS`; listed in `SECURITY.md`).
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

## Pre-release audit (October 2026) — what it adds to the model

> Unnumbered for the same reason as the BLE section. Added 2026-10-09 after the
> internal pre-release audit (`AUDIT-PRE-RELEASE`). The audit is internal; an
> external cryptographic review has not been done and is not planned for now.

The sections above face outward: someone who wants to use the network for
harm, and a censor who wants to stop it from being used. The audit looked at
the code itself and named three adversaries the document did not have. The
binding list of open weaknesses is `SECURITY.md` §Known limitations; this
section only places them in the model.

**A quantum adversary who breaks Ed25519 in real time.** The wire is hybrid by
design (X25519 ∧ ML-KEM-1024, Ed25519 ∧ ML-DSA-65), so this adversary should
gain nothing from breaking the classical half alone. The audit found one
carrier where it still did: a plain LXMF Resource over a Link that was not
upgraded was accepted on Ed25519 alone. Since
`LINK-RESOURCE-LXMF-ON-CLASSIC-LINK` the receiver drops it. Announces signed
only with Ed25519 stay a deliberate, documented limit.

**The holder of a disk image or an old copy of the device's storage.** This is
the adversary that at-rest sealing exists for: root, a forensic extraction, a
filesystem snapshot, a backup. The audit found two gaps. The recovery blob
sat in preferences unsealed (`RECOVERY-BLOB-UNSEALED-IN-PREFS`) — **closed**
on 2026-10-12: it is in the sealed set (`MinApp.kt`, `SEALED_PREF_KEYS`). The
pair registry has no rollback anchor, so an old copy brings erased pair seeds
back (`PAIR-SIDECAR-NO-ROLLBACK-ANCHOR`) — narrowed on Android, where the
registry is dropped together with a rolled-back database; **the remainder is
open** and described in `SECURITY.md`.

**A storage node that keeps what it carried.** A propagation node is trusted
to deliver, not to forget. One that keeps envelope bytes can replay them after
the message expired or the contact was forgotten, and the message came back
(`OFFLINE-ENVELOPE-REPLAY-RESURRECTS`) — **closed** on 2026-10-12: an opened
envelope is remembered for 60 days (`open_offline_envelope_once`,
`crates/min-node/src/node/recv_resource.rs`).

**What the audit did not find.** No input crashes a parser: a deterministic
fuzz smoke fed 42 public wire and file parsers 5 661 684 inputs without a
panic (`crates/min-node/tests/fuzz_smoke_parsers.rs`), and coverage-guided
fuzzing of the same parsers (`fuzz/`, cargo-fuzz) ran five targets for ten
minutes each — 326 361 894 executions, no crash. The cryptographic
constructions match references that share no code with the project
(`crates/min-crypto/tests/kat_external.rs`: RFC 5869, the XChaCha20-Poly1305
draft, python-rns). Production code had one `unsafe` site at the time of the
audit, an `if_nametoindex` call; at `c60c2bfd` there are three — that call
and two `OwnedFd::from_raw_fd` for a file descriptor handed over the FFI
(`min-ffi/src/api_files.rs`, `backup_stream.rs`). Recount:
`rg -n 'unsafe \{' crates -g '*.rs'`.

---

## TL;DR

**Seven layers, implemented in parallel**, protect against accidental use of the network for military and harm-related purposes:

1. **IFAC** — cryptographic isolation of a network segment (opt-in per interface)
2. **Transport off** — the library and CLI default; the Android app relays by default since 2026-12-07 (Layer 2)
3. ~~**Opt-in bridge** — the bridge to mainline only by conscious choice~~ — **superseded**: no bridge is possible after the wire cutover
4. **Featureset prohibitions** — no MAVLink/ATAK/tactical integrations (documentation)
5. ~~**License** — anti-harm/AI/military/intelligence clauses~~ — **cancelled**, the project is under Apache-2.0 (Layer 5)
6. **Brand separation** — separation from Beechat on all fronts (documentation + marketing)
7. **Code independence** — achieved, the stack has been our own from the start (Layer 7)

**What we do NOT do:** we do not introduce KYC, we do not build blacklists. (The wire format was forked after this document was written — for post-quantum strength, not as a defense layer.)

**The BLE arm** (see the section above) does not weaken layers 1–4 and 6, but adds
physical locality to the model: the presence of a device is observable to those
nearby, and the BLE link layer is not yet protected in our stack (peer
authentication has been **mutual** since 2026-09-01, though). It is a mode for
meeting in person and working without a network, not a mode for stealth.

**The censor is the second axis of the model, not an eighth layer** (see the
section above). The seven layers protect against someone who wants to use the
network; the censor wants to prevent it from being used, and against the censor
they do not work. Three arms: blocking of known addresses (16 KB threshold for a
foreign IP, residual censorship of 420 s — reconnect must wait longer),
protocol fingerprint (the constant `0x7E` as the first byte of a bare
connection; the cure — a swappable wrapper with per-node parameters, not a
ready-made obfuscator — is built as the `n1` and `t1` profiles) and app
distribution (there is not a single channel, and this is an open gap, named out
loud).

**The pre-release audit** (see the section above) adds three adversaries: a
quantum attacker on Ed25519, the holder of a disk image or an old storage copy,
and a storage node that keeps what it carried. The recovery-blob and
envelope-replay gaps are closed; what remains open is listed in
`SECURITY.md`. An external cryptographic review has not been done.
