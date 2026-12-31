<img src="site/favicon.svg" width="72" alt="">

# Min

**A privacy-first mesh messenger that keeps working when the internet does not.**

https://github.com/user-attachments/assets/7affeea5-8fa5-4b72-9635-e728d1bf8e92

Min runs its own protocol, grown out of [Reticulum](https://reticulum.network/),
over Bluetooth LE, local Wi-Fi, and TCP, so two phones in the same room — or two
phones several relay hops apart — can exchange messages with no carrier, no
server, and no account. It does not interoperate with Reticulum networks. Encryption is always on. Metadata is treated as an
attack surface, not an afterthought.

> **Status: beta.** The protocol stack, the crypto, and the Android app
> are implemented and covered by tests, but Min has **not** been through an
> external security audit, and before this release only its author had tried it,
> on a few phones. Do not rely on it
> where the consequence of a leak is serious.
> See [Security](#security) and `docs/known-issues.md`.

## Install

**Android 10 or newer, 64-bit phone:** download the APK with `arm64-v8a` in its
name from [the latest release](https://github.com/wevijy/min/releases/latest)
and open it. Android will ask you to allow installing apps from your browser.

F-Droid is next: we will apply after this release. Google Play and the App Store
are planned; there is no iPhone version yet.

<details>
<summary>Check that the APK is ours</summary>

`apksigner verify --print-certs FILE.apk` from build-tools 37 or newer prints the
SHA-256 of the certificates.
They must be these:

| | |
|---|---|
| RSA-4096, every Android | `2a5ac0d7e96fab563c2cd79df317a7919f68d0a6205865e447afd429517a7e95` |
| RSA-4096, Android 17 and newer | `8abc2f02579823dab2033ecd28b232bd499f513f4c4a1599d722c2da4b07360a` |
| ML-DSA-65, Android 17 and newer | `12cb4654cf9fc26363c0f7915c01ea997a10416671cff22454428e70ed755cd3` |

</details>

## What works today

| | |
|---|---|
| **Transports** | Bluetooth LE (advertise, GATT, fragmentation, a mutual challenge/response signed with one-time keys; also on Linux through BlueZ) · local Wi-Fi via multicast discovery · TCP |
| **Messaging** | 1:1 chats · photos and voice notes · files up to 1 GiB, downloaded in resumable pieces · MLS groups and broadcast channels (in the core; hidden in the Android app for now) |
| **Delivery** | Store-and-forward through propagation nodes when the recipient is offline · retry with backoff · per-message delivery state |
| **Privacy** | Screenshot blocking · no-forward policy · read receipts and typing indicators (both on by default, each can be turned off) · disappearing messages · per-chat blocking and mute |
| **At rest** | Identity keys, message bodies, and the address book sealed under a device key held by the Android Keystore; the message database encrypted as a whole with SQLCipher |
| **Recovery** | Encrypted profile backup with a passphrase **and** a BIP-39 mnemonic |

**Your phone also relays other people's messages.** It cannot read them, the
app says so at first launch, and there is no full off: in Settings → Network
you limit it by battery charge and by megabytes a day over mobile data. A node
run from the command line does not relay until its config says so.

## Writing over the internet: nodes

Nearby, Min needs nothing but Bluetooth or a shared Wi-Fi. To write to someone
far away, both of you need a **node**: a small program on a server that passes
sealed messages on and can keep them while you are offline.

**No node is built into Min.** A list shipped with the app would be public, and
blocking it would cut everyone off at once. So nodes are added by people:

1. **Someone you know has a node.** Ask for its link or QR code. In Min:
   Settings → Network → Add node, then paste the link or scan the code.
2. **You have a server.** In Min: Settings → Network → Add node → Put on my own
   server. Min logs in over SSH and installs the node itself. It is new: if
   something goes wrong, write to GitHub Issues. To install by hand, see
   `deploy/README.md`.
3. **Share it.** Open the node's page in Min and send its link to the people you
   write to.

**You and the other person need the same node.** Nodes do not connect to each
other by themselves, so two people on different nodes do not meet.

A node cannot read messages. It does see the IP address and the time of every
phone that connects to it, so take nodes from people you trust.

## How it is built

```
crates/                        Rust workspace, 15 members
  min-identity   Ed25519 + X25519 + ML-DSA-65, identity and destination hashing
  min-packet     wire format inherited from Reticulum (24-byte addresses), HDLC framing
  min-crypto     AEAD suites, HKDF, ratchet primitives
  min-lxmf       LXMF messaging layer
  min-path       path table, path requests
  min-transport  TCP + AutoInterface (Wi-Fi) + BLE
  min-store      SQLite persistence (rusqlite, bundled)
  min-channel    RNS Channel/Buffer
  min-resource   RNS Resource (large transfers, ARQ)
  min-ratchet    MLS forward secrecy (openmls) + PQXDH (ML-KEM)
  min-node       node loop, event bus — the thing that ties it together
  min-cli        headless node and relay
  min-ffi        UniFFI bindings consumed by Android
  min-provision  Puts a node on a person's server over SSH
  min-sim        deterministic network simulator

android/                       Kotlin + Jetpack Compose app
  app/                         UI
  min-core/                    ships libmin_ffi.so and generated bindings
```

**Cryptography.** The post-quantum hybrid is the baseline here, not an
option: an XChaCha20-Poly1305 AEAD suite with hybrid key agreement
(X25519 ∧ ML-KEM-1024) and hybrid signatures (Ed25519 ∧ ML-DSA-65). Hybrid
means both halves must fall for the traffic to open, so adopting the new
primitives costs nothing in classical strength. One-to-one message bodies
travel inside PQXDH feeding the MLS key schedule, and store-and-forward
envelopes are sealed to the recipient with a hybrid KEM: recorded now, they do
not become readable later because someone builds a quantum computer. Every
Link starts with the classical Reticulum handshake, and the Links that carry
chat sessions, file downloads and file uploads to a storage node, uploads to
and mail fetches from a storage node, its deliveries,
and sync between storage nodes are upgraded in place to the hybrid before they
carry anything; if the upgrade fails, nothing goes over the classical Link.
Links between contacts mix the pair's own secret into their key as well; only
a fetch of public keys from someone met nearby without a card, and a Link to a
channel, stay classical. Single
packets that go without a Link — group messages, commits and Welcomes,
channel posts, edits and deletions — travel in a one-packet pair envelope
whose secret reached the recipient once under X25519 ∧ ML-KEM-1024. Group
MLS itself still runs the X25519 ciphersuite with no post-quantum half; on
the wire it always sits inside one of these hybrid layers. `SECURITY.md`
lists what stays classical. Forward secrecy for 1:1 and group chats comes
from MLS via `openmls`. The classic RNS 1.2.5 suite (AES-256-CBC +
HMAC-SHA256) is refused on the wire, addresses are 24 bytes instead of 16, and
an identity carries an ML-DSA-65 key, so Min does not interoperate with
existing Reticulum networks at all. Details and the deliberate
deviations from the reference: `docs/how-min-works.md`; the protocol
specifications are in `docs/spec/`.

**Our own implementation of Reticulum — and why.** A Rust implementation of
Reticulum already exists, but it comes from a vendor whose stack is aimed in
part at military use: the same company ships the Kaonic tactical mesh radio.
Min is a messenger for civilians, so it does not build on that stack.

The protocol itself has been in the public domain since 2016, so it is
implemented here from scratch — and a post-quantum encryption layer is added on
top to protect private conversations. The parts inherited unchanged (framing,
IFAC, Resource, LXMF fields) are checked byte-for-byte against the python-rns
reference by Mark Qvist with golden-vector cross-tests (`tests/interop/`);
addresses and the crypto envelope are Min's own and have no reference to match.
python-rns is read as a specification, not copied.

Min contains no Beechat code and no Beechat dependency — verified, zero hits in
`Cargo.lock`. More detail: `docs/threat-model-and-defense-layers.md`.

## Building

Rust toolchain is pinned by `rust-toolchain.toml`; Android needs **JDK 17–21**
(JDK 25 breaks the Kotlin Gradle plugin).

```bash
# Rust workspace
cargo build --workspace
cargo test  --workspace
scripts/gate.sh rust                          # the full gate: fmt, clippy, tests, tree checks

# Android
cd android && ./gradlew assembleDebug
scripts/build-android.sh                      # the native libraries alone; assembleDebug runs it itself
scripts/install-arm64.sh                      # strip + arm64-only repack of the debug build (~95 MB), then install
```

Run a headless node:

```bash
cargo run -p min-cli -- identity-create --name alice   # once: prints the 24 words
cargo run -p min-cli -- run --identity alice --auto    # auto-detect a local interface
```

## Documentation

| | |
|---|---|
| Where the project is going | `ROADMAP.md` |
| Main known problems, and where to report new ones | GitHub Issues |
| How Min works, in plain language | `docs/how-min-works-simple.md` |
| How Min works: layers, wire, the path of a message | `docs/how-min-works.md` |
| Protocol specifications | `docs/spec/` |
| Threat model and defense layers | `docs/threat-model-and-defense-layers.md` |
| Known field bugs | `docs/known-issues.md` |

## Security

Min has not been audited. The threat model that guided the design is in
`docs/threat-model-and-defense-layers.md`, and the honest limits — what is
protected, what is merely obscured, and what is visible to a network observer —
are stated there rather than glossed over. Notable open items are tracked as
GitHub issues; for example, a relay can
tell group traffic from one-to-one traffic by the frame class in byte `[0]` —
without key material and without measuring a length.

Two things worth knowing before you use it:

- **A public link shows whether you are online.** Anyone who holds it can write
  to you and can tell whether you are online until you revoke it. A one-time
  link, the default, works until the first person takes it, or for 7 days.
- **People next to you can tell that a phone runs Min.** They do not see your
  name or your permanent address. The rest of the list is in `SECURITY.md`.

To report a vulnerability, see `SECURITY.md`.

## Non-goals

Min will not grow military, surveillance, tactical, or AI-training features —
no MAVLink, no ATAK/CoT, no tactical-radio interfaces, no telemetry. This is a
standing position, not a matter of priorities: such contributions are declined
rather than deferred. Video calls are out of scope: LoRa and BLE bandwidth cannot carry
them honestly. Voice calls may come later, and only through a
node. Link previews are out of scope because they leak the recipient's reading
habits to a third party.

## License

Apache-2.0. See `LICENSE`; third-party components and the python-rns reference
relationship are described in `NOTICE`.

---

Русская версия: [README.ru.md](README.ru.md)
