# Min

**A privacy-first mesh messenger that keeps working when the internet does not.**

Min speaks the [Reticulum](https://reticulum.network/) network stack over
Bluetooth LE, local Wi-Fi, and TCP, so two phones in the same room — or two
phones several relay hops apart — can exchange messages with no carrier, no
server, and no account. Encryption is always on. Metadata is treated as an
attack surface, not an afterthought.

> **Status: pre-release.** The protocol stack, the crypto, and the Android app
> are implemented and covered by tests, but Min has **not** been through an
> external security audit, has no published builds, and has not been validated
> in the field. Do not rely on it where the consequence of a leak is serious.
> See [Security](#security) and `docs/known-issues.md`.

## What works today

| | |
|---|---|
| **Transports** | Bluetooth LE (advertise, GATT, fragmentation, mutual auth) · local Wi-Fi via multicast discovery · TCP |
| **Messaging** | 1:1 chats · MLS groups · broadcast channels · attachments, files, voice notes |
| **Delivery** | Store-and-forward through propagation nodes when the recipient is offline · retry with backoff · per-message delivery state |
| **Privacy** | Screenshot blocking · no-forward policy · read receipts off · typing indicators off · disappearing messages · per-chat blocking and mute |
| **At rest** | Identity keys, message bodies, and the address book sealed with the Android Keystore |
| **Recovery** | Encrypted profile backup with a passphrase **and** a BIP-39 mnemonic |

Relaying other people's traffic is **opt-in and off by default** — your phone
does not become an unwitting node for someone else's traffic unless you say so.

## How it is built

```
crates/                        Rust workspace, 14 members
  min-identity   Ed25519 + X25519, identity and destination hashing
  min-packet     Reticulum wire format, HDLC framing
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
  min-sim        deterministic network simulator

android/                       Kotlin + Jetpack Compose app
  app/                         UI
  min-core/                    ships libmin_ffi.so and generated bindings
```

**Cryptography.** The post-quantum hybrid is the baseline here, not an
option and not a future plan. The wire runs an XChaCha20-Poly1305 AEAD suite
with hybrid key agreement (X25519 ∧ ML-KEM-1024) and hybrid signatures
(Ed25519 ∧ ML-DSA-65): a session recorded today does not become readable
later because someone eventually builds a quantum computer. Hybrid means both
halves must fall for the traffic to open, so adopting the new primitives costs
nothing in classical strength. Forward secrecy for 1:1 and group chats comes
from MLS via `openmls`. The classic RNS 1.2.5 suite (AES-256-CBC +
HMAC-SHA256) is kept only for interoperability with existing Reticulum
networks. Details and the deliberate deviations from the reference:
`docs/protocol-stack.md`.

**Reticulum, reimplemented — and why.** A Rust implementation of Reticulum
already exists, published by Beechat Network Systems. Min does not build on it,
and the reason is not technical.

That stack is developed alongside tactical mesh hardware — the same vendor
publishes the Kaonic radio crates and a hardware interface for them — and the
wider ecosystem around it carries integrations aimed at that use, such as
MAVLink and ATAK/CoT. Min is a messenger for civilians, and the scenario it
exists to prevent is precisely the one such a shared stack invites: a person
installs a chat app, their phone joins the mesh, and command-and-control
traffic for an armed operation starts transiting the same network — making
them an unwitting relay in an operation aimed at their own surroundings.

Independence has to be real to mean anything, so Min carries **no Beechat code
and no Beechat dependency** (verified: zero hits in `Cargo.lock`), implements
no interface to their hardware, and sends no patches upstream. The protocol
itself has been in the public domain since 2016 and is implemented here from
the specification, verified byte-for-byte against the python-rns reference by
Mark Qvist with golden-vector cross-tests (`tests/interop/`). python-rns is
read as a spec; none of its code is copied either.

The full reasoning is in `docs/threat-model-and-defense-layers.md`.

## Building

Rust toolchain is pinned by `rust-toolchain.toml`; Android needs **JDK 17–21**
(JDK 25 breaks the Kotlin Gradle plugin).

```bash
# Rust workspace
cargo build --workspace
cargo test  --workspace                       # the milestone gate
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check

# Android
cd android && ./gradlew assembleDebug
scripts/build-android.sh                      # FFI .so + APK pipeline
scripts/install-arm64.sh                      # strip + arm64-only repack (~27 MB), then install
```

Run a headless node:

```bash
cargo run -p min-cli -- run --auto            # auto-detect a local interface
```

## Documentation

| | |
|---|---|
| Where the project is going | `ROADMAP.md` |
| Open task list (single source of truth) | `CONTINUITY.md` → §Open backlog |
| Protocol and wire constants | `docs/protocol-stack.md` |
| Path of a message: queues, ticks, silent losses | `docs/data-path.md` |
| Reliability per packet type | `docs/packet-reliability-matrix.md` |
| Threat model and defense layers | `docs/threat-model-and-defense-layers.md` |
| Function-by-function diff against python-rns | `docs/rns-diff/` |
| Known field bugs | `docs/known-issues.md` |
| Historical and superseded design docs | `docs/archive/` |

## Security

Min has not been audited. The threat model that guided the design is in
`docs/threat-model-and-defense-layers.md`, and the honest limits — what is
protected, what is merely obscured, and what is visible to a network observer —
are stated there rather than glossed over. Notable open items are tracked in
`CONTINUITY.md`; for example, group metadata is currently distinguishable from
one-to-one traffic by packet size alone.

To report a vulnerability, see `SECURITY.md`.

## Non-goals

Min will not grow military, surveillance, tactical, or AI-training features —
no MAVLink, no ATAK/CoT, no tactical-radio interfaces, no telemetry. This is a
standing position, not a matter of priorities: such contributions are declined
rather than deferred. Voice and video calls are out of scope
because LoRa and BLE bandwidth cannot carry them honestly. Link previews are
out of scope because they leak the recipient's reading habits to a third party.

## License

Apache-2.0. See `LICENSE`; third-party components and the python-rns reference
relationship are described in `NOTICE`.

---

Русская версия: [README.ru.md](README.ru.md)
