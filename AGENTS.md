# Guide for coding agents

Min is a messenger that keeps working without the internet: a Rust core
(`crates/`) and an Android app (`android/`). There is no central server, and
people trust it with private conversations, so a change that looks right and
was not run is worth less than no change.

Read `CONTRIBUTING.md` before the first edit. Its rules, its list of what will
not be merged and its commit format apply to you as written; they are not
repeated here.

## Where things are

| Path | What it is |
|---|---|
| `crates/min-node` | The node: event loop, delivery, groups, files. Most behaviour lives here |
| `crates/min-packet`, `min-lxmf`, `min-channel`, `min-resource` | Wire formats and transfer |
| `crates/min-crypto`, `min-identity`, `min-ratchet` | Encryption, addresses, MLS |
| `crates/min-path`, `min-transport` | Routes; TCP, local network and Bluetooth |
| `crates/min-store` | SQLite storage and migrations |
| `crates/min-sim` | Deterministic network simulator: measure behaviour here |
| `crates/min-ffi` | The boundary between Rust and Kotlin (UniFFI) |
| `crates/min-cli`, `min-provision`, `deploy/` | Node program and its installation on a server |
| `android/app` | The app: Kotlin, Compose |
| `docs/how-min-works.md`, `docs/spec/` | How it works and the protocol |

## Build and check

```bash
cargo nextest run -p min-store          # one crate, while you work
scripts/gate.sh fast                    # seconds, nothing is compiled
scripts/gate.sh rust                    # the full Rust gate, before you finish; CI on a pull request does not run the tests
scripts/gate.sh android                 # also needed after a change in android/ or crates/min-ffi
cd android && ./gradlew assembleDebug   # debug APK; builds the Rust core itself
scripts/install-arm64.sh                # puts that APK on a phone connected by USB
```

- **Rust:** the packages and tool versions are the ones `.github/workflows/gate.yml`
  installs: `clang`, `libdbus-1-dev`, `pkg-config`, `cargo-nextest`,
  `cargo-deny`, `gitleaks`.
- **Android:** JDK 17 to 21, the Android SDK (`ANDROID_SDK_ROOT` or
  `android/local.properties`), the NDK (`ANDROID_NDK_HOME`), `cargo-ndk`, and the
  Rust targets `aarch64-linux-android` and `x86_64-linux-android`.
- The full Rust gate takes 10 to 20 minutes on a 24-thread machine, and one
  `target` directory can grow past 30 GB. Give it time instead of narrowing it.

## Traps

- **Keep the output of the gate.** `gate.sh … | tail` returns the status of
  `tail`. Write to a file and look for `gate: PASS (rust)`.
- **The Kotlin bindings are generated and not in git.** `min_ffi.kt` appears after
  an Android build. Do not edit it, and do not conclude that a function is
  missing because a search did not find it: look at the `uniffi::` exports in
  `crates/min-ffi/src`. A Rust `start_auto` is `startAuto` in Kotlin.
- **One `target` per working tree.** With `CARGO_TARGET_DIR` shared between two
  git worktrees, cargo takes libraries built from the other tree as fresh.
- **An emulator or a host test does not stand for a phone** in anything about
  Bluetooth, battery, background limits or media codecs. Say what was not run on
  a device.
- **Your debug APK does not install over a released one**: the signatures
  differ. Removing the installed app erases its account and messages, so warn
  the person first and have them save a backup (Settings → Account → Backup). It
  opens with the account password and the 24 words together; the words alone
  restore nothing.

## What must not break

- **Encryption on the wire is a hybrid**: X25519 with ML-KEM-1024, Ed25519 with
  ML-DSA-65. Never add a path, a fallback or a "temporary" option without the
  post-quantum half.
- **Keys and message text stay out of logs** and error messages.
- **Bytes on the wire and in the database outlive a commit.** A wire change needs
  golden vectors. A database change is a new file in
  `crates/min-store/src/migrations` with `LATEST_SCHEMA_VERSION` raised, and a
  test that opens the previous version; an existing migration is never edited.
- **The network is slow and falls apart.** Nodes are offline for days, Bluetooth
  is narrow. A design that needs a central server, a common order of events or
  constant connection does not fit.
- **The person using it is not a specialist.** A screen never asks them to
  understand keys or protocols.
- **Nothing calls home**: no telemetry, no new outside service.
- **A new dependency is a question first.** Open an issue. Its licence has to be
  compatible with Apache-2.0, and `scripts/gate.sh licenses` has to pass.

## Before you say it is done

1. The gate passed on the last commit, not on an earlier state.
2. A bug fix has a test that failed before the fix.
3. The answer says what you ran, what it printed, and what you did not check.
