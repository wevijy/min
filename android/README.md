# android/ — the Min Android app

Two Gradle modules:

- **`app/`** — the user interface (Kotlin, Jetpack Compose) and the foreground
  service that owns the node.
- **`min-core/`** — the FFI module. It ships `libmin_ffi.so` for `arm64-v8a`
  and `x86_64`, plus the UniFFI-generated Kotlin bindings.

## Requirements

- **JDK 17–21.** JDK 25 breaks the Kotlin Gradle plugin
  (`IllegalArgumentException: 25.0.2`). On Arch:
  `JAVA_HOME=/usr/lib/jvm/java-21-openjdk`.
- Android SDK with platform 35, and the NDK for building the Rust `.so`.

## Building

```bash
./gradlew assembleDebug          # APK, using whatever .so is already present
./gradlew testDebugUnitTest      # unit tests
./gradlew lintDebug              # must report zero errors
```

The Rust side is not built by Gradle. To regenerate the native library and the
bindings, run the pipeline from the repository root:

```bash
scripts/build-android.sh         # cross-compile min-ffi, then assemble the APK
scripts/install-arm64.sh         # strip + arm64-only repack (~27 MB), then install
```

`scripts/install-arm64.sh` exists because a debug APK carrying both ABIs and
unstripped symbols is around 106 MB, and Android refuses any install when the
device has less than ~500 MB free.

## Generated files

`min-core/src/main/kotlin/uniffi/min_ffi/min_ffi.kt` and
`min-core/src/main/jniLibs/` are **generated and gitignored**. They are
regenerated from the `.so` by Gradle. A grep of the working tree therefore does
not prove that an FFI symbol is absent — check the `uniffi::` proc-macro
exports in `crates/min-ffi/src/lib.rs` instead (there is no `.udl`; UniFFI runs
in proc-macro mode).

## Developing against a node

The fastest loop is a PC node plus an emulator, no radio involved:

```bash
scripts/min-android-devloop.sh emulator     # boot the AVD
scripts/min-android-devloop.sh install      # build, install, adb reverse tcp:4242
scripts/min-android-devloop.sh host pc      # run a min-cli node on the host
```

Then in the app: Net Settings → node address `127.0.0.1:4242` → start client.
The `adb reverse` mapping drops on `adb kill-server` or a USB disconnect and
has to be re-established.

This covers delivery, the spool, and inbound routing. It does **not** cover
radio, camera, or biometrics — those need a physical device. Note that a
relaying node only delivers to the app when its config has `transport.mode=on`.

## Testing on a device

UI checks driven by `uiautomator` must take tap coordinates from
`uiautomator dump` bounds, never from screenshot pixels: the screenshot is
scaled and the offset silently misses the target.
