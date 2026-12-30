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
- Android SDK with platforms 37 (`app`) and 35 (`min-core`), and the NDK,
  `cargo-ndk` and the Rust targets `aarch64-linux-android` and
  `x86_64-linux-android` for the native library.

## Building

```bash
./gradlew assembleDebug          # native library, bindings, then the APK
./gradlew testDebugUnitTest      # unit tests
./gradlew lintDebug              # must report zero errors
```

Gradle builds the Rust side itself: it runs `scripts/build-android.sh` and
generates the bindings when something in `crates/` has changed. From the
repository root:

```bash
scripts/build-android.sh         # the native libraries alone, no APK
scripts/install-arm64.sh         # strip + arm64-only repack (~95 MB), then install
```

`scripts/install-arm64.sh` exists because a debug APK carries both ABIs with
unstripped symbols and takes hundreds of megabytes, and Android refuses any
install when the device has less than ~500 MB free.

## Generated files

`min-core/src/main/kotlin/uniffi/min_ffi/min_ffi.kt` and
`min-core/src/main/jniLibs/` are **generated and gitignored**. They are
regenerated from the `.so` by Gradle. A grep of the working tree therefore does
not prove that an FFI symbol is absent — check the `uniffi::` proc-macro
exports in `crates/min-ffi/src` instead (there is no `.udl`; UniFFI runs in
proc-macro mode). A Rust `start_auto` is `startAuto` in Kotlin.

## Developing against a node

The fastest loop is a PC node plus an emulator, no radio involved:

```bash
cargo build -p min-cli                      # the node program
scripts/min-android-devloop.sh build        # the debug APK
scripts/min-android-devloop.sh emulator     # boot the AVD
scripts/min-android-devloop.sh install      # install that APK, adb reverse tcp:4242
scripts/min-android-devloop.sh host pc      # run a node named "pc" on the host
```

Then in the app: Settings → Network → Add node → `127.0.0.1:4242`.
The `adb reverse` mapping drops on `adb kill-server` or a USB disconnect and
has to be re-established.

This covers delivery, the spool, and inbound routing. It does **not** cover
radio, camera, or biometrics — those need a physical device. Note that a
relaying node only delivers to the app when its config has `transport.mode=on`.

## Testing on a device

UI checks driven by `uiautomator` must take tap coordinates from
`uiautomator dump` bounds, never from screenshot pixels: the screenshot is
scaled and the offset silently misses the target.
