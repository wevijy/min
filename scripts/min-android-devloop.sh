#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Min Android dev-loop helper (Phase 4e).
#
#   ./scripts/min-android-devloop.sh build            — debug APK
#   ./scripts/min-android-devloop.sh install           — APK → connected device + adb reverse
#   ./scripts/min-android-devloop.sh host <identity>   — bring up a local node (TCP :4242) as a peer
#   ./scripts/min-android-devloop.sh ip                — LAN IP (for device↔device / phone↔laptop)
#   ./scripts/min-android-devloop.sh emulator          — boot x86_64 AVD min_test (Stand A, no hardware)
#
# Stand A (PC + emulator, fully autonomous — no phone): `emulator` brings up
# the x86_64 AVD, then `install` (debug APK, multi-ABI incl. x86_64) + `host`. The emulator
# does NOT cover radio/camera/biometrics — for those use variant B (phone over USB).
# Gotcha: globally ANDROID_HOME=/opt/android-sdk (without the android-35 image); the image and
# the AVD are in ~/Android/Sdk, so below we EXPLICITLY override env + pass -sysdir,
# otherwise FATAL "Broken AVD system path".
#
# The CANONICAL dev loop for 4e is variant B (phone + laptop node).
# Pure device↔device on the same Wi-Fi (blueprint §4e) is NOT yet supported by the UI:
# NetSettings can only client-connect, there is no start_listen button (deferred
# to P5/4f). For device↔device you can bring up listen by hand on one device:
#   adb shell am startservice -n org.min.android/.service.MinService \
#       -a org.min.android.START_LISTEN
# but the standard 4e test path is variant B below.
#
#   B. Phone + laptop (the canonical 4e dev loop):
#      1) laptop:  ./scripts/min-android-devloop.sh host alice
#      2) phone over USB:  ./scripts/min-android-devloop.sh install
#         (sets adb reverse tcp:4242 → laptop:4242)
#      3) in the app: Settings → Network → 127.0.0.1:4242 → Connect
#      4) Nearby → "alice" appears → Add → chat → send a message
#      5) the laptop log shows the incoming `[lxmf ...]`
#      6) reply from the laptop:  ./target/debug/min send --identity alice \
#             --to <phone_destination_hex> "hello back"
#         (the phone hex is shown in the app: Settings→Account)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APK="$ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
ADB="${ANDROID_HOME:-$HOME/Android/Sdk}/platform-tools/adb"
[ -x "$ADB" ] || ADB=adb

case "${1:-}" in
  build)
    cd "$ROOT/android"
    JAVA_HOME="${JAVA_HOME:-/opt/android-studio/jbr}" ./gradlew --no-daemon :app:assembleDebug
    echo "APK: $APK"
    ;;
  install)
    [ -f "$APK" ] || { echo "no APK — first: $0 build"; exit 1; }
    "$ADB" install -r -t "$APK"
    "$ADB" reverse tcp:4242 tcp:4242 && echo "adb reverse tcp:4242 → host:4242 OK"
    ;;
  host)
    ID="${2:-alice}"
    "$ROOT/target/debug/min" identity-show --name "$ID" >/dev/null 2>&1 || \
      "$ROOT/target/debug/min" identity-create --name "$ID"
    echo ">>> node '$ID' listens on 0.0.0.0:4242 (Ctrl-C to stop)"
    RUST_LOG=info "$ROOT/target/debug/min" run --identity "$ID" --listen 0.0.0.0:4242 --seconds 0
    ;;
  ip)
    ip -4 addr show scope global 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1
    ;;
  emulator)
    SDK="${ANDROID_HOME_LOCAL:-$HOME/Android/Sdk}"
    export ANDROID_HOME="$SDK" ANDROID_SDK_ROOT="$SDK"
    export ANDROID_AVD_HOME="${ANDROID_AVD_HOME:-$HOME/.config/.android/avd}"
    AVD="${AVD:-min_test}"
    SYSDIR="$SDK/system-images/android-35/default/x86_64/"
    echo ">>> boot AVD '$AVD' (in background, ~20-40s); then: $0 install && $0 host alice"
    "$SDK/emulator/emulator" -avd "$AVD" -sysdir "$SYSDIR" \
      -no-snapshot-load -no-audio -no-boot-anim -gpu swiftshader_indirect >/tmp/min-emu.log 2>&1 &
    "$ADB" wait-for-device
    until [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do sleep 2; done
    echo ">>> emulator ready (boot_completed=1)"
    ;;
  *)
    sed -n '2,30p' "$0"
    ;;
esac
