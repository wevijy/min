#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Min Android dev-loop helper.
#
#   ./scripts/min-android-devloop.sh build             debug APK
#   ./scripts/min-android-devloop.sh install           APK → connected device + adb reverse
#   ./scripts/min-android-devloop.sh host <identity>   a node on this computer (TCP :4242) to talk to
#   ./scripts/min-android-devloop.sh ip                this computer's address on the local network
#   ./scripts/min-android-devloop.sh emulator          boot the x86_64 AVD min_test, no phone needed
#
# With an emulator or a phone over USB:
#   1) cargo build -p min-cli
#   2) `build`, then `emulator` (or plug the phone in), then `install`;
#      it maps the device's 127.0.0.1:4242 to this computer
#   3) `host pc`: the node starts, its chat is in the same terminal
#   4) in the app: Settings → Network → Add node → 127.0.0.1:4242
#   5) type /card in the chat and open the link it prints on the device:
#        adb shell "am start -a android.intent.action.VIEW -d '<link>'"
#      It works once and adds this computer's node to the app's contacts.
#   6) write to it from the app: the chat prints the text and the address it
#      came from; `/to <address>`, then a line, answers
# The emulator does not cover the radio, the camera and biometrics.
#
# ANDROID_HOME_LOCAL is the SDK that holds the emulator and its android-35
# image (~/Android/Sdk by default), whatever ANDROID_HOME says.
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
    sed -n '3,25p' "$0"
    ;;
esac
