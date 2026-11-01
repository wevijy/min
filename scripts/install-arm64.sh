#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Repack the debug APK to arm64-v8a only, then install on a USB device.
#
# Why: the build pipeline (gradle syncNativeLibs -> build-android.sh all) packs
# BOTH arm64-v8a and x86_64 libmin_ffi.so (~110M each), giving a ~330M APK.
# Phones are arm64; the x86_64 copy only matters for the emulator. Dropping it
# shrinks the APK to ~117M, which fits even on a near-full /data partition
# (Android keeps a ~500M low-storage reserve).
#
# Steps: strip lib/{x86,x86_64,armeabi*,mips*} + old signature -> zipalign -p 4
# (libmin_ffi.so is STORED + page-aligned under extractNativeLibs=false) ->
# re-sign with the debug keystore -> adb install.
#
# Usage:
#   scripts/install-arm64.sh [serial]          repack, keep the copy, install
#   scripts/install-arm64.sh --no-install      repack and keep the copy only
#
# The repacked APK stays at $OUT (default
# android/app/build/outputs/apk/debug/app-arm64-debug.apk), so it can be
# copied to a phone by hand (decided 2026-11-01).
#
# Env overrides:
#   APK            input APK (default: app/build/outputs/apk/debug/app-debug.apk)
#   DEBUG_KEYSTORE debug keystore (default: ~/.config/.android then ~/.android)
#   SERIAL         device serial (or pass as $1; default: sole adb device)
#   OUT            where the repacked APK is kept
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$WORKSPACE_ROOT"

NO_INSTALL=0
if [ "${1:-}" = "--no-install" ]; then NO_INSTALL=1; shift; fi

APK="${APK:-android/app/build/outputs/apk/debug/app-debug.apk}"
OUT="${OUT:-android/app/build/outputs/apk/debug/app-arm64-debug.apk}"
[ -f "$APK" ] || { echo "ERR: APK not found: $APK (build it first: cd android && ./gradlew assembleDebug)"; exit 1; }

# Debug keystore: this repo uses ANDROID_AVD_HOME=~/.config/.android, so the
# keystore lands there; fall back to the SDK default ~/.android.
if [ -z "${DEBUG_KEYSTORE:-}" ]; then
  for cand in "$HOME/.config/.android/debug.keystore" "$HOME/.android/debug.keystore"; do
    [ -f "$cand" ] && DEBUG_KEYSTORE="$cand" && break
  done
fi
[ -n "${DEBUG_KEYSTORE:-}" ] && [ -f "$DEBUG_KEYSTORE" ] || {
  echo "ERR: debug.keystore not found; set DEBUG_KEYSTORE=/path/to/debug.keystore"; exit 1; }

# zipalign + apksigner: prefer PATH, else newest build-tools under the SDK.
ZIPALIGN="$(command -v zipalign || true)"
APKSIGNER="$(command -v apksigner || true)"
if [ -z "$ZIPALIGN" ] || [ -z "$APKSIGNER" ]; then
  SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
  BT="$(find "$SDK/build-tools" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sort -V | tail -n1)"
  [ -n "$BT" ] || { echo "ERR: build-tools not found under $SDK; install or set ANDROID_SDK_ROOT"; exit 1; }
  ZIPALIGN="${ZIPALIGN:-$BT/zipalign}"
  APKSIGNER="${APKSIGNER:-$BT/apksigner}"
fi

# llvm-strip (NDK): debug libmin_ffi.so carries ~90M of debug_info (106M -> 16M
# stripped). Optional: if not found we still install, just heavier.
STRIP=""
NDK="${ANDROID_NDK_HOME:-/opt/android-ndk}"
[ -d "$NDK" ] && STRIP="$(find "$NDK/toolchains/llvm/prebuilt" -name 'llvm-strip' 2>/dev/null | head -n1)"

SERIAL="${1:-${SERIAL:-}}"
ADB=(adb)
if [ "$NO_INSTALL" = "1" ]; then
  :  # no device needed
elif [ -n "$SERIAL" ]; then
  ADB=(adb -s "$SERIAL")
else
  # Default to the sole connected device; bail if 0 or >1 to avoid surprises.
  count="$(adb devices | grep -cw device || true)"
  [ "$count" = "1" ] || { echo "ERR: expected 1 adb device, found $count; pass a serial: scripts/install-arm64.sh <serial>"; adb devices; exit 1; }
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
UNSIGNED="$WORK/arm64-unsigned.apk"
ALIGNED="$WORK/arm64-aligned.apk"
SIGNED="$WORK/arm64-signed.apk"

# Strip arm64 .so into a replacements dir; python injects these for matching
# entries during repack. Skipped (empty dir) when llvm-strip is unavailable.
REPL="$WORK/stripped"
if [ -n "$STRIP" ]; then
  echo ">>> strip arm64 .so (debug symbols) via $STRIP"
  for entry in $(unzip -Z1 "$APK" 'lib/arm64-v8a/*.so' 2>/dev/null); do
    mkdir -p "$REPL/$(dirname "$entry")"
    unzip -p "$APK" "$entry" > "$REPL/$entry"
    "$STRIP" --strip-unneeded "$REPL/$entry" 2>/dev/null || rm -f "$REPL/$entry"
  done
else
  echo ">>> llvm-strip not found (set ANDROID_NDK_HOME); shipping unstripped .so"
fi

echo ">>> repack arm64-only from $APK"
python3 - "$APK" "$UNSIGNED" "$REPL" <<'PY'
import sys, os, zipfile
src, dst, repl = sys.argv[1], sys.argv[2], sys.argv[3]
DROP = ('lib/x86_64/', 'lib/x86/', 'lib/armeabi', 'lib/mips')
with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, 'w') as zout:
    dropped = stripped = 0
    for info in zin.infolist():
        n = info.filename
        if n.startswith(DROP):
            dropped += 1
            continue
        if n.startswith('META-INF/') and n.rsplit('.', 1)[-1] in ('RSA', 'SF', 'MF'):
            continue  # old signature; re-signed below
        zi = zipfile.ZipInfo(n, date_time=info.date_time)
        zi.external_attr = info.external_attr
        rp = os.path.join(repl, n)
        if os.path.isfile(rp):
            data = open(rp, 'rb').read()       # pre-stripped .so
            zi.compress_type = zipfile.ZIP_STORED   # .so must stay STORED + aligned
            stripped += 1
        else:
            data = zin.read(n)
            zi.compress_type = info.compress_type   # keep originals as-is
        zout.writestr(zi, data)
print(f"    dropped {dropped} non-arm64 lib entries, stripped {stripped} arm64 .so")
PY

echo ">>> zipalign (page-align uncompressed .so)"
"$ZIPALIGN" -p -f 4 "$UNSIGNED" "$ALIGNED"

echo ">>> sign with debug keystore"
"$APKSIGNER" sign \
  --ks "$DEBUG_KEYSTORE" --ks-pass pass:android \
  --ks-key-alias androiddebugkey --key-pass pass:android \
  --out "$SIGNED" "$ALIGNED"

mkdir -p "$(dirname "$OUT")"
cp "$SIGNED" "$OUT"
echo ">>> kept $OUT ($(du -h "$OUT" | cut -f1))"
[ "$NO_INSTALL" = "1" ] && exit 0

echo ">>> install ($(du -h "$OUT" | cut -f1))"
"${ADB[@]}" install -r -t "$OUT"
echo ">>> free space on device:"
"${ADB[@]}" shell df -h /data 2>/dev/null | head -2
