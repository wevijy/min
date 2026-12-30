#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build min-ffi cdylib for Android targets via cargo-ndk.
#
# Usage:
#   scripts/build-android.sh [debug|release] [arm64|x86_64|all] [output-dir]
#
# Output: <output-dir, default android/min-core/src/main/jniLibs>/<abi>/libmin_ffi.so
#
# Requires:
#   - cargo-ndk (cargo install cargo-ndk)
#   - rustup targets aarch64-linux-android, x86_64-linux-android
#   - ANDROID_NDK_HOME or /opt/android-ndk
#
# Platform level: 26 (matches android minSdk in Phase 4 plan).
set -euo pipefail

MODE="${1:-debug}"
TARGET="${2:-all}"
PLATFORM=26

case "$MODE" in
  debug|release) ;;
  *) echo "ERR: mode must be debug or release, got '$MODE'"; exit 1 ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$WORKSPACE_ROOT"

# A linked worktree (.git is a file) never builds into another tree's target:
# cargo would take its libraries there as fresh for that tree. Same rule as in
# gate.sh.
if [ -f .git ]; then
  case "${CARGO_TARGET_DIR:-}" in
    "" | "$WORKSPACE_ROOT" | "$WORKSPACE_ROOT"/*) ;;
    *)
      echo "linked worktree with a foreign CARGO_TARGET_DIR ($CARGO_TARGET_DIR)" >&2
      export CARGO_TARGET_DIR="$WORKSPACE_ROOT/target"
      echo "  now $CARGO_TARGET_DIR" >&2
      ;;
  esac
fi

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  if [ -d /opt/android-ndk ]; then
    export ANDROID_NDK_HOME=/opt/android-ndk
  else
    echo "ERR: ANDROID_NDK_HOME not set and /opt/android-ndk not found"
    exit 1
  fi
fi
echo "ANDROID_NDK_HOME=$ANDROID_NDK_HOME"

JNI_OUT="${3:-$WORKSPACE_ROOT/android/min-core/src/main/jniLibs}"
mkdir -p "$JNI_OUT"

# A release does not say whose computer built it (check-build-paths.py). Rust
# paths are renamed by the compiler. OpenSSL keeps the directory it was built in,
# and no flag renames that, so the target directory gets a second name without a
# home in it: one per tree, since two trees never share a target.
if [ "$MODE" = "release" ]; then
  flags="${CARGO_ENCODED_RUSTFLAGS:-}"
  for rename in "$HOME=/builder" "$WORKSPACE_ROOT=/min" \
    "${CARGO_HOME:-$HOME/.cargo}=/cargo" "${RUSTUP_HOME:-$HOME/.rustup}=/rustup"; do
    flags+="${flags:+$'\x1f'}--remap-path-prefix=$rename"   # the last match wins
  done
  export CARGO_ENCODED_RUSTFLAGS="$flags"
  real_target="${CARGO_TARGET_DIR:-$WORKSPACE_ROOT/target}"
  mkdir -p "$real_target"
  real_target="$(realpath "$real_target")"
  # Anybody may write to /var/tmp and the name can be guessed, so whatever is
  # there already has to be our own link. The sticky bit keeps it ours after.
  link="${MIN_BUILD_LINKS:-/var/tmp}/min-build-$(stat -c %d-%i "$WORKSPACE_ROOT")"
  ours() { [ -L "$link" ] && [ "$(stat -c %u "$link")" = "$(id -u)" ]; }
  if [ -e "$link" ] || [ -L "$link" ]; then
    ours || { echo "ERR: $link is not a link of yours" >&2; exit 1; }
  fi
  ln -sfnT "$real_target" "$link"
  ours && [ "$(readlink "$link")" = "$real_target" ] ||
    { echo "ERR: $link was changed by somebody else" >&2; exit 1; }
  export CARGO_TARGET_DIR="$link"
fi

# abi-name : rust-triple
ABI_ARM64="arm64-v8a:aarch64-linux-android"
ABI_X86_64="x86_64:x86_64-linux-android"

build_one() {
  local pair="$1"
  local abi="${pair%%:*}"
  local triple="${pair##*:}"
  echo ">>> cargo-ndk build $abi ($triple) $MODE platform=$PLATFORM"
  local release_flag=()
  [ "$MODE" = "release" ] && release_flag=("--release")
  # A stripped release .so left here outlives a later debug build: cargo-ndk does
  # not replace it, and uniffi-bindgen then finds no metadata (gate red after
  # assembleRelease, 2026-10-20). Remove it so the copy always happens.
  rm -f "$JNI_OUT/$abi/libmin_ffi.so"
  cargo ndk \
    --target "$abi" \
    --platform "$PLATFORM" \
    --output-dir "$JNI_OUT" \
    build "${release_flag[@]}" -p min-ffi

  # Release: strip debug symbols (debug-unstripped .so ~48M/abi → release ≪).
  # llvm-strip from the NDK; debuginfo is not needed in the distribution.
  if [ "$MODE" = "release" ]; then
    local strip_bin
    # llvm-strip = a symlink to llvm-objcopy in the NDK → no -type f.
    strip_bin="$(find "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt" \
      -name 'llvm-strip' 2>/dev/null | head -n1)"
    [ -n "$strip_bin" ] || { echo "ERR: llvm-strip not found in NDK"; exit 1; }
    "$strip_bin" --strip-unneeded "$JNI_OUT/$abi/libmin_ffi.so"
    echo "    stripped $abi via $strip_bin"
    python3 "$SCRIPT_DIR/check-build-paths.py" "$JNI_OUT/$abi/libmin_ffi.so"
  fi
}

case "$TARGET" in
  arm64)  build_one "$ABI_ARM64"  ;;
  x86_64) build_one "$ABI_X86_64" ;;
  all)
    build_one "$ABI_ARM64"
    build_one "$ABI_X86_64"
    ;;
  *) echo "ERR: target must be arm64, x86_64, or all, got '$TARGET'"; exit 1 ;;
esac

echo
echo ">>> output:"
find "$JNI_OUT" -name "libmin_ffi.so" -exec sh -c 'printf "%s  " "$1"; file "$1" | sed "s/^[^:]*: //"; printf "  size: "; du -h "$1" | cut -f1' _ {} \;
