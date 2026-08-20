#!/usr/bin/env bash
# The gate. One entry point, so that what a contributor runs, what a hook runs,
# and what CI will eventually run are literally the same commands.
#
#   scripts/gate.sh fmt      formatting only            (seconds)
#   scripts/gate.sh clippy   lint, warnings are errors
#   scripts/gate.sh test     cargo test --workspace
#   scripts/gate.sh rust     all three, in that order   (default)
#   scripts/gate.sh android  assembleDebug + unit tests + lintDebug
#   scripts/gate.sh all      rust, then android
#
# Exit code is the result. Note it is captured directly and never through a
# pipe: `cmd | tail` reports the status of `tail`, which turns a home-made
# gate permanently green.
set -uo pipefail

TREE="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "gate: not inside a git working tree" >&2; exit 2; }
MANIFEST="$TREE/Cargo.toml"
MODE="${1:-rust}"

# A shared CARGO_TARGET_DIR across worktrees was confirmed three times to link
# tests against a foreign crate and to report foreign compile errors
# (WAVE-SHARED-TARGET-CROSS-CONTAMINATION). If this tree is a linked worktree
# and no target dir was chosen, pick a distinct one instead of sharing.
if [ -z "${CARGO_TARGET_DIR:-}" ] && [ -f "$TREE/.git" ]; then
  export CARGO_TARGET_DIR="$TREE/target"
  echo "gate: linked worktree — using its own $CARGO_TARGET_DIR"
fi

step() {
  local name="$1"; shift
  echo "── $name"
  echo "   + $*"
  "$@"
  local rc=$?
  if [ $rc -ne 0 ]; then
    echo "── FAIL: $name (exit $rc)" >&2
    return $rc
  fi
  echo "── ok: $name"
  return 0
}

rust_fmt()    { step "cargo fmt --check"   cargo fmt --manifest-path "$MANIFEST" --all -- --check; }
rust_clippy() { step "cargo clippy"        cargo clippy --manifest-path "$MANIFEST" --all-targets -- -D warnings; }
rust_test()   { step "cargo test"          cargo test --manifest-path "$MANIFEST" --workspace; }

android_gate() {
  if [ ! -x "$TREE/android/gradlew" ]; then
    echo "gate: no android/gradlew — skipping android" >&2
    return 0
  fi
  # Gradle needs JDK 17..21; JDK 25 breaks the Kotlin plugin with
  # "IllegalArgumentException: 25.0.2".
  if [ -z "${JAVA_HOME:-}" ] && [ -d /usr/lib/jvm/java-21-openjdk ]; then
    export JAVA_HOME=/usr/lib/jvm/java-21-openjdk
    echo "gate: JAVA_HOME unset — using $JAVA_HOME"
  fi
  ( cd "$TREE/android" && step "gradle assemble+test+lint" \
      ./gradlew --quiet assembleDebug testDebugUnitTest lintDebug )
}

case "$MODE" in
  fmt)     rust_fmt ;;
  clippy)  rust_clippy ;;
  test)    rust_test ;;
  rust)    rust_fmt && rust_clippy && rust_test ;;
  android) android_gate ;;
  all)     rust_fmt && rust_clippy && rust_test && android_gate ;;
  *) echo "usage: scripts/gate.sh {fmt|clippy|test|rust|android|all}" >&2; exit 2 ;;
esac
RC=$?

if [ $RC -eq 0 ]; then echo "gate: PASS ($MODE)"; else echo "gate: FAIL ($MODE), exit $RC" >&2; fi
exit $RC
