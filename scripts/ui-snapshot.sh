#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Record JVM screenshots of every @Preview under org.min.android.ui (Roborazzi +
# Robolectric, no device) and print the PNG paths and their count.
#
#   scripts/ui-snapshot.sh          record
#   scripts/ui-snapshot.sh --tree   record and also dump the layout tree (*.json)
#
# The output directory is emptied first, so the count is what THIS run produced:
# a stale PNG from an earlier run must not read as a fresh render. Zero PNGs is a
# failure, not a green. These are the agent's eyes, not a gate: renders differ
# across machines, so nothing here is compared against a golden.
set -uo pipefail

TREE="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "ui-snapshot: not inside a git working tree" >&2; exit 2; }
OUT="$TREE/android/app/build/outputs/roborazzi"
LOG_DIR="$TREE/target/gate-logs"
LOG="$LOG_DIR/ui-snapshot.log"

# Gradle needs JDK 17..21; JDK 25 breaks the Kotlin plugin.
if [ -z "${JAVA_HOME:-}" ] && [ -d /usr/lib/jvm/java-21-openjdk ]; then
  export JAVA_HOME=/usr/lib/jvm/java-21-openjdk
fi
# A fresh worktree has no local.properties (gitignored); borrow the main tree's.
MAIN_TREE="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")"
if [ ! -f "$TREE/android/local.properties" ] && [ -f "$MAIN_TREE/android/local.properties" ]; then
  cp "$MAIN_TREE/android/local.properties" "$TREE/android/local.properties"
  echo "ui-snapshot: copied local.properties from $MAIN_TREE"
fi

extra=()
[ "${1:-}" = "--tree" ] && extra+=("-Proborazzi.dumpUiTree=true")

mkdir -p "$LOG_DIR"
rm -rf "$OUT"
( cd "$TREE/android" && ./gradlew :app:recordRoborazziDebug "${extra[@]}" ) >"$LOG" 2>&1
GRADLE_EXIT=$?

shots=()
[ -d "$OUT" ] && while IFS= read -r f; do shots+=("$f"); done < <(find "$OUT" -name '*.png' | sort)
printf '%s\n' "${shots[@]}"
echo "ui-snapshot: ${#shots[@]} PNG in $OUT (gradle exit $GRADLE_EXIT, log $LOG)"

if [ "$GRADLE_EXIT" -ne 0 ] || [ "${#shots[@]}" -eq 0 ]; then
  echo "ui-snapshot: FAIL — see $LOG" >&2
  exit 1
fi
