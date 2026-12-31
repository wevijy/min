#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The gate. One entry point, so that what a contributor runs, what a hook runs,
# and what CI will eventually run are literally the same commands.
#
#   scripts/gate.sh fmt      formatting only            (seconds)
#   scripts/gate.sh mods     every `mod X;` has a tracked file  (instant)
#   scripts/gate.sh spdx     every published source has an SPDX header (~0.7s)
#   scripts/gate.sh version  Cargo.toml, Cargo.lock and CHANGELOG.md name one version (instant)
#   scripts/gate.sh tasks    task files are consistent           (instant)
#   scripts/gate.sh scripts  unit tests of scripts/*.py           (~1s)
#   scripts/gate.sh licenses in-app licence asset matches the APK graph (~0.6s)
#   scripts/gate.sh temp     sweep test debris out of the temp dir (instant)
#   scripts/gate.sh secrets  gitleaks over the staged diff      (~0.1s)
#   scripts/gate.sh history  gitleaks over the whole history    (~30s)
#   scripts/gate.sh fast     fmt + mods + spdx + version + tasks + metrics + rng + texts + comments + scripts + licenses + secrets + test-weaken — compiles nothing, ~4s
#   scripts/gate.sh clippy   lint, warnings are errors
#   scripts/gate.sh test     cargo nextest run --workspace + doctests
#   scripts/gate.sh quick    fast + RustSec advisories + clippy: `rust` without the tests
#   scripts/gate.sh rust     all of the above plus RustSec advisories, in plan order   (default)
#   scripts/gate.sh android  assembleDebug + unit tests + lintDebug + register ceiling + APK ABIs
#   scripts/gate.sh advisories  cargo-deny: RustSec advisories against Cargo.lock
#   scripts/gate.sh deny     cargo-deny: advisories/licenses/bans/sources
#   scripts/gate.sh maven    CVE of the Android dependencies via OSV (from lock files)
#   scripts/gate.sh coverage zero cells of the coverage matrix against a live measurement
#   scripts/gate.sh metrics  MetricsSnapshot counters that no test reads
#   scripts/gate.sh rng      unseeded randomness in node-side code (TASK-767)
#   scripts/gate.sh texts    printed texts without task numbers and other labels of ours
#   scripts/gate.sh comments comments of published sources are in English (~1s)
#   scripts/gate.sh supply   deny + maven — the whole supply chain
#   scripts/gate.sh all      rust, then android
#   scripts/gate.sh tree-id  the id of the working tree a pass marker names
#
# A pass writes <git-dir>/gate-pass/<mode>.json naming the working tree it ran
# on (`tree-id`), so "the full gate passed on THIS tree" can be checked rather
# than claimed — a Stop hook compares it with the tree at the moment of "green".
# No marker when the tree changed during the run: the verdict is then about
# neither state.
#
# `deny`, `maven` and `supply` are NOT part of `rust`/`all`: both stages go to the network
# (the RustSec advisory DB, api.osv.dev), and offline they would go red for no reason.
# Their place is before a release and in CI, not in pre-commit.
# The advisories class alone IS part of `rust`/`all` (TASK-586, 2026-11-13): it
# refreshes the database when the network answers and otherwise checks against
# the copy on disk, saying so — offline it is stale, not red.
#
# The run ends with a step x status matrix and `gate: N/M steps ok (<mode>)`:
# M counts every stage of the mode, including the ones a failure kept from
# running, so a partial run cannot pass for a whole one by its last line.
#
# Exit code is the result. Note it is captured directly and never through a
# pipe: `cmd | tail` reports the status of `tail`, which turns a home-made
# gate permanently green.
set -uo pipefail

TREE="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "gate: not inside a git working tree" >&2; exit 2; }
MANIFEST="$TREE/Cargo.toml"
MODE="${1:-rust}"

# TWO independent things must hold for the target directory, and until
# 2026-08-23 this guard knew only the first:
#
#   1. it must be THIS tree's own — a dir shared across worktrees links test
#      binaries against a foreign crate (WAVE-SHARED-TARGET-CROSS-CONTAMINATION);
#   2. it must live on DISK, not in tmpfs.
#
# Being this tree's own says nothing about being on disk: two pairs, two checks.
# The second one was missing and cost 3.5 GB of RAM. /tmp on this machine is a
# 16 GB tmpfs, so a worktree created under the session scratchpad defaults to a
# target inside RAM, and one debug build of this workspace fills it. The damage
# is not local either: the test fleet puts its SQLite databases in
# std::env::temp_dir(), so a neighbouring session sees unexplained SQLite
# failures rather than "out of space".
#
# Note WHICH branch caused it: the one for an UNSET variable, previously
# commented "nothing to fix". It restated cargo's default correctly — and
# cargo's default is exactly what puts the target in RAM here.
#
# The guard used to fire only when the variable was UNSET — which is the one
# case that never needed guarding: with no variable, cargo already builds into
# $TREE/target, so the branch only restated the default. The failure mode named
# in the backlog is the opposite one: the variable IS set and points at a
# directory shared with another worktree. That is what is caught here.
#
# A linked worktree has .git as a FILE (a gitdir pointer), the main tree has it
# as a directory — that is the discriminator.
if [ -f "$TREE/.git" ]; then
  case "${CARGO_TARGET_DIR:-}" in
    "") ;;                                  # default = $TREE/target, nothing to fix
    "$TREE" | "$TREE"/*) ;;                 # already this tree's own
    *)
      echo "gate: linked worktree with a foreign CARGO_TARGET_DIR" >&2
      echo "gate:   was ${CARGO_TARGET_DIR} — building there would link foreign" >&2
      echo "gate:   test binaries" >&2
      export CARGO_TARGET_DIR="$TREE/target"
      echo "gate:   now $CARGO_TARGET_DIR" >&2
      ;;
  esac
fi

# Half two, over the EFFECTIVE value — whether it was set, defaulted, or just
# redirected above — and for the main tree as well as a linked worktree.
effective_target="${CARGO_TARGET_DIR:-$TREE/target}"
probe="$effective_target"
while [ ! -e "$probe" ] && [ "$probe" != "/" ]; do probe="$(dirname "$probe")"; done
case "$(stat -f -c %T "$probe" 2>/dev/null || echo unknown)" in
  tmpfs | ramfs)
    # Keyed by tree path, so two worktrees never share one — that would trade
    # this bug for the cross-contamination bug above.
    on_disk="${XDG_CACHE_HOME:-$HOME/.cache}/min-gate-target/$(printf '%s' "$TREE" \
      | sha1sum | cut -c1-12)"
    echo "gate: target directory is in RAM, not on disk" >&2
    echo "gate:   was $effective_target (tmpfs)" >&2
    if ! mkdir -p "$on_disk"; then
      echo "gate:   cannot create $on_disk — refusing to build into RAM" >&2
      exit 2
    fi
    # No silent fallback: if the cache is tmpfs too, say so instead of guessing.
    if [ "$(stat -f -c %T "$on_disk" 2>/dev/null)" = tmpfs ]; then
      echo "gate:   $on_disk is tmpfs as well — set XDG_CACHE_HOME to a disk" >&2
      exit 2
    fi
    export CARGO_TARGET_DIR="$on_disk"
    echo "gate:   now $CARGO_TARGET_DIR" >&2
    ;;
esac

# One row per step: status, name, wall time. A file rather than an array,
# because some steps run in a subshell (`( cd ... && step ... )`).
STEP_LOG="$(mktemp)" || { echo "gate: cannot create the step log" >&2; exit 2; }
trap 'rm -f "$STEP_LOG"' EXIT
record() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$STEP_LOG"; }

# Every step reports its wall time, so a slow gate names its slow stage
# instead of inviting a guess.
step() {
  local name="$1"; shift
  echo "── $name"
  echo "   + $*"
  local started=$SECONDS
  "$@"
  local rc=$?
  local took=$((SECONDS - started))
  if [ $rc -ne 0 ]; then
    echo "── FAIL: $name (exit $rc, ${took}s)" >&2
    record FAIL "$name" "${took}s"
    return $rc
  fi
  echo "── ok: $name (${took}s)"
  record ok "$name" "${took}s"
  return 0
}

rust_fmt()    { step "cargo fmt --check"   cargo fmt --manifest-path "$MANIFEST" --all -- --check; }
# Formatting of STAGED .rs files ONLY — the guard's scope equals the scope
# of the commit.
#
# Why a separate function. `cargo fmt --all --check` looks at the whole tree, while
# a commit here is always limited to paths (`git commit -- <paths>`, because
# the index is shared by several sessions). Because of that, another session's UNFINISHED file
# blocked an unrelated commit to a quite different area — caught 2026-08-23 on
# an edit of two `.md` files that a neighbour session's WIP in `min-resource` would not let through.
# This is exactly the class "the guard watches the wrong pair": the tree was checked,
# the paths were committed.
#
# Nothing is lost: an unformatted file still fails pre-commit
# for WHOEVER commits it, and `rust`/`all` still look at the whole tree.
rust_fmt_staged() {
  local files
  files="$(git -C "$TREE" diff --cached --name-only --diff-filter=ACM -- '*.rs')" || return 1
  [ -n "$files" ] || { echo "── ok: cargo fmt --check (no .rs staged)"
                       record ok "cargo fmt --check (no .rs staged)" "0s"; return 0; }
  # shellcheck disable=SC2086
  ( cd "$TREE" && step "cargo fmt --check (staged)" rustfmt --edition 2021 --check $files )
}
rust_clippy() { step "cargo clippy"        cargo clippy --manifest-path "$MANIFEST" --all-targets -- -D warnings; }
# nextest runs every test in its own process, all binaries in parallel: the
# same 3011 tests as `cargo test`, ~140 s instead of ~916 s. It
# does not run doctests, so they keep a step of their own — a doctest added
# later would otherwise drop out silently. Retries stay at nextest's default
# of zero: a retry would hide a flaky test, and a flaky test is a bug here.
rust_test() {
  if ! command -v cargo-nextest >/dev/null 2>&1; then
    echo "── FAIL: cargo nextest (cargo-nextest is not installed)" >&2
    return 1
  fi
  step "cargo nextest" cargo nextest run --manifest-path "$MANIFEST" --workspace --no-fail-fast || {
    local rc=$?; record "not run" "cargo test --doc" ""; return $rc; }
  step "cargo test --doc" cargo test --manifest-path "$MANIFEST" --workspace --doc
}
# Checks the git INDEX, not the disk: a declared module whose file was never
# `git add`ed builds fine locally and breaks every fresh clone.
rust_mods()   { step "check-mods"           python3 "$TREE/scripts/check-mods.py"; }
spdx_check()  { step "check-spdx"           python3 "$TREE/scripts/check-spdx.py"; }
# Cargo.toml, Cargo.lock and the changelog say the same version.
version_check() { step "check-version"      python3 "$TREE/scripts/check-version.py"; }

# Task status lives in one file per task. The task files and their checker are
# internal process and stay out of the public snapshot (.gitattributes), so a
# tree without task files skips the step and says so. A tree WITH task files and
# no checker still fails: python3 cannot open the script.
tasks_check() {
  if [ ! -d "$TREE/tasks" ]; then
    echo "── skip: check-tasks (no task files in this tree)"
    record skip "check-tasks" ""
    return 0
  fi
  step "check-tasks"          python3 "$TREE/scripts/check-tasks.py" "$TREE"
}

# Unit tests of the scripts this gate runs. Until 2026-10-11 nothing ran them,
# and two tests of list-tasks.py went stale unnoticed after the `wave` column.
scripts_tests() { step "scripts unit tests" python3 -m unittest discover -s "$TREE/scripts" -p 'test_*.py'; }

# The APK carries the licence texts of what it links (assets/licenses.json).
# Red when a dependency change leaves the asset behind the crate graph or the
# release classpath, or when a crate with native code appears that the hand
# overlay does not name: crate metadata cannot see vendored C.
licenses_check() { step "check-licenses" python3 "$TREE/scripts/licenses.py" check; }

# Test runs leave their SQLite databases behind: the fleet builds paths out of
# `std::env::temp_dir()` by hand, 57 call sites with no `TempDir` among them, so
# nothing reclaims them. Measured 2026-09-18: one `gate.sh rust` left 150
# entries and 37 MB. On this machine /tmp is a 16 GB tmpfs — the same RAM the
# guard at the top of this file protects the target directory from.
#
# It runs FIRST, not last, so that it also cleans up after a run that died
# before reaching the end; and it only ever removes entries whose pid is dead
# AND which nothing has touched recently, so a session running its own tests
# alongside keeps its databases. Never a hard failure: a sweep that could not
# free space is not a reason to refuse to build.
temp_sweep() { step "clean-temp" python3 "$TREE/scripts/clean-temp.py" || true; }

# A missing gitleaks is a hard failure, not a skip. A scanner that quietly
# does not run reads as "clean" in exactly the situation it exists for; the
# cost of that lie is a committed credential. Install it, or --no-verify.
need_gitleaks() {
  command -v gitleaks >/dev/null 2>&1 && return 0
  echo "gate: gitleaks not installed — the secret scan cannot run." >&2
  echo "      Arch: pacman -S gitleaks | macOS: brew install gitleaks" >&2
  echo "      https://github.com/gitleaks/gitleaks" >&2
  return 127
}
# Staged diff only: measured 0.16s over 89 KB, so the pre-commit budget goes
# 1.82s -> ~1.9s. --redact keeps a found secret out of the terminal scrollback.
secrets_staged()  { need_gitleaks && step "gitleaks (staged)" \
    gitleaks git "$TREE" --staged --no-banner --redact -c "$TREE/.gitleaks.toml"; }
# Whole history. Baseline 2026-08-19 over 1035 commits: 29 findings, all
# allowlisted by path in .gitleaks.toml, so anything reported now is new.
secrets_history() { need_gitleaks && step "gitleaks (history)" \
    gitleaks git "$TREE" --no-banner --redact -c "$TREE/.gitleaks.toml"; }

need_cargo_deny() {
  command -v cargo-deny >/dev/null 2>&1 && return 0
  echo "gate: cargo-deny not installed — supply-chain checks cannot run." >&2
  echo "      Arch: pacman -S cargo-deny | any: cargo install cargo-deny --locked" >&2
  return 127
}
cargo_deny() {
  need_cargo_deny && step "cargo deny" cargo deny --manifest-path "$MANIFEST" check
}
# RustSec advisories against Cargo.lock, the one cargo-deny class in `rust`.
# The fetch is a separate, forgiving call: a machine without network still
# checks, against the database it fetched last, and the line below says the
# verdict is about that copy. With no copy at all the check itself fails.
# The offline check reads the crate sources, and a fresh clone has none yet;
# with the sources in place `cargo fetch` does not touch the network.
advisories_check() {
  need_cargo_deny || return $?
  cargo fetch --quiet --locked --manifest-path "$MANIFEST" || return $?
  if ! cargo deny --manifest-path "$MANIFEST" fetch db >/dev/null 2>&1; then
    echo "gate: advisory database NOT refreshed (offline?) — checking against the local copy" >&2
  fi
  step "cargo deny advisories" \
    cargo deny --offline --manifest-path "$MANIFEST" check advisories
}
# Reads the resolved graph from android/**/gradle.lockfile. Without the lock it fails with
# code 2 rather than checking direct coordinates: "checked 17 of 123" reads
# as "checked".
maven_cve() { step "check-maven-cve" python3 "$TREE/scripts/check-maven-cve.py"; }
# Compares the ZERO cells of docs/sim-coverage-matrix.md with a live measurement of all scenes.
# Not in `rust`: running every scene takes minutes. Its place is that of deny/maven — before
# CITING the table, and before a release. The table had already lied for three weeks
# with eight cells, and a wrong conclusion was drawn from it (SIM-COVERAGE-MATRIX-STALE).
sim_coverage() { step "check-sim-coverage" python3 "$TREE/scripts/check-sim-coverage.py"; }
# A ratchet on counters: a MetricsSnapshot field that does not appear in test code
# AT ALL silently yields zero, and zero reads as "the mechanism never ran". The list
# of currently unread ones is pinned in the script and may only shrink.
# Not in `rust`: a tree scan, rarely edited.
metrics_asserted() { step "check-metrics-asserted" python3 "$TREE/scripts/check-metrics-asserted.py"; }
# TASK-767: node-side code draws randomness from a seedable generator or a
# named exception (crypto, ids); a new unseeded draw would bring back the
# spread between runs of one sim seed. A tree scan, ~1.5 s.
node_rng() { step "check-node-rng" python3 "$TREE/scripts/check-node-rng.py"; }
# TASK-944: a task number or a name of a plan item in what a program prints says
# nothing to the person who reads it. All published sources, ~1.5 s.
printed_text() { step "check-printed-text" python3 "$TREE/scripts/check-printed-text.py"; }
# The app speaks two languages, the code one: a comment in Russian, even one that
# only names a button, stops everyone who does not read it.
comment_language() { step "check-comment-language" python3 "$TREE/scripts/check-comment-language.py"; }
# Staged diff only, warn-only (never fails): removed asserts or added skip
# markers go to the near-miss log; blocking waits for a replay over history.
# The script is internal process (export-ignore), so the public snapshot skips it.
test_weaken() {
  if [ ! -f "$TREE/scripts/check-test-weaken.py" ]; then
    echo "── skip: test-weaken (not in this tree)"
    record skip "test-weaken" ""
    return 0
  fi
  step "test-weaken" python3 "$TREE/scripts/check-test-weaken.py" --staged
}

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

  # android/local.properties carries sdk.dir and takes precedence over the
  # environment, but it is gitignored — so a fresh git worktree does not have
  # it, and Gradle falls back to whatever ANDROID_SDK_ROOT happens to be in the
  # environment. On this kind of setup that is often a system-wide SDK with no
  # accepted licences, and the build fails for a reason that has nothing to do
  # with the change under test. Point at a usable SDK when there is one.
  if [ ! -f "$TREE/android/local.properties" ]; then
    for sdk in "${ANDROID_SDK_ROOT:-}" "${ANDROID_HOME:-}" "$HOME/Android/Sdk"; do
      [ -n "$sdk" ] && [ -d "$sdk/licenses" ] || continue
      export ANDROID_SDK_ROOT="$sdk" ANDROID_HOME="$sdk"
      echo "gate: no android/local.properties — using SDK $sdk"
      break
    done
    if [ ! -d "${ANDROID_SDK_ROOT:-/nonexistent}/licenses" ]; then
      echo "gate: no Android SDK with accepted licences found;" \
           "set ANDROID_SDK_ROOT or create android/local.properties" >&2
    fi
  fi
  ( cd "$TREE/android" && step "gradle assemble+test+lint" \
      ./gradlew --quiet assembleDebug testDebugUnitTest lintDebug ) &&
    step "compose register ceiling" \
      python3 "$TREE/scripts/check-compose-registers.py" &&
    step "apk abis" python3 "$TREE/scripts/check-apk-abis.py"
}

# The working tree as `git add -A` would commit it: tracked edits plus
# untracked, not ignored files. Built in a throwaway copy of the index, because
# the real one is shared with parallel sessions. The
# throwaway index is read from HEAD, not copied: a copy carries stat data, and
# an edit of the same size within the timestamp granularity then reads as
# unchanged. `read-tree` leaves the stat data empty, so every file is hashed.
tree_id() {
  local index
  index="$(mktemp)" || return 1
  rm -f "$index"
  ( cd "$TREE" && { GIT_INDEX_FILE="$index" git read-tree HEAD 2>/dev/null || true; } &&
      GIT_INDEX_FILE="$index" git add -A &&
      GIT_INDEX_FILE="$index" git write-tree )
  local rc=$?
  rm -f "$index"
  return $rc
}

write_pass_marker() {
  local tree_at_end head clean=false dir
  tree_at_end="$(tree_id)" || return 1
  if [ "$tree_at_end" != "$TREE_AT_START" ]; then
    echo "gate: tree changed during the run — no pass marker ($TREE_AT_START -> $tree_at_end)" >&2
    return 0
  fi
  head="$(git -C "$TREE" rev-parse HEAD 2>/dev/null)" || head=""
  [ -n "$head" ] && [ "$(git -C "$TREE" rev-parse "HEAD^{tree}")" = "$tree_at_end" ] && clean=true
  dir="$(git -C "$TREE" rev-parse --absolute-git-dir)/gate-pass"
  mkdir -p "$dir" || return 1
  printf '{"mode": "%s", "tree": "%s", "head": "%s", "clean": %s, "finished": "%s"}\n' \
    "$MODE" "$tree_at_end" "$head" "$clean" "$(date -Iseconds)" > "$dir/$MODE.json"
  echo "gate: marker $MODE tree=$tree_at_end head=$head clean=$clean"
}

# Stages in order, stopping at the first failure like `a && b`, but each stage
# the failure kept from running gets a row: the count must see them. A stage
# that failed without a step of its own (a missing tool) gets a FAIL row.
run_plan() {
  local stage rows rc=0
  for stage in "$@"; do
    if [ $rc -ne 0 ]; then record "not run" "$stage" ""; continue; fi
    rows=$(wc -l < "$STEP_LOG")
    "$stage" || rc=$?
    if [ $rc -ne 0 ] && [ "$(wc -l < "$STEP_LOG")" -eq "$rows" ]; then
      record FAIL "$stage" ""
    fi
  done
  return $rc
}

summarize_steps() {
  [ -s "$STEP_LOG" ] || return 0
  echo "gate: steps"
  awk -F'\t' '{ printf "  %-8s %s%s\n", $1, $2, ($3 == "" ? "" : " (" $3 ")") }' "$STEP_LOG"
  echo "gate: $(awk -F'\t' '$1 == "ok"' "$STEP_LOG" | wc -l)/$(wc -l < "$STEP_LOG") steps ok ($MODE)"
}

if [ "$MODE" = tree-id ]; then tree_id; exit $?; fi
TREE_AT_START="$(tree_id)" || { echo "gate: cannot compute the tree id" >&2; exit 2; }

# Everything `rust` does short of running the tests.
QUICK=(rust_fmt rust_mods spdx_check version_check tasks_check metrics_asserted node_rng printed_text comment_language scripts_tests licenses_check secrets_staged advisories_check rust_clippy)

case "$MODE" in
  fmt)     rust_fmt ;;
  mods)    rust_mods ;;
  spdx)    spdx_check ;;
  version) version_check ;;
  tasks)   tasks_check ;;
  scripts) scripts_tests ;;
  licenses) licenses_check ;;
  temp)    temp_sweep ;;
  secrets) secrets_staged ;;
  history) secrets_history ;;
  fast)    run_plan rust_fmt_staged rust_mods spdx_check version_check tasks_check metrics_asserted node_rng printed_text comment_language scripts_tests licenses_check secrets_staged test_weaken ;;
  clippy)  rust_clippy ;;
  test)    rust_test ;;
  quick)   run_plan "${QUICK[@]}" ;;
  rust)    temp_sweep; run_plan "${QUICK[@]}" rust_test ;;
  android) android_gate ;;
  advisories) advisories_check ;;
  deny)    cargo_deny ;;
  maven)    maven_cve ;;
  coverage) sim_coverage ;;
  metrics)  metrics_asserted ;;
  rng)      node_rng ;;
  texts)    printed_text ;;
  comments) comment_language ;;
  supply)  run_plan cargo_deny maven_cve ;;
  all)     temp_sweep; run_plan "${QUICK[@]}" rust_test android_gate ;;
  *) echo "usage: scripts/gate.sh {fmt|mods|spdx|version|tasks|scripts|licenses|temp|secrets|history|fast|quick|clippy|test|rust|android|advisories|deny|maven|supply|coverage|metrics|rng|texts|comments|all|tree-id}" >&2; exit 2 ;;
esac
RC=$?

summarize_steps
if [ $RC -eq 0 ]; then write_pass_marker; echo "gate: PASS ($MODE)"; else echo "gate: FAIL ($MODE), exit $RC" >&2; fi
exit $RC
