#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A whole release in one run, as a directory to upload.
#
#   deploy/release.sh OUT_DIR KEYS_DIR
#
# Builds the node for every architecture from the last commit, on this one
# machine, then signs the lot once: the programs, install.sh, the version, the
# commit and the release number. Uncommitted changes stop it, and OUT_DIR must
# be new or empty: it is filled only when everything has succeeded.
# KEYS_DIR comes from deploy/release-keys.sh. JOBS=N limits the compile jobs.
set -euo pipefail

[ $# -eq 2 ] || { sed -n '3,11p' "$0" >&2; exit 2; }
OUT="$1" KEYS="$2"
ARCHES="x86_64 aarch64"
JOBS="${JOBS:-$(( ($(nproc) + 1) / 2 ))}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

die() { echo "release: $1" >&2; exit 1; }

# Everything that can be refused is refused before the long build.
ENGINE="$(command -v podman || command -v docker)" || die "podman or docker is needed"
for kind in ssh-ed25519 ssh-rsa ml-dsa-65; do
  grep -q "PRIVATE KEY" "$KEYS/$kind" || die "$KEYS/$kind is not a private key"
done
LINE="$("$REPO/deploy/release-keys.sh" line "$KEYS")" || die "no public halves in $KEYS"
# Signed with other keys, a release is refused by every node there is.
grep -qF -- "$LINE" "$REPO/deploy/install.sh" || die "install.sh trusts other keys than those in $KEYS"
[ ! -e "$OUT" ] || { [ -d "$OUT" ] && [ -z "$(ls -A "$OUT")" ]; } || die "$OUT is not empty: a release takes a new directory"
[ -z "$(git -C "$REPO" status --porcelain --untracked-files=no)" ] || die "there are uncommitted changes: commit them first"
COMMIT="$(git -C "$REPO" rev-parse HEAD)"

WORK="$(mktemp -d)" BOX=""
trap '[ -z "$BOX" ] || "$ENGINE" rm -f -v "$BOX" > /dev/null; rm -rf "$WORK"' EXIT
# The build sees the commit, not the working tree, so an edit made while it
# runs or a file never added to git cannot get in.
mkdir "$WORK/src" "$WORK/rel"
git -C "$REPO" archive "$COMMIT" | tar -x -C "$WORK/src"

VERSION=""
for arch in $ARCHES; do
  echo "release: building $arch from ${COMMIT:0:12}" >&2
  "$ENGINE" build -f "$WORK/src/deploy/Containerfile" --target release --iidfile "$WORK/image" \
    --build-arg "ARCH=$arch" --build-arg "JOBS=$JOBS" "$WORK/src" >&2
  BOX="$("$ENGINE" create "$(cat "$WORK/image")" /min)"
  "$ENGINE" cp "$BOX:/min" "$WORK/rel/min-linux-$arch"
  "$ENGINE" cp "$BOX:/version" "$WORK/version"
  "$ENGINE" rm -f -v "$BOX" > /dev/null; BOX=""
  # The program itself said this, run by the build on its architecture.
  said="$(awk '{ print $2 }' "$WORK/version")"
  [ -n "$said" ] || die "the $arch program does not tell its version"
  [ "${VERSION:=$said}" = "$said" ] || die "the $arch program is $said, the first one $VERSION"
done

cp "$WORK/src/deploy/install.sh" "$WORK/rel/install.sh"
cd "$WORK/rel"
# The number only grows: `install.sh` refuses a release below the installed.
{
  echo "release $(date -u +%Y%m%d%H%M%S)"; echo "version $VERSION"; echo "commit $COMMIT"
  sha256sum install.sh min-linux-*
} > SHA256SUMS
"$REPO/deploy/release-keys.sh" sign "$KEYS" SHA256SUMS
cd - > /dev/null
mkdir -p "$OUT"
cp "$WORK/rel"/* "$OUT/"
cat "$OUT/SHA256SUMS"
