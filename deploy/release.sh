#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# TASK-876: the files `install.sh` downloads, in one directory to upload.
#
#   deploy/release.sh OUT_DIR SIGNING_KEY [IMAGE]
#
# The program is taken out of the image built from deploy/Containerfile on
# this machine's architecture; SIGNING_KEY is an ssh-ed25519 private key.
# For a second architecture run it there with the same OUT_DIR and the same
# install.sh: what is already in it is signed again only if it is still what
# the first run signed, under the number it got then: old files never pass for
# a new release. A new release takes an empty OUT_DIR.
set -euo pipefail

[ $# -ge 2 ] || { sed -n '3,14p' "$0" >&2; exit 2; }
OUT="$1" KEY="$2" IMAGE="${3:-localhost/min-node:latest}"
ENGINE="$(command -v podman || command -v docker)"
HERE="$(cd "$(dirname "$0")" && pwd)"

die() { echo "release: $1" >&2; exit 1; }

mkdir -p "$OUT"
# The number only grows: `install.sh` refuses a release below the installed.
NUMBER="$(date -u +%Y%m%d%H%M%S)"
SIGNED_VERSION=""
if [ -n "$(ls -A "$OUT")" ]; then
  [ -f "$OUT/SHA256SUMS" ] && [ -f "$OUT/SHA256SUMS.sig" ] || die "$OUT is neither empty nor a signed release"
  (
    cd "$OUT"
    ssh-keygen -Y verify -f <(echo "min-release $(ssh-keygen -y -f "$KEY")") -I min-release \
      -n min-node -s SHA256SUMS.sig < SHA256SUMS > /dev/null || die "the signature in $OUT is not of this key"
    grep -Ev '^(release|version) ' SHA256SUMS | sha256sum --strict --quiet -c || die "a file in $OUT was changed after signing"
    for f in min-linux-*; do
      grep -F "  $f" SHA256SUMS > /dev/null || die "$f in $OUT was never signed"
    done
  )
  cmp -s "$HERE/install.sh" "$OUT/install.sh" || die "install.sh differs from the one in $OUT: another release"
  NUMBER="$(awk '$1 == "release" { print $2 }' "$OUT/SHA256SUMS")"
  SIGNED_VERSION="$(awk '$1 == "version" { print $2 }' "$OUT/SHA256SUMS")"
  [ -n "$NUMBER" ] && [ -n "$SIGNED_VERSION" ] || die "the release in $OUT has no number or version"
fi
BOX="$("$ENGINE" create "$IMAGE")"
NEW="$(mktemp -d)"
trap '"$ENGINE" rm -f -v "$BOX" > /dev/null; rm -rf "$NEW"' EXIT
"$ENGINE" cp "$BOX:/min" "$NEW/min"
VERSION="$("$NEW/min" --version | awk '{ print $2 }')"
[ -n "$VERSION" ] || die "the program does not tell its version"
[ "${SIGNED_VERSION:-$VERSION}" = "$VERSION" ] || die "$OUT holds version $SIGNED_VERSION, the image $VERSION"
PROGRAM="$OUT/min-linux-$(uname -m)"
[ ! -e "$PROGRAM" ] || cmp -s "$NEW/min" "$PROGRAM" || die "$PROGRAM is another build: a new release takes an empty directory"
cp "$NEW/min" "$PROGRAM"
cp "$HERE/install.sh" "$OUT/install.sh"
cd "$OUT"
rm -f SHA256SUMS SHA256SUMS.sig
{ echo "release $NUMBER"; echo "version $VERSION"; sha256sum install.sh min-linux-*; } > SHA256SUMS
# The namespace is `SIGN_NAMESPACE` of install.sh.
ssh-keygen -Y sign -f "$KEY" -n min-node SHA256SUMS
cat SHA256SUMS
