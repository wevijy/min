#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# TASK-876: the files `install.sh` downloads, in one directory to upload.
#
#   deploy/release.sh OUT_DIR SIGNING_KEY [IMAGE]
#
# The program is taken out of the image built from deploy/Containerfile on
# this machine's architecture; SIGNING_KEY is an ssh-ed25519 private key.
# For a second architecture run it there with the same OUT_DIR: the sums are
# made anew over everything in it.
set -euo pipefail

[ $# -ge 2 ] || { sed -n '3,11p' "$0" >&2; exit 2; }
OUT="$1" KEY="$2" IMAGE="${3:-localhost/min-node:latest}"
ENGINE="$(command -v podman || command -v docker)"
HERE="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$OUT"
BOX="$("$ENGINE" create "$IMAGE")"
trap '"$ENGINE" rm -f -v "$BOX" > /dev/null' EXIT
"$ENGINE" cp "$BOX:/min" "$OUT/min-linux-$(uname -m)"
cp "$HERE/install.sh" "$OUT/install.sh"
cd "$OUT"
rm -f SHA256SUMS SHA256SUMS.sig
sha256sum install.sh min-linux-* > SHA256SUMS
# The namespace is `SIGN_NAMESPACE` of install.sh.
ssh-keygen -Y sign -f "$KEY" -n min-node SHA256SUMS
cat SHA256SUMS
