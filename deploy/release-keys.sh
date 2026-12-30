#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The keys a node release is signed with. Three of them, and install.sh wants
# every one: a release is forged only by who breaks elliptic curves (Ed25519),
# RSA and the post-quantum ML-DSA together.
#
#   deploy/release-keys.sh make DIR          three new private keys in a new DIR
#   deploy/release-keys.sh line DIR          their public halves: RELEASE_KEY of install.sh
#   deploy/release-keys.sh sign DIR FILE     FILE.<kind>.sig beside FILE, one per key
#
# `make` asks for a passphrase of each key (give the same one), `sign` asks for
# it again. RELEASE_KEYS_OPEN=1 leaves throwaway keys without one, for tests.
# Whoever loses DIR can never update an installed node: keep two copies.
set -euo pipefail

die() { echo "release-keys: $1" >&2; exit 1; }
[ $# -ge 2 ] || { sed -n '3,14p' "$0" >&2; exit 2; }
WHAT="$1" DIR="$2"
# The namespace is SIGN_NAMESPACE of install.sh.
NAMESPACE=min-node
OPEN="${RELEASE_KEYS_OPEN:-0}"
openssl list -signature-algorithms 2> /dev/null | grep -i ML-DSA-65 > /dev/null || die "OpenSSL 3.5 or newer is needed"

case "$WHAT" in
  make)
    [ ! -e "$DIR" ] || die "$DIR exists"
    umask 077
    mkdir -p "$DIR"
    if [ "$OPEN" = 1 ]; then ssh=(-N "") pem=(); else ssh=() pem=(-aes-256-cbc); fi
    # An empty comment: by default it is the user and the computer.
    ssh-keygen -q -t ed25519 -C "" "${ssh[@]}" -f "$DIR/ssh-ed25519"
    ssh-keygen -q -t rsa -b 4096 -C "" "${ssh[@]}" -f "$DIR/ssh-rsa"
    openssl genpkey -quiet -algorithm ML-DSA-65 "${pem[@]}" -out "$DIR/ml-dsa-65"
    openssl pkey -in "$DIR/ml-dsa-65" -pubout -outform DER -out "$DIR/ml-dsa-65.pub"
    ;;
  line)
    # `ssh-keygen` writes "kind body" with the comment left empty.
    echo "$(cut -d' ' -f1,2 "$DIR/ssh-ed25519.pub") $(cut -d' ' -f1,2 "$DIR/ssh-rsa.pub") ml-dsa-65 $(base64 -w 0 < "$DIR/ml-dsa-65.pub")"
    ;;
  sign)
    FILE="${3:?}"
    for kind in ssh-ed25519 ssh-rsa; do
      ssh-keygen -q -Y sign -f "$DIR/$kind" -n "$NAMESPACE" - < "$FILE" > "$FILE.$kind.sig"
    done
    openssl pkeyutl -sign -inkey "$DIR/ml-dsa-65" -rawin -in "$FILE" -out "$FILE.ml-dsa-65.sig"
    ;;
  *) die "make, line or sign" ;;
esac
