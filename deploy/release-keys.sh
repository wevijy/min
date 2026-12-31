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
# All three share one passphrase. It is asked for, or taken from RELEASE_KEYS_PASS.
# RELEASE_KEYS_OPEN=1 leaves throwaway keys without one, for tests.
# Whoever loses DIR can never update an installed node: keep two copies.
set -euo pipefail

# ssh-keygen takes a passphrase from a program only: this script, called back.
[ -z "${RELEASE_KEYS_SAY:-}" ] || { printf '%s\n' "$RELEASE_KEYS_PASS"; exit; }

die() { echo "release-keys: $1" >&2; exit 1; }
[ $# -ge 2 ] || { sed -n '3,13p' "$0" >&2; exit 2; }
WHAT="$1" DIR="$2"
# The namespace is SIGN_NAMESPACE of install.sh.
NAMESPACE=min-node
OPEN="${RELEASE_KEYS_OPEN:-0}"
openssl list -signature-algorithms 2> /dev/null | grep -i ML-DSA-65 > /dev/null || die "OpenSSL 3.5 or newer is needed"
SELF="$(realpath "$0")"
ask() { local said; IFS= read -rsp "$1: " said; echo >&2; printf '%s' "$said"; }
keygen() { RELEASE_KEYS_SAY=1 SSH_ASKPASS="$SELF" SSH_ASKPASS_REQUIRE=force ssh-keygen -q "$@"; }

case "$WHAT" in
  make)
    [ ! -e "$DIR" ] || die "$DIR exists"
    if [ "$OPEN" = 1 ]; then
      ssh=(-N "") pem=()
    else
      if [ -z "${RELEASE_KEYS_PASS:-}" ]; then
        RELEASE_KEYS_PASS="$(ask "New passphrase")"
        [ "$RELEASE_KEYS_PASS" = "$(ask "Again")" ] || die "the two differ"
      fi
      [ "${#RELEASE_KEYS_PASS}" -ge 6 ] || die "a passphrase has 6 characters or more"
      ssh=() pem=(-aes-256-cbc -pass env:RELEASE_KEYS_PASS)
    fi
    export RELEASE_KEYS_PASS="${RELEASE_KEYS_PASS:-}"
    # With no answer ssh-keygen goes on and leaves the key without a passphrase.
    [ "$OPEN" = 1 ] || [ "$(RELEASE_KEYS_SAY=1 "$SELF" 2> /dev/null)" = "$RELEASE_KEYS_PASS" ] ||
      die "$SELF cannot be run by ssh-keygen: is it executable?"
    umask 077
    mkdir -p "$DIR"
    # An empty comment: by default it is the user and the computer.
    keygen -t ed25519 -C "" "${ssh[@]}" -f "$DIR/ssh-ed25519"
    keygen -t rsa -b 4096 -C "" "${ssh[@]}" -f "$DIR/ssh-rsa"
    for kind in ssh-ed25519 ssh-rsa; do
      [ "$OPEN" = 1 ] || ! ssh-keygen -y -P "" -f "$DIR/$kind" > /dev/null 2>&1 ||
        { rm -f "$DIR"/ssh-{ed25519,rsa}{,.pub}; rmdir "$DIR"; die "$kind came out without a passphrase"; }
    done
    openssl genpkey -quiet -algorithm ML-DSA-65 "${pem[@]}" -out "$DIR/ml-dsa-65"
    openssl pkey -in "$DIR/ml-dsa-65" -passin env:RELEASE_KEYS_PASS -pubout -outform DER -out "$DIR/ml-dsa-65.pub"
    ;;
  line)
    # `ssh-keygen` writes "kind body" with the comment left empty.
    echo "$(cut -d' ' -f1,2 "$DIR/ssh-ed25519.pub") $(cut -d' ' -f1,2 "$DIR/ssh-rsa.pub") ml-dsa-65 $(base64 -w 0 < "$DIR/ml-dsa-65.pub")"
    ;;
  sign)
    FILE="${3:?}"
    if grep -q ENCRYPTED "$DIR/ml-dsa-65"; then
      [ -n "${RELEASE_KEYS_PASS:-}" ] || RELEASE_KEYS_PASS="$(ask "Passphrase")"
    fi
    export RELEASE_KEYS_PASS="${RELEASE_KEYS_PASS:-}"
    # Every signature or none.
    trap 'rm -f "$FILE".{ssh-ed25519,ssh-rsa,ml-dsa-65}.sig' EXIT
    for kind in ssh-ed25519 ssh-rsa; do
      keygen -Y sign -f "$DIR/$kind" -n "$NAMESPACE" - < "$FILE" > "$FILE.$kind.sig"
    done
    openssl pkeyutl -sign -inkey "$DIR/ml-dsa-65" -passin env:RELEASE_KEYS_PASS -rawin \
      -in "$FILE" -out "$FILE.ml-dsa-65.sig"
    trap - EXIT
    ;;
  *) die "make, line or sign" ;;
esac
