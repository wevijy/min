#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The keys the released APK is signed with.
#
#   scripts/apk-keys.sh make DIR          three new keys in a new DIR/apk.p12
#   scripts/apk-keys.sh sign DIR IN OUT   the APK IN, signed again, as OUT
#   scripts/apk-keys.sh close DIR         from the next release on, no way back to `base` alone
#
# `base` is RSA-4096 and every Android checks it. Android 17 and newer check a
# pair instead: another RSA-4096 and the post-quantum ML-DSA-65, both at once
# (APK Signature Scheme v3.2). The `lineage` files are signed by `base` and say
# that the pair speaks for it, so an update passes from one to the other.
#
# All three share one passphrase. It is asked for, or taken from APK_KEYS_PASS.
# Whoever loses DIR can never update an installed app: keep two copies.
# Needs JDK 24 or newer (ML-DSA) and build-tools 37 or newer (v3.2).
set -euo pipefail

die() { echo "apk-keys: $1" >&2; exit 1; }
[ $# -ge 2 ] || { sed -n '3,16p' "$0" >&2; exit 2; }
WHAT="$1" DIR="$2"
STORE="$DIR/apk.p12"

JDK=""
for jdk in "${APK_KEYS_JDK:-}" /usr/lib/jvm/*; do
  release="$(sed -n 's/^JAVA_VERSION="\([0-9]*\).*/\1/p' "$jdk/release" 2> /dev/null || true)"
  [ "${release:-0}" -lt 24 ] || { JDK="$jdk"; break; }
done
[ -n "$JDK" ] || die "JDK 24 or newer is needed: name it in APK_KEYS_JDK"
SDK="${ANDROID_HOME:-/opt/android-sdk}"
TOOLS="$(find "$SDK/build-tools" -mindepth 1 -maxdepth 1 -name '[0-9]*' -printf '%f\n' 2> /dev/null | sort -V | tail -n 1)"
[ "${TOOLS%%.*}" -ge 37 ] 2> /dev/null || die "build-tools 37 or newer are needed in $SDK"

apksigner() {
  "$JDK/bin/java" --enable-native-access=ALL-UNNAMED -jar "$SDK/build-tools/$TOOLS/lib/apksigner.jar" "$@"
}
key() { echo --ks "$STORE" --ks-key-alias "$1" --ks-pass env:APK_KEYS_PASS; }
sha256() {
  "$JDK/bin/keytool" -exportcert -keystore "$STORE" -alias "$1" -storepass:env APK_KEYS_PASS 2> /dev/null |
    sha256sum | cut -d' ' -f1
}
ask() { local said; read -rsp "$1: " said; echo >&2; printf '%s' "$said"; }

case "$WHAT" in
  make)
    [ ! -e "$DIR" ] || die "$DIR exists"
    if [ -z "${APK_KEYS_PASS:-}" ]; then
      APK_KEYS_PASS="$(ask "New passphrase")"
      [ "$APK_KEYS_PASS" = "$(ask "Again")" ] || die "the two differ"
    fi
    [ "${#APK_KEYS_PASS}" -ge 6 ] || die "a passphrase has 6 characters or more"
    export APK_KEYS_PASS
    umask 077
    mkdir -p "$DIR"
    # Anybody who has the APK reads this name: nothing about its author.
    for spec in "base RSA -keysize 4096" "pair-rsa RSA -keysize 4096" "pair-pq ML-DSA-65"; do
      read -r alias alg size <<< "$spec"
      # shellcheck disable=SC2086
      "$JDK/bin/keytool" -genkeypair -keystore "$STORE" -storetype PKCS12 -storepass:env APK_KEYS_PASS \
        -alias "$alias" -keyalg "$alg" $size -dname CN=Min -validity 18250 2> /dev/null
    done
    # The pair takes over what `base` had installed. With rollback an APK signed by
    # `base` alone still installs over the pair: the way out if the pair fails on
    # some phone, as Android advises for the first releases. While it is open,
    # breaking RSA is enough: `close` ends it. `permission` stays: the app declares
    # one of its own, and Android 17 refuses the update to the pair without it.
    for half in pair-rsa pair-pq; do
      # shellcheck disable=SC2046
      apksigner rotate --out "$DIR/lineage-$half" --old-signer $(key base) \
        --set-installed-data true --set-shared-uid false --set-permission true \
        --set-rollback true --set-auth false \
        --new-signer $(key "$half")
    done
    ;;
  sign)
    IN="${3:?}" OUT="${4:?}"
    [ -e "$STORE" ] || die "no $STORE"
    [ ! -e "$OUT" ] || die "$OUT exists"
    [ -n "${APK_KEYS_PASS:-}" ] || APK_KEYS_PASS="$(ask "Passphrase")"
    export APK_KEYS_PASS
    # shellcheck disable=SC2046
    # Files stay where they are, or F-Droid cannot put this signature on its own build.
    apksigner sign --v4-signing-enabled false --alignment-preserved true --out "$OUT" \
      $(key base) \
      --next-signer $(key pair-rsa) --signer-lineage "$DIR/lineage-pair-rsa" --hybrid-signer-role classical \
      --next-signer $(key pair-pq) --signer-lineage "$DIR/lineage-pair-pq" --hybrid-signer-role pqc \
      "$IN"
    # What came out, not what was asked for.
    said="$(apksigner verify -v --print-certs "$OUT")" || { rm -f "$OUT"; die "the signed APK does not verify"; }
    for alias in base pair-rsa pair-pq; do
      grep -qF "$(sha256 "$alias")" <<< "$said" || { rm -f "$OUT"; die "the APK is not signed by $alias"; }
    done
    grep -E "^Verified.*: true|SHA-256 digest" <<< "$said" | grep -v "public key" || true
    # The first signer of a lineage is `base`.
    apksigner lineage --in "$DIR/lineage-pair-pq" --print-certs -v 2> /dev/null |
      grep -m 1 "rollback capability" | grep -q "false" ||
      echo "apk-keys: an APK signed by base alone still installs over this one, until: $0 close $DIR" >&2
    ;;
  close)
    [ -e "$STORE" ] || die "no $STORE"
    [ -n "${APK_KEYS_PASS:-}" ] || APK_KEYS_PASS="$(ask "Passphrase")"
    export APK_KEYS_PASS
    for half in pair-rsa pair-pq; do
      # shellcheck disable=SC2046
      apksigner lineage --in "$DIR/lineage-$half" --out "$DIR/lineage-$half.new" \
        --signer $(key base) --set-rollback false
      mv "$DIR/lineage-$half.new" "$DIR/lineage-$half"
    done
    ;;
  *) die "make, sign or close" ;;
esac
