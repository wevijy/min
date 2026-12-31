#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Alice ↔ Bob via an rnsd relay WITHOUT a pre-shared --to-pub.
#
# Kept as a record of an old check, and it fails today: Min's packets have been
# its own since the post-quantum cutover, and Reticulum's rnsd drops them.
#
# Flow:
#  1. rnsd starts with enable_transport=yes (scripts/rnsd-test.sh).
#  2. Alice (`min run --server`) connects to rnsd and periodically announces its LXMF destination.
#  3. Bob (`min send --server ... --to <alice_hash>` WITHOUT --to-pub) sends a path-request
#     to rnsd and gets a path-response (an announce from rnsd) with Alice's public key.
#  4. Bob encrypts the LXMF and sends data via rnsd → Alice prints `[lxmf verified]`.
#
# Without a path-request Bob had to know the pub key in advance.
#
# Requires: accounts alice and bob in ~/.config/min/ (`min identity-create --name alice`).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MIN_BIN="${MIN_BIN:-$REPO_ROOT/target/release/min}"
RNSD_TEST="$SCRIPT_DIR/rnsd-test.sh"

ALICE_LXMF_DEST="${ALICE_LXMF_DEST:-88acfc372a8d86fbe39b66212f18feef}"
ALICE_LOG="/tmp/min-3c-alice.log"
RNSD_LOG="/tmp/min-3c-rnsd.log"
BOB_LOG="/tmp/min-3c-bob.log"
TEXT="${TEXT:-hello via path-request 3c}"

cleanup() {
    set +e
    [[ -n "${ALICE_PID:-}" ]] && kill "$ALICE_PID" 2>/dev/null
    [[ -n "${RNSD_PID:-}" ]]  && kill "$RNSD_PID"  2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT

echo "note: this check fails today: Min and Reticulum's rnsd no longer understand each other" >&2
echo "==> [1/4] starting rnsd (logs → $RNSD_LOG)"
"$RNSD_TEST" >"$RNSD_LOG" 2>&1 &
RNSD_PID=$!
sleep 3
if ! kill -0 "$RNSD_PID" 2>/dev/null; then
    echo "FAIL: rnsd did not start"; tail -30 "$RNSD_LOG"; exit 1
fi

echo "==> [2/4] starting Alice (logs → $ALICE_LOG)"
# aspect=delivery: matches where `min send` sends LXMF (lxmf.delivery)
# and `identity-show --aspect delivery`. With another aspect
# Alice registers on another destination_hash and Bob misses it.
"$MIN_BIN" run --identity alice --server 127.0.0.1:4242 --aspect delivery --seconds 30 \
    >"$ALICE_LOG" 2>&1 &
ALICE_PID=$!
echo "    waiting 4s for Alice's announce to propagate to rnsd's path_table…"
sleep 4

echo "==> [3/4] Bob sends LXMF WITHOUT --to-pub (path-request flow)"
"$MIN_BIN" send \
    --identity bob \
    --server 127.0.0.1:4242 \
    --to "$ALICE_LXMF_DEST" \
    --text "$TEXT" \
    --timeout 15 \
    >"$BOB_LOG" 2>&1 || true

echo "==> [4/4] waiting 5s for Alice to receive…"
sleep 5

echo
echo "===== Bob log (last 20 lines) ====="
tail -20 "$BOB_LOG"
echo
echo "===== Alice log (matching lines) ====="
grep -E "lxmf verified|path-response|announce|received|peer" "$ALICE_LOG" || true

echo
if grep -q "lxmf verified" "$ALICE_LOG"; then
    echo "✓ SUCCESS — LXMF delivered Bob → Alice via path-request"
    exit 0
else
    echo "✗ FAIL — Alice did not register [lxmf verified]"
    echo "Alice tail:"; tail -25 "$ALICE_LOG"
    exit 1
fi
