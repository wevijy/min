#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Interface access codes (IFAC) against a LIVE python-rnsd.
#
# Kept as a record of an old check, and it fails today: Min's packets have been
# its own since the post-quantum cutover, and Reticulum's rnsd drops them.
# The code itself is checked against Reticulum's own vectors in
# crates/min-transport/tests/ifac_compat.rs.
#
# This is a differential smoke test: "does our IFAC wiring really talk to a real
# rnsd". The control is one varied bit: the IFAC config of the Min side.
#
#   Positive: Min[IFAC seg] → rnsd[IFAC seg matching]  ⇒ rnsd accepts the announce
#   Negative: Min[no IFAC]  → rnsd[IFAC seg]           ⇒ rnsd SILENTLY drops it
#
# rnsd drops an IFAC mismatch WITHOUT a log (Transport.py: `else: return`, RNS source
# verified — no RNS.log anywhere). So the assert is on an ACCEPTED announce:
# Identity.py:591/593 `RNS.log("Valid announce for <hex>...", LOG_EXTREME)`,
# loglevel=7 in the config ⇒ the line is emitted. Difference = presence vs absence in one window
# (positive already proved the harness works → it controls for "Min did not start").

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MIN_BIN="${MIN_BIN:-$REPO_ROOT/target/debug/min}"   # debug = fresh (IFAC-activated)
RNS_BIN="${RNS_BIN:-$HOME/.local/bin/rnsd}"

WORK="$(mktemp -d /tmp/min-ifac-interop.XXXXXX)"
RNSD_CFG="$WORK/reticulum"
MIN_CFG="$WORK/min-cfg"
RNSD_LOG="$WORK/rnsd.log"
MIN_LOG="$WORK/min.log"
PORT="${PORT:-4252}"

NET_NAME="ifac-interop-net"
PASSPHRASE="slice4-shared-secret"
IFAC_BITS=128            # 16 bytes — RNS TCP DEFAULT_IFAC_SIZE; bits in both configs

mkdir -p "$RNSD_CFG" "$MIN_CFG/min"
export XDG_CONFIG_HOME="$MIN_CFG"   # min resolves config.toml + its accounts from here

RNSD_PID=""
cleanup() {
    set +e
    [[ -n "$RNSD_PID" ]] && kill "$RNSD_PID" 2>/dev/null
    wait 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

write_rnsd_cfg() {  # rnsd with IFAC on a TCPServerInterface (keys RNS-source-verified)
    cat > "$RNSD_CFG/config" <<EOF
[reticulum]
  enable_transport = yes
  share_instance = no
  shared_instance_port = 37448
  instance_control_port = 37449

[logging]
  loglevel = 7

[interfaces]
  [[Min IFAC Test TCP]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = 127.0.0.1
    listen_port = $PORT
    mode = full
    dynamic_mtu = no
    networkname = $NET_NAME
    passphrase = $PASSPHRASE
    ifac_size = $IFAC_BITS
EOF
}

write_min_cfg() {   # $1 = ifac|noifac
    if [[ "$1" == "ifac" ]]; then
        cat > "$MIN_CFG/min/config.toml" <<EOF
[transport]
mode = "on"

[interface.seg]
mode = "full"
network_name = "$NET_NAME"
passphrase = "$PASSPHRASE"
ifac_size = $IFAC_BITS
EOF
    else
        cat > "$MIN_CFG/min/config.toml" <<EOF
[transport]
mode = "on"
EOF
    fi
}

run_scenario() {  # $1 = label, $2 = ifac|noifac, $3 = expect found|absent
    local label="$1" mode="$2" expect="$3"
    echo "==> [$label] Min IFAC=$mode, rnsd IFAC=on  (expecting announce: $expect)"
    : > "$RNSD_LOG"; : > "$MIN_LOG"
    write_rnsd_cfg
    PYTHONUNBUFFERED=1 "$RNS_BIN" --config "$RNSD_CFG" >"$RNSD_LOG" 2>&1 &
    RNSD_PID=$!
    sleep 3
    if ! kill -0 "$RNSD_PID" 2>/dev/null; then
        echo "FAIL: rnsd did not start"; tail -20 "$RNSD_LOG"; exit 1
    fi

    write_min_cfg "$mode"
    "$MIN_BIN" identity-create --name s4 --force >/dev/null 2>&1 || true
    timeout 18 "$MIN_BIN" run --identity s4 --server "127.0.0.1:$PORT" \
        --aspect delivery --seconds 15 >"$MIN_LOG" 2>&1 || true
    sleep 1
    kill "$RNSD_PID" 2>/dev/null; wait 2>/dev/null; RNSD_PID=""

    if grep -qE "Valid announce for" "$RNSD_LOG"; then
        local got="found"
    else
        local got="absent"
    fi
    echo "    rnsd 'Valid announce for' → $got (expected $expect)"
    if [[ "$got" == "$expect" ]]; then
        echo "    ✓ $label PASS"
        return 0
    else
        echo "    ✗ $label FAIL"
        echo "    --- rnsd.log (IFAC/announce/interface lines) ---"
        grep -E "IFAC|nnounce|Interface|nitialised|started" "$RNSD_LOG" | tail -15 || true
        echo "    --- min.log tail ---"; tail -10 "$MIN_LOG" || true
        return 1
    fi
}

[[ -x "$MIN_BIN" ]] || { echo "no $MIN_BIN — cargo build -p min-cli"; exit 1; }
[[ -x "$RNS_BIN" ]] || { echo "no rnsd: $RNS_BIN"; exit 1; }

echo "note: this check fails today: Min and Reticulum's rnsd no longer understand each other" >&2
echo "IFAC interop differential — net='$NET_NAME' size=${IFAC_BITS}b port=$PORT"
echo "min=$MIN_BIN  rnsd=$RNS_BIN"
echo
rc=0
run_scenario "POSITIVE matching-IFAC" ifac   found  || rc=1
echo
run_scenario "NEGATIVE no-IFAC-vs-IFAC" noifac absent || rc=1
echo
if [[ $rc -eq 0 ]]; then
    echo "✓✓ IFAC interop verified: matching ⇒ accepted, mismatch ⇒ silently dropped"
else
    echo "✗ IFAC interop FAILED — see the output above"
fi
exit $rc
