#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# e2e AutoInterface (Шаг 3d) на одной машине через network namespaces.
#
# Создаёт две `ip netns` (ns_a/ns_b), соединённые veth-парой. У каждой стороны
# свой fe80::* link-local адрес → two-process discovery работает (в отличие от
# одного физического wlan0 где оба процесса видят один link-local).
#
# Требует `sudo`. После выполнения убирает namespaces и veth.

set -euo pipefail

NS_A=min_e2e_a
NS_B=min_e2e_b
VETH_A=v_a
VETH_B=v_b
MIN_BIN="${MIN_BIN:-$(cd "$(dirname "$0")/.." && pwd)/target/debug/min}"
DURATION="${DURATION:-20}"
LOG_A=/tmp/min_e2e_alice.log
LOG_B=/tmp/min_e2e_bob.log

if [[ ! -x "$MIN_BIN" ]]; then
    echo "ERROR: $MIN_BIN not found or not executable. Run \`cargo build -p min-cli\` first." >&2
    exit 1
fi

cleanup() {
    local rc=$?
    echo
    echo "[cleanup] removing veth/netns ..."
    sudo ip link del "$VETH_A" 2>/dev/null || true
    sudo ip netns del "$NS_A" 2>/dev/null || true
    sudo ip netns del "$NS_B" 2>/dev/null || true
    exit $rc
}
trap cleanup EXIT INT TERM

echo "[setup] creating namespaces $NS_A and $NS_B ..."
sudo ip netns add "$NS_A"
sudo ip netns add "$NS_B"

echo "[setup] creating veth pair $VETH_A <-> $VETH_B ..."
sudo ip link add "$VETH_A" type veth peer name "$VETH_B"

echo "[setup] moving veth ends into namespaces ..."
sudo ip link set "$VETH_A" netns "$NS_A"
sudo ip link set "$VETH_B" netns "$NS_B"

echo "[setup] bringing interfaces up (lo + veth) ..."
sudo ip netns exec "$NS_A" ip link set lo up
sudo ip netns exec "$NS_B" ip link set lo up
sudo ip netns exec "$NS_A" ip link set "$VETH_A" up
sudo ip netns exec "$NS_B" ip link set "$VETH_B" up

echo "[setup] waiting for fe80::* (DAD) on both veths ..."
A_ADDR=""
B_ADDR=""
for try in $(seq 1 30); do
    A_ADDR=$(sudo ip netns exec "$NS_A" ip -6 -br addr show "$VETH_A" 2>/dev/null \
        | grep -oE 'fe80::[0-9a-f:]+' | head -n1 || true)
    B_ADDR=$(sudo ip netns exec "$NS_B" ip -6 -br addr show "$VETH_B" 2>/dev/null \
        | grep -oE 'fe80::[0-9a-f:]+' | head -n1 || true)
    if [[ -n "$A_ADDR" && -n "$B_ADDR" ]]; then
        break
    fi
    sleep 0.3
done

if [[ -z "$A_ADDR" || -z "$B_ADDR" ]]; then
    echo "ERROR: fe80::* did not appear within timeout (A=$A_ADDR B=$B_ADDR)" >&2
    exit 1
fi

echo "[setup]   $NS_A / $VETH_A  → $A_ADDR"
echo "[setup]   $NS_B / $VETH_B  → $B_ADDR"

if [[ "$A_ADDR" == "$B_ADDR" ]]; then
    echo "ERROR: both endpoints got the same fe80::* — namespace isolation broken?" >&2
    exit 1
fi

: "${RUST_LOG:=info,min=debug,min_transport::auto_iface=debug}"
export RUST_LOG

# Под `sudo bash` весь скрипт уже под root, поэтому `$HOME` = `/root`. Нам нужна
# домашка реального пользователя, чтобы min нашёл `~/.config/min/*.identity`.
ORIG_USER="${SUDO_USER:-${USER:-}}"
if [[ -z "$ORIG_USER" || "$ORIG_USER" == "root" ]]; then
    echo "ERROR: cannot determine original (non-root) user (SUDO_USER/USER unset)" >&2
    exit 1
fi
ORIG_HOME=$(getent passwd "$ORIG_USER" | cut -d: -f6)
if [[ -z "$ORIG_HOME" || ! -d "$ORIG_HOME" ]]; then
    echo "ERROR: home directory for $ORIG_USER not found ($ORIG_HOME)" >&2
    exit 1
fi
echo "[run] using HOME=$ORIG_HOME (user $ORIG_USER) for min config lookup"

echo "[run] starting Alice in $NS_A (log: $LOG_A) ..."
ip netns exec "$NS_A" env "HOME=$ORIG_HOME" RUST_LOG="$RUST_LOG" \
    "$MIN_BIN" run --identity alice --auto --device "$VETH_A" --seconds "$DURATION" \
    > "$LOG_A" 2>&1 &
A_PID=$!

echo "[run] starting Bob   in $NS_B (log: $LOG_B) ..."
ip netns exec "$NS_B" env "HOME=$ORIG_HOME" RUST_LOG="$RUST_LOG" \
    "$MIN_BIN" run --identity bob --auto --device "$VETH_B" --seconds "$DURATION" \
    > "$LOG_B" 2>&1 &
B_PID=$!

echo "[run] both started (alice=$A_PID bob=$B_PID). Waiting up to $((DURATION + 5))s ..."
wait "$A_PID" || true
wait "$B_PID" || true

echo
echo "===== Alice ($NS_A) ====="
cat "$LOG_A"
echo
echo "===== Bob   ($NS_B) ====="
cat "$LOG_B"
echo

# Quick verification summary
echo "===== verification ====="
ALICE_SEES_BOB=$(grep -c 'peer connected (auto)' "$LOG_A" || true)
BOB_SEES_ALICE=$(grep -c 'peer connected (auto)' "$LOG_B" || true)
ALICE_RX_ANN=$(grep -c 'announce from peer (auto)' "$LOG_A" || true)
BOB_RX_ANN=$(grep -c 'announce from peer (auto)' "$LOG_B" || true)
echo "  alice  peer_connected count: $ALICE_SEES_BOB"
echo "  bob    peer_connected count: $BOB_SEES_ALICE"
echo "  alice  announce_rx    count: $ALICE_RX_ANN"
echo "  bob    announce_rx    count: $BOB_RX_ANN"

if (( ALICE_SEES_BOB >= 1 && BOB_SEES_ALICE >= 1 )); then
    echo "  RESULT: ✓ peer discovery succeeded"
else
    echo "  RESULT: ✗ peer discovery FAILED"
    exit 2
fi
