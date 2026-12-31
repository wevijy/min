#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs the reference Python rnsd with an isolated config, for e2e_via_rnsd.sh.
# Min cannot talk to it any more (see there). Listens on 127.0.0.1:4242 as a
# TCPServerInterface, relays announces between its clients, and has dynamic_mtu
# off (a workaround for an MTU mismatch, issue 92).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CFG_DIR="${SCRIPT_DIR}/../.reticulum-test"
RNS_BIN="${RNS_BIN:-$HOME/.local/bin/rnsd}"
LISTEN_HOST="${LISTEN_HOST:-127.0.0.1}"
LISTEN_PORT="${LISTEN_PORT:-4242}"

mkdir -p "${CFG_DIR}"

cat > "${CFG_DIR}/config" <<EOF
[reticulum]
  # Test-config only: enable_transport = yes so that rnsd relays announces
  # between connected clients (needed for the reverse-direction smoke test).
  # In the production Min client the default must be "no" (threat-model §Layer 2).
  enable_transport = yes
  share_instance = no
  shared_instance_port = 37428
  instance_control_port = 37429

[logging]
  loglevel = 7

[interfaces]
  [[Min Test TCP]]
    type = TCPServerInterface
    enabled = yes
    listen_ip = ${LISTEN_HOST}
    listen_port = ${LISTEN_PORT}
    mode = full
    dynamic_mtu = no
EOF

echo "rnsd config at: ${CFG_DIR}/config"
echo "listening on:   ${LISTEN_HOST}:${LISTEN_PORT}"
# PYTHONUNBUFFERED=1 — otherwise Python buffers stdout and rnsd logs show up only in big chunks.
export PYTHONUNBUFFERED=1
exec "${RNS_BIN}" --config "${CFG_DIR}" "$@"
