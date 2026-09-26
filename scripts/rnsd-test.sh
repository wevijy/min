#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Запуск reference Python rnsd с изолированной конфигурацией для interop smoke-test
# Шага 1c. Слушает на 127.0.0.1:4242 как TCPServerInterface, без transport-mode
# (мы не релей) и без dynamic_mtu (workaround Issue #92 совместимости MTU).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CFG_DIR="${SCRIPT_DIR}/../.reticulum-test"
RNS_BIN="${RNS_BIN:-$HOME/.local/bin/rnsd}"
LISTEN_HOST="${LISTEN_HOST:-127.0.0.1}"
LISTEN_PORT="${LISTEN_PORT:-4242}"

mkdir -p "${CFG_DIR}"

cat > "${CFG_DIR}/config" <<EOF
[reticulum]
  # Test-config only: enable_transport = yes чтобы rnsd ретранслировал announce
  # между подключёнными клиентами (нужно для reverse-direction smoke-test).
  # В production-клиенте Min значение по умолчанию должно быть "no" (threat-model §Слой 2).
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
# PYTHONUNBUFFERED=1 — иначе Python буферизует stdout и логи rnsd не видны до больших порций.
export PYTHONUNBUFFERED=1
exec "${RNS_BIN}" --config "${CFG_DIR}" "$@"
