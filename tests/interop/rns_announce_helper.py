#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Помощник для reverse-direction interop-теста.

Запускает мини-Reticulum stack как **клиент** (TCPClientInterface к нашему
тестовому rnsd), создаёт SINGLE destination, делает announce. rnsd с
`enable_transport = yes` ретранслирует этот announce на все подключённые
интерфейсы — включая наш `min listen`.

Использование:
    PYTHON_RNS_VENV/bin/python rns_announce_helper.py \\
        --rnsd 127.0.0.1:4242 --app min --aspect chat --app-data hello
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time

import RNS


def write_client_config(cfg_dir: str, rnsd_host: str, rnsd_port: int) -> None:
    os.makedirs(cfg_dir, exist_ok=True)
    config_path = os.path.join(cfg_dir, "config")
    cfg = f"""[reticulum]
  enable_transport = no
  share_instance = no
  shared_instance_port = 37438
  instance_control_port = 37439

[logging]
  loglevel = 4

[interfaces]
  [[Min Test Client]]
    type = TCPClientInterface
    enabled = yes
    target_host = {rnsd_host}
    target_port = {rnsd_port}
    dynamic_mtu = no
"""
    with open(config_path, "w", encoding="utf-8") as f:
        f.write(cfg)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rnsd", required=True, help="host:port rnsd сервера")
    parser.add_argument("--app", required=True)
    parser.add_argument("--aspect", action="append", default=[])
    parser.add_argument("--app-data", default="")
    parser.add_argument("--wait", type=float, default=4.0, help="секунд после announce")
    args = parser.parse_args()

    host, port_s = args.rnsd.split(":")
    port = int(port_s)

    cfg_dir = tempfile.mkdtemp(prefix="min-rns-client-")
    write_client_config(cfg_dir, host, port)
    print(f"client config: {cfg_dir}", file=sys.stderr)

    reticulum = RNS.Reticulum(configdir=cfg_dir, loglevel=4)
    time.sleep(1.5)  # дать клиенту время подключиться к rnsd

    identity = RNS.Identity()
    destination = RNS.Destination(
        identity,
        RNS.Destination.IN,
        RNS.Destination.SINGLE,
        args.app,
        *args.aspect,
    )

    app_data = args.app_data.encode("utf-8") if args.app_data else None
    print(
        f"announcing destination={destination.hexhash} app={args.app} aspects={args.aspect}",
        file=sys.stderr,
    )
    destination.announce(app_data=app_data)

    time.sleep(args.wait)
    print(f"done; destination_hash={destination.hexhash}", file=sys.stderr)
    print(destination.hexhash)
    return 0


if __name__ == "__main__":
    sys.exit(main())
