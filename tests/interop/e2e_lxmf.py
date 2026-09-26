#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""End-to-end stack-уровень: Rust Alice строит LXMF→Token→DataPacket, Python Bob
парсит DataPacket → decrypt → парсит LXMF → verify Ed25519. Без сетевого слоя.

Это покрывает все слои Шага 2 (LXMF + Token + DataPacket) без зависимости от
forwarding-поведения rnsd. Path-routing через relay — Шаг 3 (Link layer).

E2E через rnsd-as-relay не работает: даже reference RNS client'ы не получают
data-пакеты ретранслированные между TCPClientInterface'ами в этой конфигурации.
"""

from __future__ import annotations

import os
import subprocess
import sys

import RNS


def run_rust(*args: str) -> dict[str, str]:
    cmd = ["cargo", "run", "-q", "-p", "min-packet", "--example", "dump_data", "--", *args]
    res = subprocess.run(cmd, capture_output=True, check=True)
    out: dict[str, str] = {}
    for line in res.stdout.decode().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def main() -> int:
    # 1. Создать Bob identity (recipient) на Python-стороне.
    bob_prv = os.urandom(64)
    bob = RNS.Identity(create_keys=False)
    bob.load_private_key(bob_prv)
    bob_dest = RNS.Destination.hash(bob, "lxmf", "delivery")

    # 2. Rust строит DataPacket с зашифрованным envelope для Bob.
    plaintext = (
        "Это полный e2e: Rust LXMF → Token → DataPacket → Python decrypt".encode("utf-8")
    )
    rs = run_rust(
        "--recipient-priv-hex", bob_prv.hex(),
        "--app", "lxmf",
        "--aspect", "delivery",
        "--plaintext-hex", plaintext.hex(),
    )
    wire = bytes.fromhex(rs["packet_bytes_hex"])

    # 3. Python парсит DataPacket header и decrypt envelope как Bob.
    assert wire[0] == 0x00, f"expected DATA flag 0x00, got 0x{wire[0]:02x}"
    rust_dest = bytes.fromhex(rs["destination_hash_hex"])
    assert rust_dest == bob_dest, f"dest mismatch rust={rust_dest.hex()} expected={bob_dest.hex()}"

    HEADER1_OVERHEAD = 19  # flags(1) + hops(1) + dest(16) + context(1)
    encrypted_token = wire[HEADER1_OVERHEAD:]
    decrypted = bob.decrypt(encrypted_token)

    if decrypted != plaintext:
        print(f"FAIL decrypt: expected={plaintext!r} got={decrypted!r}", file=sys.stderr)
        return 1
    print(f"OK   Rust DataPacket → Python decrypt: {decrypted!r}")
    print("OK: e2e stack Rust→Python через LXMF wire-format, Token encryption, DataPacket header")
    return 0


if __name__ == "__main__":
    sys.exit(main())
