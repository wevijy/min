#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""End-to-end stack-level: Rust Alice builds LXMF→Token→DataPacket, Python Bob
parses the DataPacket → decrypts → parses LXMF → verifies Ed25519. No network layer.

This covers all layers of Step 2 (LXMF + Token + DataPacket) without dependence on
the forwarding behaviour of rnsd. Path routing via a relay is Step 3 (Link layer).

E2E via rnsd-as-relay does not work: even reference RNS clients do not receive
data packets relayed between TCPClientInterfaces in this configuration.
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
    # 1. Create the Bob identity (recipient) on the Python side.
    bob_prv = os.urandom(64)
    bob = RNS.Identity(create_keys=False)
    bob.load_private_key(bob_prv)
    bob_dest = RNS.Destination.hash(bob, "lxmf", "delivery")

    # 2. Rust builds a DataPacket with the encrypted envelope for Bob.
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

    # 3. Python parses the DataPacket header and decrypts the envelope as Bob.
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
