#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Interop test of the Data packet: Rust builds a DataPacket with an encrypted envelope,
Python extracts the plaintext via RNS.Identity.decrypt.
"""

from __future__ import annotations

import os
import subprocess
import sys

import RNS

HEADER1_OVERHEAD = 1 + 1 + 16 + 1  # flags + hops + dest_hash + context = 19


def run_rust_dump(prv_hex: str, app: str, aspects: list[str], plaintext: bytes) -> dict[str, str]:
    args = ["cargo", "run", "-q", "-p", "min-packet", "--example", "dump_data", "--",
            "--recipient-priv-hex", prv_hex,
            "--app", app,
            "--plaintext-hex", plaintext.hex()]
    for a in aspects:
        args.extend(["--aspect", a])
    res = subprocess.run(args, capture_output=True, check=True)
    out: dict[str, str] = {}
    for line in res.stdout.decode().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def main() -> int:
    cases = [
        ("min", ["chat"], b"hi alice"),
        ("lxmf", ["delivery"], b""),
        ("lxmf", ["delivery"], "Привет, mesh!".encode("utf-8")),
        ("min", [], bytes(range(64))),
    ]
    for app, aspects, plaintext in cases:
        recipient_prv = os.urandom(64)
        rs = run_rust_dump(recipient_prv.hex(), app, aspects, plaintext)
        wire = bytes.fromhex(rs["packet_bytes_hex"])

        # Sanity: flags byte = 0x00 (HEADER_1 DATA SINGLE BROADCAST no-ratchet).
        assert wire[0] == 0x00, f"unexpected flags 0x{wire[0]:02x}"
        # dest_hash matches the RNS computation.
        recipient = RNS.Identity(create_keys=False)
        recipient.load_private_key(recipient_prv)
        expected_dest = RNS.Destination.hash(recipient, app, *aspects)
        rust_dest = bytes.fromhex(rs["destination_hash_hex"])
        assert rust_dest == expected_dest, (
            f"dest mismatch: rust={rust_dest.hex()} rns={expected_dest.hex()}"
        )

        # Token = wire[HEADER1_OVERHEAD:] — decrypt it as the RNS recipient.
        token = wire[HEADER1_OVERHEAD:]
        decrypted = recipient.decrypt(token)
        if decrypted != plaintext:
            print(
                f"FAIL: app={app} aspects={aspects} plain={plaintext!r} got={decrypted!r}",
                file=sys.stderr,
            )
            return 1
        print(f"OK   app={app} aspects={aspects} plain_len={len(plaintext)} → roundtrip")

    print("OK: DataPacket cross-decrypt Rust→Python, plaintext matches byte for byte")
    return 0


if __name__ == "__main__":
    sys.exit(main())
