#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check LINK_REQUEST bytes from Rust min-packet against reference python-rns 1.2.5.

Takes on stdin the output of `cargo run -p min-packet --example dump_link_request` (KEY=VALUE).
Parameters (dest_hash, x25519_pub, ed25519_pub, presence of signalling_bytes) are fixed
by the caller; Python reproduces the expected wire bytes directly from the RNS.Link / RNS.Packet
specification and checks byte-for-byte + link_id.

Run:
    PYTHON_RNS_VENV/bin/python verify_link_request.py < dump.txt
"""

from __future__ import annotations

import sys

import RNS
from RNS.Link import Link


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        if not raw or "=" not in raw:
            continue
        k, v = raw.split("=", 1)
        out[k] = v
    return out


def main() -> int:
    data = parse_kv(sys.stdin.read())
    try:
        dest = bytes.fromhex(data["dest_hash_hex"])
        xpub = bytes.fromhex(data["x25519_pub_hex"])
        edpub = bytes.fromhex(data["ed25519_pub_hex"])
        signalling_present = data["signalling_present"] == "true"
        rust_bytes = bytes.fromhex(data["lr_bytes_hex"])
        rust_link_id = bytes.fromhex(data["link_id_hex"])
    except KeyError as e:
        print(f"FAIL: missing {e}", file=sys.stderr)
        return 2

    # Wire-format LR (HEADER_1, BROADCAST, SINGLE, LINKREQUEST):
    # flags(0x02) + hops(0x00) + dest(16) + context(0x00) + x25519_pub(32) + ed25519_pub(32) [+ signalling(3)]
    flags = 0x02
    hops = 0x00
    context = 0x00
    payload = xpub + edpub
    if signalling_present:
        signalling = Link.signalling_bytes(RNS.Reticulum.MTU, Link.MODE_AES256_CBC)
        assert len(signalling) == 3, f"signalling_bytes len={len(signalling)}"
        payload += signalling

    expected = bytes([flags, hops]) + dest + bytes([context]) + payload

    print(f"lr_bytes rust len={len(rust_bytes)} rns len={len(expected)}")
    if rust_bytes != expected:
        for i, (a, b) in enumerate(zip(rust_bytes, expected)):
            if a != b:
                print(f"first diff at byte {i}: rust=0x{a:02x} rns=0x{b:02x}", file=sys.stderr)
                break
        print(f"rust: {rust_bytes.hex()}", file=sys.stderr)
        print(f"rns : {expected.hex()}", file=sys.stderr)
        return 1

    # link_id = truncated_hash(masked_flags(1) + dest(16) + ctx(1) + x25519_pub(32) + ed25519_pub(32))
    # signalling is trimmed from hashable_part (Link.link_id_from_lr_packet).
    masked_flags = bytes([flags & 0x0F])
    hashable = masked_flags + dest + bytes([context]) + xpub + edpub
    rns_link_id = RNS.Identity.truncated_hash(hashable)

    if rns_link_id != rust_link_id:
        print(
            f"FAIL: link_id mismatch rust={rust_link_id.hex()} rns={rns_link_id.hex()}",
            file=sys.stderr,
        )
        return 1

    print(f"link_id: {rust_link_id.hex()} (16 bytes)")
    print("OK: LR wire-bytes и link_id совпадают с reference RNS 1.2.5")
    return 0


if __name__ == "__main__":
    sys.exit(main())
