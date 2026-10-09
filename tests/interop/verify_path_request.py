#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-test path-request wire-format Rust min-packet ↔ reference python-rns 1.2.5.

Accepts on stdin the output of `cargo run -p min-packet --example dump_path_request`.
Reproduces the computation in Python and checks:
- path-request destination_hash (via RNS.Destination("rnstransport","path","request"));
- payload parsing (target_hash, [transport_id], tag) per `Transport.path_request_handler`;
- header flags (0x08 = HEADER_1 | BROADCAST | PLAIN<<2 | DATA);
- total packet length.

Run:
    ~/.local/share/uv/tools/rns/bin/python verify_path_request.py < dump.txt
"""

from __future__ import annotations

import sys

import RNS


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
        rust_target = bytes.fromhex(data["target_hash"])
        rust_tag = bytes.fromhex(data["tag"])
        rust_transport_id_str = data["transport_id"]
        rust_dest_hash = bytes.fromhex(data["path_request_dest_hash"])
        rust_bytes = bytes.fromhex(data["bytes"])
        rust_bytes_len = int(data["bytes_len"])
    except KeyError as e:
        print(f"FAIL: missing {e}", file=sys.stderr)
        return 2

    has_transport_id = rust_transport_id_str != "none"
    rust_transport_id = bytes.fromhex(rust_transport_id_str) if has_transport_id else None

    fails: list[str] = []

    # === 1. path-request destination_hash ===
    py_dest = RNS.Destination(
        None, RNS.Destination.OUT, RNS.Destination.PLAIN, "rnstransport", "path", "request"
    )
    if py_dest.hash != rust_dest_hash:
        fails.append(
            f"path_request_dest_hash mismatch: rust={rust_dest_hash.hex()} py={py_dest.hash.hex()}"
        )

    # === 2. header layout ===
    # flags(1) + hops(1) + dest_hash(16) + context(1) + payload
    expected_payload_len = 16 + (16 if has_transport_id else 0) + 16
    expected_total = 1 + 1 + 16 + 1 + expected_payload_len
    if rust_bytes_len != expected_total:
        fails.append(f"bytes_len mismatch: rust={rust_bytes_len} expected={expected_total}")
    if len(rust_bytes) != rust_bytes_len:
        fails.append(f"bytes hex len mismatch: hex={len(rust_bytes)} declared={rust_bytes_len}")

    if rust_bytes[0] != 0x08:
        fails.append(f"flags mismatch: rust=0x{rust_bytes[0]:02x} expected=0x08")
    if rust_bytes[1] != 0x00:
        fails.append(f"hops mismatch: rust=0x{rust_bytes[1]:02x} expected=0x00")
    if rust_bytes[2 : 2 + 16] != rust_dest_hash:
        fails.append("dest_hash bytes mismatch in header")
    if rust_bytes[2 + 16] != 0x00:
        fails.append(f"context mismatch: rust=0x{rust_bytes[2+16]:02x} expected=0x00")

    payload = rust_bytes[1 + 1 + 16 + 1 :]
    if len(payload) != expected_payload_len:
        fails.append(f"payload len mismatch: got={len(payload)} expected={expected_payload_len}")

    # === 3. parse payload like Transport.path_request_handler does ===
    # ref: RNS/Transport.py:2854-2882
    HASHLEN = RNS.Identity.TRUNCATED_HASHLENGTH // 8  # 16
    if len(payload) >= HASHLEN:
        parsed_target = payload[:HASHLEN]
        if parsed_target != rust_target:
            fails.append(
                f"target_hash mismatch: rust={rust_target.hex()} parsed={parsed_target.hex()}"
            )

        if len(payload) > HASHLEN * 2:
            parsed_transport_id = payload[HASHLEN : HASHLEN * 2]
            parsed_tag = payload[HASHLEN * 2 :]
            if not has_transport_id:
                fails.append(
                    f"transport_id is present in bytes, but the dump says 'none': {parsed_transport_id.hex()}"
                )
            elif parsed_transport_id != rust_transport_id:
                fails.append(
                    f"transport_id mismatch: rust={rust_transport_id.hex()} parsed={parsed_transport_id.hex()}"
                )
        else:
            parsed_tag = payload[HASHLEN:]
            if has_transport_id:
                fails.append("expected transport_id in bytes, but payload length = 32")

        if parsed_tag != rust_tag:
            fails.append(f"tag mismatch: rust={rust_tag.hex()} parsed={parsed_tag.hex()}")

    # === result ===
    if fails:
        print("FAIL:")
        for f in fails:
            print(f"  - {f}")
        return 1

    print(f"OK path-request {rust_bytes_len}B verified")
    print(f"  dest_hash       = {rust_dest_hash.hex()}")
    print(f"  target_hash     = {rust_target.hex()}")
    print(f"  tag             = {rust_tag.hex()}")
    print(f"  transport_id    = {rust_transport_id_str}")
    print(f"  flag-byte       = 0x{rust_bytes[0]:02x} (HEADER_1 | BROADCAST | PLAIN<<2 | DATA)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
