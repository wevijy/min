#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check announce bytes from Rust min-packet against reference python-rns.

Takes on stdin the output of `cargo run -p min-packet --example dump_announce` (KEY=VALUE).
Using the same seeds and parameters, it recreates announce_bytes via RNS primitives
and compares byte-for-byte.

Layout of the full announce packet without ratchet (HEADER_1, BROADCAST, SINGLE, ANNOUNCE):
    flags(1=0x01) + hops(1=0x00) + dest_hash(16) + context(1=0x00) +
    pub_key(64) + name_hash(10) + random_hash(10) + signature(64) + app_data(N)

Run:
    PYTHON_RNS_VENV/bin/python verify_announce.py < dump.txt
"""

from __future__ import annotations

import sys

import RNS


def parse_kv(text: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for raw in text.splitlines():
        raw = raw.rstrip("\n")
        if not raw or "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        data[key] = value
    return data


def expand_name(app: str, aspects: list[str]) -> str:
    name = app
    for aspect in aspects:
        name += "." + aspect
    return name


def main() -> int:
    text = sys.stdin.read()
    data = parse_kv(text)

    try:
        sign_seed = bytes.fromhex(data["sign_seed_hex"])
        enc_seed = bytes.fromhex(data["enc_seed_hex"])
        app = data["app"]
        aspects_csv = data.get("aspects", "")
        random_hash = bytes.fromhex(data["random_hash_hex"])
        app_data = bytes.fromhex(data.get("app_data_hex", ""))
        rust_destination_hash = bytes.fromhex(data["destination_hash_hex"])
        rust_announce_bytes = bytes.fromhex(data["announce_bytes_hex"])
    except KeyError as exc:
        print(f"FAIL: отсутствует ключ {exc}", file=sys.stderr)
        return 2

    aspects = [a for a in aspects_csv.split(",") if a]

    # 1. Reconstitute RNS identity from seeds (X25519 priv || Ed25519 priv = 64 bytes).
    identity = RNS.Identity(create_keys=False)
    identity.load_private_key(enc_seed + sign_seed)

    pub_key = identity.get_public_key()  # X25519 pub (32) || Ed25519 pub (32)

    # 2. name_hash and destination_hash via RNS.Destination.hash (static).
    rns_destination_hash = RNS.Destination.hash(identity, app, *aspects)
    name = expand_name(app, aspects)
    name_hash = RNS.Identity.full_hash(name.encode("utf-8"))[: RNS.Identity.NAME_HASH_LENGTH // 8]

    if rns_destination_hash != rust_destination_hash:
        print(
            f"FAIL: destination_hash mismatch "
            f"rust={rust_destination_hash.hex()} rns={rns_destination_hash.hex()}",
            file=sys.stderr,
        )
        return 1

    # 3. signed_data = dest_hash + pub_key + name_hash + random_hash + app_data (without ratchet).
    signed_data = rns_destination_hash + pub_key + name_hash + random_hash + app_data
    signature = identity.sign(signed_data)
    if len(signature) != RNS.Identity.SIGLENGTH // 8:
        print(f"FAIL: signature length {len(signature)} != {RNS.Identity.SIGLENGTH // 8}", file=sys.stderr)
        return 2

    # 4. Assemble the full packet.
    flags = 0x01  # HEADER_1, BROADCAST, SINGLE, ANNOUNCE, no ratchet
    hops = 0x00
    context = 0x00  # NONE
    payload = pub_key + name_hash + random_hash + signature + app_data
    rns_announce_bytes = bytes([flags, hops]) + rns_destination_hash + bytes([context]) + payload

    print(f"length rust={len(rust_announce_bytes)} rns={len(rns_announce_bytes)}")
    print(f"announce rust: {rust_announce_bytes.hex()}")
    print(f"announce rns : {rns_announce_bytes.hex()}")

    if rust_announce_bytes != rns_announce_bytes:
        # Find the first mismatch.
        for i, (a, b) in enumerate(zip(rust_announce_bytes, rns_announce_bytes)):
            if a != b:
                print(f"first diff at byte {i}: rust=0x{a:02x} rns=0x{b:02x}", file=sys.stderr)
                break
        print("FAIL: announce bytes mismatch", file=sys.stderr)
        return 1

    # 5. Control: check that the signature is valid via RNS.Identity.validate (cross-check).
    if not identity.validate(signature, signed_data):
        print("FAIL: RNS.Identity.validate отверг нашу подпись", file=sys.stderr)
        return 1

    print("OK: announce wire-bytes байт-в-байт совпадают с reference RNS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
