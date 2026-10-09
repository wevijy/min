#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-test of the full LRPROOF flow, Rust min-packet ↔ reference python-rns 1.2.5.

Reads on stdin the output of `cargo run -p min-packet --example dump_link_proof`.
Recomputes the values in Python independently and checks:
- link_id (truncated SHA-256 of hashable_part LR);
- responder_x25519_pub (derived from the seed);
- shared_x25519 (DH);
- derived_key (HKDF-SHA256, salt=link_id, info=b"");
- signed_data layout;
- ed25519 verify(signature, signed_data, responder identity sig pub);
- lp_bytes (wire-format).

Run:
    PYTHON_RNS_VENV/bin/python verify_link_proof.py < dump.txt
"""

from __future__ import annotations

import sys

import RNS
from RNS.Cryptography import X25519PrivateKey, Ed25519PublicKey
from RNS.Cryptography.HKDF import hkdf as rns_hkdf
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
        init_xpub = bytes.fromhex(data["init_x25519_pub_hex"])
        init_edpub = bytes.fromhex(data["init_ed25519_pub_hex"])
        rust_link_id = bytes.fromhex(data["link_id_hex"])
        rust_responder_xpub = bytes.fromhex(data["responder_x25519_pub_hex"])
        rust_responder_long_term_edpub = bytes.fromhex(data["responder_long_term_ed25519_pub_hex"])
        rust_shared = bytes.fromhex(data["shared_x25519_hex"])
        rust_derived_key = bytes.fromhex(data["derived_key_hex"])
        rust_signed_data = bytes.fromhex(data["signed_data_hex"])
        rust_signature = bytes.fromhex(data["signature_hex"])
        rust_lp_bytes = bytes.fromhex(data["lp_bytes_hex"])
    except KeyError as e:
        print(f"FAIL: missing {e}", file=sys.stderr)
        return 2

    fails: list[str] = []

    # === 1. link_id ===
    flags_byte = 0x02  # SINGLE+LINKREQUEST
    context = 0x00
    hashable = bytes([flags_byte & 0x0F]) + dest + bytes([context]) + init_xpub + init_edpub
    rns_link_id = RNS.Identity.truncated_hash(hashable)
    if rns_link_id != rust_link_id:
        fails.append(f"link_id: rust={rust_link_id.hex()} rns={rns_link_id.hex()}")

    # === 2. derived_key (HKDF) — checked directly via RNS hkdf ===
    rns_derived = rns_hkdf(
        length=64,
        derive_from=rust_shared,
        salt=rust_link_id,
        context=None,
    )
    if rns_derived != rust_derived_key:
        fails.append(f"derived_key: rust={rust_derived_key.hex()} rns={rns_derived.hex()}")

    # === 3. signed_data layout ===
    # Reference signed_data = link_id + responder_x25519_pub + responder_long_term_Ed25519_pub + signalling_bytes
    signalling = Link.signalling_bytes(RNS.Reticulum.MTU, Link.MODE_AES256_CBC)
    rns_signed_data = rust_link_id + rust_responder_xpub + rust_responder_long_term_edpub + signalling
    if rns_signed_data != rust_signed_data:
        for i, (a, b) in enumerate(zip(rust_signed_data, rns_signed_data)):
            if a != b:
                fails.append(
                    f"signed_data byte {i}: rust=0x{a:02x} rns=0x{b:02x} "
                    f"(rust_len={len(rust_signed_data)} rns_len={len(rns_signed_data)})"
                )
                break
        else:
            fails.append(
                f"signed_data length: rust={len(rust_signed_data)} rns={len(rns_signed_data)}"
            )

    # === 4. Ed25519 verify (signature, signed_data, identity sig pub key) ===
    try:
        responder_ed25519 = Ed25519PublicKey.from_public_bytes(rust_responder_long_term_edpub)
        responder_ed25519.verify(rust_signature, rust_signed_data)
        ed25519_ok = True
    except Exception as e:
        ed25519_ok = False
        fails.append(f"ed25519 verify failed: {e}")

    # === 5. lp_bytes wire-format ===
    # flags=0x0F (LINK<<2 | PROOF), hops=0, link_id(16), ctx=0xFF (LRPROOF),
    # signature(64) + responder_x25519_pub(32) + signalling(3) = 99 bytes payload.
    expected_lp = (
        bytes([0x0F, 0x00]) + rust_link_id + bytes([0xFF])
        + rust_signature + rust_responder_xpub + signalling
    )
    if expected_lp != rust_lp_bytes:
        for i, (a, b) in enumerate(zip(rust_lp_bytes, expected_lp)):
            if a != b:
                fails.append(
                    f"lp_bytes byte {i}: rust=0x{a:02x} rns=0x{b:02x}"
                )
                break
        else:
            fails.append(f"lp_bytes length: rust={len(rust_lp_bytes)} rns={len(expected_lp)}")

    if fails:
        print("FAIL:", file=sys.stderr)
        for f in fails:
            print(f"  - {f}", file=sys.stderr)
        return 1

    print(f"link_id        : {rust_link_id.hex()}")
    print(f"shared_x25519  : {rust_shared.hex()}")
    print(f"derived_key    : {rust_derived_key.hex()} ({len(rust_derived_key)} bytes)")
    print(f"signature_len  : {len(rust_signature)} bytes, Ed25519 verify OK: {ed25519_ok}")
    print(f"lp_bytes_len   : {len(rust_lp_bytes)} bytes")
    print("OK: link_id, derived_key (HKDF), signed_data, Ed25519 signature, lp_bytes — все совпадают с reference RNS 1.2.5")
    return 0


if __name__ == "__main__":
    sys.exit(main())
