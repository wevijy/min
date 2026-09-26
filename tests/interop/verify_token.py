#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Interop тест Token-шифрования: round-trip Rust ↔ Python через RNS.Identity.

Запуск через bash-обёртку: Python генерирует priv-bytes для двух сторон,
Rust шифрует/расшифровывает, Python верифицирует.
"""

from __future__ import annotations

import os
import subprocess
import sys


def run_rust_helper(*args: str) -> dict[str, str]:
    res = subprocess.run(
        ["cargo", "run", "-q", "-p", "min-crypto", "--example", "crypto_helper", "--", *args],
        capture_output=True,
        check=True,
    )
    out: dict[str, str] = {}
    for line in res.stdout.decode().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def main() -> int:
    import RNS

    # --- Test 1: Rust encrypt -> Python decrypt -------------------------------
    alice_prv = os.urandom(64)
    alice = RNS.Identity(create_keys=False)
    assert alice.load_private_key(alice_prv)

    plaintext_a = b"hello from rust, decrypted by python"
    rs = run_rust_helper(
        "encrypt",
        "--recipient-priv-hex", alice_prv.hex(),
        "--plaintext-hex", plaintext_a.hex(),
    )
    envelope = bytes.fromhex(rs["envelope_hex"])

    decoded_a = alice.decrypt(envelope)
    if decoded_a != plaintext_a:
        print(f"FAIL Rust→Python: expected {plaintext_a!r}, got {decoded_a!r}", file=sys.stderr)
        return 1
    print(f"OK   Rust encrypt → Python decrypt: {decoded_a!r}")

    # --- Test 2: Python encrypt -> Rust decrypt -------------------------------
    bob_prv = os.urandom(64)
    bob = RNS.Identity(create_keys=False)
    assert bob.load_private_key(bob_prv)
    bob_pub = bob.get_public_key()  # для encrypt нужен PublicIdentity

    # Создаём peer-side identity для encrypt
    bob_peer = RNS.Identity(create_keys=False)
    bob_peer.load_public_key(bob_pub)

    plaintext_b = b"hello from python, decrypted by rust (UTF-8 \xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82)"
    py_envelope = bob_peer.encrypt(plaintext_b)

    rs = run_rust_helper(
        "decrypt",
        "--my-priv-hex", bob_prv.hex(),
        "--envelope-hex", py_envelope.hex(),
    )
    decoded_b = bytes.fromhex(rs["plaintext_hex"])
    if decoded_b != plaintext_b:
        print(f"FAIL Python→Rust: expected {plaintext_b!r}, got {decoded_b!r}", file=sys.stderr)
        return 1
    print(f"OK   Python encrypt → Rust decrypt: {decoded_b!r}")

    print("OK: Token-шифрование Rust↔Python wire-compat")
    return 0


if __name__ == "__main__":
    sys.exit(main())
