#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-check: an identity file from `min identity-create` is readable by reference RNS,
hash matches what `min identity-show` printed.

Run:
    PYTHON_RNS_VENV/bin/python verify_identity_file.py <path> <expected_hash_hex>
"""

from __future__ import annotations

import sys

import RNS


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: verify_identity_file.py <path> <expected_hash_hex>", file=sys.stderr)
        return 2

    path = sys.argv[1]
    expected_hash = sys.argv[2].lower()

    with open(path, "rb") as f:
        prv_bytes = f.read()

    if len(prv_bytes) != 64:
        print(f"FAIL: size {len(prv_bytes)} != 64", file=sys.stderr)
        return 1

    identity = RNS.Identity(create_keys=False)
    ok = identity.load_private_key(prv_bytes)
    if not ok and identity.hash is None:
        print("FAIL: RNS.Identity.load_private_key returned False", file=sys.stderr)
        return 1

    rns_hash = identity.hash.hex()
    print(f"rust hash: {expected_hash}")
    print(f"rns  hash: {rns_hash}")
    if rns_hash != expected_hash:
        print("FAIL: hash mismatch", file=sys.stderr)
        return 1

    print("OK: identity file readable by RNS, hash matches")
    return 0


if __name__ == "__main__":
    sys.exit(main())
