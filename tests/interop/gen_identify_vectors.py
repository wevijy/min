#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""G7 LINK_IDENTIFY proof_data golden-vector generator — the authoritative
ground truth from the REAL python-rns 1.2.5. RNS-Step 6.5 G7 (gap-G7).

Byte-for-byte source: `RNS/Link.py:459-475` (`Link.identify`) —
    signed_data = self.link_id + identity.get_public_key()
    signature = identity.sign(signed_data)
    proof_data = identity.get_public_key() + signature
    proof = RNS.Packet(self, proof_data, context = RNS.Packet.LINKIDENTIFY)

i.e. the wire payload of the IDENTIFY packet = `pubkey(64) ‖ ed25519_sig(64)` = 128 B.
`RNS.Packet.LINKIDENTIFY` is fixed by the same script (lock of the context byte = 0xFB).

Definitions:
  pubkey64  = X25519_pub(32) ‖ Ed25519_pub(32)  ← `Identity.get_public_key()`
  signed    = link_id(16) ‖ pubkey64
  signature = Ed25519.sign(sig_prv, signed)         ← 64B
  proof     = pubkey64 ‖ signature                  ← 128B (the "wire payload")

Determinism: `Identity.from_bytes(prv_bytes)` loads the identity from the
fixed 64-byte `(x25519_priv32 ‖ ed25519_priv32)` → identical pub +
identical signature. The identity bytes are pseudo-random from a fixed
sha256 seed (not real secrets; OK for a golden).

The project wire red-line: the authority = the real python-rns, not a self-consistent
Rust (lesson of SEC-2 / Channel/LRRTT/Resource/Buffer).

Run: ~/.local/share/uv/tools/rns/bin/python \
            tests/interop/gen_identify_vectors.py > tests/interop/identify_vectors.json
"""
import hashlib
import json
import sys

import RNS  # noqa: E402


def _identity_bytes(seed_label: bytes) -> bytes:
    """64 pseudo-random bytes (X25519 32 + Ed25519 32) from a stable seed."""
    half = hashlib.sha256(b"min-g7-x25519:" + seed_label).digest()
    other = hashlib.sha256(b"min-g7-ed25519:" + seed_label).digest()
    return half + other


def vec(label: str, link_id_hex: str, seed_label: bytes) -> dict:
    prv = _identity_bytes(seed_label)
    iden = RNS.Identity(create_keys=False)
    assert iden.load_private_key(prv), "load_private_key failed"
    pubkey64 = iden.get_public_key()
    assert len(pubkey64) == 64
    link_id = bytes.fromhex(link_id_hex)
    assert len(link_id) == 16
    signed = link_id + pubkey64
    signature = iden.sign(signed)
    assert len(signature) == 64
    proof_data = pubkey64 + signature
    assert len(proof_data) == 128
    return {
        "label": label,
        "x25519_priv_hex": prv[:32].hex(),
        "ed25519_priv_hex": prv[32:].hex(),
        "pubkey64_hex": pubkey64.hex(),
        "link_id_hex": link_id_hex,
        "signed_hex": signed.hex(),
        "signature_hex": signature.hex(),
        "proof_data_hex": proof_data.hex(),
    }


def main() -> None:
    root = {
        "_doc": "G7 LINK_IDENTIFY proof_data golden — byte-exact vs RNS.Link.identify (Link.py:459-475).",
        "rns_version": getattr(RNS, "__version__", "unknown"),
        "linkidentify_context": RNS.Packet.LINKIDENTIFY,  # 0xFB
        "pubkey_len": 64,
        "signature_len": 64,
        "proof_data_len": 128,
        "vectors": [
            vec("zero-link-id", "00" * 16, b"vec-1"),
            vec("ascending-link-id", "".join(f"{i:02x}" for i in range(16)), b"vec-2"),
            vec("ff-link-id", "ff" * 16, b"vec-3"),
            vec(
                "mixed-link-id",
                "deadbeefcafef00dfeedfacebadc0ffe",
                b"vec-4",
            ),
        ],
    }
    json.dump(root, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
