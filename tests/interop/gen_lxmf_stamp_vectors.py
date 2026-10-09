#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""LXMF propagation-stamp golden-vector generator — the authoritative ground truth
from the REAL installed python-LXMF 0.9.8 (SEC-2 unblock, user-authorized).

Crypto/algorithm = the LXMF/RNS functions themselves, transcribed byte-for-byte from
the real `LXMF/LXStamper.py` (0.9.8):
  - `stamp_workblock(material, 1000)` :49-60 — workblock = concatenation
    1000× `RNS.Cryptography.hkdf(length=256, derive_from=material,
    salt=RNS.Identity.full_hash(material+umsgpack.packb(n)), context=None)`.
  - `stamp_valid(stamp, cost, wb)` :73-77 — `SHA256(wb+stamp)` as big-int
    `<= 1<<(256-cost)`.
  - `validate_pn_stamp` :84-96 — `lxm=td[:-32]`, `stamp=td[-32:]`,
    `transient_id=SHA256(lxm)`, wb=1000-round, guard `len(td)>112+32`.
  - enforcement cost `LXMRouter.py:2121/2251`:
    `min_accepted_cost = max(0, propagation_stamp_cost(16) - flex(3)) = 13`.

JSON output — a fixed golden against which the Rust `min-node` stamp-
validator is cross-tested byte-exact (project wire red-line; lesson of SEC-2/IFAC:
self-consistent Rust tests are not enough). The workblock (256KB/vector) is NOT
serialized — only `workblock_sha256` as a tripwire (Rust regenerates wb
locally and checks the hash BEFORE accept/reject — narrow→wide).

Run: ~/.local/share/uv/tools/lxmf/bin/python \
            tests/interop/gen_lxmf_stamp_vectors.py > tests/interop/lxmf_stamp_vectors.json
"""
import hashlib
import json
import sys

import RNS
import RNS.vendor.umsgpack as umsgpack
from LXMF import LXStamper
from LXMF.LXMessage import LXMessage

PN_ROUNDS = LXStamper.WORKBLOCK_EXPAND_ROUNDS_PN          # 1000
STAMP_SIZE = LXStamper.STAMP_SIZE                         # 32
LXMF_OVERHEAD = LXMessage.LXMF_OVERHEAD                   # 112
MIN_ACCEPTED_COST = max(0, 16 - 3)                        # LXMRouter.py:2121


def workblock(material: bytes) -> bytes:
    # Exact transcription of LXStamper.stamp_workblock(material, PN_ROUNDS).
    wb = b""
    for n in range(PN_ROUNDS):
        wb += RNS.Cryptography.hkdf(
            length=256,
            derive_from=material,
            salt=RNS.Identity.full_hash(material + umsgpack.packb(n)),
            context=None,
        )
    return wb


def mine(wb: bytes, want_cost: int, not_cost: int | None = None) -> bytes:
    # Counter-based search (deterministic/reproducible): the first stamp,
    # valid for want_cost and (optionally) INVALID for not_cost.
    i = 0
    while True:
        stamp = i.to_bytes(STAMP_SIZE, "big")
        if LXStamper.stamp_valid(stamp, want_cost, wb):
            if not_cost is None or not LXStamper.stamp_valid(stamp, not_cost, wb):
                return stamp
        i += 1


def vec(label, lxm_data, stamp, target_cost, expected_valid, note=""):
    transient_id = RNS.Identity.full_hash(lxm_data)
    wb = workblock(transient_id)
    # Re-check self-consistency with the real LXMF (as the RNS-RX in the IFAC generator).
    real = LXStamper.stamp_valid(stamp, target_cost, wb)
    assert real == expected_valid, f"{label}: real LXMF={real} != expected {expected_valid}"
    return {
        "label": label,
        "lxm_data": lxm_data.hex(),
        "stamp": stamp.hex(),
        "target_cost": target_cost,
        "expected_valid": expected_valid,
        "transient_id": transient_id.hex(),
        "workblock_sha256": hashlib.sha256(wb).hexdigest(),
        "note": note,
    }


if __name__ == "__main__":
    # lxm_data > LXMF_OVERHEAD(112) — deterministic fixed payload.
    base = (b"MIN-SEC2 propagation-stamp golden ground-truth vector payload "
            b"(reproducible, real python-LXMF 0.9.8) "
            + bytes(range(256)))  # deterministic, len >> LXMF_OVERHEAD+32
    assert len(base) > LXMF_OVERHEAD + STAMP_SIZE

    tid = RNS.Identity.full_hash(base)
    wb = workblock(tid)
    stamp13 = mine(wb, 13)                         # boundary = MIN_ACCEPTED_COST
    stamp16 = mine(wb, 16)
    stamp12 = mine(wb, 12, not_cost=13)            # exactly cost 12 → reject@13

    tampered_stamp = bytes([stamp13[0] ^ 0xFF]) + stamp13[1:]
    tampered_lxm = bytes([base[0] ^ 0xFF]) + base[1:]
    short_td = b"\x01" * (LXMF_OVERHEAD + STAMP_SIZE)  # == boundary → invalid

    out = {
        "_source": "python-LXMF 0.9.8 + rns 1.2.6 (real installed)",
        "_note": ("Algo verbatim LXStamper.py:49-96; enforcement cost "
                  "LXMRouter.py:2121 max(0,16-3)=13. Rust min-node stamp "
                  "validator must match byte-exact (project wire red-line)."),
        "min_accepted_cost": MIN_ACCEPTED_COST,
        "lxmf_overhead": LXMF_OVERHEAD,
        "stamp_size": STAMP_SIZE,
        "pn_rounds": PN_ROUNDS,
        # umsgpack tripwire: the Rust packer must match before the workblock test.
        "umsgpack_smallint": {str(n): umsgpack.packb(n).hex()
                              for n in (0, 1, 127, 128, 255, 256, 999)},
        "vectors": [
            vec("valid_at_boundary_13", base, stamp13, 13, True,
                "stamp valid at exactly MIN_ACCEPTED_COST"),
            vec("valid_well_above_16", base, stamp16, 16, True),
            vec("valid13_checked_at_16_rejected", base, stamp13, 16,
                LXStamper.stamp_valid(stamp13, 16, wb),
                "cost-13 stamp usually rejected at stricter 16"),
            vec("cost12_rejected_at_13", base, stamp12, 13, False,
                "1 bit short of boundary → reject"),
            vec("tampered_stamp_rejected", base, tampered_stamp, 13, False,
                "flipped stamp byte"),
            vec("tampered_lxmdata_rejected", tampered_lxm, stamp13, 13,
                LXStamper.stamp_valid(
                    stamp13, 13, workblock(RNS.Identity.full_hash(tampered_lxm))),
                "transient_id cascade — old stamp invalid vs new workblock"),
        ],
        "guard_too_short": {
            "transient_data": short_td.hex(),
            "note": ("len == LXMF_OVERHEAD+STAMP_SIZE → validate_pn_stamp "
                     "returns invalid pre-PoW (len <= overhead+32)"),
        },
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
