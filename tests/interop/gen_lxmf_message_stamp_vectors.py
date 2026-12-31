#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""LXMF **message-stamp** (`payload[4]`) golden-vector generator — the authoritative
ground truth from the REAL installed python-LXMF 0.9.8 (PKT-F11).

NOT to be confused with `gen_lxmf_stamp_vectors.py`: there it is the propagation-node stamp (PoW,
appended AFTER the wire bytes: `transient_data = lxm_data ‖ stamp32`). Here it is the
per-message stamp, which lives INSIDE the msgpack payload as the fifth element.

What the vectors prove
----------------------
`LXMessage.pack` (`LXMessage.py:359-383`) signs the payload BEFORE it
appends the stamp:

    payload      = [ts, title, content, fields]      # 4 elements
    hashed_part  = dst ‖ src ‖ msgpack.packb(payload)
    signature    = sign(hashed_part ‖ SHA256(hashed_part))
    payload.append(stamp)                            # 5th element
    wire         = dst ‖ src ‖ signature ‖ msgpack.packb(payload)

⇒ the wire carries a 5-element payload, but the signature covers the 4-element one. Therefore
`LXMessage.unpack_from_bytes` (`LXMessage.py:743-753`) before hashing
TRIMS `payload[4]` and RE-PACKS `payload[:4]`. A validator that
hashes `wire[96:]` as is will reject ANY stamped message of a
standard LXMF client.

Each vector is self-certified by the real LXMF: the generator runs
`LXMessage.unpack_from_bytes` on its own wire (after `Identity.remember`,
so that `recall` finds the source) and requires `signature_validated == True`.

Run: ~/.local/share/uv/tools/lxmf/bin/python \
            tests/interop/gen_lxmf_message_stamp_vectors.py \
            > tests/interop/lxmf_message_stamp_vectors.json
"""
import json
import sys

import RNS
import RNS.vendor.umsgpack as umsgpack
from LXMF.LXMessage import LXMessage
from LXMF.LXMF import FIELD_CUSTOM_META

# Deterministic seeds: private bytes of RNS.Identity = X25519 prv(32) ‖ Ed25519 seed(32).
SOURCE_PRV = bytes(range(0x40, 0x80))
DEST_PRV = bytes(range(0x80, 0xC0))
# Fixed outbound ticket (LXMessage.TICKET_LENGTH = 16) — gives a
# deterministic 16-byte stamp without PoW (`LXMessage.py:296-299`).
TICKET = bytes.fromhex("0123456789abcdef0123456789abcdef")
TS = 1747440000.0
# The PoW cost of the stamp for the 32-byte vector: small, so that generation
# takes seconds, but goes through the real `LXStamper.generate_stamp`.
POW_STAMP_COST = 8


def make_destination(prv_bytes):
    identity = RNS.Identity.from_bytes(prv_bytes)
    return identity, RNS.Destination(
        identity, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery"
    )


def build(label, *, source_dst, dest_dst, content, title, fields, stamped,
          stamp_cost=None, note=""):
    """Build one vector with the real `LXMessage.pack()`."""
    lxm = LXMessage(
        dest_dst,
        source_dst,
        content=content,
        title=title,
        fields=fields,
        desired_method=LXMessage.DIRECT,
        stamp_cost=stamp_cost,
    )
    lxm.timestamp = TS
    if stamped:
        lxm.defer_stamp = False
        if stamp_cost is None:
            lxm.outbound_ticket = TICKET
    lxm.pack()

    wire = lxm.packed
    payload = umsgpack.unpackb(wire[2 * 16 + 64:])
    assert len(payload) == (5 if stamped else 4), f"{label}: payload arity"
    if stamped:
        assert payload[4] == lxm.stamp, f"{label}: stamp is payload[4]"

    # Exactly the bytes that LXMF re-packs before hashing
    # (`LXMessage.py:746-747`); Rust must reproduce them byte-exact.
    signed_payload = umsgpack.packb(payload[:4])

    # Self-certification by the REAL LXMF: unpack + signature verification.
    RNS.Identity.remember(None, source_dst.hash, source_dst.identity.get_public_key())
    unpacked = LXMessage.unpack_from_bytes(wire)
    assert unpacked.signature_validated, f"{label}: real LXMF rejected its own wire"
    assert unpacked.stamp == (lxm.stamp if stamped else None), f"{label}: stamp rt"

    return {
        "label": label,
        "note": note,
        "stamped": stamped,
        "wire": wire.hex(),
        "signed_payload": signed_payload.hex(),
        "stamp": lxm.stamp.hex() if stamped else None,
        "message_hash": unpacked.hash.hex(),
        "content": content.hex(),
        "title": title.hex(),
        "lxmf_signature_validated": bool(unpacked.signature_validated),
    }


if __name__ == "__main__":
    source_identity, source_dst = make_destination(SOURCE_PRV)
    _, dest_dst = make_destination(DEST_PRV)

    common = {"source_dst": source_dst, "dest_dst": dest_dst}

    vectors = [
        build(
            "no_stamp_control", **common,
            content=b"plain unstamped message", title=b"", fields={},
            stamped=False,
            note="control: 4-element payload, wire[96:] IS the signed payload",
        ),
        build(
            "ticket_stamp_16", **common,
            content=b"stamped by outbound ticket", title=b"", fields={},
            stamped=True,
            note="stamp = truncated_hash(ticket ‖ message_id), 16 bytes "
                 "(LXMessage.py:297); signature covers payload[:4] only",
        ),
        build(
            "ticket_stamp_with_fields", **common,
            content=b"stamped with meta fields", title=b"subject",
            fields={FIELD_CUSTOM_META: {"min:ttl_s": 3600}},
            stamped=True,
            note="non-empty title+fields: element spans are non-trivial, "
                 "so a naive 'drop last 32 bytes' strip cannot pass",
        ),
        build(
            f"pow_stamp_32_cost{POW_STAMP_COST}", **common,
            content=b"stamped by real proof-of-work", title=b"",
            fields={}, stamped=True, stamp_cost=POW_STAMP_COST,
            note="stamp = LXStamper.generate_stamp(message_id, cost), 32 bytes",
        ),
    ]

    out = {
        "_source": "python-LXMF 0.9.8 + rns 1.2.6 (real installed)",
        "_note": (
            "Message-stamp lives INSIDE the msgpack payload as element [4]. "
            "LXMessage.pack signs the 4-element payload, then appends the "
            "stamp and packs 5 elements onto the wire (LXMessage.py:359-383). "
            "unpack_from_bytes strips payload[4] and packs payload[:4] again "
            "before hashing (LXMessage.py:743-753). Verifying over raw "
            "wire[96:] therefore rejects every stamped LXMF message."
        ),
        "source_public": source_identity.get_public_key().hex(),
        "source_hash": source_dst.hash.hex(),
        "destination_hash": dest_dst.hash.hex(),
        "header_len": 2 * 16 + 64,
        "vectors": vectors,
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
