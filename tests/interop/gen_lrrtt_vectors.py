#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""LRRTT payload golden-vector generator — the authoritative ground truth from
REAL python-rns 1.2.5. RNS-Step C2/S3 slice S3a (Link RTT-measurement
wire-payload).

Byte-for-byte source: `RNS/Link.py:440-442` —
    `rtt_data = umsgpack.packb(self.rtt)`
    `rtt_packet = RNS.Packet(self, rtt_data, context=RNS.Packet.LRRTT)`
i.e. the LRRTT packet payload = `RNS.vendor.umsgpack.packb(<float rtt>)`
(NOT pip `msgpack` — specifically the vendored umsgpack that Link calls).
`RNS.Packet.LRRTT` is pinned by the same script (it locks the context byte).

Verified: umsgpack.packb(float) = `0xcb` + 8B BE IEEE754 double
(Python float ≡ C double always; never float32 0xca). The Rust side
MUST use an explicit `rmp::encode::write_f64` (not auto-shrink
rmp_serde), otherwise they diverge. This is a project wire red-line (lesson SEC-2:
self-consistent Rust tests are not enough; the authority is the real python-rns).

Run: ~/.local/share/uv/tools/rns/bin/python \
            tests/interop/gen_lrrtt_vectors.py > tests/interop/lrrtt_vectors.json
"""
import json
import sys

import RNS
import RNS.vendor.umsgpack as umsgpack


def vec(rtt: float) -> dict:
    packed = umsgpack.packb(rtt)
    return {"rtt": rtt, "packb_hex": packed.hex()}


if __name__ == "__main__":
    # Representative RTT values (s) + edges: 0, sub-millisecond, typical
    # mesh/Wi-Fi, fractions of a second, seconds-level (LoRa/relay).
    rtts = [0.0, 1e-6, 0.001, 0.0428, 0.123, 0.5, 1.5, 2.5, 4.2]
    out = {
        "_source": "python-rns " + RNS.__version__ + " real installed source",
        "_note": "LRRTT payload = RNS.vendor.umsgpack.packb(float rtt) "
                 "(Link.py:440). Always 0xcb + 8B BE IEEE754 double. Rust "
                 "min-packet::lrrtt must match byte-exact via explicit "
                 "rmp::encode::write_f64 (project wire red-line).",
        "lrrtt_context": RNS.Packet.LRRTT,
        "vectors": [vec(r) for r in rtts],
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
