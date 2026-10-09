#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""ResourceAdvertisement golden-vector generator — the authoritative
ground truth from the REAL installed python-rns (1.2.5+).
RNS-Step RES slice R1 — wire-codec cross-test fixture (keystone).

`ResourceAdvertisement.pack(segment)` = `umsgpack.packb(dict)` with
keys in insertion order `t,d,n,h,r,o,i,l,q,f,m` (umsgpack packs
`dict.items()` as is → the order is critical for byte-exact). Flag-byte
`f = x<<5 | p<<4 | u<<3 | s<<2 | c<<1 | e` (`Resource.py:1307`),
u/p are derived from request_id+is_response.

The script is the reproducible authority; the JSON output is a fixed
golden against which the Rust `min-packet::resource` cross-tests
byte-exact (project wire red-line; lesson of SEC-2: self-consistent
Rust tests are not enough).

Run: ~/.local/share/uv/tools/rns/bin/python \
   tests/interop/gen_resource_vectors.py > tests/interop/resource_vectors.json
"""
import json
import sys
import types

import RNS
from RNS.Resource import ResourceAdvertisement
from RNS.vendor import umsgpack


def wire_vec(name, t, d, n, h, r, o, i, l, q, f, m, segment=0):
    """Direct field check: `ResourceAdvertisement()` (resource=None
        ⇒ __init__ sets nothing), set fields, pack(segment). Isolates the
        umsgpack structure (int thresholds, q None/bytes, hashmap slicing)."""
    adv = ResourceAdvertisement()
    adv.t, adv.d, adv.n = t, d, n
    adv.h, adv.r, adv.o = h, r, o
    adv.i, adv.l, adv.q = i, l, q
    adv.f, adv.m = f, m
    raw = adv.pack(segment)
    return {
        "name": name,
        "segment": segment,
        "t": t, "d": d, "n": n,
        "h_hex": h.hex(), "r_hex": r.hex(), "o_hex": o.hex(),
        "i": i, "l": l,
        "q_hex": None if q is None else q.hex(),
        "f": f,
        "m_hex": m.hex(),
        "raw_hex": raw.hex(),
    }


def flag_vec(name, e, c, s, x, request_id, is_response):
    """The real `__init__(resource=...)` path: checks the composition
        `f` (incl. u/p from request_id+is_response) + pack + round-trip."""
    n = 2
    m = bytes(range(n * 4))
    res = types.SimpleNamespace(
        size=123, total_size=456, parts=[0] * n,
        hash=bytes([0xAA] * 32), random_hash=bytes([0x01, 0x02, 0x03, 0x04]),
        original_hash=bytes([0xBB] * 32), hashmap=m,
        compressed=c, encrypted=e, split=s, has_metadata=x,
        segment_index=1, total_segments=1,
        request_id=request_id, is_response=is_response,
    )
    adv = ResourceAdvertisement(resource=res)
    raw = adv.pack()
    rt = ResourceAdvertisement.unpack(raw)
    return {
        "name": name,
        "in": {"e": e, "c": c, "s": s, "x": x,
               "request_id_hex": None if request_id is None else request_id.hex(),
               "is_response": is_response},
        "f": adv.f,
        "u": bool(adv.u), "p": bool(adv.p),
        "raw_hex": raw.hex(),
        "unpack": {"t": rt.t, "d": rt.d, "n": rt.n, "i": rt.i, "l": rt.l,
                   "f": rt.f, "q_hex": None if rt.q is None else rt.q.hex(),
                   "h_hex": rt.h.hex(), "m_hex": rt.m.hex(),
                   "e": bool(rt.e), "c": bool(rt.c), "s": bool(rt.s),
                   "u": bool(rt.u), "p": bool(rt.p), "x": bool(rt.x)},
    }


def req_vec(name, exhausted, last_map_hash, hash32, requested):
    """RESOURCE_REQ payload (`Resource.py:959-966`)."""
    hmu_part = bytes([exhausted])
    if last_map_hash is not None:
        hmu_part += last_map_hash
    raw = hmu_part + hash32 + requested
    return {
        "name": name,
        "exhausted": exhausted,
        "last_map_hash_hex": None if last_map_hash is None else last_map_hash.hex(),
        "hash_hex": hash32.hex(),
        "requested_hex": requested.hex(),
        "raw_hex": raw.hex(),
    }


def hmu_vec(name, hash32, segment, hashmap):
    """RESOURCE_HMU payload (`Resource.py:1055-1056`) — the REAL
    `RNS.vendor.umsgpack.packb([segment, hashmap])`."""
    raw = hash32 + umsgpack.packb([segment, hashmap])
    return {
        "name": name,
        "hash_hex": hash32.hex(),
        "segment": segment,
        "hashmap_hex": hashmap.hex(),
        "raw_hex": raw.hex(),
    }


def hash_vec(name, data, random_hash):
    """Resource hash-algo (`Resource.py:441-443,505-506,755`) —
        REAL `RNS.Identity`."""
    rhash = RNS.Identity.full_hash(data + random_hash)
    return {
        "name": name,
        "data_hex": data.hex(),
        "random_hash_hex": random_hash.hex(),
        "resource_hash_hex": rhash.hex(),
        "truncated_hash_hex": RNS.Identity.truncated_hash(data + random_hash).hex(),
        "map_hash_hex": rhash[:4].hex(),
        "expected_proof_hex": RNS.Identity.full_hash(data + rhash).hex(),
    }


if __name__ == "__main__":
    h32 = bytes(range(32))
    o32 = bytes([0xFF - i for i in range(32)])
    r4 = bytes([0xDE, 0xAD, 0xBE, 0xEF])
    q16 = bytes([0x10 + i for i in range(16)])
    HML = ResourceAdvertisement.HASHMAP_MAX_LEN  # 74 (anchor verify)

    # Multi-segment hashmap: n=80 > HML=74. m = 80*4 bytes.
    n_big = HML + 6
    m_big = bytes([i & 0xFF for i in range(n_big * 4)])

    out = {
        "_source": "python-rns " + RNS.__version__ + " real installed source",
        "_note": "ResourceAdvertisement.pack(seg)=umsgpack.packb(dict) "
                 "keys insertion-order t,d,n,h,r,o,i,l,q,f,m; flag "
                 "f=x<<5|p<<4|u<<3|s<<2|c<<1|e (Resource.py:1307); m "
                 "sliced [seg*HML:min((seg+1)*HML,n)]*4. Rust "
                 "min-packet::resource must match byte-exact (wire red-line).",
        "hashmap_max_len": HML,
        "adv_overhead": ResourceAdvertisement.OVERHEAD,
        "collision_guard_size": ResourceAdvertisement.COLLISION_GUARD_SIZE,
        "wire": [
            # int thresholds of umsgpack: fixint / 0xcc / 0xcd / 0xce / 0xcf
            wire_vec("small_fixint", 1, 2, 0, b"", b"", b"", 1, 1, None, 1, b""),
            wire_vec("u8_u16_boundary", 200, 300, 5, h32, r4, o32, 1, 1,
                     None, 0b101010, bytes(range(20))),
            wire_vec("u32_size", 70000, 4_000_000_000, 3, h32, r4, o32,
                     2, 7, None, 0x3F, bytes(range(12))),
            wire_vec("u64_size", 1, 5_000_000_000, 1, h32, r4, o32, 1, 1,
                     None, 0, bytes(range(4))),
            wire_vec("q_bytes16", 999, 1000, 2, h32, r4, o32, 1, 1, q16,
                     compose := 0b011, bytes(range(8))),
            # multi-segment hashmap slicing
            wire_vec("multiseg_s0", 9, 9, n_big, h32, r4, o32, 1, 2, None,
                     0b100, m_big, segment=0),
            wire_vec("multiseg_s1", 9, 9, n_big, h32, r4, o32, 1, 2, None,
                     0b100, m_big, segment=1),
        ],
        "flags": [
            flag_vec("plain", False, False, False, False, None, False),
            flag_vec("enc_comp", True, True, False, False, None, False),
            flag_vec("split_meta", False, False, True, True, None, False),
            flag_vec("all_low", True, True, True, True, None, False),
            flag_vec("request", True, False, False, False, q16, False),
            flag_vec("response", True, False, False, False, q16, True),
        ],
        "req": [
            req_vec("not_exhausted", 0x00, None, h32,
                    bytes(range(8))),  # 2 map hashes
            req_vec("exhausted", 0xFF, r4, h32, bytes(range(12))),
            req_vec("empty_requested", 0x00, None, h32, b""),
        ],
        "hmu": [
            hmu_vec("seg0_small", h32, 0, bytes(range(8))),
            hmu_vec("seg_u8", h32, 200, bytes(range(20))),
            hmu_vec("seg_big_map", h32, 1, bytes([i & 0xFF for i in range(300)])),
        ],
        "hashes": [
            hash_vec("empty", b"", bytes([0, 0, 0, 0])),
            hash_vec("short", b"hello resource", bytes([0xDE, 0xAD, 0xBE, 0xEF])),
            hash_vec("block", bytes(range(64)), bytes([0x01, 0x02, 0x03, 0x04])),
        ],
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
