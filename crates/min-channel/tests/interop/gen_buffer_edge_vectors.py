#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Buffer bz2 EDGE golden-vector generator — RNS-C2-S4a hardening.

Extends `tests/interop/buffer_vectors.json`, which covers only the
"convenient" middle: 6 vectors, all STRICTLY below `MAX_CHUNK_LEN` and all,
except the degenerate ones, well compressible. It has neither boundaries nor
poorly compressible data, and that is exactly where bz2 ports and bomb guards break.

The authority is the REAL python-rns runtime, the same call as in
`RNS/Buffer.py:243` (`bz2.compress(data)`, compresslevel=9 by default).
Generating with OUR code is not allowed: the check would become circular and
would prove nothing.

Plaintexts are deterministic (an LCG with a fixed seed), but the JSON carries
them as FULL hex — Rust neither reinvents nor makes up anything.

Run:
  ~/.local/share/uv/tools/rns/bin/python \
      crates/min-channel/tests/interop/gen_buffer_edge_vectors.py \
      > crates/min-channel/tests/interop/buffer_edge_vectors.json
"""
import bz2
import json
import sys

import RNS
from RNS.Buffer import RawChannelWriter

# Boundaries come FROM RNS rather than being rewritten as numbers: if upstream
# moves them, the corpus moves with it instead of silently starting to lie.
MAX_CHUNK_LEN = RawChannelWriter.MAX_CHUNK_LEN  # 1024*16
MAX_DATA_LEN = 423  # StreamDataMessage.MAX_DATA_LEN (Link.MDU 431 - 8)


def lcg(length: int, seed: int) -> bytes:
    """Poorly compressible deterministic stream (the same LCG as in the
    min-resource Rust tests: Numerical Recipes)."""
    out = bytearray(length)
    s = seed & 0xFFFFFFFF
    for i in range(length):
        s = (s * 1664525 + 1013904223) & 0xFFFFFFFF
        out[i] = (s >> 24) & 0xFF
    return bytes(out)


def vec(desc: str, plain: bytes) -> dict:
    compressed = bz2.compress(plain)
    return {
        "desc": desc,
        "plain_len": len(plain),
        "bz2_len": len(compressed),
        # Decompressing OUR OWN output beyond MAX_CHUNK_LEN must be rejected
        # by the bomb guard (`Buffer.py:94-97`) — this is not a "broken" vector, it is
        # legitimate bz2 that is simply too large for a chunk.
        "decompresses_within_chunk_limit": len(plain) <= MAX_CHUNK_LEN,
        "plain_hex": plain.hex(),
        "bz2_hex": compressed.hex(),
    }


if __name__ == "__main__":
    out = {
        "_source": "real python-rns " + RNS.__version__
                   + " runtime stdlib bz2 (libbz2 level-9), exact call at "
                     "RNS/Buffer.py:243 RawChannelWriter.write",
        "_note": "EDGE corpus for RNS-C2-S4a: MAX_CHUNK_LEN boundary, one "
                 "byte past it, and poorly-compressible input. The committed "
                 "buffer_vectors.json covers only well-compressible bodies "
                 "strictly below the boundary. compress_chunk must equal "
                 "bz2_hex byte-for-byte; decompress_chunk(bz2_hex) must "
                 "return plain when decompresses_within_chunk_limit, and "
                 "must be rejected by the bomb guard otherwise.",
        "max_chunk_len": MAX_CHUNK_LEN,
        "max_data_len": MAX_DATA_LEN,
        "vectors": [
            # ── Bomb-guard boundary ──────────────────────────────────────
            vec("incompressible exactly at MAX_CHUNK_LEN",
                lcg(MAX_CHUNK_LEN, 0x9E3779B9)),
            vec("incompressible one byte past MAX_CHUNK_LEN",
                lcg(MAX_CHUNK_LEN + 1, 0x9E3779B9)),
            vec("compressible exactly at MAX_CHUNK_LEN",
                bytes([0x5A]) * MAX_CHUNK_LEN),
            vec("compressible one byte past MAX_CHUNK_LEN",
                bytes([0x5A]) * (MAX_CHUNK_LEN + 1)),
            # ── Poorly compressible bodies around MAX_DATA_LEN ───────────
            vec("incompressible exactly at MAX_DATA_LEN",
                lcg(MAX_DATA_LEN, 0xC0FFEE)),
            vec("incompressible one byte past MAX_DATA_LEN",
                lcg(MAX_DATA_LEN + 1, 0xC0FFEE)),
            # ── Degenerate bodies ────────────────────────────────────────
            # The empty input is already in the old corpus; here are its neighbours,
            # on which the bz2 block structure changes.
            vec("single zero byte", bytes([0x00])),
            vec("thirty-two bytes, the write() compression gate",
                lcg(32, 0x1234ABCD)),
        ],
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
