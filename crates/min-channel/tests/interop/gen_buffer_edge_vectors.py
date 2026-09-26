#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Buffer bz2 EDGE golden-vector generator — RNS-C2-S4a hardening.

Дополняет `tests/interop/buffer_vectors.json`, который покрывает только
«удобную» середину: 6 векторов, все СТРОГО меньше `MAX_CHUNK_LEN` и все,
кроме вырожденных, хорошо сжимаемые. Ни границы, ни плохо-сжимаемых
данных там нет, а именно там ломаются bz2-порты и bomb-guard'ы.

Авторитет — РЕАЛЬНЫЙ python-rns runtime, тот же вызов, что в
`RNS/Buffer.py:243` (`bz2.compress(data)`, compresslevel=9 по умолчанию).
Генерировать НАШИМ кодом нельзя: проверка стала бы циркулярной и не
доказывала бы ничего.

Плейнтексты детерминированы (LCG с фиксированным seed), но в JSON едут
ПОЛНЫМ hex'ом — Rust ничего не переизобретает и ничего не досочиняет.

Запуск:
  ~/.local/share/uv/tools/rns/bin/python \
      crates/min-channel/tests/interop/gen_buffer_edge_vectors.py \
      > crates/min-channel/tests/interop/buffer_edge_vectors.json
"""
import bz2
import json
import sys

import RNS
from RNS.Buffer import RawChannelWriter

# Границы берём ИЗ RNS, а не переписываем числом: если upstream их
# сдвинет, корпус переедет вместе с ним, а не начнёт молча врать.
MAX_CHUNK_LEN = RawChannelWriter.MAX_CHUNK_LEN  # 1024*16
MAX_DATA_LEN = 423  # StreamDataMessage.MAX_DATA_LEN (Link.MDU 431 - 8)


def lcg(length: int, seed: int) -> bytes:
    """Плохо-сжимаемый детерминированный поток (тот же LCG, что в
    Rust-тестах min-resource: Numerical Recipes)."""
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
        # Разжатие СВОЕГО же выхода за MAX_CHUNK_LEN обязано быть отвергнуто
        # bomb-guard'ом (`Buffer.py:94-97`) — это не «битый» вектор, это
        # легитимный bz2, который просто слишком велик для чанка.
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
            # ── Граница bomb-guard'а ──────────────────────────────────
            vec("incompressible exactly at MAX_CHUNK_LEN",
                lcg(MAX_CHUNK_LEN, 0x9E3779B9)),
            vec("incompressible one byte past MAX_CHUNK_LEN",
                lcg(MAX_CHUNK_LEN + 1, 0x9E3779B9)),
            vec("compressible exactly at MAX_CHUNK_LEN",
                bytes([0x5A]) * MAX_CHUNK_LEN),
            vec("compressible one byte past MAX_CHUNK_LEN",
                bytes([0x5A]) * (MAX_CHUNK_LEN + 1)),
            # ── Плохо-сжимаемые тела вокруг MAX_DATA_LEN ──────────────
            vec("incompressible exactly at MAX_DATA_LEN",
                lcg(MAX_DATA_LEN, 0xC0FFEE)),
            vec("incompressible one byte past MAX_DATA_LEN",
                lcg(MAX_DATA_LEN + 1, 0xC0FFEE)),
            # ── Вырожденные тела ──────────────────────────────────────
            # Пустой вход в старом корпусе уже есть; здесь — соседи,
            # на которых у bz2 меняется структура блока.
            vec("single zero byte", bytes([0x00])),
            vec("thirty-two bytes, the write() compression gate",
                lcg(32, 0x1234ABCD)),
        ],
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
