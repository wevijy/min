#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Генератор byte-exact bz2 golden-векторов для RNS Buffer (Шаг S4a).

Источник истины — РЕАЛЬНЫЙ python-rns runtime: тот самый вызов, что
делает `RNS/Buffer.py:243` (`RawChannelWriter.write`):

    bz2.compress(chunk)            # compresslevel=9 (дефолт, проверено)

Запуск (тем же интерпретатором, где установлен python-rns):
    ~/.local/share/uv/tools/rns/bin/python \
        tests/interop/gen_buffer_vectors.py > tests/interop/buffer_vectors.json

Red-line: Rust `compress_chunk` (bzip2/libbz2) обязан давать ровно
`bz2_hex`; `decompress_chunk(bz2_hex)` обязан вернуть исходный plaintext.
Все сэмплы детерминированы (golden — никакого os.urandom).
"""

import bz2
import json

SAMPLES: list[bytes] = [
    b"",
    b"a",
    b"hello reticulum " * 8,
    bytes(i % 256 for i in range(4096)),
    b"\x00" * 8192,
    b"The quick brown fox jumps over the lazy dog. " * 64,
]

vectors = []
for sample in SAMPLES:
    compressed = bz2.compress(sample)  # == RNS/Buffer.py:243 (level-9 дефолт)
    vectors.append(
        {
            "plain_len": len(sample),
            "plain_hex": sample.hex(),
            "bz2_hex": compressed.hex(),
        }
    )

print(
    json.dumps(
        {
            "_source": "real python-rns runtime stdlib bz2 (libbz2 level-9) "
            "— exact call at RNS/Buffer.py:243 RawChannelWriter.write",
            "_note": "byte-exact red-line: Rust bzip2(libbz2) compress_chunk "
            "must equal bz2_hex; decompress_chunk(bz2_hex) must equal plain.",
            "vectors": vectors,
        },
        indent=2,
    )
)
