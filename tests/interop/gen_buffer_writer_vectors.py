#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Golden-векторы RNS `RawChannelWriter` (Шаг S4b).

Источник истины — РЕАЛЬНЫЙ python-rns `RNS.Buffer.RawChannelWriter`:
драйвим его mock-каналом, ловим для каждого `write()`-вызова точные
байты `message.pack()` (== wire `StreamDataMessage`) и возвращённый
`processed_length`. Зеркало петли `BufferedWriter`: пишем
`input[cursor:]`, сдвигаем cursor на processed; в конце EOF-сентинел
(`close()` `Buffer.py:278-279` = `_eof=True; write(b"")`; sleep по
RTT — non-wire I/O драйвера, опускаем).

Запуск (тем же интерпретатором, где python-rns):
    ~/.local/share/uv/tools/rns/bin/python \
        tests/interop/gen_buffer_writer_vectors.py \
        > tests/interop/buffer_writer_vectors.json

Red-line: Rust `RawChannelWriter::write_chunk` обязан в той же петле
эмитить байт-в-байт те же `pack_hex` и тот же `processed`.
Все входы детерминированы.
"""

import json

from RNS.Buffer import RawChannelWriter


class MockChannel:
    """Минимальный канал: `.mdu` (нужен `__init__`) + сбор `send`."""

    def __init__(self) -> None:
        self.mdu = 431  # = RNS.Link.MDU (write() его не использует — для realism)
        self.sent: list = []

    def send(self, message) -> None:
        self.sent.append(message)


STREAM_ID = 7

# (name, input bytes) — спред по всем веткам write():
SCENARIOS: list[tuple[str, bytes]] = [
    ("short_raw", b"hi"),
    ("boundary_33", bytes(i % 7 for i in range(33))),
    ("compressible_4k_zeros", b"\x00" * 4096),
    ("text_stream_multi", b"The quick brown fox jumps over the lazy dog. " * 256),
    (
        "incompressible_over_max_data",
        bytes((i * 2654435761 >> 13) & 0xFF for i in range(2000)),
    ),
    ("over_max_chunk_len_zeros", b"\x00" * (1024 * 16 + 5000)),
    ("mixed_repeating", (bytes(range(256)) + b"AAAA" * 64) * 40),
]

vectors = []
for name, data in SCENARIOS:
    writer = RawChannelWriter(STREAM_ID, MockChannel())
    messages = []
    cursor = 0
    # Петля как BufferedWriter: пока есть вход — write(остаток).
    while cursor < len(data):
        before = len(writer._channel.sent)
        processed = writer.write(data[cursor:])
        if processed in (0, None):
            # LINK_NOT_READY у нас не бывает (mock); 0 ⇒ нет прогресса.
            raise RuntimeError(f"{name}: no progress (processed={processed})")
        msg = writer._channel.sent[before]
        messages.append(
            {
                "pack_hex": msg.pack().hex(),
                "processed": processed,
                "eof": bool(msg.eof),
                "compressed": bool(msg.compressed),
            }
        )
        cursor += processed
    # EOF-сентинел (то, что делает close() для провода).
    writer._eof = True
    before = len(writer._channel.sent)
    writer.write(bytes())
    eof_msg = writer._channel.sent[before]
    messages.append(
        {
            "pack_hex": eof_msg.pack().hex(),
            "processed": 0,
            "eof": bool(eof_msg.eof),
            "compressed": bool(eof_msg.compressed),
        }
    )
    vectors.append({"name": name, "input_hex": data.hex(), "messages": messages})

print(
    json.dumps(
        {
            "_source": "real python-rns RNS.Buffer.RawChannelWriter driven "
            "by mock channel — message.pack() wire bytes + write() "
            "processed_length per call (Buffer.py:231-279)",
            "_note": "byte-exact red-line: Rust RawChannelWriter::write_chunk "
            "loop must emit identical pack_hex and processed each step; "
            "stream_id=7. EOF = separate empty eof=true message.",
            "stream_id": STREAM_ID,
            "vectors": vectors,
        },
        indent=2,
    )
)
