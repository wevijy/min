#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""LRRTT payload golden-vector generator — авторитетный ground-truth из
РЕАЛЬНОГО python-rns 1.2.5. RNS-Шаг C2/S3 slice S3a (Link RTT-measurement
wire-payload).

Источник байт-в-байт: `RNS/Link.py:440-442` —
    `rtt_data = umsgpack.packb(self.rtt)`
    `rtt_packet = RNS.Packet(self, rtt_data, context=RNS.Packet.LRRTT)`
т.е. payload LRRTT-пакета = `RNS.vendor.umsgpack.packb(<float rtt>)`
(НЕ pip `msgpack` — именно вендоренный umsgpack, который зовёт Link).
`RNS.Packet.LRRTT` фиксируется тем же скриптом (lock контекст-байта).

Проверено: umsgpack.packb(float) = `0xcb` + 8B BE IEEE754 double
(Python float ≡ C double всегда; никогда float32 0xca). Rust-сторона
ОБЯЗАНА использовать явный `rmp::encode::write_f64` (не auto-shrink
rmp_serde) — иначе рассинхрон. Это проектный wire red-line (урок SEC-2:
self-consistent Rust-тестов мало; авторитет = реальный python-rns).

Запуск: ~/.local/share/uv/tools/rns/bin/python \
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
    # Репрезентативные RTT (сек) + края: 0, субмиллисекунда, типичный
    # mesh/Wi-Fi, доли секунды, секунды-уровень (LoRa/relay).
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
