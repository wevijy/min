#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""IFAC golden-vector generator — авторитетный ground-truth из РЕАЛЬНОГО
установленного python-rns (1.2.5). Шаг 4 cross-test fixture.

Крипто (full_hash/hkdf/Identity.from_bytes/sign) = собственные функции RNS.
TX/RX masking-loop'ы транскрибированы байт-в-байт из реального
`RNS/Transport.py:1038-1075` (TX) и `:1384-1420` (RX), key-derivation из
`RNS/Reticulum.py:898-915`. Скрипт — репродуцируемый авторитет; JSON-вывод
— фиксированный golden, против которого Rust `min-transport::ifac`
cross-тестится byte-exact (проект red-line; урок SEC-2: не self-consistent).

Запуск: ~/.local/share/uv/tools/rns/bin/python \
            tests/interop/gen_ifac_vectors.py > tests/interop/ifac_vectors.json
"""
import json
import sys

import RNS
from RNS.Cryptography import hkdf


def derive_ifac_key(network_name, passphrase):
    # Reticulum.py:899-913
    ifac_origin = b""
    if network_name is not None:
        ifac_origin += RNS.Identity.full_hash(network_name.encode("utf-8"))
    if passphrase is not None:
        ifac_origin += RNS.Identity.full_hash(passphrase.encode("utf-8"))
    ifac_origin_hash = RNS.Identity.full_hash(ifac_origin)
    return hkdf(
        length=64,
        derive_from=ifac_origin_hash,
        salt=RNS.Reticulum.IFAC_SALT,
        context=None,
    )


def wrap_tx(raw, ifac_identity, ifac_key, ifac_size):
    # Transport.py:1042-1069 (точная транскрипция)
    ifac = ifac_identity.sign(raw)[-ifac_size:]
    mask = hkdf(
        length=len(raw) + ifac_size,
        derive_from=ifac,
        salt=ifac_key,
        context=None,
    )
    new_header = bytes([raw[0] | 0x80, raw[1]])
    new_raw = new_header + ifac + raw[2:]
    i = 0
    masked = b""
    for byte in new_raw:
        if i == 0:
            masked += bytes([byte ^ mask[i] | 0x80])
        elif i == 1 or i > ifac_size + 1:
            masked += bytes([byte ^ mask[i]])
        else:
            masked += bytes([byte])
        i += 1
    return ifac, masked


def unwrap_rx(raw, ifac_identity, ifac_key, ifac_size):
    # Transport.py:1390-1420 (точная транскрипция) — для self-check
    assert raw[0] & 0x80 == 0x80
    assert len(raw) > 2 + ifac_size
    ifac = raw[2:2 + ifac_size]
    mask = hkdf(length=len(raw), derive_from=ifac, salt=ifac_key, context=None)
    i = 0
    unmasked = b""
    for byte in raw:
        if i <= 1 or i > ifac_size + 1:
            unmasked += bytes([byte ^ mask[i]])
        else:
            unmasked += bytes([byte])
        i += 1
    new_header = bytes([unmasked[0] & 0x7F, unmasked[1]])
    new_raw = new_header + unmasked[2 + ifac_size:]
    expected_ifac = ifac_identity.sign(new_raw)[-ifac_size:]
    assert ifac == expected_ifac, "RX HMAC mismatch (RNS self-check failed)"
    return new_raw


def vec(network_name, passphrase, ifac_size, packet_hex):
    raw = bytes.fromhex(packet_hex)
    ifac_key = derive_ifac_key(network_name, passphrase)
    ident = RNS.Identity.from_bytes(ifac_key)
    ifac, wrapped = wrap_tx(raw, ident, ifac_key, ifac_size)
    # Self-check: RNS-собственный RX обязан восстановить оригинал.
    assert unwrap_rx(wrapped, ident, ifac_key, ifac_size) == raw
    return {
        "network_name": network_name,
        "passphrase": passphrase,
        "ifac_size": ifac_size,
        "ifac_salt": RNS.Reticulum.IFAC_SALT.hex(),
        "ifac_key": ifac_key.hex(),
        "ifac_token": ifac.hex(),
        "input_packet": packet_hex,
        "wrapped": wrapped.hex(),
    }


if __name__ == "__main__":
    # Фиксированные детерминированные входы (announce-подобный header:
    # flags(1)+hops(1)+dest(16)+ctx(1)+payload). IFAC байты opaque.
    pkt_a = ("21" "00" "0123456789abcdef0123456789abcdef" "00"
             "48656c6c6f2c20496641432074657374")  # "Hello, IFAC test"
    pkt_b = ("11" "02" "ffeeddccbbaa99887766554433221100" "0b"
             "70617468")  # short, ctx=0x0B
    out = {
        "_source": "python-rns " + RNS.__version__ + " real installed source",
        "_note": "TX/RX loops verbatim Transport.py:1038-1075/1384-1420; "
                 "kdf Reticulum.py:898-915. Rust min-transport::ifac must "
                 "match byte-exact (project wire red-line).",
        "vectors": [
            vec("testnet", "secret", 16, pkt_a),
            vec("min.mesh", "p@ss phrase 2", 16, pkt_b),
            vec(None, "only-passphrase", 16, pkt_a),
            vec("only-netname", None, 16, pkt_b),
            vec("testnet", "secret", 8, pkt_a),  # non-default ifac_size
        ],
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
