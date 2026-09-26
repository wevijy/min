#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Сверка identity hash и destination hash из Rust min-identity с reference python-rns.

Принимает на stdin вывод `cargo run -p min-identity --example dump_identity` (формат KEY=VALUE).
Загружает публичные ключи в reference RNS.Identity, создаёт RNS.Destination,
проверяет что хеши совпадают байт-в-байт.

Запуск:
    PYTHON_RNS_VENV/bin/python verify_with_rns.py < dump_output.txt
"""

from __future__ import annotations

import sys

import RNS


def parse_kv(text: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for raw in text.splitlines():
        raw = raw.strip()
        if not raw or "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        data[key.strip()] = value.strip()
    return data


def main() -> int:
    text = sys.stdin.read()
    data = parse_kv(text)

    try:
        pub_bytes_hex = data["pub_bytes_hex"]
        rust_identity_hash_hex = data["identity_hash_hex"]
        app = data["app"]
        aspects_csv = data.get("aspects", "")
        rust_destination_hash_hex = data["destination_hash_hex"]
    except KeyError as exc:
        print(f"FAIL: отсутствует ключ {exc}", file=sys.stderr)
        return 2

    pub_bytes = bytes.fromhex(pub_bytes_hex)
    if len(pub_bytes) != 64:
        print(f"FAIL: pub_bytes должно быть 64 байта, получено {len(pub_bytes)}", file=sys.stderr)
        return 2

    aspects = [a for a in aspects_csv.split(",") if a]

    # 1. Identity hash. ВНИМАНИЕ: RNS.Identity.from_bytes ожидает PRIVATE key,
    # а нам нужен hash из PUBLIC. Используем low-level load_public_key.
    rns_identity = RNS.Identity(create_keys=False)
    rns_identity.load_public_key(pub_bytes)
    rns_identity_hash_hex = rns_identity.hash.hex()

    identity_ok = rns_identity_hash_hex == rust_identity_hash_hex
    print(f"identity_hash rust: {rust_identity_hash_hex}")
    print(f"identity_hash rns : {rns_identity_hash_hex}")
    print(f"identity_hash match: {identity_ok}")

    # 2. Destination hash. Используем static Destination.hash(...), а не конструктор —
    # конструктор требует RNS.Transport.owner (полный стек), а нам нужен только хеш.
    rns_destination_hash = RNS.Destination.hash(rns_identity, app, *aspects)
    rns_destination_hash_hex = rns_destination_hash.hex()

    destination_ok = rns_destination_hash_hex == rust_destination_hash_hex
    print(f"destination_hash rust: {rust_destination_hash_hex}")
    print(f"destination_hash rns : {rns_destination_hash_hex}")
    print(f"destination_hash match: {destination_ok}")

    if identity_ok and destination_ok:
        print("OK: Rust min-identity wire-compat с reference python-rns")
        return 0

    print("FAIL: расхождение с reference", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
