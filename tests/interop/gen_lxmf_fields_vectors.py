#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""LXMF `fields[0xFD]` ephemeral-TTL golden-vector generator — авторитетный
ground-truth из РЕАЛЬНОГО установленного python-LXMF 0.9.8 (MSGR-EPHEMERAL E2).

Min-extension (осознанная деривация vs LXMF-спека, цель п.1/5): LXMF НЕ имеет
нативного TTL. Используем LXMF-санкционированный `FIELD_CUSTOM_META` (`0xFD`,
`LXMF/LXMF.py:36`) с project-wide namespace-конвенцией `min:`:

    fields = { 0xFD: { "min:ttl_s": <u32> } }

Wire = `msgpack.packb([timestamp_f64, title_bin, content_bin, fields_map])`,
где `msgpack` в LXMF = `RNS.vendor.umsgpack` (`LXMessage.py:2`, НЕ C-msgpack).
Это байт-в-байт ground-truth, против которого Rust `min-lxmf::encode_payload`
cross-тестится (проект wire red-line; урок SEC-2/IFAC/LRRTT: self-consistent
Rust-тесты недостаточны — нужен реальный python-LXMF).

Покрытие:
  - `empty_fields` — regression: текущее min-lxmf поведение (`{}` = fixmap0)
    обязано остаться байт-идентичным (advisor guard #6: signed_part==wire).
  - `ttl_*` — minimal-uint границы (fixint / uint8 / uint16 / uint32).
  - `unknown_field_alongside` — forward-compat (advisor guard #4): чужое
    стандартное поле (FIELD_TELEMETRY=0x02) рядом с нашим 0xFD; Min обязан
    извлечь ttl и НЕ упасть.
  - `umsgpack_uint` tripwire — `rmp::encode::write_uint` обязан совпасть с
    umsgpack на каждой границе ДО payload-теста (narrow→wide де-риск).

Запуск: ~/.local/share/uv/tools/lxmf/bin/python \
            tests/interop/gen_lxmf_fields_vectors.py \
            > tests/interop/lxmf_fields_vectors.json
"""
import json
import sys

import RNS.vendor.umsgpack as umsgpack
from LXMF.LXMF import (
    FIELD_CUSTOM_META,
    FIELD_FILE_ATTACHMENTS,
    FIELD_IMAGE,
    FIELD_TELEMETRY,
)

TS = 1747440000.0  # детерминированный фикс timestamp (f64)
TITLE = b""
CONTENT = b"hello ephemeral"


def payload_hex(fields: dict) -> str:
    payload = [TS, TITLE, CONTENT, fields]
    packed = umsgpack.packb(payload)
    # self-consistency реальным umsgpack (как RNS-RX в IFAC-ген).
    assert umsgpack.unpackb(packed) == payload, "umsgpack roundtrip mismatch"
    return packed.hex()


def vec(label, fields, expected_ttl, note="", expected_reply=None):
    # expected_reply — kwarg, чтобы НЕ ломать существующие позиционные
    # вызовы vec(label, fields, ttl, note). MSGR-REPLY R1.
    return {
        "label": label,
        "fields_desc": repr(fields),
        "expected_ttl": expected_ttl,  # что Rust decode обязан извлечь (или null)
        "expected_reply": expected_reply,  # min:reply snippet (или null)
        "payload_hex": payload_hex(fields),
        "note": note,
    }


if __name__ == "__main__":
    out = {
        "_source": "python-LXMF 0.9.8 + rns 1.2.6 (real installed)",
        "_note": (
            "Min-extension fields[0xFD]={'min:ttl_s':u32}. msgpack = "
            "RNS.vendor.umsgpack (LXMessage.py:2). Rust min-lxmf "
            "encode_payload must match byte-exact (project wire red-line); "
            "decode must extract ttl tolerantly (forward-compat)."
        ),
        "field_custom_meta": FIELD_CUSTOM_META,  # 0xFD
        "ttl_key": "min:ttl_s",
        "reply_key": "min:reply",
        "umsgpack_str_min_reply": umsgpack.packb("min:reply").hex(),
        "fixed": {"timestamp": TS, "title": TITLE.hex(), "content": CONTENT.hex()},
        # umsgpack-tripwire: Rust packer обязан совпасть до payload-теста.
        "umsgpack_uint": {
            str(n): umsgpack.packb(n).hex()
            for n in (0, 1, 127, 128, 255, 256, 3600, 65535, 65536, 86400,
                      4294967295)
        },
        "umsgpack_str_min_ttl_s": umsgpack.packb("min:ttl_s").hex(),
        "vectors": [
            vec("empty_fields", {}, None,
                "regression: current min-lxmf {} = fixmap0; must stay "
                "byte-identical (signed_part==wire invariant)"),
            vec("ttl_1", {FIELD_CUSTOM_META: {"min:ttl_s": 1}}, 1,
                "value = positive fixint"),
            vec("ttl_3600", {FIELD_CUSTOM_META: {"min:ttl_s": 3600}}, 3600,
                "value = uint16 (1h, E1b-UI option)"),
            vec("ttl_86400", {FIELD_CUSTOM_META: {"min:ttl_s": 86400}}, 86400,
                "value = uint32 (1d, E1b-UI option)"),
            vec("ttl_255_u8", {FIELD_CUSTOM_META: {"min:ttl_s": 255}}, 255,
                "value = uint8 boundary"),
            vec("ttl_max_u32",
                {FIELD_CUSTOM_META: {"min:ttl_s": 4294967295}}, 4294967295,
                "value = uint32 max"),
            vec("unknown_field_alongside",
                {FIELD_TELEMETRY: b"\x00\x01\x02foreign-telemetry-blob",
                 FIELD_CUSTOM_META: {"min:ttl_s": 3600}},
                3600,
                "forward-compat: foreign standard field next to 0xFD; "
                "Min must extract ttl AND not fail parse"),
            # --- MSGR-REPLY R1: min:reply snippet (reuse 0xFD meta map) ---
            vec("reply_only",
                {FIELD_CUSTOM_META: {"min:reply": "Original message quoted"}},
                None,
                "reply snippet, no ttl; inner map count=1",
                expected_reply="Original message quoted"),
            vec("ttl_and_reply",
                # ВАЖНО: insertion order ttl→reply = фикс-порядок Rust
                # encode (umsgpack сохраняет порядок dict; golden обязан
                # совпасть byte-exact). inner map count=2.
                {FIELD_CUSTOM_META: {"min:ttl_s": 3600,
                                     "min:reply": "quoted text"}},
                3600,
                "both ttl + reply; fixed key order ttl then reply",
                expected_reply="quoted text"),
            vec("reply_unicode",
                {FIELD_CUSTOM_META: {"min:reply": "Привет 👋 ответ"}},
                None,
                "UTF-8 multibyte snippet (char-safe encode/decode)",
                expected_reply="Привет 👋 ответ"),
        ],
        # --- R4b: LXMF reserved attach-поля (FIELD_IMAGE 0x06 =
        # [type,bytes]; FIELD_FILE_ATTACHMENTS 0x05 = [[fn,bytes],…]).
        # Порядок ключей в dict = ВОЗРАСТАНИЕ field-id (0x05<0x06<0xFD)
        # — Rust encode эмитит так же; umsgpack сохраняет insertion
        # order ⇒ byte-exact. Reserved (НЕ min:-ext) для interop с
        # Sideband/Columba. Запинено из РЕАЛЬНОГО python-LXMF. ---
        "field_image": FIELD_IMAGE,  # 0x06
        "field_file_attachments": FIELD_FILE_ATTACHMENTS,  # 0x05
        "attach": [
            {
                "label": "image_png",
                "image": ["png", b"\x89PNG\r\n\x1a\nDEADBEEF".hex()],
                "files": [],
                "ttl": None,
                "reply": None,
                "payload_hex": payload_hex(
                    {FIELD_IMAGE: ["png", b"\x89PNG\r\n\x1a\nDEADBEEF"]}
                ),
            },
            {
                "label": "files_two",
                "image": None,
                "files": [["a.txt", b"hello".hex()],
                          ["b.bin", b"\x00\x01\x02\xff".hex()]],
                "ttl": None,
                "reply": None,
                "payload_hex": payload_hex(
                    {FIELD_FILE_ATTACHMENTS: [["a.txt", b"hello"],
                                              ["b.bin", b"\x00\x01\x02\xff"]]}
                ),
            },
            {
                "label": "image_and_ttl",
                "image": ["jpg", b"\xff\xd8\xff\xe0jpegbody".hex()],
                "files": [],
                "ttl": 60,
                "reply": None,
                # ascending field-id: 0x06 then 0xFD.
                "payload_hex": payload_hex(
                    {FIELD_IMAGE: ["jpg", b"\xff\xd8\xff\xe0jpegbody"],
                     FIELD_CUSTOM_META: {"min:ttl_s": 60}}
                ),
            },
            {
                "label": "file_image_ttl_reply",
                "image": ["webp", b"RIFFwebp".hex()],
                "files": [["doc.pdf", b"%PDF-1.4 body".hex()]],
                "ttl": 3600,
                "reply": "quoted",
                # ascending: 0x05, 0x06, 0xFD (meta inner ttl→reply).
                "payload_hex": payload_hex(
                    {FIELD_FILE_ATTACHMENTS: [["doc.pdf", b"%PDF-1.4 body"]],
                     FIELD_IMAGE: ["webp", b"RIFFwebp"],
                     FIELD_CUSTOM_META: {"min:ttl_s": 3600,
                                         "min:reply": "quoted"}}
                ),
            },
        ],
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
