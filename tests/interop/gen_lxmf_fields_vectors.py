#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""LXMF `fields[0xFD]` ephemeral-TTL golden-vector generator — the authoritative
ground truth from the REAL installed python-LXMF 0.9.8 (MSGR-EPHEMERAL E2).

Min extension (a deliberate derivation vs the LXMF spec, goal items 1/5): LXMF does NOT have
a native TTL. We use the LXMF-sanctioned `FIELD_CUSTOM_META` (`0xFD`,
`LXMF/LXMF.py:36`) with the project-wide namespace convention `min:`:

    fields = { 0xFD: { "min:ttl_s": <u32> } }

Wire = `msgpack.packb([timestamp_f64, title_bin, content_bin, fields_map])`,
where `msgpack` in LXMF = `RNS.vendor.umsgpack` (`LXMessage.py:2`, NOT C-msgpack).
This is the byte-for-byte ground truth against which Rust `min-lxmf::encode_payload`
is cross-tested (project wire red-line; lesson SEC-2/IFAC/LRRTT: self-consistent
Rust tests are not enough — the real python-LXMF is needed).

Coverage:
    - `empty_fields` — regression: current min-lxmf behaviour (`{}` = fixmap0)
        must stay byte-identical (advisor guard #6: signed_part==wire).
    - `ttl_*` — minimal-uint boundaries (fixint / uint8 / uint16 / uint32).
    - `unknown_field_alongside` — forward-compat (advisor guard #4): a foreign
        standard field (FIELD_TELEMETRY=0x02) next to ours, 0xFD; Min must
        extract ttl and NOT fail.
    - `umsgpack_uint` tripwire — `rmp::encode::write_uint` must match
        umsgpack at every boundary BEFORE the payload test (narrow→wide de-risking).

Run: ~/.local/share/uv/tools/lxmf/bin/python \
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

TS = 1747440000.0  # deterministic fixed timestamp (f64)
TITLE = b""
CONTENT = b"hello ephemeral"


def payload_hex(fields: dict) -> str:
    payload = [TS, TITLE, CONTENT, fields]
    packed = umsgpack.packb(payload)
    # self-consistency with the real umsgpack (like RNS-RX in IFAC-gen).
    assert umsgpack.unpackb(packed) == payload, "umsgpack roundtrip mismatch"
    return packed.hex()


def vec(label, fields, expected_ttl, note="", expected_reply=None):
    # expected_reply is a kwarg, so as NOT to break the existing positional
    # calls vec(label, fields, ttl, note). MSGR-REPLY R1.
    return {
        "label": label,
        "fields_desc": repr(fields),
        "expected_ttl": expected_ttl,  # what the Rust decode must extract (or null)
        "expected_reply": expected_reply,  # min:reply snippet (or null)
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
        # umsgpack-tripwire: the Rust packer must match before the payload test.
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
                # IMPORTANT: insertion order ttl→reply = fixed order of the Rust
                # encode (umsgpack keeps the dict order; the golden must
                # match byte-exact). inner map count=2.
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
        # --- R4b: LXMF reserved attach fields (FIELD_IMAGE 0x06 =
        # [type,bytes]; FIELD_FILE_ATTACHMENTS 0x05 = [[fn,bytes],…]).
        # Key order in the dict = ASCENDING field-id (0x05<0x06<0xFD)
        # — the Rust encode emits the same way; umsgpack keeps insertion
        # order ⇒ byte-exact. Reserved (NOT min:-ext) for interop with
        # Sideband/Columba. Pinned from the REAL python-LXMF. ---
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
