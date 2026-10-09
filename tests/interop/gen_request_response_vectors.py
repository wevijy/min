#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""G8 REQUEST/RESPONSE payload golden-vector generator — authoritative
ground truth from the REAL python-rns 1.2.5. RNS-Step 6.5 G8 (gap-G8,
closes PROP-WIRE-COMPAT, interop with Sideband/Columba).

Byte-for-byte source:
  REQUEST (Link.py:489-497):
    request_path_hash = RNS.Identity.truncated_hash(path.encode("utf-8"))  # 16B SHA-256
    unpacked_request  = [time.time(), request_path_hash, data]
    packed_request    = umsgpack.packb(unpacked_request)
    RNS.Packet(self, packed_request, context=RNS.Packet.REQUEST=0x09)

  RESPONSE (Link.py:897-899):
    request_id     = RNS.Identity.truncated_hash(packed_request)  # 16B
    packed_response = umsgpack.packb([request_id, response])
    RNS.Packet(self, packed_response, context=RNS.Packet.RESPONSE=0x0A)

i.e. the wire payload — `RNS.vendor.umsgpack.packb(<array>)`:
  - REQUEST:  [f64_time, bytes16, <data>]   (3-element array)
  - RESPONSE: [bytes16,  <response>]        (2-element array)

`<data>`/`<response>` — opaque msgpack-serializable (None/bytes; full dict/list
outside the codec's scope — see honest-boundary in the Rust doc).

Run: ~/.local/share/uv/tools/rns/bin/python \
            tests/interop/gen_request_response_vectors.py \
            > tests/interop/request_response_vectors.json
"""
import json
import sys

import RNS  # noqa: E402
import RNS.vendor.umsgpack as umsgpack  # noqa: E402


def trunc(data: bytes) -> bytes:
    return RNS.Identity.truncated_hash(data)


def req_vec(label: str, time_s: float, path: str, data) -> dict:
    path_bytes = path.encode("utf-8")
    path_hash = trunc(path_bytes)
    unpacked = [time_s, path_hash, data]
    packed = umsgpack.packb(unpacked)
    request_id = trunc(packed)
    return {
        "label": label,
        "time_s": time_s,
        "path": path,
        "path_hash_hex": path_hash.hex(),
        "data_kind": "nil" if data is None else "bin",
        "data_hex": "" if data is None else data.hex(),
        "request_id_hex": request_id.hex(),
        "packed_hex": packed.hex(),
    }


def resp_vec(label: str, request_id: bytes, response) -> dict:
    unpacked = [request_id, response]
    packed = umsgpack.packb(unpacked)
    return {
        "label": label,
        "request_id_hex": request_id.hex(),
        "response_kind": "nil" if response is None else "bin",
        "response_hex": "" if response is None else response.hex(),
        "packed_hex": packed.hex(),
    }


def main() -> None:
    # Fixed request_id for response vectors (deterministic
    # from the path "/status"). For test goldens, stability matters more than realism.
    REQ_ID = trunc(b"/status:fixed-request-id-seed")

    root = {
        "_doc": "G8 REQUEST/RESPONSE payloads — byte-exact vs RNS Link.request/response.",
        "rns_version": getattr(RNS, "__version__", "unknown"),
        "request_context": RNS.Packet.REQUEST,    # 0x09
        "response_context": RNS.Packet.RESPONSE,  # 0x0A
        "truncated_hash_len": 16,
        "request_vectors": [
            req_vec("none-data-status", 0.0, "/status", None),
            req_vec("none-data-time", 1716835200.0, "/time", None),
            req_vec("bin-empty", 1.5, "/echo", b""),
            req_vec("bin-short", 12345.6789, "/ping", b"\x01\x02\x03\x04"),
            req_vec("bin-256B", 0.125, "/blob", bytes(range(256))),
            req_vec("unicode-path", 0.0, "/пинг", b"\xde\xad"),
        ],
        "response_vectors": [
            resp_vec("none-resp", REQ_ID, None),
            resp_vec("bin-empty", REQ_ID, b""),
            resp_vec("bin-tiny", REQ_ID, b"OK"),
            resp_vec("bin-300B", REQ_ID, bytes((i * 31) % 256 for i in range(300))),
        ],
    }
    json.dump(root, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
