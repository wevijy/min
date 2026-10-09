#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Channel/Buffer golden-vector generator — the authoritative ground truth from
the REAL installed python-rns (1.2.5+). RNS-Step C2 (Channel/Buffer)
slice S1 — wire-codec cross-test fixture.

Framing transcribed byte-for-byte from the real source:
  * `RNS/Channel.py::Envelope.pack` (≈:196) —
        `struct.pack(">HHH", MSGTYPE, sequence, len(data)) + data`
  * `RNS/Buffer.py::StreamDataMessage.pack` (:84-85) —
        `struct.pack(">H", stream_id&0x3fff | eof?0x8000 | comp?0x4000) + data`

The script is a reproducible authority; the JSON output is a fixed golden,
against which the Rust `min-packet::channel` is cross-tested byte-exact
(project wire red-line; lesson of SEC-2: self-consistent Rust tests are not enough).

bz2 (de)compression of StreamDataMessage is NOT covered by S1 (Buffer layer S4) —
`StreamDataMessage.pack` itself does NOT compress (compression is in RawChannelWriter.write),
so these vectors are valid as pure framing.

Run: ~/.local/share/uv/tools/rns/bin/python \
            tests/interop/gen_channel_vectors.py > tests/interop/channel_vectors.json
"""
import json
import sys

import RNS
from RNS.Channel import Envelope, MessageBase
from RNS.Buffer import StreamDataMessage


class RawMsg(MessageBase):
    """Minimal MessageBase: a fixed MSGTYPE + identity-pack —
    isolates the Envelope framing from the semantics of a concrete message."""

    MSGTYPE = 0x1234

    def __init__(self, payload: bytes = b""):
        self.payload = payload

    def pack(self) -> bytes:
        return self.payload

    def unpack(self, raw: bytes):
        self.payload = raw


def env_vec(msgtype: int, sequence: int, data: bytes) -> dict:
    msg = RawMsg(data)
    msg.__class__.MSGTYPE = msgtype  # class attr, as in RNS
    env = Envelope(outlet=None, message=msg, sequence=sequence)
    raw = env.pack()
    RawMsg.MSGTYPE = 0x1234  # reset for the next vector
    return {
        "msgtype": msgtype,
        "sequence": sequence,
        "data_hex": data.hex(),
        "raw_hex": raw.hex(),
    }


def sdm_vec(stream_id: int, data: bytes, eof: bool, compressed: bool) -> dict:
    sdm = StreamDataMessage(stream_id, data, eof, compressed)
    raw = sdm.pack()
    return {
        "stream_id": stream_id,
        "eof": eof,
        "compressed": compressed,
        "data_hex": data.hex(),
        "raw_hex": raw.hex(),
    }


def integ_vec(sequence: int, stream_id: int, data: bytes,
              eof: bool, compressed: bool) -> dict:
    """Envelope wrapping a real StreamDataMessage — exact
    Buffer-over-Channel wire (msgtype = SMT_STREAM_DATA = 0xff00)."""
    sdm = StreamDataMessage(stream_id, data, eof, compressed)
    env = Envelope(outlet=None, message=sdm, sequence=sequence)
    raw = env.pack()
    return {
        "sequence": sequence,
        "stream_id": stream_id,
        "eof": eof,
        "compressed": compressed,
        "inner_data_hex": data.hex(),
        "raw_hex": raw.hex(),
    }


if __name__ == "__main__":
    out = {
        "_source": "python-rns " + RNS.__version__ + " real installed source",
        "_note": "Envelope.pack=struct.pack('>HHH',msgtype,seq,len(data))+data "
                 "(Channel.py); StreamDataMessage.pack=struct.pack('>H',"
                 "stream_id&0x3fff|eof?0x8000|comp?0x4000)+data (Buffer.py:84-85). "
                 "SMT_STREAM_DATA=0xff00. Rust min-packet::channel must match "
                 "byte-exact (project wire red-line). bz2 is NOT in S1.",
        "smt_stream_data": StreamDataMessage.MSGTYPE,
        "envelope": [
            env_vec(0x1234, 0, b""),
            env_vec(0x1234, 1, b"hello"),
            env_vec(0x1234, 0xFFFF, bytes([0x00, 0xFF, 0x10])),
            env_vec(0xFF00, 7, b"A"),
            env_vec(0xEFFF, 2, b""),  # max non-reserved msgtype (0xf000-1)
            env_vec(0x0001, 256, bytes(range(64))),
        ],
        "stream_data": [
            sdm_vec(0, b"", False, False),
            sdm_vec(7, b"hi", False, False),
            sdm_vec(7, b"hi", True, False),
            sdm_vec(7, bytes([0x01, 0x02]), False, True),
            sdm_vec(0x3FFF, b"z", True, True),   # max id + both flags = 0xffff
            sdm_vec(0x3FFF, b"", False, False),
            sdm_vec(42, bytes(range(64)), False, False),
        ],
        "integration": [
            integ_vec(42, 9, b"payload", True, False),
            integ_vec(0, 0, b"", False, False),
            integ_vec(0xFFFF, 0x3FFF, bytes([0xDE, 0xAD, 0xBE, 0xEF]), False, True),
        ],
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
