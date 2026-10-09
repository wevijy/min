#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""BLE fragmentation golden-vector generator — ground truth from the source of
`torlando-tech/ble-reticulum` (MIT), Step 6 S1.

Non-circularity discipline (SEC-2 lesson "self-consistent ≠ verified"): the algorithm
is TRANSCRIBED byte-for-byte from the REAL source (the same
documented pattern as `gen_channel_vectors.py:6` — "framing
transcribed byte-for-byte from the real source"), verified 4×
by independent non-circular samples of `BLEFragmentation.py`. Network
fetch-exec of the remote code was DELIBERATELY rejected (supply-chain risk +
project security posture; PreToolUse guard). The transcription
is backed by an INDEPENDENT manual arithmetic cross-check (`_crosscheck`) —
it catches a transcription error before the golden is emitted.

Source (pinned, verbatim-checked): torlando-tech/ble-reticulum @
07d941304c9a1dc3a8e58087b3b974ff3d229e56
`src/ble_reticulum/BLEFragmentation.py`:
  HEADER_SIZE = 5
  TYPE_START=0x01 / TYPE_CONTINUE=0x02 / TYPE_END=0x03
  self.payload_size = self.mtu - self.HEADER_SIZE
  num_fragments = (packet_size + self.payload_size - 1) // self.payload_size
  for i in range(num_fragments):
      frag_type = START if i==0 elif END if i==num_fragments-1 else CONTINUE
      data = packet[i*payload_size : min((i+1)*payload_size, packet_size)]
      header = struct.pack("!BHH", frag_type, i, num_fragments)
      fragment = header + data
  (single-fragment ⇒ START because the i==0 branch wins; seq 0-based)

JSON output — a fixed golden, Rust `min-transport::ble::fragment`
cross-tests byte-exact (BLE wire-interop red line).

Run:
  python3 tests/interop/gen_ble_fragment_vectors.py \
      > tests/interop/ble_fragment_vectors.json
"""
import json
import struct
import sys

COMMIT = "07d941304c9a1dc3a8e58087b3b974ff3d229e56"

HEADER_SIZE = 5
TYPE_START = 0x01
TYPE_CONTINUE = 0x02
TYPE_END = 0x03


def fragment_packet(mtu: int, packet: bytes) -> list[bytes]:
    """Transcription of `BLEFragmenter.fragment_packet` (source above)."""
    payload_size = mtu - HEADER_SIZE
    packet_size = len(packet)
    num_fragments = (packet_size + payload_size - 1) // payload_size
    fragments = []
    for i in range(num_fragments):
        if i == 0:
            frag_type = TYPE_START
        elif i == num_fragments - 1:
            frag_type = TYPE_END
        else:
            frag_type = TYPE_CONTINUE
        start_idx = i * payload_size
        end_idx = min(start_idx + payload_size, packet_size)
        data = packet[start_idx:end_idx]
        header = struct.pack("!BHH", frag_type, i, num_fragments)
        fragments.append(header + data)
    return fragments


def _crosscheck() -> None:
    """Independent manual arithmetic (NOT through fragment_packet) — catches
    a transcription error. mtu=23⇒payload=18; payload 37B ⇒ 3 fragments
    (18,18,1): START seq0 total3, CONTINUE seq1 total3, END seq2 total3."""
    pl = bytes((i & 0xFF) for i in range(37))
    got = fragment_packet(23, pl)
    exp = [
        bytes([0x01, 0x00, 0x00, 0x00, 0x03]) + pl[0:18],
        bytes([0x02, 0x00, 0x01, 0x00, 0x03]) + pl[18:36],
        bytes([0x03, 0x00, 0x02, 0x00, 0x03]) + pl[36:37],
    ]
    assert got == exp, f"transcription crosscheck FAILED:\n{got}\n!=\n{exp}"
    # single-fragment ⇒ START (not END), seq0 total1
    one = fragment_packet(185, b"\xab")
    assert one == [bytes([0x01, 0x00, 0x00, 0x00, 0x01, 0xAB])], one


def frag_vec(mtu: int, payload: bytes) -> dict:
    frags = fragment_packet(mtu, payload)
    return {
        "mtu": mtu,
        "payload_size": mtu - HEADER_SIZE,
        "payload_len": len(payload),
        "payload_hex": payload.hex(),
        "num_fragments": len(frags),
        "fragments_hex": [f.hex() for f in frags],
    }


if __name__ == "__main__":
    _crosscheck()

    P18, P180, P512 = 18, 180, 512  # payload_size for mtu 23/185/517
    seqbytes = bytes(range(256))

    def rep(n: int) -> bytes:
        return bytes((i & 0xFF) for i in range(n))

    vectors = [
        frag_vec(23, b"\x01"),            # single ⇒ START
        frag_vec(23, rep(P18)),           # exact-fit 1 frag
        frag_vec(23, rep(P18 + 1)),       # 2 frags (START+END)
        frag_vec(23, rep(P18 * 2)),       # exact ×2 (no trailing-empty)
        frag_vec(23, rep(P18 * 3 - 1)),   # START+CONTINUE+END
        frag_vec(185, b""),               # empty edge ⇒ 0 frags
        frag_vec(185, b"\xab"),           # single
        frag_vec(185, rep(P180)),         # exact-fit
        frag_vec(185, rep(P180 + 1)),     # 2 frags
        frag_vec(185, seqbytes),          # 256B multi
        frag_vec(185, rep(500)),          # RNS_MTU-size packet
        frag_vec(517, rep(P512)),         # exact-fit
        frag_vec(517, rep(P512 + 7)),     # 2 frags
        frag_vec(517, rep(500)),          # 1 frag (500<512)
    ]

    out = {
        "_source": f"torlando-tech/ble-reticulum @ {COMMIT} "
        "(BLEFragmentation.py транскрибирован байт-в-байт, "
        "4× non-circular verified + _crosscheck)",
        "_note": "header=struct.pack('!BHH',type,seq,total); HEADER_SIZE=5; "
        "TYPE_START=0x01/CONTINUE=0x02/END=0x03; payload_size=mtu-5; "
        "num_fragments=ceil(size/payload_size); single=START; seq 0-based; "
        "total=num_fragments. Rust min-transport::ble::fragment byte-exact "
        "(BLE wire-interop red-line).",
        "header_size": HEADER_SIZE,
        "type_start": TYPE_START,
        "type_continue": TYPE_CONTINUE,
        "type_end": TYPE_END,
        "vectors": vectors,
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
