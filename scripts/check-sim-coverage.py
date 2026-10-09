#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compares the zero cells of `docs/sim-coverage-matrix.md` with a live measurement.

Why this file exists. The coverage table was taken on 2026-08-02, was not re-measured
for three weeks, and by 2026-08-23 eight of its zero cells had long stopped being zeros —
`LRRTT` was listed as `0/27` against a real `28/31`. The table decides what gets built,
so its zero reads as "the mechanism is not executed". A stale zero
is indistinguishable from a real one, and a wrong conclusion had already been drawn from it
and written into the backlog (`SIM-COVERAGE-MATRIX-STALE`).

What it guards. Exactly the side on which the table lied: **a cell declared
zero must be zero in the measurement**. The other side (the transmission count) is
deliberately not guarded — it wanders between runs because of `SIM-DET-RNG` (`lxmf` gave 28
and 38 in two consecutive runs), and a hard comparison of magnitudes would go red from noise.

Why not in pre-commit. Running every scene takes minutes. The place of this check is the same
as that of `deny`/`maven`: before CITING the table, and before a release.
A zero in a report that nobody re-checked is exactly why this file
came to exist.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent
MATRIX = TREE / "docs" / "sim-coverage-matrix.md"
SCENARIOS = sorted((TREE / "crates" / "min-sim" / "scenarios").glob("*.toml"))

# Table row label → `PktCtx` key in `tx_by_ctx`. Kept here rather than
# derived from the text: the labels in the table are for humans and change.
LABEL_TO_CTX = {
    "Announce (own)": "announce",
    "Answer to PathRequest (`0x0B`)": "path_response",
    "PathRequest": "path_request",
    "LinkRequest": "link_request",
    "LinkProof": "link_proof",
    "Packet PROOF": "proof_packet",
    "LXMF delivery PROOF": "proof_lxmf",
    "LXMF Data `0x00` (addressed to the destination)": "lxmf",
    "MLS handshake + body `0x10`": "ratchet",
    "PQ-bundle request `0x11`": "pq_bundle_req",
    "Resource ADV `0x02`": "resource_adv",
    "Resource REQ `0x03`": "resource_req",
    "Resource part `0x01`": "resource_part",
    "Resource HMU `0x04`": "resource_hmu",
    "Resource PRF `0x05`": "resource_proof",
    "Resource ICL `0x06`": "resource_icl",
    "Resource RCL `0x07`": "resource_rcl",
    "KEEPALIVE `0xFA`": "keepalive",
    "LRRTT `0xFE`": "lrrtt",
    "LINKIDENTIFY `0xFB`": "link_identify",
    "LINKCLOSE `0xFC`": "link_close",
    "Channel `0x0E`": "channel",
    "PreauthFragment": "preauth",
    "Data with unknown context": "data_other",
    "Failed to parse": "unparsed",
}

ROW = re.compile(r"^\| (?P<label>[^|]+?) \| \*\*(?P<scenes>\d+)\*\* / (?P<total>\d+) \|")


def documented_zeros() -> set[str]:
    """Cells that the table declares zero."""
    zeros, seen = set(), 0
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        m = ROW.match(line)
        if not m:
            continue
        label = m.group("label").strip()
        ctx = LABEL_TO_CTX.get(label)
        if ctx is None:
            continue
        seen += 1
        if int(m.group("scenes")) == 0:
            zeros.add(ctx)
    # Parsing the table is a mechanism too, and its silence is indistinguishable from "all zero".
    if seen < 20:
        sys.exit(f"check-sim-coverage: only {seen} table rows parsed — "
                 f"the format drifted, the check is invalid")
    return zeros


def measure() -> dict[str, int]:
    """One run per scene; returns the total transmissions by context."""
    total: dict[str, int] = {}
    for toml in SCENARIOS:
        run = subprocess.run(
            ["cargo", "run", "-q", "-p", "min-sim", "--example", "run_scenario", "--", str(toml)],
            cwd=TREE, capture_output=True, text=True)
        if run.returncode != 0:
            sys.exit(f"check-sim-coverage: scene {toml.name} did not run:\n{run.stderr[-400:]}")
        summary = json.loads((TREE / "target" / "sim-out" / "summary.json").read_text())
        for ctx, n in summary["transport"]["tx_by_ctx"].items():
            total[ctx] = total.get(ctx, 0) + n
    return total


def main() -> int:
    zeros = documented_zeros()
    print(f"check-sim-coverage: {len(SCENARIOS)} scenes, {len(zeros)} cells declared zero")
    measured = measure()
    broken = sorted((ctx, measured[ctx]) for ctx in zeros if measured.get(ctx, 0) > 0)
    if broken:
        print("check-sim-coverage: the table is STALE — these cells are declared zero, "
              "but the mechanism runs:", file=sys.stderr)
        for ctx, n in broken:
            print(f"    {ctx}: {n} transmissions", file=sys.stderr)
        print("  Re-measure and update docs/sim-coverage-matrix.md "
              "(§2 table and §3 zero explanations).", file=sys.stderr)
        return 1
    print(f"check-sim-coverage: all {len(zeros)} declared zeros are zeros in the measurement")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
