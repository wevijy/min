# SPDX-License-Identifier: Apache-2.0
# /// script
# requires-python = ">=3.12"
# dependencies = ["pandas"]
# ///
"""SIM-CAMPAIGN-1 (G2): trace-derived metrics of run_scenario runs.

Each argument — a run directory with summary.json + trace.ndjson. Computes
what is absent from the summary: time-to-first-delivery, announce convergence,
the timeline of undelivered messages, recovery after link_up, offered
utilization of links (needs --trace packets).

Example::

    uv run viz/trace_metrics.py target/sim-out/q3/L* --csv target/sim-out/q3.csv
    uv run viz/trace_metrics.py target/sim-out/q5/churn* --details
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd


def load_trace(run_dir: Path) -> list[dict]:
    trace_path = run_dir / "trace.ndjson"
    if not trace_path.is_file():
        return []
    return [json.loads(line) for line in trace_path.read_text().splitlines() if line]


def announce_convergence(events: list[dict], summary: dict) -> dict[tuple[int, int], int]:
    """t of the first announce_rx: (observer node, source node) → t_ms."""
    dest_to_node = {m["dest_hash"]: m["id"] for m in summary["node_meta"]}
    first: dict[tuple[int, int], int] = {}
    for ev in events:
        if ev["ev"] != "announce_rx":
            continue
        src = dest_to_node.get(ev["dest"])
        if src is None:
            continue
        first.setdefault((ev["node"], src), ev["t"])
    return first


def link_utilization(events: list[dict], summary: dict) -> pd.DataFrame:
    """Offered utilization over directed links (only --trace packets)."""
    bw = {}
    for e in summary["edges"]:
        bw[(e["a"], e["b"])] = e["link"]["bandwidth_bps"]
        bw[(e["b"], e["a"])] = e["link"]["bandwidth_bps"]
    rows: dict[tuple[int, int], dict] = {}
    for ev in events:
        if ev["ev"] != "pkt":
            continue
        key = (ev["from"], ev["to"])
        row = rows.setdefault(key, {"bytes": 0, "pkts": 0})
        row["bytes"] += ev["bytes"]
        row["pkts"] += 1
    duration_s = summary["duration_ms"] / 1000
    out = []
    for (a, b), row in sorted(rows.items()):
        bps = row["bytes"] * 8 / duration_s
        cap = bw.get((a, b))
        out.append(
            {
                "from": a,
                "to": b,
                "pkts": row["pkts"],
                "bytes": row["bytes"],
                "offered_bps": round(bps),
                "utilization": round(bps / cap, 4) if cap else None,
            }
        )
    return pd.DataFrame(out)


def analyze_run(run_dir: Path, details: bool) -> dict | None:
    summary_path = run_dir / "summary.json"
    if not summary_path.is_file():
        print(f"warn: {summary_path} missing — skipped", file=sys.stderr)
        return None
    summary = json.loads(summary_path.read_text())
    events = load_trace(run_dir)

    sends: dict[str, dict] = {}
    delivered: dict[str, dict] = {}
    link_downs: list[dict] = []
    link_ups: list[dict] = []
    for ev in events:
        if ev["ev"] == "lxmf_sent":
            sends[ev["send_id"]] = ev
        elif ev["ev"] == "lxmf_delivered":
            delivered[ev["send_id"]] = ev
        elif ev["ev"] == "link_down":
            link_downs.append(ev)
        elif ev["ev"] == "link_up":
            link_ups.append(ev)

    lost_ids = [sid for sid in sends if sid not in delivered]
    first_sent = min((s["t"] for s in sends.values()), default=None)
    first_deliv = min((d["t"] for d in delivered.values()), default=None)

    conv = announce_convergence(events, summary)
    n = summary["nodes"]
    conv_ends = [conv.get((0, n - 1)), conv.get((n - 1, 0))]
    conv_end_max = max((c for c in conv_ends if c is not None), default=None)

    # Recovery after each link_up: the first delivered, sent after t_up.
    recoveries = []
    for up in link_ups:
        t_up = up["t"]
        cands = [
            delivered[sid]["t"]
            for sid in delivered
            if sends[sid]["t"] >= t_up
        ]
        recoveries.append(min(cands) - t_up if cands else None)

    # The longest window of "sending, but nothing is delivered".
    deliv_times = sorted(d["t"] for d in delivered.values())
    sent_times = sorted(s["t"] for s in sends.values())
    blackout = 0
    if sent_times:
        marks = deliv_times + [max(sent_times)]
        prev = sent_times[0]
        for t in sorted(marks):
            blackout = max(blackout, t - prev)
            prev = t

    row = {
        "run": run_dir.name,
        "scenario": summary["name"],
        "seed": summary["seed"],
        "nodes": n,
        "sent": len(sends),
        "delivered": len(delivered),
        "lost": len(lost_ids),
        "ttfd_ms": first_deliv - first_sent if first_deliv is not None and first_sent is not None else None,
        "conv_ends_ms": conv_end_max,
        "blackout_ms": blackout,
        "recoveries_ms": recoveries or None,
    }

    if details:
        print(f"\n=== {run_dir} ===")
        for sid in lost_ids:
            s = sends[sid]
            print(f"  lost send_id={sid} t={s['t']} {s['node']}→{s['to']}")
        for down, up_t in zip(link_downs, link_ups):
            print(f"  outage: down t={down['t']} ({down['a']}-{down['b']})")
        for i, rec in enumerate(recoveries):
            print(f"  link_up#{i} t={link_ups[i]['t']} recovery={rec} ms")
        util = link_utilization(events, summary)
        if not util.empty:
            print(util.to_string(index=False))
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dirs", nargs="+", type=Path)
    parser.add_argument("--csv", type=Path, help="export the table to CSV")
    parser.add_argument("--details", action="store_true", help="per-run breakdown: losses, recovery, utilization")
    args = parser.parse_args()

    rows = [row for d in args.run_dirs if (row := analyze_run(d, args.details)) is not None]
    if not rows:
        print("error: no runs at all", file=sys.stderr)
        return 1
    frame = pd.DataFrame(rows)
    print(frame.to_string(index=False))
    if args.csv:
        frame.to_csv(args.csv, index=False)
        print(f"csv: {args.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
