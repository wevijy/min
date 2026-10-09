# SPDX-License-Identifier: Apache-2.0
# /// script
# requires-python = ">=3.12"
# dependencies = ["pandas", "matplotlib"]
# ///
"""SIM-1 S5: sweep analytics over summary.json of several run_scenario runs.

Each argument is a run directory with summary.json (the artifact of
``cargo run -p min-sim --release --example run_scenario``). The run label =
directory name. Output: a comparison picture (delivery ratio + latencies
+ traffic) and a table on stdout.

Example::

    uv run viz/plots.py target/sim-out/sweep-loss-* --out target/sim-out/sweep.png

SIM-2 P2 S1: a multi-seed campaign is drawn from ``campaign.json`` — there the
median and quartiles are already computed, so the spread band is honest, not
'joined the dots'::

    uv run viz/plots.py --campaign target/sim-out/crowd-curve/campaign.json \\
        --out target/sim-out/crowd-curve.png
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

# Palette — dataviz reference (validated, light-mode).
BLUE, AQUA, CRIT, MUTED, GRID = "#2a78d6", "#1baf7a", "#d03b3b", "#898781", "#e1e0d9"


def load_run(run_dir: Path) -> dict | None:
    """One dataframe row from a run's summary.json (None — no file)."""
    summary_path = run_dir / "summary.json"
    if not summary_path.is_file():
        print(f"warn: {summary_path} нет — пропуск", file=sys.stderr)
        return None
    summary = json.loads(summary_path.read_text())
    e2e = summary.get("e2e") or {}
    lat = e2e.get("latency") or {}
    transport = summary["transport"]
    return {
        "run": run_dir.name,
        "scenario": summary["name"],
        "seed": summary["seed"],
        "nodes": summary["nodes"],
        "sent": e2e.get("sent"),
        "delivered": e2e.get("delivered"),
        "delivery_ratio": e2e.get("delivery_ratio"),
        "p50_ms": lat.get("p50_ms"),
        "p95_ms": lat.get("p95_ms"),
        "p99_ms": lat.get("p99_ms"),
        "pkt_delivered": transport["delivered"],
        "pkt_lost": transport["lost"],
        "bytes_on_wire": transport["bytes_on_wire"],
    }


def style_axis(ax: plt.Axes) -> None:
    """Recessive axes/grid per the dataviz reference."""
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=9)


# Campaign panels: (metric key, title, colour, log scale).
#
# `SIM-GATE-LOAD-SENSITIVITY` (measured 2026-08-06): the p95 panel is kept as
# a diagnostic of the curve's shape, but the NUMBERS taken from it are not citable. p95 sits on
# the 30-second wall of `PQ_BUNDLE_PULL_TTL`, and with a fixed seed
# it jumps across it entirely (6.3-48.4 s over 132 runs of `ble_crowd` N=5).
# The citable quantity of the same phenomenon is the counter `node.pq_pull_timeout_handshake`;
# the label '(do not cite)' sits in the panel title so that this is not lost
# when the picture is forwarded without context.
CAMPAIGN_PANELS = (
    ("e2e.delivery_ratio", "e2e delivery ratio", BLUE, False),
    ("e2e.p95_ms", "e2e p95, ms (log) — не цитировать", AQUA, True),
    ("medium.busy_mean", "занятость эфира", MUTED, False),
    ("medium.announce_share_pct", "эфир под announce, %", CRIT, False),
)


def plot_campaign(campaign_path: Path, out: Path) -> int:
    """Sweep curve from campaign.json: median + p25..p75 band + min..max whiskers."""
    campaign = json.loads(campaign_path.read_text())
    points = campaign["points"]
    if not points:
        print("error: в кампании нет точек", file=sys.stderr)
        return 1

    labels = [p.get("value") or "базовый" for p in points]
    try:
        xs = [float(v) for v in labels]
        numeric = True
    except ValueError:
        xs, numeric = list(range(len(labels))), False

    sweep = campaign.get("sweep_key") or "прогон"
    seeds = len(campaign.get("seeds", []))
    table = pd.DataFrame(
        [
            {"точка": label, **{k: p["stats"].get(k, {}).get("median") for k, *_ in CAMPAIGN_PANELS}}
            for label, p in zip(labels, points)
        ]
    )
    print(f"кампания {campaign['scenario']}: {sweep} × {seeds} seed(ов)")
    print(table.to_string(index=False))

    fig, axes = plt.subplots(1, len(CAMPAIGN_PANELS), figsize=(17, 3.8), dpi=140)
    for ax, (key, title, color, logy) in zip(axes, CAMPAIGN_PANELS):
        stats = [p["stats"].get(key) for p in points]
        if not any(stats):
            ax.set_title(f"{title}\n(нет данных)", fontsize=10)
            style_axis(ax)
            continue
        med = [s["median"] if s else None for s in stats]
        ax.fill_between(
            xs,
            [s["min"] if s else None for s in stats],
            [s["max"] if s else None for s in stats],
            color=color,
            alpha=0.12,
            linewidth=0,
        )
        ax.fill_between(
            xs,
            [s["p25"] if s else None for s in stats],
            [s["p75"] if s else None for s in stats],
            color=color,
            alpha=0.25,
            linewidth=0,
        )
        ax.plot(xs, med, color=color, linewidth=2, marker="o", markersize=6)
        ax.set_title(title, fontsize=10)
        ax.set_xlabel(sweep, fontsize=9, color=MUTED)
        if logy:
            ax.set_yscale("log")
        style_axis(ax)
        if not numeric:
            ax.set_xticks(xs, labels, rotation=20, ha="right")
    axes[0].set_ylim(0, 1.05)
    fig.suptitle(
        f"{campaign['scenario']}: медиана, лента p25..p75, светлая — min..max "
        f"({seeds} seed(ов) на точку)",
        fontsize=10,
        color=MUTED,
    )
    fig.tight_layout()
    fig.savefig(out)
    print(f"plot: {out}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dirs", nargs="*", type=Path, help="директории с summary.json")
    parser.add_argument(
        "--campaign",
        type=Path,
        help="campaign.json (run_campaign): кривая развёртки с разбросом по seed'ам",
    )
    parser.add_argument("--out", type=Path, default=Path("sim-plots.png"), help="выходной PNG")
    parser.add_argument(
        "--x-regex",
        help="regex с одной capture-группой: числовая ось X из имени директории "
        "(например 'loss([0-9.]+)'); сид-реплики одного X агрегируются "
        "(линия = медиана, лента = min..max)",
    )
    args = parser.parse_args()

    if args.campaign:
        return plot_campaign(args.campaign, args.out)
    if not args.run_dirs:
        print("error: нужны run-директории или --campaign", file=sys.stderr)
        return 1

    rows = [row for d in args.run_dirs if (row := load_run(d)) is not None]
    if not rows:
        print("error: ни одного summary.json", file=sys.stderr)
        return 1
    frame = pd.DataFrame(rows)
    print(frame.to_string(index=False))

    if args.x_regex:
        pattern = re.compile(args.x_regex)

        def x_of(run: str) -> float | None:
            m = pattern.search(run)
            return float(m.group(1)) if m else None

        frame["x"] = frame["run"].map(x_of)
        missing = frame["x"].isna()
        if missing.any():
            for run in frame.loc[missing, "run"]:
                print(f"warn: --x-regex не совпал с {run} — пропуск", file=sys.stderr)
            frame = frame[~missing]
        total = frame["pkt_delivered"] + frame["pkt_lost"]
        frame["loss_share"] = (frame["pkt_lost"] / total.where(total > 0)).fillna(0.0)
        grouped = frame.groupby("x")

        fig, axes = plt.subplots(1, 3, figsize=(13, 3.8), dpi=140)
        panels = (
            (axes[0], "delivery_ratio", BLUE, "e2e delivery ratio"),
            (axes[1], "p95_ms", AQUA, "e2e p95, ms — не цитировать"),
            (axes[2], "loss_share", CRIT, "доля потерянных пакетов (wire)"),
        )
        for ax, col, color, title in panels:
            med = grouped[col].median()
            lo, hi = grouped[col].min(), grouped[col].max()
            ax.plot(med.index, med.values, color=color, linewidth=2, marker="o", markersize=6)
            ax.fill_between(med.index, lo.values, hi.values, color=color, alpha=0.18, linewidth=0)
            ax.set_title(title, fontsize=10)
            style_axis(ax)
        axes[0].set_ylim(0, 1.05)
        axes[2].set_ylim(bottom=0)
        fig.tight_layout()
        fig.savefig(args.out)
        print(f"plot: {args.out}")
        return 0

    fig, axes = plt.subplots(1, 3, figsize=(13, 3.8), dpi=140)
    labels = frame["run"]
    x = range(len(frame))

    ax = axes[0]
    ax.plot(x, frame["delivery_ratio"], color=BLUE, linewidth=2, marker="o", markersize=6)
    ax.set_title("e2e delivery ratio", fontsize=10)
    ax.set_ylim(0, 1.05)
    style_axis(ax)

    ax = axes[1]
    for col, color, label in (("p50_ms", BLUE, "p50"), ("p95_ms", AQUA, "p95")):
        if frame[col].notna().any():
            ax.plot(x, frame[col], color=color, linewidth=2, marker="o", markersize=6, label=label)
    ax.set_title("e2e latency, ms — p95 не цитировать", fontsize=10)
    ax.legend(frameon=False, fontsize=9)
    style_axis(ax)

    ax = axes[2]
    total = frame["pkt_delivered"] + frame["pkt_lost"]
    loss_share = (frame["pkt_lost"] / total.where(total > 0)).fillna(0.0)
    ax.plot(x, loss_share, color=CRIT, linewidth=2, marker="o", markersize=6)
    ax.set_title("доля потерянных пакетов (wire)", fontsize=10)
    ax.set_ylim(bottom=0)
    style_axis(ax)

    for ax in axes:
        ax.set_xticks(list(x), labels, rotation=20, ha="right")
    fig.tight_layout()
    fig.savefig(args.out)
    print(f"plot: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
