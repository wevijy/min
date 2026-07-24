# /// script
# requires-python = ">=3.12"
# dependencies = ["pandas", "matplotlib"]
# ///
"""SIM-1 S5: sweep-аналитика по summary.json нескольких прогонов run_scenario.

Каждый аргумент — run-директория с summary.json (артефакт
``cargo run -p min-sim --release --example run_scenario``). Метка прогона =
имя директории. Выход: сравнительная картинка (delivery ratio + латентности
+ трафик) и таблица в stdout.

Пример::

    uv run viz/plots.py target/sim-out/sweep-loss-* --out target/sim-out/sweep.png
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

# Палитра — референс dataviz (validated, light-mode).
BLUE, AQUA, CRIT, MUTED, GRID = "#2a78d6", "#1baf7a", "#d03b3b", "#898781", "#e1e0d9"


def load_run(run_dir: Path) -> dict | None:
    """Одна строка датафрейма из summary.json прогона (None — файла нет)."""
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
    """Рецессивные оси/сетка по dataviz-референсу."""
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=9)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dirs", nargs="+", type=Path, help="директории с summary.json")
    parser.add_argument("--out", type=Path, default=Path("sim-plots.png"), help="выходной PNG")
    parser.add_argument(
        "--x-regex",
        help="regex с одной capture-группой: числовая ось X из имени директории "
        "(например 'loss([0-9.]+)'); сид-реплики одного X агрегируются "
        "(линия = медиана, лента = min..max)",
    )
    args = parser.parse_args()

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
            (axes[1], "p95_ms", AQUA, "e2e p95, ms"),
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
    ax.set_title("e2e latency, ms", fontsize=10)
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
