#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Сверяет нулевые клетки `docs/sim-coverage-matrix.md` с живым замером.

Зачем этот файл существует. Таблица покрытия была снята 2026-08-02, три недели
не перемерялась, и восемь её нулевых клеток к 2026-08-23 давно не были нулями —
`LRRTT` числился `0/27` при реальных `28/31`. По таблице решают, что строить,
поэтому её ноль читается как «механизм не исполняется». Устаревший ноль
неотличим от настоящего, и по нему уже был сделан и записан в бэклог неверный
вывод (`SIM-COVERAGE-MATRIX-STALE`).

Что сторожит. Ровно ту сторону, с которой таблица врала: **клетка, объявленная
нулём, обязана быть нулём в замере**. Обратную сторону (число передач) не
сторожит намеренно — оно гуляет между прогонами по `SIM-DET-RNG` (`lxmf` дал 28
и 38 в двух прогонах подряд), и жёсткое сравнение величин краснело бы от шума.

Почему не в pre-commit. Прогон всех сцен — минуты. Место этой проверки то же,
что у `deny`/`maven`: перед тем как СОСЛАТЬСЯ на таблицу, и перед релизом.
Ноль в отчёте, который никто не перепроверил, — это ровно то, из-за чего файл и
появился.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent
MATRIX = TREE / "docs" / "sim-coverage-matrix.md"
SCENARIOS = sorted((TREE / "crates" / "min-sim" / "scenarios").glob("*.toml"))

# Подпись строки таблицы → ключ `PktCtx` в `tx_by_ctx`. Держится здесь, а не
# выводится из текста: подписи в таблице человеческие и меняются.
LABEL_TO_CTX = {
    "Announce (свой)": "announce",
    "Ответ на PathRequest (`0x0B`)": "path_response",
    "PathRequest": "path_request",
    "LinkRequest": "link_request",
    "LinkProof": "link_proof",
    "PROOF пакета": "proof_packet",
    "PROOF доставки LXMF": "proof_lxmf",
    "LXMF Data `0x00` (адресован destination'у)": "lxmf",
    "MLS handshake + тело `0x10`": "ratchet",
    "Запрос PQ-бандла `0x11`": "pq_bundle_req",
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
    "Data с неизвестным контекстом": "data_other",
    "Не распарсился": "unparsed",
}

ROW = re.compile(r"^\| (?P<label>[^|]+?) \| \*\*(?P<scenes>\d+)\*\* / (?P<total>\d+) \|")


def documented_zeros() -> set[str]:
    """Клетки, которые таблица объявляет нулевыми."""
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
    # Разбор таблицы — тоже механизм, и его молчание неотличимо от «всё ноль».
    if seen < 20:
        sys.exit(f"check-sim-coverage: разобрано лишь {seen} строк таблицы — "
                 f"формат уехал, проверка недействительна")
    return zeros


def measure() -> dict[str, int]:
    """Один прогон на сцену; возвращает суммарные передачи по контекстам."""
    total: dict[str, int] = {}
    for toml in SCENARIOS:
        run = subprocess.run(
            ["cargo", "run", "-q", "-p", "min-sim", "--example", "run_scenario", "--", str(toml)],
            cwd=TREE, capture_output=True, text=True)
        if run.returncode != 0:
            sys.exit(f"check-sim-coverage: сцена {toml.name} не прогналась:\n{run.stderr[-400:]}")
        summary = json.loads((TREE / "target" / "sim-out" / "summary.json").read_text())
        for ctx, n in summary["transport"]["tx_by_ctx"].items():
            total[ctx] = total.get(ctx, 0) + n
    return total


def main() -> int:
    zeros = documented_zeros()
    print(f"check-sim-coverage: {len(SCENARIOS)} сцен, {len(zeros)} клеток объявлены нулевыми")
    measured = measure()
    broken = sorted((ctx, measured[ctx]) for ctx in zeros if measured.get(ctx, 0) > 0)
    if broken:
        print("check-sim-coverage: таблица УСТАРЕЛА — эти клетки объявлены нулём, "
              "а механизм исполняется:", file=sys.stderr)
        for ctx, n in broken:
            print(f"    {ctx}: {n} передач", file=sys.stderr)
        print("  Перемерить и обновить docs/sim-coverage-matrix.md "
              "(§2 таблица и §3 объяснения нулей).", file=sys.stderr)
        return 1
    print(f"check-sim-coverage: все {len(zeros)} объявленных нулей — нули в замере")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
