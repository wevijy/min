#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The verdict file of a stand scene (TASK-821, plan §2.1 step 6).

`verdict.tsv` holds one row per check: `item  status  value  threshold  source`,
status one of PASS, FAIL, SKIP, PERSON. The first row is the frame (`frame`),
the last line the count. Exit code of `finish`: 1 on any FAIL, on a missing or
failed frame and when no check ran (PASS + FAIL = 0).

An instrument that read nothing fails: an empty value or an empty journal is
`FAIL` with the value `прибор пуст`, never a PASS of "the event did not happen"
(plan §2.3).

usage:
  verdict.py row     <tsv> <item> <status> <value> <threshold> <source>
  verdict.py judge   <tsv> <item> <value> <op> <threshold> <source>
  verdict.py jcount  <tsv> <item> <journal> <regex> <op> <threshold> [--after-ms N] [--source S]
  verdict.py jlines  <journal> [--after-ms N]      lines a journal holds
  verdict.py jlast   <journal>                     the last line's ms, empty if none
  verdict.py finish  <tsv>
  verdict.py report  <run-dir> <seconds>           report.md of a whole run (run.sh)
op: le, lt, ge, gt, eq, ne.
"""
import operator
import os
import re
import sys

STATUSES = ("PASS", "FAIL", "SKIP", "PERSON")
EMPTY = "прибор пуст"
OPS = {"le": operator.le, "lt": operator.lt, "ge": operator.ge, "gt": operator.gt,
       "eq": operator.eq, "ne": operator.ne}
SIGN = {"le": "≤", "lt": "<", "ge": "≥", "gt": ">", "eq": "=", "ne": "≠"}
MS = re.compile(r"^(\d+) ")


def clean(v) -> str:
    return str(v).replace("\t", " ").replace("\n", " ")


def row(tsv, item, status, value, threshold, source) -> str:
    if status not in STATUSES:
        raise ValueError(f"status {status!r} not in {STATUSES}")
    with open(tsv, "a", encoding="utf-8") as f:
        f.write("\t".join(clean(x) for x in (item, status, value, threshold, source)) + "\n")
    shown = f"{status}: {value}" if status == "FAIL" and value == EMPTY else status
    line = f"{item}: {shown}  value={value} threshold={threshold} ({source})"
    print(line)
    return status


def number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def judge(tsv, item, value, op, threshold, source) -> str:
    """PASS when `value op threshold`; an empty or non-numeric value fails."""
    v, t = number(value), number(threshold)
    if t is None:
        raise ValueError(f"threshold {threshold!r} is not a number")
    if v is None:
        return row(tsv, item, "FAIL", EMPTY, f"{SIGN[op]} {threshold}", source)
    status = "PASS" if OPS[op](v, t) else "FAIL"
    return row(tsv, item, status, value, f"{SIGN[op]} {threshold}", source)


def journal_lines(path, after_ms=None):
    """Lines of a Min journal (`<ms> <level> <target>: …`); with `after_ms`, only
    lines stamped later. A missing file reads as no lines."""
    if not path or not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = [l.rstrip("\n") for l in f if l.strip()]
    if after_ms is None:
        return lines
    out = []
    for l in lines:
        m = MS.match(l)
        if m and int(m.group(1)) > after_ms:
            out.append(l)
    return out


def last_ms(path):
    ms = [int(m.group(1)) for m in (MS.match(l) for l in journal_lines(path)) if m]
    return max(ms) if ms else None


def jcount(tsv, item, journal, regex, op, threshold, after_ms=None, source=None) -> str:
    """Count journal lines matching `regex`, judged against the threshold.
    A journal with no lines (in the window) is an empty instrument: FAIL."""
    lines = journal_lines(journal, after_ms)
    src = source or f"journal {os.path.basename(journal or '')} /{regex}/"
    if not lines:
        return row(tsv, item, "FAIL", EMPTY, f"{SIGN[op]} {threshold}", f"{src}; 0 lines read")
    rx = re.compile(regex)
    n = sum(1 for l in lines if rx.search(l))
    return judge(tsv, item, n, op, threshold, f"{src}; {len(lines)} lines read")


def finish(tsv) -> int:
    rows = []
    if os.path.isfile(tsv):
        with open(tsv, encoding="utf-8") as f:
            rows = [l.rstrip("\n").split("\t") for l in f if "\t" in l]
    frame = rows[0] if rows and rows[0][0] == "frame" else None
    checks = [r for r in rows if r[0] != "frame"]
    count = {s: sum(1 for r in checks if r[1] == s) for s in STATUSES}
    frame_status = frame[1] if frame else "FAIL (нет кадра)"
    line = (f"{len(checks)} пунктов: {count['PASS']} pass, {count['FAIL']} fail, "
            f"{count['SKIP']} skip, {count['PERSON']} person; кадр {frame_status}")
    with open(tsv, "a", encoding="utf-8") as f:
        f.write(line + "\n")
    print(line)
    ran = count["PASS"] + count["FAIL"]
    bad = count["FAIL"] > 0 or frame is None or frame[1] != "PASS" or ran == 0
    if ran == 0:
        print("verdict: no check ran — exit 1")
    return 1 if bad else 0


def checks_of(tsv):
    """The rows of a verdict file but the frame; none when it is not there."""
    if not os.path.isfile(tsv):
        return []
    with open(tsv, encoding="utf-8") as f:
        rows = [l.rstrip("\n").split("\t") for l in f if "\t" in l]
    return [r for r in rows if r[0] != "frame"]


def report(run, seconds) -> int:
    """`report.md` of a run of many scenes: what failed first, then a row per
    step, then what is left for a person. `steps.tsv` holds `name  exit code
    seconds`. A step with no row of a verdict is a failure of its own: its
    scene died before it judged anything. Exit code 1 on either, and when no
    check ran at all."""
    with open(os.path.join(run, "steps.tsv"), encoding="utf-8") as f:
        steps = [l.rstrip("\n").split("\t") for l in f if l.strip()]
    total = dict.fromkeys(STATUSES, 0)
    failed, left, table = [], [], []
    for name, code, took in steps:
        checks = checks_of(os.path.join(run, name, "verdict.tsv"))
        count = {s: sum(1 for r in checks if r[1] == s) for s in STATUSES}
        for s in STATUSES:
            total[s] += count[s]
        if not checks:
            failed.append(f"- **{name}**: вердикта нет, выход {code} (`{name}.log`)")
        ran = count["PASS"] + count["FAIL"]
        if ran and code != "0" and not count["FAIL"]:
            failed.append(f"- **{name}**: выход {code} без проваленных пунктов (`{name}.log`)")
        for r in checks:
            if r[1] == "FAIL":
                failed.append(f"- **{name}** / {r[0]}: {r[2]}, надо {r[3]} ({r[4]})")
            elif r[1] in ("SKIP", "PERSON"):
                left.append(f"- {name} / {r[0]}: {r[2]}")
        table.append(f"| {name} | {count['PASS']} | {count['FAIL']} | {count['SKIP']} | "
                     f"{count['PERSON']} | {took} |")
    person = os.path.join(run, "person.txt")
    hands = []
    if os.path.isfile(person):
        with open(person, encoding="utf-8") as f:
            hands = [f"- [ ] {l.strip()}" for l in f if l.strip()]
    head = (f"{len(steps)} шагов, {sum(total.values())} пунктов: {total['PASS']} pass, "
            f"{total['FAIL']} fail, {total['SKIP']} skip, {total['PERSON']} person; "
            f"{int(seconds) // 60} мин {int(seconds) % 60} с")
    parts = ["# Прогон на стенде", head, "## Не прошло", "\n".join(failed) or "Ничего.",
             "## По шагам",
             "\n".join(["| шаг | pass | fail | skip | person | секунд |",
                        "|---|---|---|---|---|---|"] + table),
             "## Не проверено", "\n".join(left) or "Ничего.",
             "## Осталось человеку", "\n".join(hands) or "Ничего."]
    out = os.path.join(run, "report.md")
    with open(out, "w", encoding="utf-8") as f:
        f.write("\n\n".join(parts) + "\n")
    print(head)
    print("\n".join(failed))
    print(f"report: {out}")
    return 1 if failed or total["PASS"] + total["FAIL"] == 0 else 0


def opt(args, name, conv=str):
    if name in args:
        i = args.index(name)
        v = args[i + 1]
        del args[i:i + 2]
        return conv(v) if v != "" else None
    return None


def main(argv) -> int:
    if not argv:
        print(__doc__)
        return 2
    cmd, args = argv[0], list(argv[1:])
    after = opt(args, "--after-ms", int)
    source = opt(args, "--source")
    if cmd == "row":
        row(*args)
        return 0
    if cmd == "judge":
        judge(*args)
        return 0
    if cmd == "jcount":
        jcount(*args, after_ms=after, source=source)
        return 0
    if cmd == "jlines":
        print(len(journal_lines(args[0], after)))
        return 0
    if cmd == "jlast":
        v = last_ms(args[0])
        print("" if v is None else v)
        return 0
    if cmd == "finish":
        return finish(args[0])
    if cmd == "report":
        return report(*args)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
