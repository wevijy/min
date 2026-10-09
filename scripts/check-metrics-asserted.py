#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every `MetricsSnapshot` field must be named by at least one `assert`.

Why. A counter goes through three stages — declared, incremented, put into
the snapshot — and can pass all three without being read by a single test.
Such a counter is indistinguishable from a decoration: it silently yields zero, and zero reads as
"the mechanism never ran". Exactly this happened to `held_inbound_restore_refused`
(created, wired into the snapshot, never read), and it was noticed only because
someone was hunting another defect nearby.

The check is mechanical and therefore cheap: the struct's fields against mentions in
the tests' `assert` lines. It does NOT claim that a counter is checked meaningfully —
only that someone looks at it. This is a weak claim, and it is deliberately
weak: the strong one ("checked properly") is not expressible by a script, while the weak one
catches a whole class — decorations.

Place: `scripts/gate.sh metrics`. Not in `rust`: rarely edited. The price of this
separation is known and measured from both sides: a run costs 0.16–0.20 s (three
consecutive runs 2026-09-21 — the "seconds" originally used to justify the separation
were not confirmed by measurement), while a mode nobody calls
breaks unnoticed — see below.

**The struct's file is searched for, not given as a literal.** A literal already went stale here:
the script was born 2026-08-23 with the path `crates/min-node/src/node.rs`; on 2026-08-26
the declaration moved to `crates/min-node/src/node/metrics.rs` (`5a2fde3b`), and
for 26 days the mode exited through its own safeguard, checking nothing
(`METRICS-GUARD-READS-THE-WRONG-FILE`). The search is limited to the crates' `src` trees
and requires the declaration at the start of a line: the test mirror
(`crates/min-node/tests/metrics_mirror_gate.rs`) holds the same phrase as an indented string
literal and does not match the pattern. Anything but exactly one hit ⇒
an error exit: with two declarations, picking "the first one found" already means
parsing the wrong struct, and that is indistinguishable from parsing the right one.
"""
import re
import sys
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent
CRATES = TREE / "crates"

# Snapshot of the unread ones on 2026-08-23 (31 of 50), cut on 2026-09-21 to 22:
# nine counters gained a reader. This is a RATCHET, not a permission: the list
# may only SHRINK. A gate that is red from day one does not exist — it
# gets switched off; but a new counter added without a single reader must
# go red at once, while its author is still in the file.
# Removed a counter from this list — do not bring it back: it means someone added an arm,
# and losing that arm must be visible.
BASELINE_UNREAD = {
    "announce_relay_fanout",
    "delivery_redrive_ack_window",
    "delivery_redrive_backoff",
    "held_inbound_refused_depth",
    "held_inbound_refused_senders",
    "held_inbound_refused_size",
    "link_proof_timeout",
    "offline_wait_surfaced",
    "path_evictions",
    "pending_secure_send_evicted",
    "pq_bundle_parts_discarded",
    "pq_bundle_parts_expected",
    "pq_bundle_pull_requested",
    "pq_bundle_pull_timeout_handshake",
    "pq_bundle_pull_timeout_transfer",
    "ratchet_hs_exhausted",
    "resource_proof_echoes",
    "resource_proof_knocks",
    "resource_rx_timeout_requests",
    "resource_rx_window_requests",
    "resource_tx_readvertised",
    "responder_links_evicted",
}

DECL = re.compile(r"^pub struct MetricsSnapshot \{", re.M)
STRUCT = re.compile(r"^pub struct MetricsSnapshot \{(.*?)\n\}", re.M | re.S)
FIELD = re.compile(r"^\s+pub ([a-z_0-9]+):", re.M)


def locate_declaration() -> Path:
    """The single file that DECLARES `MetricsSnapshot`."""
    scanned = 0
    hits = []
    for path in sorted(CRATES.rglob("*.rs")):
        if "src" not in path.parts:
            continue
        scanned += 1
        if DECL.search(path.read_text(encoding="utf-8", errors="replace")):
            hits.append(path)
    # Zero scanned files would give "declaration not found" for the same
    # reason that renaming the struct gives it — and their cures
    # differ. So the scanned count goes into the error text.
    if len(hits) != 1:
        sys.exit(
            f"check-metrics-asserted: объявлений MetricsSnapshot найдено "
            f"{len(hits)} (просмотрено src-файлов: {scanned}) — разбор "
            f"недействителен: "
            + (", ".join(str(p.relative_to(TREE)) for p in hits) or "ни одного")
        )
    print(f"check-metrics-asserted: структура в {hits[0].relative_to(TREE)} "
          f"(просмотрено src-файлов: {scanned})")
    return hits[0]


def fields() -> list[str]:
    src = locate_declaration().read_text(encoding="utf-8")
    m = STRUCT.search(src)
    if not m:
        sys.exit("check-metrics-asserted: структура MetricsSnapshot не найдена — "
                 "разбор недействителен")
    found = FIELD.findall(m.group(1))
    # An empty parse would silently read as "all fields covered".
    if len(found) < 10:
        sys.exit(f"check-metrics-asserted: разобрано лишь {len(found)} полей — "
                 f"формат структуры уехал, проверка недействительна")
    return found


def read_by_tests() -> tuple[set[str], int, int]:
    """Names mentioned anywhere in the crates' TEST code.

    ⚠️ **The claim is deliberately weak, and here is why it is not stronger.** The first
    revision required the name on a line with the word `assert` — and declared
    43 fields of 50 unnamed. That is not a finding but false positives:
    `assert!` here spans several lines, and the value is almost always bound to
    a variable on the line above. A guard with that many false positives is not a gate but noise
    that gets switched off on the first day.
    So what is checked is what was observed in the wild: a counter absent
    from the tests AT ALL. This catches decorations — fields created and read by
    nobody — and does not catch "read, but checked carelessly". The latter cannot be
    expressed by a script, and pretending it can costs more than not checking.

    It also returns two counts — a proof of execution. Without them "read
    by tests: 120 of 120" looks the same both when everything was read and when
    the walk caught the wrong files.
    """
    seen: set[str] = set()
    total = tested = 0
    for path in CRATES.rglob("*.rs"):
        total += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        # Test code: files in tests/ entirely, or modules under cfg(test).
        if "tests" in path.parts:
            body = text
        elif "#[cfg(test)]" in text:
            body = text[text.index("#[cfg(test)]"):]
        else:
            continue
        tested += 1
        seen.update(re.findall(r"[a-z_0-9]+", body))
    return seen, total, tested


def main() -> int:
    names = fields()
    seen, total, tested = read_by_tests()
    # A walk that found no test code would mark ALL fields as unread:
    # that is red, not green, but red with the wrong reason — the author would go
    # and add 120 arms instead of fixing the walk.
    if tested < 50:
        sys.exit(f"check-metrics-asserted: тестовых файлов найдено {tested} из "
                 f"{total} .rs — обход дерева сломан, проверка недействительна")
    naked = {f for f in names if f not in seen}
    print(f"check-metrics-asserted: полей {len(names)}, читается тестами "
          f"{len(names) - len(naked)}; просмотрено тестовых файлов {tested} "
          f"из {total} .rs")

    fresh = sorted(naked - BASELINE_UNREAD)
    healed = sorted(BASELINE_UNREAD - naked)
    if healed:
        print("check-metrics-asserted: у этих счётчиков ПОЯВИЛСЯ читатель — "
              "убери их из BASELINE_UNREAD, иначе потеря руки не покраснеет:",
              file=sys.stderr)
        for f in healed:
            print(f"    {f}", file=sys.stderr)
    if fresh:
        print("check-metrics-asserted: НОВЫЕ счётчики без единого читателя в "
              "тестах — они молча отдают ноль, а ноль читается как «механизма "
              "не было»:", file=sys.stderr)
        for f in fresh:
            print(f"    {f}", file=sys.stderr)
    if fresh or healed:
        return 1
    print(f"check-metrics-asserted: непрочитанных {len(naked)} — ровно храповик, "
          f"новых нет")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
