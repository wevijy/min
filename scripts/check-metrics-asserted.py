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

Place: `scripts/gate.sh fast`, hence pre-commit, `rust` and `all` (TASK-271);
`scripts/gate.sh metrics` runs it alone. It used to sit only in its own mode,
"rarely edited", and the price of that was paid twice: a run costs 0.16–0.20 s
(three consecutive runs 2026-09-21), while a mode nobody calls broke unnoticed —
see below — and then drifted by 28 counters before anyone ran it again
(TASK-271, 2026-10-09).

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
# nine counters gained a reader; cut again by four with TASK-271. This is a RATCHET, not a permission: the list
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
    "link_proof_timeout",
    "offline_wait_surfaced",
    "path_evictions",
    "pending_secure_send_evicted",
    "pq_bundle_parts_discarded",
    "pq_bundle_parts_expected",
    "pq_bundle_pull_requested",
    "ratchet_hs_exhausted",
    "resource_proof_echoes",
    "resource_proof_knocks",
    "resource_rx_timeout_requests",
    "resource_rx_window_requests",
    "resource_tx_readvertised",
}

DECL = re.compile(r"^pub struct MetricsSnapshot \{", re.M)
STRUCT = re.compile(r"^pub struct MetricsSnapshot \{(.*?)\n\}", re.M | re.S)
FIELD = re.compile(r"^\s+pub ([a-z_0-9]+):", re.M)

# Test code inside a production file is cut out item by item, not from the
# first marker on: a test helper above production used to turn the rest of
# the file into "tests" (`CHECKERS-FIRST-CFG-TEST-CUTOFF`).
TEST_ATTR = "#[cfg(test)]"
OPENERS, CLOSERS = "([{", ")]}"


def _ident(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _skip_literal(text: str, i: int) -> int:
    """If a comment, string or char literal starts at `i`, the index after it; else `i`."""
    n = len(text)
    if text.startswith("//", i):
        j = text.find("\n", i)
        return n if j < 0 else j
    if text.startswith("/*", i):
        depth, j = 0, i
        while j < n:
            if text.startswith("/*", j):
                depth, j = depth + 1, j + 2
            elif text.startswith("*/", j):
                depth, j = depth - 1, j + 2
                if depth == 0:
                    return j
            else:
                j += 1
        return n
    ch = text[i]
    if ch in "rb" and (i == 0 or not _ident(text[i - 1])):
        j = i + 1 if ch == "r" else (i + 2 if text.startswith("br", i) else i + 1)
        if ch == "r" or text.startswith("br", i):
            hashes = 0
            while j < n and text[j] == "#":
                hashes, j = hashes + 1, j + 1
            if j < n and text[j] == '"':
                end = text.find('"' + "#" * hashes, j + 1)
                return n if end < 0 else end + 1 + hashes
        return i
    if ch == '"':
        j = i + 1
        while j < n and text[j] != '"':
            j += 2 if text[j] == "\\" else 1
        return min(j + 1, n)
    if ch == "'":
        if text.startswith("\\", i + 1):
            end = text.find("'", i + 3)
            return n if end < 0 else end + 1
        if i + 2 < n and text[i + 2] == "'":
            return i + 3
    return i


def test_spans(text: str) -> list[tuple[int, int]]:
    """Ranges of the items under `#[cfg(test)]`: from the attribute to the end
    of the item it gates — the `;` or `,` at its own depth, or the `}` that
    closes its body. Comments, strings and char literals are skipped, so a
    marker or a brace inside them neither opens nor closes a range."""
    spans: list[tuple[int, int]] = []
    depth, i, n = 0, 0, len(text)
    start = base = None
    while i < n:
        j = _skip_literal(text, i)
        if j != i:
            i = j
            continue
        if start is None and text.startswith(TEST_ATTR, i):
            start, base = i, depth
            i += len(TEST_ATTR)
            continue
        ch = text[i]
        if ch in OPENERS:
            depth += 1
        elif ch in CLOSERS:
            depth -= 1
            if start is not None and depth < base:
                spans.append((start, i))
                start = None
            elif start is not None and depth == base and ch == "}":
                spans.append((start, i + 1))
                start = None
        elif ch in ";," and start is not None and depth == base:
            spans.append((start, i + 1))
            start = None
        i += 1
    if start is not None:
        spans.append((start, n))
    return spans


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
            f"check-metrics-asserted: MetricsSnapshot declarations found "
            f"{len(hits)} (src files examined: {scanned}) — the parse "
            f"is invalid: "
            + (", ".join(str(p.relative_to(TREE)) for p in hits) or "none")
        )
    print(f"check-metrics-asserted: struct in {hits[0].relative_to(TREE)} "
          f"(src files examined: {scanned})")
    return hits[0]


def fields() -> list[str]:
    src = locate_declaration().read_text(encoding="utf-8")
    m = STRUCT.search(src)
    if not m:
        sys.exit("check-metrics-asserted: MetricsSnapshot struct not found — "
                 "the parse is invalid")
    found = FIELD.findall(m.group(1))
    # An empty parse would silently read as "all fields covered".
    if len(found) < 10:
        sys.exit(f"check-metrics-asserted: only {len(found)} fields parsed — "
                 f"the struct format drifted, the check is invalid")
    return found


def is_test_file(path: Path) -> bool:
    """A file that is test code as a whole: anything under `tests/`, and an
    out-of-line test module — `tests.rs` or a named `<name>_tests.rs`, both
    included as `#[cfg(test)] mod <name>;` (TASK-322 moved named blocks such
    as `handlers.rs::channel_post_tests` out of line)."""
    return "tests" in path.parts or path.name == "tests.rs" or path.stem.endswith("_tests")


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
        # Test code: whole test files (see `is_test_file`), or items under
        # cfg(test).
        if is_test_file(path):
            body = text
        elif TEST_ATTR in text:
            body = "\n".join(text[a:b] for a, b in test_spans(text))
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
        sys.exit(f"check-metrics-asserted: test files found {tested} of "
                 f"{total} .rs — the tree walk is broken, the check is invalid")
    naked = {f for f in names if f not in seen}
    print(f"check-metrics-asserted: fields {len(names)}, read by tests "
          f"{len(names) - len(naked)}; test files examined {tested} "
          f"of {total} .rs")

    fresh = sorted(naked - BASELINE_UNREAD)
    healed = sorted(BASELINE_UNREAD - naked)
    if healed:
        print("check-metrics-asserted: these counters GAINED a reader — "
              "remove them from BASELINE_UNREAD, or losing the arm will not go red:",
              file=sys.stderr)
        for f in healed:
            print(f"    {f}", file=sys.stderr)
    if fresh:
        print("check-metrics-asserted: NEW counters without a single reader in "
              "tests — they silently report zero, and zero reads as \"the mechanism "
              "never ran\":", file=sys.stderr)
        for f in fresh:
            print(f"    {f}", file=sys.stderr)
    if fresh or healed:
        return 1
    print(f"check-metrics-asserted: unread {len(naked)} — exactly the ratchet, "
          f"none new")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
