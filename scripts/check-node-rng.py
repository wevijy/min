#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Node-side code takes randomness only from a seedable generator or from a
named exception (TASK-767).

Why. One seed of a min-sim scene must give one set of numbers (TASK-766,
TASK-767): a speed change is accepted on numbers, not on a spread (TASK-765).
What broke that, each time, was an unseeded draw deciding WHEN or IN WHAT
ORDER a node sends: the delivery backoff, the path-request retry, the
peer-sync tick (each now a `StdRng` seeded from the node config, which only
the simulator sets; a shipped node seeds it from the OS). A new draw of that
kind would bring the spread back silently: the scenes that would show it may
not exist yet. So a draw from the OS outside the list below is red.

What is allowed, and why (the `ALLOWED` table names each site):
- **crypto** — keys, salts, nonces, challenges, secret tokens. Red line: the
  crypto RNG stays the OS's and is never seeded. These fill bytes, not times:
  TASK-766 measured it with an arm (all crypto randomness pinned or free gave
  the same numbers).
- **id** — identifiers that must be unique across runs and devices (send
  ids, blob ids, handshake ids, path-request tags, Resource random hashes).
  Bytes, not times or lengths.
- **seed** — the OS fallback of a seedable generator (`*_rng(config)`): the
  sanctioned source itself.
- **open** — a draw that does decide who sends or when, not seeded yet. It is
  listed so the debt is visible and cannot grow; the entry names its task.
- **cli** — a one-shot outside the node loop (`min-cli` over real TCP and
  wall time), which no scene runs.

Counts are exact per file and kind, a ratchet both ways: a new site is red
until it is seeded or listed with a reason, and a site that went away is red
until its entry is removed, so a removed exception cannot come back
unnoticed.

What it does not check: whether a `HashMap`/`HashSet` walk drives a send.
That needs the data flow from the walk to the transport, which a line scan
does not have: in the production code of `min-node` a line scan finds
hundreds of walks (`.iter()`, `.values()`, `.drain()`, ... over 220 mentions
of `HashMap`/`HashSet` types, measured 2026-12-15 on 158 files), nearly all
harmless (counts, lookups, sweeps), and a gate that noisy gets switched off.
That class is held by the determinism tests on scenes (`min-sim`:
`one_seed_gives_the_same_numbers_in_every_run` and the TASK-767 tests); a new
scene adds its own.

Scope: production code of the node-side crates (`SCOPE`); test files and
items under `#[cfg(test)]` are cut out, comments and literals blanked, with
the cut of `check-metrics-asserted.py`. Place: `scripts/gate.sh fast`, hence
pre-commit, `rust` and `all`; `scripts/gate.sh rng` runs it alone.
"""
import importlib.util
import re
import sys
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent
CRATES = TREE / "crates"

_SPEC = importlib.util.spec_from_file_location(
    "check_metrics_asserted", Path(__file__).with_name("check-metrics-asserted.py")
)
_cut = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_cut)

# The node-side crates: what runs in the node loop, and the simulator that
# drives it. Not here: `min-crypto`, `min-ratchet`, `min-identity` (crypto
# randomness by design, the red line), `min-transport` (real radios and
# sockets; the simulator replaces it), `min-ffi`, `min-cli` (the app and the
# command line, outside any scene).
SCOPE = [
    "min-node",
    "min-store",
    "min-path",
    "min-resource",
    "min-channel",
    "min-lxmf",
    "min-sim",
]

# Ways to reach the OS's randomness without a seed.
PATTERNS = {
    "rand::rng": re.compile(r"\brand::rng\s*\("),
    "thread_rng": re.compile(r"\bthread_rng\b"),
    "rand::random": re.compile(r"\brand::random\b"),
    "use rand::{..}": re.compile(r"\buse\s+rand::\{[^}]*\b(?:random|rng|thread_rng)\b"),
    "OsRng": re.compile(r"\bOsRng\b"),
    "SysRng": re.compile(r"\bSysRng\b"),
    "from_os_rng": re.compile(r"\bfrom_os_rng\b"),
    "from_entropy": re.compile(r"\bfrom_entropy\b"),
    "getrandom": re.compile(r"\bgetrandom::"),
    "fastrand": re.compile(r"\bfastrand::"),
}

# (file, kind) -> (count, category, what it draws).
ALLOWED = {
    ("crates/min-node/src/channel/member.rs", "rand::rng"): (1, "crypto", "channel member key"),
    ("crates/min-node/src/group/dedup.rs", "rand::random"): (1, "crypto", "dedup key"),
    ("crates/min-node/src/group/session/invites.rs", "SysRng"): (1, "crypto", "invite token"),
    ("crates/min-node/src/handlers/announce.rs", "rand::rng"): (1, "id", "announce random hash"),
    ("crates/min-node/src/link/initiator.rs", "rand::rng"): (1, "crypto", "Link salt"),
    ("crates/min-node/src/node.rs", "rand::rng"): (1, "crypto", "PQ-Link cookie secret"),
    ("crates/min-node/src/node/command/contact.rs", "rand::rng"): (1, "id", "PQ-LR handshake id"),
    ("crates/min-node/src/node/file_put.rs", "rand::random"): (1, "crypto", "put key of a file upload"),
    ("crates/min-node/src/node/group_meta_send.rs", "rand::rng"): (1, "id", "blob id"),
    ("crates/min-node/src/node/nearby.rs", "rand::random"): (5, "crypto", "nearby exchange secret, decoy tags and their shuffle, the key of a decoy clock packet"),
    ("crates/min-node/src/node/opportunistic.rs", "rand::random"): (2, "crypto", "watch tokens"),
    ("crates/min-node/src/node/outgoing_rows.rs", "rand::rng"): (2, "id", "Resource random hash, replay send id"),
    ("crates/min-node/src/node/state.rs", "rand::rng"): (4, "seed", "OS fallback of the seedable generators"),
    ("crates/min-node/src/pair/send.rs", "rand::rng"): (1, "crypto", "pair seed"),
    ("crates/min-node/src/pathfinder.rs", "rand::rng"): (2, "id+cli", "path-request tag; CLI retry jitter"),
    ("crates/min-node/src/pq_bundle_session.rs", "rand::rng"): (1, "crypto", "challenge"),
    ("crates/min-node/src/pq_link.rs", "rand::rng"): (1, "crypto", "PQ Link salt"),
    ("crates/min-node/src/welcome_forwarders.rs", "rand::rng"): (1, "open", "Welcome forwarders pick: decides who sends; TASK-767 open item"),
    ("crates/min-store/src/files.rs", "rand::random"): (2, "crypto", "file id and file key"),
}


def production_code(text: str) -> str:
    """`text` with test items cut and comments and literals blanked; line
    breaks are kept, so offsets still map to the source lines."""
    chars = list(text)
    for a, b in _cut.test_spans(text):
        for k in range(a, b):
            if chars[k] != "\n":
                chars[k] = " "
    i, n = 0, len(text)
    while i < n:
        j = _cut._skip_literal(text, i)
        if j != i:
            for k in range(i, j):
                if chars[k] != "\n":
                    chars[k] = " "
            i = j
        else:
            i += 1
    return "".join(chars)


def scan(text: str) -> list[tuple[str, int]]:
    """(kind, line) of each unseeded draw in the production code of `text`."""
    body = production_code(text)
    hits = []
    for kind, pattern in PATTERNS.items():
        for m in pattern.finditer(body):
            hits.append((kind, body.count("\n", 0, m.start()) + 1))
    return sorted(hits, key=lambda h: h[1])


def scan_tree(root: Path = TREE) -> tuple[dict, int]:
    """(file, kind) -> lines over the production files of `SCOPE`, and the
    number of files read."""
    found: dict = {}
    files = 0
    for crate in SCOPE:
        for path in sorted((root / "crates" / crate / "src").rglob("*.rs")):
            rel = path.relative_to(root)
            if _cut.is_test_file(rel):
                continue
            files += 1
            text = path.read_text(encoding="utf-8", errors="replace")
            # The cut is slow (a character walk); a file with no pattern
            # anywhere, comments included, has nothing for it to remove.
            if not any(p.search(text) for p in PATTERNS.values()):
                continue
            for kind, line in scan(text):
                found.setdefault((str(rel), kind), []).append(line)
    return found, files


def compare(found: dict, allowed: dict) -> tuple[list, list]:
    """Sites beyond the allowed count, and allowed counts no longer reached."""
    fresh, healed = [], []
    for key in sorted(set(found) | set(allowed)):
        have = len(found.get(key, []))
        may = allowed.get(key, (0,))[0]
        if have > may:
            fresh.append((key, have, may, found[key]))
        elif have < may:
            healed.append((key, have, may))
    return fresh, healed


def main() -> int:
    found, files = scan_tree()
    # A walk that read nothing would read as "no draws at all".
    if files < 100:
        sys.exit(f"check-node-rng: production files read {files} — the tree walk is "
                 f"broken, the check is invalid")
    sites = sum(len(v) for v in found.values())
    allowed = sum(v[0] for v in ALLOWED.values())
    print(f"check-node-rng: production files {files} in {len(SCOPE)} crates, "
          f"unseeded draws {sites}, allowed by name {allowed}")
    fresh, healed = compare(found, ALLOWED)
    for (path, kind), have, may, lines in fresh:
        print(f"check-node-rng: {path}: {kind} at lines {lines} — {have} sites, {may} "
              f"allowed. Draw from a generator seeded from the node config (the "
              f"simulator sets it, a shipped node seeds it from the OS), or, for "
              f"bytes that are not times, add an ALLOWED entry with its reason",
              file=sys.stderr)
    for (path, kind), have, may in healed:
        print(f"check-node-rng: {path}: {kind} — {have} sites, {may} allowed: lower the "
              f"ALLOWED entry, or a removed exception can come back unnoticed",
              file=sys.stderr)
    if fresh or healed:
        return 1
    print("check-node-rng: every unseeded draw is a named exception")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
