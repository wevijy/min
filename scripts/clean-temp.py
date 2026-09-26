#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sweep the debris that a test run leaves in the system temp directory.

Why this exists, measured rather than assumed: one `scripts/gate.sh rust` on
2026-09-18 left **150 entries, 37 MB** under /tmp — 144 directories and 6 files,
all of it the whole of /tmp's occupancy at that moment. Nothing reclaims them,
because the test fleet takes its paths from `std::env::temp_dir()` by hand: the
tree holds 57 raw `std::env::temp_dir()` call sites and **zero** `TempDir`, so
there is no RAII to run. On this machine /tmp is a 16 GB tmpfs, i.e. RAM, and
`gate.sh` already documents the consequence in its own guard — a neighbouring
session sees a full tmpfs as unexplained SQLite failures, not as "out of space".

Sweeping another process's files is the dangerous half, so deletion needs BOTH
conditions to hold:

  1. the pid embedded in the name belongs to no running process, and
  2. the entry has not been touched in the last `--min-age` seconds.

Either alone is not enough. The pid is parsed out of a name we do not control
(`min-<tag>-<pid>-<nonce>[-<suffix>]`), and a tag that happened to contain a
long number would shift the parse onto the nonce, making a live entry look
dead. Age is the independent second opinion, and it is what makes a concurrent
session safe: its databases are being written to now. A name we cannot parse a
pid out of is left alone — this script's job is to reclaim space, and there is
no amount of space worth guessing about someone else's data.

Exit code is 0 unless a removal failed. The line it prints names how many
entries were examined, because a sweeper pointed at the wrong directory also
reports zero removals.
"""

import argparse
import os
import re
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

PREFIX = "min-"
# The pid is the first field that is nothing but digits and long enough not to
# be an ordinal in a tag ("min-group_5node_capstone-a-61109-..." must find
# 61109, not 5). Real pids are >= 100 in practice on a running system.
LONG_NUMBER = re.compile(r"^\d{3,}$")
DEFAULT_MIN_AGE_SECONDS = 300


@dataclass
class Sweep:
    examined: int = 0
    removed: int = 0
    alive: int = 0
    too_fresh: int = 0
    unparsable: int = 0
    failed: int = 0
    bytes_removed: int = 0


def pid_in(name):
    """The first all-digit field of three or more digits, or None."""
    for field in name.split("-"):
        if LONG_NUMBER.match(field):
            return int(field)
    return None


def is_running(pid):
    """True if the pid belongs to a live process.

    A pid owned by another user raises PermissionError, which means the process
    is very much there — that counts as alive, not as an error.
    """
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OverflowError:
        # Parsed a nonce, not a pid. No such process can exist, but the name
        # clearly is not what we think it is, so do not claim it is dead.
        return True
    return True


def size_of(path):
    if path.is_file() or path.is_symlink():
        return path.stat().st_size
    total = 0
    for root, _, files in os.walk(path, onerror=lambda _: None):
        for f in files:
            try:
                total += (Path(root) / f).stat().st_size
            except OSError:
                pass
    return total


def sweep(directory, *, min_age=DEFAULT_MIN_AGE_SECONDS, dry_run=False, log=None):
    directory = Path(directory)
    result = Sweep()
    now = time.time()

    for entry in sorted(directory.glob(PREFIX + "*")):
        result.examined += 1
        pid = pid_in(entry.name)
        if pid is None:
            result.unparsable += 1
            continue
        if is_running(pid):
            result.alive += 1
            continue
        try:
            if now - entry.stat().st_mtime < min_age:
                result.too_fresh += 1
                continue
            size = size_of(entry)
        except OSError:
            result.failed += 1
            continue

        result.removed += 1
        result.bytes_removed += size
        if log:
            log(f"  {'would remove' if dry_run else 'removed'} {entry.name}")
        if dry_run:
            continue
        try:
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()
        except OSError as exc:
            result.removed -= 1
            result.bytes_removed -= size
            result.failed += 1
            if log:
                log(f"  FAILED {entry.name}: {exc}")

    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("directory", nargs="?", default=tempfile.gettempdir(),
                    help="directory to sweep (default: the system temp directory)")
    ap.add_argument("--min-age", type=int, default=DEFAULT_MIN_AGE_SECONDS,
                    help=f"leave entries touched within N seconds (default {DEFAULT_MIN_AGE_SECONDS})")
    ap.add_argument("--dry-run", action="store_true", help="report, delete nothing")
    ap.add_argument("--verbose", action="store_true", help="name every entry")
    args = ap.parse_args(argv)

    r = sweep(args.directory, min_age=args.min_age, dry_run=args.dry_run,
              log=print if args.verbose else None)

    verb = "would free" if args.dry_run else "freed"
    print(
        f"clean-temp: examined {r.examined} {PREFIX}* entries in {args.directory} — "
        f"{verb} {r.bytes_removed / 1e6:.1f} MB from {r.removed}; "
        f"kept {r.alive} in use, {r.too_fresh} too fresh, {r.unparsable} unparsable"
        + (f", {r.failed} failed" if r.failed else "")
    )
    return 1 if r.failed else 0


if __name__ == "__main__":
    sys.exit(main())
