#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for clean-temp.py — the safety property first.

Run: python3 -m unittest discover -s scripts -p 'test_*.py'

The cleaner deletes other people's files, so the test that matters most is the
one asserting what it must NOT delete. `scripts/gate.sh` already carries the
reason in prose: the test fleet puts its SQLite databases in
`std::env::temp_dir()`, so a neighbouring session running its own tests has
live databases sitting in the very directory this script sweeps. Deleting one
of those reproduces, by our own hand, the "unexplained SQLite failures" the
gate's tmpfs guard exists to prevent.

Counts are asserted, not just the exit code: a sweeper that found nothing to
examine also reports zero removals, and the two are indistinguishable without
the number examined (global CLAUDE.md, barrier 3).
"""

import importlib.util
import os
import tempfile
import time
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "clean_temp", Path(__file__).with_name("clean-temp.py")
)
clean_temp = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(clean_temp)

# A pid that is not running. 2^22 is above the default pid_max on Linux
# (4194304 is the ceiling, and this machine's /proc/sys/kernel/pid_max is at or
# below it), so nothing can be holding it.
DEAD_PID = 4194303


class CleanTempTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def make(self, name, *, directory=True, age_seconds=3600):
        p = self.dir / name
        if directory:
            p.mkdir()
            (p / "db.sqlite").write_bytes(b"x" * 16)
        else:
            p.write_bytes(b"x" * 16)
        old = time.time() - age_seconds
        os.utime(p, (old, old))
        return p

    def test_removes_leftovers_of_a_dead_process(self):
        victim = self.make(f"min-group_5node_capstone-a-{DEAD_PID}-1789723440398-1")
        result = clean_temp.sweep(self.dir)
        self.assertFalse(victim.exists())
        self.assertEqual(result.removed, 1)
        self.assertEqual(result.examined, 1)

    def test_keeps_files_of_a_living_process(self):
        # The neighbouring-session case. Our own pid is alive by construction.
        live = self.make(f"min-store-sec9-{os.getpid()}-11837665975013994645-locked_read.db")
        result = clean_temp.sweep(self.dir)
        self.assertTrue(live.exists(), "deleted a live process's database")
        self.assertEqual(result.removed, 0)
        self.assertEqual(result.alive, 1)
        self.assertEqual(result.examined, 1)

    def test_keeps_anything_not_ours(self):
        stranger = self.make("systemd-private-abcdef")
        result = clean_temp.sweep(self.dir)
        self.assertTrue(stranger.exists())
        self.assertEqual(result.examined, 0, "looked outside the min-* prefix")

    def test_keeps_a_name_with_no_pid_in_it(self):
        odd = self.make("min-something-without-a-number")
        result = clean_temp.sweep(self.dir)
        self.assertTrue(odd.exists())
        self.assertEqual(result.unparsable, 1)
        self.assertEqual(result.removed, 0)

    def test_keeps_a_freshly_touched_entry_even_with_a_dead_pid(self):
        # Belt and braces for a misparsed pid: if the name's first long number
        # is not in fact the pid, the entry can look dead while being written
        # to right now. Age is the second, independent condition.
        fresh = self.make(f"min-attachment_e2e-a-{DEAD_PID}-1789723440398-1", age_seconds=0)
        result = clean_temp.sweep(self.dir)
        self.assertTrue(fresh.exists())
        self.assertEqual(result.too_fresh, 1)
        self.assertEqual(result.removed, 0)

    def test_dry_run_deletes_nothing_but_still_counts(self):
        victim = self.make(f"min-ratchet_e2e-b-{DEAD_PID}-1789723440398-1")
        result = clean_temp.sweep(self.dir, dry_run=True)
        self.assertTrue(victim.exists())
        self.assertEqual(result.removed, 1, "dry run must report what it would remove")
        self.assertEqual(result.examined, 1)

    def test_pid_is_the_first_long_number_not_the_nonce(self):
        self.assertEqual(
            clean_temp.pid_in("min-pq_lazy_pull_2node_e2e-a-stale-intent-65285-1789723650296-6"),
            65285,
        )
        self.assertEqual(clean_temp.pid_in("min-ffi-pqbind-triple-57604-149668412457719"), 57604)
        self.assertIsNone(clean_temp.pid_in("min-no-numbers-here"))


if __name__ == "__main__":
    unittest.main()
