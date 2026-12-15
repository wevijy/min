#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for the pass marker of gate.sh — the record a Stop hook reads to tell
"the full gate passed on THIS tree" from "I said it was green".

Run: python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

GATE = Path(__file__).with_name("gate.sh")


def own_env():
    """The environment minus GIT_*: run from a hook, git exports the hooked
    repo's GIT_INDEX_FILE, and a scratch repo must not write into it."""
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def git(tree, *args):
    return subprocess.run(
        ["git", "-C", str(tree), *args], check=True, capture_output=True, text=True,
        env=own_env(),
    ).stdout.strip()


class MarkerCase(unittest.TestCase):
    def setUp(self):
        self.tree = Path(tempfile.mkdtemp(prefix="gate-marker-"))
        self.addCleanup(shutil.rmtree, self.tree, ignore_errors=True)
        git(self.tree, "init", "-q")
        git(self.tree, "config", "user.email", "t@example.org")
        git(self.tree, "config", "user.name", "t")
        (self.tree / "scripts").mkdir()
        shutil.copy(GATE, self.tree / "scripts" / "gate.sh")
        self.stub("clean-temp.py", "pass")
        (self.tree / ".gitignore").write_text("ignored.txt\n")
        (self.tree / "a.txt").write_text("one\n")
        git(self.tree, "add", "-A")
        git(self.tree, "commit", "-q", "-m", "init")

    def stub(self, name, body):
        (self.tree / "scripts" / name).write_text(body + "\n")

    def gate(self, mode):
        return subprocess.run(
            ["bash", str(self.tree / "scripts" / "gate.sh"), mode],
            cwd=self.tree, capture_output=True, text=True, env=own_env(),
        )

    def tree_id(self):
        run = self.gate("tree-id")
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout.strip()

    def marker(self, mode):
        return Path(git(self.tree, "rev-parse", "--absolute-git-dir")) / "gate-pass" / f"{mode}.json"


class TreeId(MarkerCase):
    def test_clean_tree_is_the_head_tree(self):
        self.assertEqual(self.tree_id(), git(self.tree, "rev-parse", "HEAD^{tree}"))

    def test_tracked_edit_changes_it(self):
        before = self.tree_id()
        (self.tree / "a.txt").write_text("two\n")
        self.assertNotEqual(self.tree_id(), before)

    def test_edit_hidden_by_matching_stat_changes_it(self):
        # Coarse timestamps let an edit of the same size keep the stat data the
        # index recorded; only re-hashing the file sees it.
        git(self.tree, "config", "core.trustctime", "false")
        path = self.tree / "a.txt"
        old = 1_000_000_000_000_000_000
        os.utime(path, ns=(old, old))
        git(self.tree, "update-index", "--refresh")
        path.write_text("two\n")
        os.utime(path, ns=(old, old))
        self.assertNotEqual(self.tree_id(), git(self.tree, "rev-parse", "HEAD^{tree}"))

    def test_untracked_file_changes_it(self):
        before = self.tree_id()
        (self.tree / "new.txt").write_text("x\n")
        self.assertNotEqual(self.tree_id(), before)

    def test_ignored_file_does_not(self):
        before = self.tree_id()
        (self.tree / "ignored.txt").write_text("x\n")
        self.assertEqual(self.tree_id(), before)

    def test_real_index_is_untouched(self):
        (self.tree / "new.txt").write_text("x\n")
        self.tree_id()
        self.assertEqual(git(self.tree, "diff", "--cached", "--name-only"), "")


class PassMarker(MarkerCase):
    def test_pass_writes_marker_for_its_mode(self):
        run = self.gate("temp")
        self.assertEqual(run.returncode, 0, run.stderr)
        record = json.loads(self.marker("temp").read_text())
        self.assertEqual(record["mode"], "temp")
        self.assertEqual(record["tree"], self.tree_id())
        self.assertEqual(record["head"], git(self.tree, "rev-parse", "HEAD"))
        self.assertTrue(record["clean"])
        self.assertIn(f"tree={record['tree']}", run.stdout)

    def test_dirty_tree_is_recorded_as_such(self):
        (self.tree / "a.txt").write_text("two\n")
        self.gate("temp")
        self.assertFalse(json.loads(self.marker("temp").read_text())["clean"])

    def test_fail_writes_no_marker(self):
        self.stub("check-mods.py", "raise SystemExit(1)")
        run = self.gate("mods")
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(self.marker("mods").exists())

    def test_tree_changed_during_the_run_writes_no_marker(self):
        self.stub("clean-temp.py", "open('during.txt', 'w').write('x')")
        run = self.gate("temp")
        self.assertFalse(self.marker("temp").exists())
        self.assertIn("tree changed during the run", run.stderr)


class StepMatrix(MarkerCase):
    """The closing count says how many instruments ran out of how many the mode
    has: `gate: PASS (fast)` alone was read as the full gate (2026-08-26)."""

    def test_single_step_mode_counts_one_of_one(self):
        self.stub("check-mods.py", "pass")
        run = self.gate("mods")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("gate: 1/1 steps ok (mods)", run.stdout)

    def test_failed_step_lists_the_stages_it_kept_from_running(self):
        for name in ("check-mods.py", "check-metrics-asserted.py", "licenses.py"):
            self.stub(name, "pass")
        self.stub("check-spdx.py", "raise SystemExit(1)")
        run = self.gate("fast")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("gate: 2/10 steps ok (fast)", run.stdout)
        self.assertRegex(run.stdout, r"FAIL\s+check-spdx")
        for stage in ("tasks_check", "metrics_asserted", "node_rng", "scripts_tests",
                      "licenses_check", "secrets_staged", "test_weaken"):
            self.assertRegex(run.stdout, rf"not run\s+{stage}")


class InsideACommitHook(MarkerCase):
    """pre-commit runs with GIT_INDEX_FILE naming the commit's temporary index.
    Inherited by these tests, their scratch repo's `git add -A` wrote its blobs
    into min's commit index, and the commit died on objects min never had
    (2026-10-11)."""

    def setUp(self):
        self.foreign_index = Path(tempfile.mkdtemp(prefix="foreign-index-")) / "index"
        self.addCleanup(shutil.rmtree, self.foreign_index.parent, ignore_errors=True)
        patcher = mock.patch.dict(os.environ, {"GIT_INDEX_FILE": str(self.foreign_index)})
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()

    def test_the_inherited_index_is_never_written(self):
        self.gate("temp")
        self.assertFalse(self.foreign_index.exists())


if __name__ == "__main__":
    unittest.main()
