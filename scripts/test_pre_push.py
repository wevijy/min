#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The pre-push hook: unpublished files never leave, and a release is tested whole.

The mark is an `export-ignore` rule in `.gitattributes`: the working repository
has them, the published history has none in any commit.
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HOOK = Path(__file__).resolve().parent.parent / ".githooks" / "pre-push"
NOBODY = "0" * 40
# A hook that runs this test points git at the outer repository.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
}


class PrePush(unittest.TestCase):
    def setUp(self) -> None:
        scene = tempfile.TemporaryDirectory(prefix="min-pre-push-")
        self.addCleanup(scene.cleanup)
        self.tree = Path(scene.name)
        self.git("init", "-q", "-b", "main")
        gate = self.tree / "scripts" / "gate.sh"
        gate.parent.mkdir()
        gate.write_text('#!/bin/sh\necho "GATE $1"\n')
        gate.chmod(0o755)
        self.commit("start")

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.tree), *args],
            env=ENV, check=True, capture_output=True, text=True,
        ).stdout.strip()

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def push(self, *local: str, ref: str = "refs/heads/x") -> subprocess.CompletedProcess[str]:
        lines = "".join(f"{ref} {sha} {ref} {NOBODY}\n" for sha in local)
        return subprocess.run(
            [str(HOOK), "origin", "url"], input=lines,
            cwd=self.tree, env=ENV, capture_output=True, text=True,
        )

    def assert_refused(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unpublished", result.stderr)
        self.assertNotIn("GATE", result.stdout)

    def test_a_tree_with_unpublished_files_is_refused(self) -> None:
        (self.tree / ".gitattributes").write_text("/notes.txt export-ignore\n")
        self.assert_refused(self.push(self.commit("notes")))

    def test_rules_removed_later_are_still_in_the_history(self) -> None:
        rules = self.tree / ".gitattributes"
        rules.write_text("/notes.txt export-ignore\n")
        self.commit("notes")
        rules.unlink()
        self.assert_refused(self.push(self.commit("no rules")))

    def test_rules_dropped_by_a_merge_are_still_in_the_history(self) -> None:
        self.git("checkout", "-q", "-b", "side")
        (self.tree / ".gitattributes").write_text("/notes.txt export-ignore\n")
        self.commit("notes")
        self.git("checkout", "-q", "main")
        self.commit("meanwhile")
        self.git("merge", "-q", "-s", "ours", "-m", "merge", "side")
        self.assertFalse((self.tree / ".gitattributes").exists())
        self.assert_refused(self.push(self.git("rev-parse", "HEAD")))

    def test_every_pushed_ref_is_looked_at(self) -> None:
        clean = self.git("rev-parse", "HEAD")
        (self.tree / ".gitattributes").write_text("/notes.txt export-ignore\n")
        self.assert_refused(self.push(clean, self.commit("notes")))

    def test_a_published_history_goes_to_the_gate(self) -> None:
        (self.tree / ".gitattributes").write_text("*.png binary\n")
        result = self.push(self.commit("plain attributes"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split("\n")[:2], ["GATE quick", "GATE supply"])

    def test_a_release_tag_runs_the_tests(self) -> None:
        result = self.push(self.commit("a release"), ref="refs/tags/v0.1.0")
        self.assertEqual(result.stdout.split("\n")[:2], ["GATE rust", "GATE supply"])

    def test_a_pass_on_this_very_tree_is_not_repeated(self) -> None:
        sha = self.commit("a release")
        marks = self.tree / ".git" / "gate-pass"
        marks.mkdir()
        tree = self.git("rev-parse", "HEAD^{tree}")
        for mode, ref, gate in (
            ("quick", "refs/heads/x", ["GATE supply"]),
            ("quick", "refs/tags/v0.1.0", ["GATE rust", "GATE supply"]),
            ("all", "refs/tags/v0.1.0", ["GATE supply"]),
        ):
            with self.subTest(mode=mode, ref=ref):
                (marks / f"{mode}.json").write_text(f'{{"mode": "{mode}", "tree": "{tree}"}}\n')
                self.assertEqual(self.push(sha, ref=ref).stdout.split("\n")[:-1], gate)

    def test_a_pass_on_another_tree_does_not_count(self) -> None:
        marks = self.tree / ".git" / "gate-pass"
        marks.mkdir()
        tree = self.git("rev-parse", "HEAD^{tree}")
        (marks / "all.json").write_text(f'{{"mode": "all", "tree": "{tree}"}}\n')
        (self.tree / "new").write_text("x")
        self.assertIn("GATE quick", self.push(self.commit("later")).stdout)

    def test_deleting_a_remote_branch_is_not_a_history(self) -> None:
        self.assertEqual(self.push(NOBODY).returncode, 0)


if __name__ == "__main__":
    unittest.main()
