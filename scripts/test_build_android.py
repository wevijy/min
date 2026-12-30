#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""`build-android.sh` never builds a linked worktree into another tree's target.

Cargo keys a workspace crate by its path relative to the workspace, so a build
from a worktree into the main tree's target leaves libraries the main tree takes
as fresh: their recorded sources are the worktree's. Seen as an emulator library
that did not compile against its own sources; with compatible signatures the old
code would have been linked in silence.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "build-android.sh"
FAKE_CARGO = '#!/bin/sh\necho "CARGO_SAW=${CARGO_TARGET_DIR-unset}"\n'


class BuildAndroidTargetDir(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="min-build-android-")).resolve()
        self.addCleanup(shutil.rmtree, self.root)
        self.tree = self.root / "tree"
        (self.tree / "scripts").mkdir(parents=True)
        shutil.copy2(SCRIPT, self.tree / "scripts")
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "cargo").write_text(FAKE_CARGO)
        (bin_dir / "cargo").chmod(0o755)
        self.env = {k: v for k, v in os.environ.items() if k != "CARGO_TARGET_DIR"}
        self.env["PATH"] = f"{bin_dir}:{self.env['PATH']}"
        self.env["ANDROID_NDK_HOME"] = str(self.root)

    def seen_by_cargo(self, *, linked: bool, target_dir: str | None) -> set[str]:
        git = self.tree / ".git"
        if linked:
            git.write_text("gitdir: elsewhere\n")
        else:
            git.mkdir()
        env = dict(self.env)
        if target_dir is not None:
            env["CARGO_TARGET_DIR"] = target_dir
        out = subprocess.run(
            [str(self.tree / "scripts" / "build-android.sh"), "debug", "all"],
            env=env, capture_output=True, text=True, check=True,
        ).stdout
        lines = [line for line in out.splitlines() if line.startswith("CARGO_SAW=")]
        self.assertEqual(len(lines), 2, f"one build per ABI expected:\n{out}")
        return {line.removeprefix("CARGO_SAW=") for line in lines}

    def test_a_worktree_does_not_build_into_a_foreign_target(self) -> None:
        seen = self.seen_by_cargo(linked=True, target_dir=str(self.root / "main/target"))
        self.assertEqual(seen, {str(self.tree / "target")})

    def test_a_worktree_keeps_a_target_of_its_own(self) -> None:
        own = str(self.tree / "target/android")
        self.assertEqual(self.seen_by_cargo(linked=True, target_dir=own), {own})

    def test_a_worktree_without_the_variable_is_left_alone(self) -> None:
        self.assertEqual(self.seen_by_cargo(linked=True, target_dir=None), {"unset"})

    def test_the_main_tree_keeps_the_directory_it_was_given(self) -> None:
        given = str(self.root / "cache")
        self.assertEqual(self.seen_by_cargo(linked=False, target_dir=given), {given})


if __name__ == "__main__":
    unittest.main()
