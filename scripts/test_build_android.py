#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""`build-android.sh`: one target per tree, and a release without home paths.

It never builds a linked worktree into another tree's target.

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
import zipfile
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

    def release(self, library: str, *, occupied: bool = False) -> subprocess.CompletedProcess[str]:
        """A release build whose cargo leaves `library` as the core."""
        shutil.copy2(SCRIPT.with_name("check-build-paths.py"), self.tree / "scripts")
        (self.tree / ".git").mkdir()
        (self.root / "bin" / "cargo").write_text(
            '#!/bin/sh\necho "TARGET=$CARGO_TARGET_DIR"\necho "FLAGS=$CARGO_ENCODED_RUSTFLAGS"\n'
            'while [ "$1" != --output-dir ]; do shift; done\n'
            f"mkdir -p \"$2/arm64-v8a\" && printf '{library}' > \"$2/arm64-v8a/libmin_ffi.so\"\n"
        )
        strip = self.root / "toolchains/llvm/prebuilt/host/bin/llvm-strip"
        strip.parent.mkdir(parents=True)
        strip.write_text("#!/bin/sh\n")
        strip.chmod(0o755)
        self.links = Path(tempfile.mkdtemp(prefix="links-"))
        self.addCleanup(shutil.rmtree, self.links)
        if occupied:
            info = self.tree.stat()
            (self.links / f"min-build-{info.st_dev}-{info.st_ino}").mkdir()
        env = self.env | {"HOME": str(self.root / "home/someone"), "MIN_BUILD_LINKS": str(self.links)}
        env.pop("CARGO_HOME", None)
        return subprocess.run(
            [str(self.tree / "scripts/build-android.sh"), "release", "arm64"],
            env=env, capture_output=True, text=True,
        )

    def test_a_release_is_built_under_names_without_a_home(self) -> None:
        result = self.release("panicked at /cargo/registry/src/a.rs")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        said = dict(line.split("=", 1) for line in result.stdout.splitlines() if line.startswith(("TARGET=", "FLAGS=")))
        self.assertNotIn(str(self.root), said["TARGET"])
        self.assertEqual(Path(said["TARGET"]).resolve(), self.tree / "target")
        flags = said["FLAGS"].split("\x1f")
        self.assertIn(f"--remap-path-prefix={self.root}/home/someone/.cargo=/cargo", flags)
        self.assertIn(f"--remap-path-prefix={self.tree}=/min", flags)

    def test_a_name_taken_by_something_else_stops_the_release(self) -> None:
        result = self.release("anything", occupied=True)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("not a link of yours", result.stderr)
        self.assertNotIn("TARGET=", result.stdout)

    def test_a_release_that_names_its_builder_fails(self) -> None:
        result = self.release(f"panicked at {self.root}/home/someone/.cargo/registry/src/a.rs")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("/home/someone/.cargo", result.stderr)

    def test_a_home_path_is_found_inside_an_apk(self) -> None:
        apk = self.root / "app.apk"
        for text, code in ((b"x\0/Users/me/src/a.rs\0", 1), (b"x\0/Users/author/a.rs\0", 0)):
            with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("lib/arm64-v8a/libmin_ffi.so", text * 99)
            check = subprocess.run(
                ["python3", str(SCRIPT.with_name("check-build-paths.py")), str(apk)],
                env=self.env | {"HOME": "/Users/me"}, capture_output=True, text=True,
            )
            self.assertEqual(check.returncode, code, check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
