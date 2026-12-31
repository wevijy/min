#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""check-version.py: the version is one, and a release says it everywhere."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-version.py"
# A hook that runs this test points git at the outer repository.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

CARGO = '[workspace.package]\nversion = "{v}"\n'
LOCK = (
    '[[package]]\nname = "min-node"\nversion = "{v}"\n\n'
    '[[package]]\nname = "zstd"\nversion = "9.9.9"\nsource = "registry"\n'
)
CHANGELOG = (
    "# Changelog\n\n## [Unreleased]\n{unreleased}\n"
    "## [{v}] — 2027-01-10\n\n- a\n\n## [0.0.20] — 2026-12-14\n\n- b\n\n"
    "## 0.0.19 and earlier — up to 2026-10-26\n"
)
README = "[Download](https://example.com/releases/latest)\n"
SECURITY = "## Supported versions\n\n{minor}: fixes.\n\n## Next\n"
SECURITY_RU = "## Поддерживаемые версии\n\n{minor}: исправления.\n"


class CheckVersion(unittest.TestCase):
    def setUp(self) -> None:
        scene = tempfile.TemporaryDirectory(prefix="min-check-version-")
        self.addCleanup(scene.cleanup)
        self.tree = Path(scene.name)
        self.write("0.1.0")

    def write(self, v: str, unreleased: str = "") -> None:
        minor = v.rsplit(".", 1)[0]
        for name, text in {
            "Cargo.toml": CARGO.format(v=v),
            "Cargo.lock": LOCK.format(v=v),
            "CHANGELOG.md": CHANGELOG.format(v=v, unreleased=unreleased),
            "README.md": README,
            "README.ru.md": README,
            "rust-toolchain.toml": '[toolchain]\nchannel = "1.97.1"\n',
            "deploy/Containerfile": "ARG RUST_VERSION=1.97.1\nFROM rust\n",
            "CONTRIBUTING.md": "Fast.\n",
            "CONTRIBUTING.ru.md": "Быстро.\n",
            "ROADMAP.md": "Where.\n",
            "ROADMAP.ru.md": "Куда.\n",
            "site/index.html": "<p>Min</p>\n",
            "SECURITY.md": SECURITY.format(minor=minor),
            "SECURITY.ru.md": SECURITY_RU.format(minor=minor),
        }.items():
            (self.tree / name).parent.mkdir(exist_ok=True)
            (self.tree / name).write_text(text)

    def edit(self, name: str, old: str, new: str) -> None:
        text = (self.tree / name).read_text()
        self.assertIn(old, text)
        (self.tree / name).write_text(text.replace(old, new))

    def run_it(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(self.tree), *args],
            env=ENV, capture_output=True, text=True,
        )

    def assert_ok(self, *args: str) -> None:
        result = self.run_it(*args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_red(self, word: str, *args: str) -> None:
        result = self.run_it(*args)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(word, result.stderr)
        self.assertEqual(len(result.stderr.strip().splitlines()), 1, result.stderr)

    def test_a_tree_that_agrees_passes(self) -> None:
        self.assert_ok()
        self.assert_ok("--release", "--tag", "v0.1.0")

    def test_a_bump_that_left_the_changelog_behind(self) -> None:
        self.edit("CHANGELOG.md", "[0.1.0]", "[0.0.21]")
        self.assert_red("CHANGELOG.md")

    def test_a_bump_that_left_the_lock_file_behind(self) -> None:
        self.edit("Cargo.lock", '"0.1.0"', '"0.0.21"')
        self.assert_red("min-node")

    def test_a_raised_toolchain_that_left_the_node_image_behind(self) -> None:
        self.edit("rust-toolchain.toml", "1.97.1", "1.97.2")
        self.assert_red("deploy/Containerfile")

    def test_versions_go_down_the_changelog(self) -> None:
        self.edit("CHANGELOG.md", "[0.0.20]", "[0.2.0]")
        self.assert_red("0.2.0")

    def test_unreleased_stays_on_top(self) -> None:
        self.edit("CHANGELOG.md", "## [Unreleased]\n", "")
        self.assert_red("Unreleased")

    def test_a_number_android_cannot_carry(self) -> None:
        self.write("0.1.100")
        self.assert_red("versionCode")

    def test_work_after_a_release_waits_under_unreleased(self) -> None:
        self.write("0.1.0", unreleased="\n- new\n")
        self.assert_ok()
        self.assert_red("Unreleased", "--release", "--tag", "v0.1.0")

    def test_an_internal_number_is_not_released(self) -> None:
        self.write("0.0.21")
        self.assert_ok()
        self.assert_red("internal", "--release", "--tag", "v0.0.21")

    def test_the_tag_is_the_version(self) -> None:
        self.assert_red("v0.1.1", "--release", "--tag", "v0.1.1")

    def test_a_supported_version_is_named_in_both_languages(self) -> None:
        for name in ("SECURITY.md", "SECURITY.ru.md"):
            with self.subTest(name):
                self.write("0.1.0")
                self.edit(name, "0.1:", "None yet:")
                self.assert_red(name, "--release", "--tag", "v0.1.0")

    def test_both_readmes_say_where_to_download(self) -> None:
        for name in ("README.md", "README.ru.md"):
            with self.subTest(name):
                self.write("0.1.0")
                self.edit(name, "releases/latest", "nowhere")
                self.assert_red(name, "--release", "--tag", "v0.1.0")

    def test_a_text_that_still_says_there_is_no_release(self) -> None:
        self.edit("CHANGELOG.md", "# Changelog\n", "# Changelog\n\nThere has been no\nrelease yet.\n")
        self.assert_ok()
        self.assert_red("no release yet", "--release", "--tag", "v0.1.0")
        self.write("0.1.0")
        self.edit("site/index.html", "Min", "Pre-release · no published builds")
        self.assert_red("site/index.html", "--release", "--tag", "v0.1.0")

    def test_an_earlier_release_without_its_tag(self) -> None:
        self.write("0.2.0")
        self.edit("CHANGELOG.md", "[0.0.20]", "[0.1.0]")
        git = ["git", "-C", str(self.tree), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run([*git, "init", "-q"], env=ENV, check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "--no-verify", "-m", "x"], env=ENV, check=True)
        self.assert_red("v0.1.0", "--release")
        subprocess.run([*git, "tag", "v0.1.0"], env=ENV, check=True)
        self.assert_ok("--release")


if __name__ == "__main__":
    unittest.main()
