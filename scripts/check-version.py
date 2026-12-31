#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""One version, and every place that repeats it agrees.

    check-version.py                        every commit (`gate.sh fast`)
    check-version.py --release [--tag TAG]  the commit that becomes a release

The owner is `[workspace.package] version` in Cargo.toml; what the numbers mean
is said at the top of CHANGELOG.md. Every commit is checked because the bump to
0.0.21 left the changelog behind and nobody saw it. Without `--tag` the tags of
earlier releases are looked up in git; CI passes the tag it runs on, since its
checkout has no others.

The Rust toolchain is one too: the server's node is built in an image that names
its own, and the tests must have run on that same compiler.
"""

import argparse
import re
import subprocess
import sys
import tomllib
from pathlib import Path

HEADING = re.compile(r"^## \[(\d+)\.(\d+)\.(\d+)\] — \d{4}-\d\d-\d\d$", re.M)
SUPPORTED = {"SECURITY.md": "Supported versions", "SECURITY.ru.md": "Поддерживаемые версии"}
# Said before the first release and untrue from it on.
NO_RELEASE_YET = {
    "CHANGELOG.md": "There has been no release yet",
    "README.md": "has no published builds",
    "README.ru.md": "не имеет опубликованных сборок",
    "CONTRIBUTING.md": "Min is pre-release",
    "CONTRIBUTING.ru.md": "Min ещё до релиза",
    "ROADMAP.md": "Getting ready for the first release",
    "ROADMAP.ru.md": "Готовим первый выпуск",
    "site/index.html": "no published builds",
}

Version = tuple[int, ...]


def dotted(version: Version) -> str:
    return ".".join(map(str, version))


def read(root: Path, name: str) -> str:
    return (root / name).read_text(encoding="utf-8")


def section(text: str, title: str) -> str:
    """The body under `## title`, up to the next heading of that level."""
    found = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return found[1] if found else ""


def current(root: Path) -> Version:
    said = tomllib.loads(read(root, "Cargo.toml"))["workspace"]["package"]["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", said):
        sys.exit(f"check-version: Cargo.toml: {said!r} is not X.Y.Z")
    return tuple(map(int, said.split(".")))


def sections(root: Path) -> list[Version]:
    return [tuple(map(int, found)) for found in HEADING.findall(read(root, "CHANGELOG.md"))]


def every_commit(root: Path, version: Version) -> list[str]:
    bad = []
    toolchain = tomllib.loads(read(root, "rust-toolchain.toml"))["toolchain"]["channel"]
    if f"ARG RUST_VERSION={toolchain}\n" not in read(root, "deploy/Containerfile"):
        bad.append(f"deploy/Containerfile: RUST_VERSION is not {toolchain}, the one in rust-toolchain.toml")
    if max(version[1:]) > 99:
        bad.append(f"Cargo.toml: {dotted(version)}: Android's versionCode has two digits for each of the last two numbers")
    for package in tomllib.loads(read(root, "Cargo.lock"))["package"]:
        if "source" not in package and package["version"] != dotted(version):
            bad.append(f"Cargo.lock: {package['name']} is {package['version']}, Cargo.toml says {dotted(version)}: run cargo check")
            break
    headings = re.findall(r"^## (.+)$", read(root, "CHANGELOG.md"), re.M)
    if headings[:1] != ["[Unreleased]"]:
        bad.append("CHANGELOG.md: the first section is not [Unreleased]")
    said = sections(root)
    if said[:1] != [version]:
        newest = dotted(said[0]) if said else "none"
        bad.append(f"CHANGELOG.md: the newest version is {newest}, Cargo.toml says {dotted(version)}")
    bad += [
        f"CHANGELOG.md: {dotted(older)} stands under {dotted(newer)}"
        for newer, older in zip(said, said[1:])
        if older >= newer
    ]
    return bad


def release(root: Path, version: Version, tag: str | None) -> list[str]:
    bad = []
    if version < (0, 1, 0):
        bad.append(f"Cargo.toml: {dotted(version)}: 0.0.N are internal builds, the first release is 0.1.0")
    if section(read(root, "CHANGELOG.md"), "[Unreleased]").strip():
        bad.append(f"CHANGELOG.md: [Unreleased] is not empty: its lines belong under {dotted(version)}")
    for name, title in SUPPORTED.items():
        if not re.search(rf"(?<![\d.]){version[0]}\.{version[1]}(?!\d)", section(read(root, name), title)):
            bad.append(f"{name}: «{title}» does not name {version[0]}.{version[1]}")
    for name in ("README.md", "README.ru.md"):
        if "releases/latest" not in read(root, name):
            bad.append(f"{name}: no link to releases/latest, so nobody knows where to download")
    for name, phrase in NO_RELEASE_YET.items():
        if phrase in " ".join(read(root, name).replace("\n>", "\n").split()):
            bad.append(f"{name}: still says «{phrase}»")
    if tag is not None:
        if tag != f"v{dotted(version)}":
            bad.append(f"the tag is {tag}, the version is {dotted(version)}")
        return bad
    git = subprocess.run(["git", "-C", str(root), "tag", "--list", "v*"], check=True, capture_output=True, text=True)
    tags = git.stdout.split()
    return bad + [
        f"v{dotted(old)} has a section in CHANGELOG.md and no tag"
        for old in sections(root)
        if (0, 1, 0) <= old < version and f"v{dotted(old)}" not in tags
    ]


def main() -> int:
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args.add_argument("--release", action="store_true")
    args.add_argument("--tag")
    asked = args.parse_args()
    version = current(asked.root)
    bad = every_commit(asked.root, version)
    if asked.release:
        bad += release(asked.root, version, asked.tag)
    for line in bad:
        print(f"check-version: {line}", file=sys.stderr)
    if not bad:
        print(f"check-version: {dotted(version)}{', ready to release' if asked.release else ''}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
