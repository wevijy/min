#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every published source file carries an SPDX licence header.

Scope is what the public snapshot ships: code files in the git INDEX minus
those marked `export-ignore` in `.gitattributes` (the same attribute
`scripts/make-public-snapshot.sh` asks). Content comes from the index blobs,
not the disk, for the reason `check-mods.py` gives: under `git commit --
<paths>` the hook sees a temporary index, and the disk may hold other
sessions' files.

The header must sit on the first line, or on the second after a shebang.

    scripts/check-spdx.py         check the index
    scripts/check-spdx.py --fix   add the header to files that lack it (disk)
"""
import subprocess
import sys

HEADER = "SPDX-License-Identifier: Apache-2.0"
COMMENT = {".rs": "//", ".kt": "//", ".kts": "//", ".sh": "#", ".py": "#"}


def git(*args: str, stdin: str | None = None) -> str:
    out = subprocess.run(["git", *args], input=stdin, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"check-spdx: git {' '.join(args)} failed: {out.stderr.strip()}")
    return out.stdout


def published_sources() -> dict[str, str]:
    """`{path: oid}` of indexed code files that the snapshot publishes."""
    entries = {}
    for line in git("ls-files", "-s").splitlines():
        meta, path = line.split("\t", 1)
        if any(path.endswith(ext) for ext in COMMENT):
            entries[path] = meta.split()[1]
    attrs = git("check-attr", "--cached", "--stdin", "export-ignore", stdin="\n".join(entries))
    for line in attrs.splitlines():
        path, _, value = line.rsplit(": ", 2)
        if value == "set":
            entries.pop(path, None)
    return entries


def has_header(text: str) -> bool:
    lines = text.splitlines()[:2]
    if lines and lines[0].startswith("#!"):
        lines = lines[1:]
    return bool(lines) and HEADER in lines[0]


def add_header(path: str) -> None:
    comment = COMMENT[next(ext for ext in COMMENT if path.endswith(ext))]
    with open(path, encoding="utf-8") as f:
        text = f.read()
    header = f"{comment} {HEADER}\n"
    if text.startswith("#!"):
        first, _, rest = text.partition("\n")
        text = f"{first}\n{header}{rest}"
    else:
        text = header + text
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def main() -> int:
    sources = published_sources()
    missing = []
    for path, oid in sorted(sources.items()):
        if not has_header(git("cat-file", "blob", oid)):
            missing.append(path)
    if "--fix" in sys.argv[1:]:
        for path in missing:
            add_header(path)
        print(f"check-spdx: header added to {len(missing)} of {len(sources)} files")
        return 0
    if missing:
        print(f"check-spdx: FAIL — {len(missing)} of {len(sources)} published sources lack '{HEADER}':")
        for path in missing[:20]:
            print(f"  {path}")
        if len(missing) > 20:
            print(f"  … and {len(missing) - 20} more")
        return 1
    print(f"check-spdx: {len(sources)} published sources — every one carries the header")
    return 0


if __name__ == "__main__":
    sys.exit(main())
