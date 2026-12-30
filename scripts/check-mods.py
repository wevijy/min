#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every `mod X;` must have its file IN THE GIT INDEX, not merely on disk.

Why this exists: `git commit -- <path>` only commits the paths you name, so a
new file that a module declaration depends on can stay untracked while
everything still builds locally. That is not hypothetical — `pwkdf.rs` sat
outside the repository for four commits (fixed on 2026-08-21), and every commit
in between was unbuildable for anyone else. This project commits with explicit
paths on purpose, because the git index is shared across worktrees, so the
class will keep coming back.

Compiles nothing; runs in well under a second.

    scripts/check-mods.py            check the index
    scripts/check-mods.py <rev>      check a commit (useful for bisecting)
"""
import os
import re
import subprocess
import sys

DECL = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", re.M)


def blobs(rev: str | None) -> tuple[dict[str, str], int]:
    """`{path: oid}` for the index (`rev is None`) or for a commit.

    The list and the content must come from ONE source. Previously the list
    was taken from the index while the file text was read from disk — and on `git commit --
    <paths>` (and this project commits only that way) the hook got a temporary index
    WITHOUT other staged files, yet saw their `mod` declarations on disk. The result:
    33 false rejections of a file that was present in the real index. Hence the oids:
    what is listed is what is read.
    """
    if rev:
        cmd = ["git", "ls-tree", "-r", rev]
    else:
        cmd = ["git", "ls-files", "-s"]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        print(out.stderr.strip(), file=sys.stderr)
        return {}, 2
    found: dict[str, str] = {}
    for line in out.stdout.split("\n"):
        if not line:
            continue
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) < 3:
            continue
        found[path] = parts[2]
    return found, 0


def read_all(paths: list[str], oids: dict[str, str]) -> dict[str, str]:
    """Content of the listed paths via one `git cat-file --batch`."""
    if not paths:
        return {}
    # Strictly BYTES: `size` in the header is bytes, while comments here may be non-ASCII,
    # so in UTF-8 the length in characters is smaller. Slicing a str by the byte length
    # means drifting apart on the very first non-ASCII file.
    proc = subprocess.run(
        ["git", "cat-file", "--batch"],
        input=("\n".join(oids[p] for p in paths) + "\n").encode(),
        capture_output=True,
    )
    texts: dict[str, str] = {}
    pos = 0
    body = proc.stdout
    for path in paths:
        nl = body.find(b"\n", pos)
        if nl < 0:
            break
        header = body[pos:nl].split()
        if len(header) < 3:
            break
        size = int(header[2])
        texts[path] = body[nl + 1 : nl + 1 + size].decode("utf-8", errors="replace")
        pos = nl + 1 + size + 1
    return texts


def main() -> int:
    rev = sys.argv[1] if len(sys.argv) > 1 else None
    oids, rc = blobs(rev)
    if rc:
        return rc
    tracked = set(oids)
    sources = sorted(f for f in tracked if f.endswith(".rs"))
    texts = read_all(sources, oids)

    bad = []
    for path in sources:
        directory = os.path.dirname(path)
        stem = os.path.splitext(os.path.basename(path))[0]
        # lib.rs/main.rs/mod.rs own their directory; foo.rs owns foo/.
        #
        # Plus its OWN crate root for every file lying directly in tests/,
        # examples/, benches/ or src/bin/: cargo builds each of them
        # as a separate crate, so `mod common;` inside tests/foo.rs is looked up
        # in tests/common.rs (or tests/common/mod.rs), NOT in tests/foo/.
        # Without this branch the guard fired falsely exactly on the shared
        # integration-test module — and blocked commits for both sessions
        # (caught 2026-08-23 on `crates/min-node/tests/common/mod.rs`).
        is_crate_root_dir = os.path.basename(directory) in ("tests", "examples", "benches") or (
            directory.endswith(os.path.join("src", "bin"))
        )
        if stem in ("lib", "main", "mod") or is_crate_root_dir:
            base = directory
        else:
            base = os.path.join(directory, stem)
        src = texts.get(path)
        if src is None:
            continue
        for match in DECL.finditer(src):
            name = match.group(1)
            candidates = (
                os.path.join(base, name + ".rs"),
                os.path.join(base, name, "mod.rs"),
            )
            if any(c in tracked for c in candidates):
                continue
            if rev:
                why = "not in this commit"
            elif any(os.path.exists(c) for c in candidates):
                why = "on disk but NOT in the index"
            else:
                why = "missing entirely"
            bad.append(f"{path}: `mod {name};` — {why}")

    where = rev or "index"
    if bad:
        print(f"check-mods: {where} — {len(bad)} declaration(s) without a tracked file:")
        for line in bad:
            print(f"  {line}")
        print("  fix: git add <the file>, or drop the declaration")
        return 1
    print(f"check-mods: {where} — every declared module has a tracked file")
    return 0


if __name__ == "__main__":
    sys.exit(main())
