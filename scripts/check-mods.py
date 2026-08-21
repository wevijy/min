#!/usr/bin/env python3
"""Every `mod X;` must have its file IN THE GIT INDEX, not merely on disk.

Why this exists: `git commit -- <path>` only commits the paths you name, so a
new file that a module declaration depends on can stay untracked while
everything still builds locally. That is not hypothetical — `pwkdf.rs` sat
outside the repository for four commits (fixed in `8317c29`), and every commit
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


def main() -> int:
    rev = sys.argv[1] if len(sys.argv) > 1 else None
    if rev:
        listing = subprocess.run(
            ["git", "ls-tree", "-r", "--name-only", rev], capture_output=True, text=True
        )
        read = lambda f: subprocess.run(  # noqa: E731
            ["git", "show", f"{rev}:{f}"], capture_output=True, text=True
        ).stdout
    else:
        listing = subprocess.run(["git", "ls-files"], capture_output=True, text=True)
        read = lambda f: open(f, encoding="utf-8").read()  # noqa: E731
    if listing.returncode != 0:
        print(listing.stderr.strip(), file=sys.stderr)
        return 2
    tracked = set(listing.stdout.split("\n"))

    bad = []
    for path in (f for f in tracked if f.endswith(".rs")):
        directory = os.path.dirname(path)
        stem = os.path.splitext(os.path.basename(path))[0]
        # lib.rs/main.rs/mod.rs own their directory; foo.rs owns foo/.
        base = directory if stem in ("lib", "main", "mod") else os.path.join(directory, stem)
        try:
            src = read(path)
        except (OSError, UnicodeDecodeError):
            continue
        for match in DECL.finditer(src):
            name = match.group(1)
            candidates = (
                os.path.join(base, name + ".rs"),
                os.path.join(base, name, "mod.rs"),
            )
            if any(c in tracked for c in candidates):
                continue
            on_disk = any(os.path.exists(c) for c in candidates)
            why = "on disk but NOT in the index" if on_disk else "missing entirely"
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
