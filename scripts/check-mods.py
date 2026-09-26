#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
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


def blobs(rev: str | None) -> tuple[dict[str, str], int]:
    """`{путь: oid}` для индекса (`rev is None`) либо для коммита.

    Список и содержимое обязаны приходить из ОДНОГО источника. Раньше список
    брался из индекса, а текст файла читался с диска — и при `git commit --
    <пути>` (а этот проект коммитит только так) хук получал временный индекс
    БЕЗ чужих staged-файлов, но с диска видел их `mod`-объявления. Итог —
    33 ложных отказа на файле, который в настоящем индексе лежал. Отсюда oid'ы:
    что перечислено, то и читается.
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
    """Содержимое перечисленных путей одним `git cat-file --batch`."""
    if not paths:
        return {}
    # Строго БАЙТЫ: `size` в заголовке — байты, а комментарии здесь русские,
    # то есть в UTF-8 длина в символах меньше. Резать str по байтовой длине
    # значит разъехаться на первом же не-ASCII файле.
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
        # Плюс СВОЙ crate root у каждого файла, лежащего прямо в tests/,
        # examples/, benches/ или src/bin/: cargo собирает каждый из них
        # отдельным крейтом, поэтому `mod common;` внутри tests/foo.rs ищется
        # в tests/common.rs (или tests/common/mod.rs), а НЕ в tests/foo/.
        # Без этой ветки страж давал ложное срабатывание ровно на общем
        # модуле интеграционных тестов — и блокировал коммиты обеим сессиям
        # (поймано 2026-08-23 на `crates/min-node/tests/common/mod.rs`).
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
                why = "нет в этом коммите"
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
