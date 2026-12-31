#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Comments in the code are in English, the names of buttons in them too.

People who do not read Russian work on this code. The app speaks both
languages, and a comment that quotes a button takes the English text from
`res/values/strings.xml`. Strings are left alone: tests feed the program
Russian names, and the installer of a node speaks both languages.

Place: `scripts/gate.sh fast`, hence pre-commit, `rust` and `all`;
`scripts/gate.sh comments` runs it alone.
"""
import ast
import io
import re
import subprocess
import sys
import tokenize
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent
RUSSIAN = re.compile("[а-яёА-ЯЁ]")
# Fewer files than this means the walk is broken, not that the tree is clean.
FLOOR = 800

# A string is matched first, so what looks like a comment inside it is not one.
_SLASH = re.compile(
    r'''r(?P<h>\#*)"[\s\S]*?"(?P=h)|"""[\s\S]*?"""|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[^']+|[^'\\\n])'
    |(?P<c>//[^\n]*|/\*[\s\S]*?\*/)''', re.X)
_HASH = re.compile(r'''"(?:\\[\s\S]|[^"\\])*"|'[^']*'|(?P<c>(?:^|(?<=\s))\#[^\n]*)''', re.M)
_MARKUP = re.compile(r"(?P<c><!--[\s\S]*?-->)")
_BY_SUFFIX = {
    **dict.fromkeys((".rs", ".kt", ".kts", ".js", ".mjs", ".ts", ".css", ".java"), _SLASH),
    **dict.fromkeys((".sh", ".yml", ".yaml", ".toml", ".pro", ".properties"), _HASH),
    **dict.fromkeys((".xml", ".html"), _MARKUP),
}


def is_read(path: str) -> bool:
    return ".ru." not in path and (path.endswith(".py") or Path(path).suffix in _BY_SUFFIX)


def _python(text: str):
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.COMMENT:
            yield tok.start[0], tok.string
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            first = node.body[0] if node.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) \
                    and isinstance(first.value.value, str):
                yield first.lineno, first.value.value


def russian(path: str, text: str) -> list[tuple[int, str]]:
    """(line, text) of every comment line with a Russian letter in it."""
    if path.endswith(".py"):
        found = _python(text)
    else:
        found = ((text.count("\n", 0, m.start("c")) + 1, m["c"])
                 for m in _BY_SUFFIX[Path(path).suffix].finditer(text) if m["c"])
    return sorted((line + k, s.strip()) for line, comment in found
                  for k, s in enumerate(comment.split("\n")) if RUSSIAN.search(s))


def published(root: Path) -> list[str]:
    """Tracked sources that go into the public copy."""
    def git(*args: str, stdin: str | None = None) -> str:
        return subprocess.run(["git", "-C", str(root), *args], input=stdin,
                              capture_output=True, text=True, check=True).stdout
    files = [f for f in git("ls-files", "-z").split("\0") if f and is_read(f)]
    marks = git("check-attr", "-z", "--stdin", "export-ignore", stdin="\0".join(files)).split("\0")
    hidden = {marks[k] for k in range(0, len(marks) - 2, 3) if marks[k + 2] == "set"}
    return [f for f in files if f not in hidden]


def scan_tree(root: Path = TREE) -> tuple[list[tuple[str, int, str]], int]:
    """Russian comment lines, and how many files were read."""
    hits, files = [], 0
    for path in published(root):
        if not (root / path).is_file():  # deleted in the working tree, not committed yet
            continue
        files += 1
        text = (root / path).read_text(encoding="utf-8", errors="replace")
        hits += [(path, line, s) for line, s in russian(path, text)]
    return hits, files


def main() -> int:
    hits, files = scan_tree()
    if files < FLOOR:
        sys.exit(f"check-comment-language: {files} files read, at least {FLOOR} expected: "
                 f"the walk is broken, the check is invalid")
    for path, line, text in hits:
        print(f"check-comment-language: {path}:{line}: {text[:120]}", file=sys.stderr)
    if hits:
        print(f"check-comment-language: {len(hits)} lines. Comments are in English; a button is "
              f"called as in res/values/strings.xml", file=sys.stderr)
        return 1
    print(f"check-comment-language: {files} files, comments are in English")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
