#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""What a program prints is written for the person who reads it.

Task numbers, names of plan items and sections of working notes are for the
readers of the code and stay in its comments. Once they were in what people
see: `min --help` named task numbers, the journal of a node opened its lines
with them, and the bug report of the app carried both. Nobody outside can look
such a name up.

What is read, over every published source (`git ls-files` without the files
marked `export-ignore`):
- Rust: the string literals of production code, except the arguments of
  `debug!` and `trace!`, which are off by default. The help of `min` is made
  from doc comments; the tests of `min-cli` read it as clap prints it;
- Kotlin and Gradle: the string literals of the app, except `Timber.d` and
  `Timber.v`;
- the texts of the app: `res/values*/strings.xml`;
- shell: the lines of code, and the header where the script prints it with
  `sed -n 'A,Bp' "$0"`;
- Python: the string literals, and the docstring where the script prints it;
- `.github/`, `site/` and the page of `viz/`: everything but comments.

A word that only looks like a label (`ML-KEM-1024`, `UTF-8`) goes to `WORDS`; a
whole text with a reason to stay goes to `ALLOWED`. An `ALLOWED` text that is
gone is red too, so the exception cannot outlive it.

Place: `scripts/gate.sh fast`, hence pre-commit, `rust` and `all`;
`scripts/gate.sh texts` runs it alone.
"""
import ast
import bisect
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent

_SPEC = importlib.util.spec_from_file_location(
    "check_metrics_asserted", Path(__file__).with_name("check-metrics-asserted.py")
)
_cut = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_cut)

PATTERNS = {
    "task number": re.compile(r"\bTASK-\d+"),
    "name of a plan item": re.compile(
        r"\b[A-Z][A-Z0-9]*(?:-[A-Z0-9]+[a-z]?)+\b|\b(?:FT|MSGR|PKT)-\w+"
    ),
    "code of a plan item": re.compile(
        # Not `V1`, `VS1` and `M1`: docs/spec defines them.
        r"(?:^|\()(?!VS|[VM]\d)[A-Z]{1,2}\d{1,2}[a-z]?(?:[:)]| [A-Z]\d)"
        r"|^(?![VM])[A-Z]\d{1,2}[a-z]? (?=\w)|\b[A-Z]-S\d\w*| S\d[a-z]?:"
    ),
    "step of a plan": re.compile(
        r"\b(?:Step|Phase|Slice|Wave|Шаг|Фаза|Волна) \d+[a-z]?\b|\bitem \d+\b|\bAC ?#\d"
    ),
    "section of a document": re.compile(r"§"),
    "unpublished document": re.compile(
        r"\bCONTINUITY\b|\bAGENTS\.md|\bCLAUDE\.md|\.claude/|(?<![\w/])(?:plans|tasks)/"
        r"|\bdocs/(?:archive|reviews|rns-diff)/"
    ),
}

# Names of the outside world and of our formats, words in capitals, and what a
# character class of a regular expression looks like; matched whole.
WORDS = re.compile(
    r"ML-(?:KEM|DSA)(?:-\d+)?|(?:SHA|AES|RSA|UTF|BIP|BSD|HKDF|RFC|ISO)-[\w-]+|PQ-LR"
    r"|META-INF|ALL-UNNAMED|UNKNOWN-SOURCE|VERIFY-FAIL|(?:DEBUGSIGNED-)?DO-NOT-DISTRIBUTE"
    r"|A-Za?"
)

# (file, text) -> why it stays.
ALLOWED = {
    ("crates/min-sim/examples/group_msgs_probe.rs", "F6 S3 retry: fan-out repeat"):
        "compared with the message of a `debug!` line, not printed",
    ("crates/min-sim/examples/group_msgs_probe.rs", "F6 add-burst: one burst packet sent"):
        "compared with the message of a `debug!` line, not printed",
}


_OUTSIDE_DOC = re.compile(r"\bdocs/[\w/-]+\.md|\bApache-2\.0 §")


# --- texts of one source: [(line, text)] -------------------------------------

_RUST = re.compile(
    r"""//[^\n]*|/\*|\#\[cfg\(test\)\]
    |(?<![A-Za-z0-9_])(?:br|cr|r)(\#*)"
    |"(?:[^"\\]|\\.)*"
    |'(?:\\[^']+|[^'\\])'
    |[()\[\]{};,]""",
    re.S | re.X,
)
_QUIET_RUST = {"debug!(", "trace!("}
_CALLEE = re.compile(r"([A-Za-z_][\w.]*!?)\s*$")
_CONTINUED = re.compile(r"\\\n\s*")


def _comment_end(text: str, i: int) -> int:
    """The index after the block comment that opens at `i`; they nest."""
    depth = 0
    for m in re.compile(r"/\*|\*/").finditer(text, i):
        depth += 1 if m.group() == "/*" else -1
        if depth == 0:
            return m.end()
    return len(text)


def _opener(text: str, i: int) -> str:
    m = _CALLEE.search(text, max(0, i - 60), i)
    return (m.group(1) if m else "") + text[i]


def _lines(text: str):
    breaks = [m.start() for m in re.finditer("\n", text)]
    return lambda i: bisect.bisect_left(breaks, i) + 1


def rust_texts(text: str) -> list[tuple[int, str]]:
    """String literals of production code, but not those of `debug!`/`trace!`."""
    line = _lines(text)
    out: list[tuple[int, str]] = []
    stack: list[str] = []
    test_at = None  # depth of the `#[cfg(test)]` whose item is being skipped
    i = 0
    while m := _RUST.search(text, i):
        i, tok = m.end(), m.group()
        if tok.startswith("//"):
            continue
        if tok == "/*":
            i = _comment_end(text, m.start())
        elif tok == _cut.TEST_ATTR:
            test_at = len(stack) if test_at is None else test_at
        elif tok[0] in "brc\"" and tok[-1] == '"':
            if tok[0] == '"':
                body = _CONTINUED.sub("", tok[1:-1])
            else:
                end = text.find('"' + m.group(1), m.end())
                end = len(text) if end < 0 else end
                body, i = text[m.end():end], end + 1 + len(m.group(1))
            if test_at is None and not _QUIET_RUST & set(stack):
                out.append((line(m.start()), body))
        elif tok in ("(", "[", "{"):
            stack.append(_opener(text, m.start()))
        elif tok in (")", "]", "}"):
            if stack:
                stack.pop()
            if test_at is not None and (len(stack) < test_at or (len(stack) == test_at and tok == "}")):
                test_at = None
        elif tok in (";", ",") and test_at == len(stack):
            test_at = None
    return out


_KOTLIN = re.compile(r"""//[^\n]*|/\*|`[^`\n]*`|"|'(?:\\u[0-9a-fA-F]{4}|\\.|[^\\'])'|[()\[\]{}]""")
_QUIET_KOTLIN = {"Timber.d(", "Timber.v("}


def _kotlin_string(text: str, i: int, line, out: list) -> int:
    """Add the literal at `i` and those inside its `${...}`; the index after it."""
    raw = text.startswith('"""', i)
    j = start = i + (3 if raw else 1)
    n = len(text)
    while j < n:
        if text.startswith("${", j):
            depth, j = 1, j + 2
            while j < n and depth:
                if text[j] == '"':
                    j = _kotlin_string(text, j, line, out)
                    continue
                depth += {"{": 1, "}": -1}.get(text[j], 0)
                j += 1
        elif raw and text.startswith('"""', j):
            while text.startswith('"', j + 3):
                j += 1
            out.append((line(i), text[start:j]))
            return j + 3
        elif not raw and text[j] in '"\n':
            out.append((line(i), text[start:j]))
            return j + 1
        else:
            j += 2 if text[j] == "\\" and not raw else 1
    return n


def kotlin_texts(text: str) -> list[tuple[int, str]]:
    """String literals, but not those of `Timber.d`/`Timber.v`."""
    line = _lines(text)
    out: list[tuple[int, str]] = []
    stack: list[str] = []
    i = 0
    while m := _KOTLIN.search(text, i):
        i, tok = m.end(), m.group()
        if tok == "/*":
            i = _comment_end(text, m.start())
        elif tok == '"':
            found: list[tuple[int, str]] = []
            i = _kotlin_string(text, m.start(), line, found)
            if not _QUIET_KOTLIN & set(stack):
                out += found
        elif tok in "([{":
            stack.append(_opener(text, m.start()))
        elif tok in ")]}" and stack:
            stack.pop()
    return out


def _blank(text: str, pattern: str) -> str:
    """`text` without what matches; line breaks stay."""
    return re.sub(pattern, lambda m: "\n" * m.group().count("\n"), text, flags=re.S | re.M)


def markup_texts(text: str) -> list[tuple[int, str]]:
    """Lines without comments: HTML and XML ones, those of a script or a style
    inside, and `#` lines of YAML (a `#` heading of Markdown has a space)."""
    body = _blank(text, r"<!--.*?-->|/\*.*?\*/|^\s*//[^\n]*")
    return [(k, s.strip()) for k, s in enumerate(body.split("\n"), 1) if s.strip()]


def yaml_texts(text: str) -> list[tuple[int, str]]:
    body = _blank(text, r"(?:^|(?<=\s))#[^\n]*")
    return [(k, s.strip()) for k, s in enumerate(body.split("\n"), 1) if s.strip()]


_HEADER = re.compile(r"""sed -n '(\d+),(\d+)p' "?\$0""")


def shell_texts(text: str) -> list[tuple[int, str]]:
    """Lines of code without comments, and the header the script prints."""
    lines = text.split("\n")
    shown = set()
    for a, b in _HEADER.findall(text):
        shown |= set(range(int(a), int(b) + 1))
    out = []
    for k, s in enumerate(lines, 1):
        if k in shown:
            out.append((k, s.lstrip("# ")))
            continue
        code = s.strip()
        if code.startswith("#"):
            continue
        # A comment after the code: a ` #` outside quotes.
        for m in re.finditer(r"\s#\s", code):
            head = code[: m.start()]
            if head.count('"') % 2 == 0 and head.count("'") % 2 == 0:
                code = head
                break
        if code:
            out.append((k, code))
    return out


def python_texts(text: str) -> list[tuple[int, str]]:
    """String literals, and the module docstring where it is printed: whole, or
    its first line where only that one is."""
    module = ast.parse(text)
    docs = set()
    for node in ast.walk(module):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            first = node.body[0] if node.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docs.add(first.value)
    out = [
        (node.lineno, node.value)
        for node in ast.walk(module)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node not in docs
    ]
    uses = text.count("__doc__")
    if uses and (doc := ast.get_docstring(module, clean=False)):
        short = uses == text.count("__doc__.splitlines()[0]")
        out += enumerate(doc.split("\n")[: 1 if short else None], module.body[0].lineno)
    return out


# --- the tree ----------------------------------------------------------------

def reader(path: str):
    """How the texts of this file are read; None when it prints nothing."""
    p = Path(path)
    if path.startswith((".github/", "site/", "viz/")) and p.suffix != ".py":
        if p.suffix in (".yml", ".yaml"):
            return yaml_texts
        return markup_texts if p.suffix in (".md", ".html") else None
    if re.search(r"/res/values[^/]*/strings\.xml$", path):
        return markup_texts
    if p.suffix == ".rs":
        return None if _cut.is_test_file(p) else rust_texts
    if p.suffix in (".kt", ".kts"):
        return None if re.search(r"/src/(?:test|androidTest)/", path) else kotlin_texts
    if p.suffix == ".sh" or path.startswith(".githooks/"):
        return shell_texts
    if p.suffix == ".py":
        # This file holds the labels it looks for.
        return None if p.name.startswith("test_") or p.name == Path(__file__).name else python_texts
    return None


def published(root: Path) -> list[str]:
    """Tracked files that go into the public copy. There `.gitattributes` is
    absent, and so are the files it names."""
    def git(*args: str, stdin: str | None = None) -> str:
        return subprocess.run(["git", "-C", str(root), *args], input=stdin,
                              capture_output=True, text=True, check=True).stdout
    files = [f for f in git("ls-files", "-z").split("\0") if f and reader(f)]
    marks = git("check-attr", "-z", "--stdin", "export-ignore", stdin="\0".join(files)).split("\0")
    hidden = {marks[k] for k in range(0, len(marks) - 2, 3) if marks[k + 2] == "set"}
    return [f for f in files if f not in hidden]


def labels(text: str) -> list[tuple[str, str]]:
    """(kind, label) of everything in `text` that only we can look up."""
    found = []
    for kind, pattern in PATTERNS.items():
        for m in pattern.finditer(text):
            if kind == "name of a plan item" and (
                WORDS.fullmatch(m.group()) or m.group().startswith("TASK-")
            ):
                continue
            # A section of a document the reader has.
            if kind == "section of a document" and _OUTSIDE_DOC.search(text):
                continue
            found.append((kind, m.group()))
    return found


def scan_tree(root: Path = TREE) -> tuple[list, dict, dict]:
    """Labels found, files and texts read by kind of source, allowed texts met."""
    hits, count, met = [], {}, set()
    for path in published(root):
        file = root / path
        if not file.is_file():  # deleted in the working tree, not committed yet
            continue
        read = reader(path)
        texts = read(file.read_text(encoding="utf-8", errors="replace"))
        files, total = count.get(read.__name__, (0, 0))
        count[read.__name__] = (files + 1, total + len(texts))
        for line, text in texts:
            if (path, text) in ALLOWED:
                met.add((path, text))
                continue
            for kind, label in labels(text):
                hits.append((path, line, kind, label, text))
    return hits, count, met


# Fewer files than this means the walk is broken, not that the tree is clean.
FLOOR = {"rust_texts": 200, "kotlin_texts": 200, "shell_texts": 20,
         "python_texts": 20, "markup_texts": 4, "yaml_texts": 1}


def main() -> int:
    hits, count, met = scan_tree()
    for name, floor in FLOOR.items():
        if count.get(name, (0, 0))[0] < floor:
            sys.exit(f"check-printed-text: {name} read {count.get(name, (0, 0))[0]} files, "
                     f"at least {floor} expected: the walk is broken, the check is invalid")
    print("check-printed-text: " + ", ".join(
        f"{name.removesuffix('_texts')} {texts} texts in {files} files"
        for name, (files, texts) in sorted(count.items())))
    for path, line, kind, label, text in hits:
        around = max(0, text.find(label) - 30)
        print(f"check-printed-text: {path}:{line}: {kind} \"{label}\" in a text people see: "
              f"{text[around:around + 100]!r}", file=sys.stderr)
    gone = sorted(set(ALLOWED) - met)
    for path, text in gone:
        print(f"check-printed-text: {path}: the allowed text {text[:60]!r} is gone, "
              f"remove its ALLOWED entry", file=sys.stderr)
    if hits:
        print(f"check-printed-text: {len(hits)} labels. Say it in words, or move the label to a "
              f"comment beside the text", file=sys.stderr)
    if hits or gone:
        return 1
    print("check-printed-text: no label only we can look up")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
