#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tap Compose UI on a device by text, never by screenshot pixels.

usage: ui.py <serial> <cmd> [arg] [--timeout S] [--any-foreground]

  dump                 every node with text, description or a click handler
  tap <text>           tap the node whose text is <text>
  tapdesc <desc>       tap the node whose content-desc is <desc>
  tapsub <substring>   tap the first node whose text contains <substring>
  has <text>           exit 0 when a node with <text> is on screen
  gone <text>          exit 0 when no node with <text> is on screen
  state <text>         print `on`/`off` of the switch row holding <text>
  toggle <text> on|off set that switch row, then read it back
  row <text>           print the texts of the row holding <text>
  rowhas <text> <ref> [<sub>]  exit 0 when that row has a text matching <ref>
                       (and containing <sub>)
  rows                 print every tappable row with two texts or more, one per line
  count <text>         print how many nodes carry <text>
  resolve <ref>        print what a reference matches (no device needed)
  fg                   print 1 when Min is the top resumed activity, else 0

<text> is either literal text or a resource reference — `@string/net_wifi_title`
or `@plurals/svc_people_nearby`, or several joined by `|` (TASK-821, hook K1). A reference matches the
string in every locale of `android/app/src/main/res/values*/strings.xml`, so a
scene written once runs on an English and a Russian phone. Format arguments
(`%1$d`, `%s`) match any value.

--timeout S polls the screen until the condition holds or S seconds pass
(default 0: one look). --scroll N swipes the screen up to N times while the
element is not found (a row below the fold). Exit 1 when it is not there.

Coordinates come from `uiautomator dump` bounds (the screenshot is scaled,
AGENTS.md §Gotchas).

Personal phones (TASK-821 plan §1.1): before every dump the script checks that
Min is the top resumed activity, and the phone hides the name of any other app
before it answers; when Min is not on top, nothing is dumped and the exit code
is 3. Of a dump only Min's own nodes are kept. Emulator
serials (`emulator-*`) skip the check unless STAND_STRICT_FG=1, so a scene can
tap a system permission dialog there; `--any-foreground` is refused on any
other serial.
"""
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

ADB = os.environ.get("ADB", "/home/user/Android/Sdk/platform-tools/adb")
PKG = "org.min.android"
RES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../android/app/src/main/res")
FMT = re.compile(r"%(?:\d+\$)?[-#+ 0,(]*\d*(?:\.\d+)?([sdfxXc%])")
POLL_S = 1.0


def unescape(raw: str) -> str:
    """Android string-resource text as the app shows it."""
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            out.append({"n": "\n", "t": "\t"}.get(n, n))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def load_locales(res: str = RES) -> dict:
    """`{locale: {"string/name": [text, ...], "plurals/name": [...]}}`."""
    locales = {}
    for d in sorted(os.listdir(res)):
        path = os.path.join(res, d, "strings.xml")
        if not (d == "values" or d.startswith("values-")) or not os.path.isfile(path):
            continue
        table = {}
        for el in ET.parse(path).getroot():
            name = el.get("name")
            if el.tag == "string":
                table[f"string/{name}"] = [unescape("".join(el.itertext()))]
            elif el.tag == "plurals":
                table[f"plurals/{name}"] = [unescape("".join(i.itertext())) for i in el.findall("item")]
        locales["default" if d == "values" else d[len("values-"):]] = table
    return locales


def candidates(ref: str, locales: dict) -> dict:
    """`{locale: [text, ...]}` a reference stands for; a locale without the
    string falls back to the default one, as Android does."""
    key = ref[1:]
    default = locales.get("default", {})
    if key not in default:
        raise KeyError(f"no such resource: {ref}")
    return {loc: table.get(key, default[key]) for loc, table in locales.items()}


def pattern(template: str, whole: bool) -> re.Pattern:
    """A regex for one resource text; format arguments match any value."""
    parts, pos = [], 0
    for m in FMT.finditer(template):
        parts.append(re.escape(template[pos:m.start()]))
        parts.append("%" if m.group(1) == "%" else (r"-?\d+" if m.group(1) == "d" else r".+?"))
        pos = m.end()
    parts.append(re.escape(template[pos:]))
    body = "".join(parts)
    return re.compile(f"^{body}$" if whole else body, re.S)


class Matcher:
    """Literal text or a resource reference, matched whole or as a substring."""

    def __init__(self, arg: str, whole: bool = True, locales: dict = None):
        self.arg, self.whole = arg, whole
        refs = arg.split("|")
        if all(r.startswith("@string/") or r.startswith("@plurals/") for r in refs):
            locales = locales if locales is not None else load_locales()
            self.texts = sorted({t for r in refs for ts in candidates(r, locales).values() for t in ts})
            self.pats = [pattern(t, whole) for t in self.texts]
        else:
            self.texts = [arg]
            self.pats = None

    def __call__(self, value: str) -> bool:
        if value is None:
            return False
        if self.pats is None:
            return value == self.arg if self.whole else self.arg in value
        return any(p.search(value) for p in self.pats)


def bounds(b: str):
    return tuple(map(int, re.findall(r"-?\d+", b)))


def center(b: str):
    x1, y1, x2, y2 = bounds(b)
    return (x1 + x2) // 2, (y1 + y2) // 2


def parse(xml: str, only: str = ""):
    """`[(attrs, parent_index)]` in document order; with `only`, that package's nodes alone."""
    root = ET.fromstring(xml)
    nodes = []

    def walk(el, parent):
        idx = parent
        if el.tag == "node" and only in ("", el.get("package")):
            nodes.append((dict(el.attrib), parent))
            idx = len(nodes) - 1
        for ch in el:
            walk(ch, idx)

    walk(root, None)
    return nodes


def ancestors(nodes, i):
    p = nodes[i][1]
    while p is not None:
        yield p
        p = nodes[p][1]


def adb(serial, *args, **kw):
    return subprocess.run([ADB, "-s", serial, *args], capture_output=True, text=True, **kw)


def min_is_top(records: str) -> bool:
    """Whether the top resumed activity is Min's.

    Android 11 has no `topResumedActivity`; there it is the bare
    `ResumedActivity:` line, which later versions print too, for less.
    """
    lines = [ln.strip() for ln in records.splitlines()]
    top = [ln for ln in lines if ln.startswith("topResumedActivity")]
    top = top or [ln for ln in lines if ln.startswith("ResumedActivity:")]
    return any(f" {PKG}/" in ln for ln in top)


def min_on_top(serial) -> int:
    """1 when Min is on top. The phone hides every other app's name before it answers."""
    keep = (
        f"s/^( *[A-Za-z]*ResumedActivity[=:]).* {PKG}[/].*/\\1 {PKG}\\//p; t; "
        "s/^( *[A-Za-z]*ResumedActivity[=:]).*/\\1 other/p"
    )
    out = adb(serial, "shell", f"dumpsys activity activities | sed -nE '{keep}'").stdout
    return int(min_is_top(out))


DUMP_PATH = "/data/local/tmp/min-ui.xml"


def guarded(serial, any_fg: bool) -> bool:
    if serial.startswith("emulator-"):
        return os.environ.get("STAND_STRICT_FG") == "1" and not any_fg
    return True


def dump(serial, any_fg=False):
    own = guarded(serial, any_fg)
    if own and min_on_top(serial) == 0:
        print("NOT FOREGROUND: Min is not the top activity, nothing dumped")
        sys.exit(3)
    # The dump holds Min's screen (names, message text): keep it out of shared
    # storage, where other apps can read it, and remove it after reading.
    try:
        for _ in range(3):
            adb(serial, "shell", "uiautomator", "dump", DUMP_PATH)
            x = adb(serial, "exec-out", "cat", DUMP_PATH).stdout
            if "<hierarchy" in x:
                return parse(x[x.index("<?xml") if "<?xml" in x else 0:], only=PKG if own else "")
            time.sleep(0.5)
        return []
    finally:
        adb(serial, "shell", "rm", "-f", DUMP_PATH)


def find(nodes, key, m):
    return [i for i, (a, _) in enumerate(nodes) if m(a.get(key))]


def switch_of(nodes, i):
    """The checkable node that holds node i: itself or its nearest ancestor."""
    if nodes[i][0].get("checkable") == "true":
        return i
    return next((p for p in ancestors(nodes, i) if nodes[p][0].get("checkable") == "true"), None)


def same_row(nodes, i):
    """Texts of the row holding node i: the subtree of its nearest clickable
    or checkable ancestor that is not a whole-screen container."""
    _, top, _, bottom = bounds(nodes[0][0]["bounds"]) if nodes else (0, 0, 0, 1)
    screen = max(bottom - top, 1)
    row = None
    for p in ancestors(nodes, i):
        a = nodes[p][0]
        _, y1, _, y2 = bounds(a["bounds"])
        if (a.get("clickable") == "true" or a.get("checkable") == "true") and (y2 - y1) < 0.4 * screen:
            row = p
            break
    if row is None:
        # Not a tappable row (an info line): the texts on the same line.
        _, y1, _, y2 = bounds(nodes[i][0]["bounds"])
        out = []
        for a, _ in nodes:
            t = a.get("text") or a.get("content-desc")
            _, b1, _, b2 = bounds(a["bounds"])
            if t and b1 < y2 and y1 < b2 and (b2 - b1) <= 3 * (y2 - y1):
                out.append(t)
        return out
    out = []
    for j, (a, _) in enumerate(nodes):
        t = a.get("text") or a.get("content-desc")
        if t and (j == row or row in ancestors(nodes, j)):
            out.append(t)
    return out


def tappable_rows(nodes):
    """Joined texts of each tappable node that holds two texts or more and is
    not a whole-screen container: list rows, not tabs or icon buttons."""
    if not nodes:
        return []
    _, top, _, bottom = bounds(nodes[0][0]["bounds"])
    screen = max(bottom - top, 1)
    out = []
    for i, (a, _) in enumerate(nodes):
        if a.get("clickable") != "true":
            continue
        _, y1, _, y2 = bounds(a["bounds"])
        if (y2 - y1) >= 0.4 * screen:
            continue
        texts = [b.get("text") for j, (b, _) in enumerate(nodes)
                 if b.get("text") and (j == i or i in ancestors(nodes, j))]
        if len(texts) >= 2:
            out.append(" | ".join(t.replace("\n", " ") for t in texts))
    return out


def tap(serial, x, y):
    adb(serial, "shell", "input", "tap", str(x), str(y))


def main(argv) -> int:
    args, timeout, any_fg, scrolls = [], 0.0, False, 0
    it = iter(argv)
    for a in it:
        if a == "--timeout":
            timeout = float(next(it))
        elif a == "--scroll":
            scrolls = int(next(it))
        elif a == "--any-foreground":
            any_fg = True
        else:
            args.append(a)
    if len(args) < 2:
        print(__doc__)
        return 2
    s, cmd = args[0], args[1]
    arg = args[2] if len(args) > 2 else None
    if any_fg and not s.startswith("emulator-"):
        print("REFUSED: --any-foreground is for emulators only (personal phones, plan §1.1)")
        return 2
    if cmd == "resolve":
        try:
            per = candidates(arg, load_locales())
        except KeyError as e:
            print(f"NO SUCH RESOURCE {e}")
            return 2
        for loc, ts in per.items():
            print(f"{loc}\t" + "\t".join(repr(t) for t in ts))
        return 0
    if cmd == "fg":
        print(1 if min_on_top(s) else 0)
        return 0
    if cmd == "rows":
        nodes = dump(s, any_fg)
        for line in tappable_rows(nodes):
            print(line)
        return 0
    if cmd == "dump":
        for a, _ in dump(s, any_fg):
            if a.get("text") or a.get("content-desc") or a.get("clickable") == "true":
                print(f"{a.get('bounds')} c={a.get('clickable')} t={a.get('text')!r} d={a.get('content-desc')!r}")
        return 0
    key = "content-desc" if cmd == "tapdesc" else "text"
    try:
        m = Matcher(arg, whole=(cmd != "tapsub"))
        inner = Matcher(args[3]) if cmd == "rowhas" else None
        sub = Matcher(args[4], whole=False) if cmd == "rowhas" and len(args) > 4 else None
    except KeyError as e:
        print(f"NO SUCH RESOURCE {e}")
        return 2
    deadline = time.monotonic() + timeout
    while True:
        nodes = dump(s, any_fg)
        hits = find(nodes, key, m)
        if cmd == "gone" and not hits:
            print(f"gone {arg!r}")
            return 0
        if cmd == "count":
            print(len(hits))
            return 0
        if hits and cmd != "gone":
            a = nodes[hits[0]][0]
            if cmd in ("tap", "tapdesc", "tapsub"):
                X, Y = center(a["bounds"])
                tap(s, X, Y)
                print(f"tapped {arg!r} ({a.get(key)!r}) at {X},{Y}")
                return 0
            if cmd == "has":
                print(f"found {arg!r} as {a.get(key)!r} at {a['bounds']}")
                return 0
            if cmd == "row":
                print("\n".join(same_row(nodes, hits[0])))
                return 0
            if cmd == "rowhas":
                got = [t for t in same_row(nodes, hits[0]) if inner(t) and (sub is None or sub(t))]
                if got:
                    print(f"row {arg!r} has {got[0]!r}")
                    return 0
            if cmd in ("state", "toggle"):
                sw = switch_of(nodes, hits[0])
                if sw is None:
                    print(f"NO SWITCH holds {arg!r}")
                    return 1
                on = nodes[sw][0].get("checked") == "true"
                if cmd == "state":
                    print("on" if on else "off")
                    return 0
                want = len(args) > 3 and args[3] == "on"
                if on == want:
                    print(f"{arg!r} already {'on' if on else 'off'}")
                    return 0
                x1, y1, x2, y2 = bounds(nodes[sw][0]["bounds"])
                # The switch sits at the right edge; the left part may hold an info button.
                tap(s, x2 - 90, (y1 + y2) // 2)
                time.sleep(1.5)
                n2 = dump(s, any_fg)
                h2 = find(n2, key, m)
                sw2 = switch_of(n2, h2[0]) if h2 else None
                now = sw2 is not None and n2[sw2][0].get("checked") == "true"
                print(f"{arg!r} {'on' if now else 'off'}")
                return 0 if now == want else 1
        if not hits and scrolls > 0 and nodes:
            scrolls -= 1
            x1, y1, x2, y2 = bounds(nodes[0][0]["bounds"])
            adb(s, "shell", "input", "swipe", str((x1 + x2) // 2), str(y1 + (y2 - y1) * 7 // 10),
                str((x1 + x2) // 2), str(y1 + (y2 - y1) * 3 // 10), "400")
            time.sleep(1.0)
            continue
        if time.monotonic() >= deadline:
            break
        time.sleep(POLL_S)
    if cmd == "gone":
        print(f"STILL THERE {arg!r}")
    elif cmd == "rowhas" and hits:
        print(f"ROW {arg!r} has no {args[3]!r}")
    else:
        print(f"NOT FOUND {arg!r}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
