#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tap Compose UI on an emulator by text, never by screenshot pixels.

usage: ui.py <serial> dump | tap <text> | tapdesc <content-desc> | tapsub <substring>

Coordinates come from `uiautomator dump` bounds (the screenshot is scaled,
AGENTS.md §Gotchas). Exit 1 when the element is not on screen.
"""
import re, subprocess, sys
ADB = "/home/user/Android/Sdk/platform-tools/adb"
s, cmd = sys.argv[1], sys.argv[2]
arg = sys.argv[3] if len(sys.argv) > 3 else None
subprocess.run([ADB, "-s", s, "shell", "uiautomator", "dump", "/sdcard/u.xml"], capture_output=True)
x = subprocess.run([ADB, "-s", s, "exec-out", "cat", "/sdcard/u.xml"], capture_output=True, text=True).stdout
nodes = []
for m in re.finditer(r"<node ([^>]*?)/?>", x):
    a = dict(re.findall(r'([\w-]+)="([^"]*)"', m.group(1)))
    nodes.append(a)
def center(b):
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", b))
    return (x1 + x2) // 2, (y1 + y2) // 2
if cmd == "dump":
    for a in nodes:
        if a.get("text") or a.get("content-desc") or a.get("clickable") == "true":
            print(f"{a.get('bounds')} c={a.get('clickable')} t={a.get('text')!r} d={a.get('content-desc')!r}")
    sys.exit(0)
key = {"tap": "text", "tapdesc": "content-desc", "tapsub": "text"}[cmd]
for a in nodes:
    v = a.get(key, "")
    if (v == arg) if cmd != "tapsub" else (arg in v):
        X, Y = center(a["bounds"])
        subprocess.run([ADB, "-s", s, "shell", "input", "tap", str(X), str(Y)])
        print(f"tapped {arg!r} at {X},{Y}")
        sys.exit(0)
print(f"NOT FOUND {arg!r}")
sys.exit(1)
