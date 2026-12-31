#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every dex method must stay clear of ART's per-method register ceiling.

Why this exists: `FT-QR-STARTCHAT-CRASH` (closed 2026-06-29) was a
`java.lang.VerifyError` — ART rejected `ChatScreenKt` at class-load time with
`[0x18B] copy-cat1 v2<-v256 type=Reference: Composer`. A monolithic
`@Composable` (dozens of `remember`s) had grown past **256 registers** in one
dex method; Jetpack Compose's compiler adds `$composer`/`$changed` registers
plus extra registers per inlined call, so a big composable can cross this
silently, in debug builds only, with a 100% crash on first entry. There is no
CI in this repository and no guard for this class anywhere in its 15
configuration files — this script is that guard.

The limit is a hard ART property, not a style preference, so this checks the
built APK's actual dex, not source line counts: file length is not the
discriminator (`GroupChatScreen` was already 132 registers at ~200 fewer
source lines than `ChatScreen`'s pre-fix ~580). A method can only be measured
after Kotlin/Compose/D8 have all run on it.

Scope: only `org/min/android/*` classes — this project's own code, compiled
fresh by this same Kotlin/Compose/D8 toolchain run that produced the original
crash. AndroidX/Material3 classes are excluded on purpose, not by oversight:
a first full-APK run turned up shipped Material3 methods (e.g.
`TextFieldDefaults.colors-0hiis_0`) already at 268 registers — *above* the
256 figure below — with no known crash reports anywhere. That means register
count alone does not guarantee the `copy-cat1`-class VerifyError; the
original crash was a specific 8-bit-operand instruction encoding hit by
*this app's* inline-heavy Compose codegen pattern, not a universal "any dex
method past N registers explodes" rule. Treating every androidx method above
256 as a finding would be alarms on code this project cannot fix and that
ships fine across the ecosystem — flagging it would just teach people to
ignore the gate. The 256/220/180 numbers below are only trustworthy as a
guard for code built the same way `ChatScreenKt` was.

Thresholds (documented, not guessed):
    FAIL = 220   86% of the 256 hard ceiling. Historical single-composable
                 extraction (the ChatScreen fix) recovered ~25-30 registers,
                 so 220 leaves enough headroom for one more extraction pass
                 before a method actually reaches the crash.
    WARN = 180   Visibility earlier than FAIL, printed but non-failing, so a
                 method trending upward shows up in gate output before it is
                 an emergency.

Does not refactor anything — this is a gate, not a fix. If it fails, the fix
is the established pattern: hoist state, extract the composable's UI into a
private sub-`@Composable` (see `ChatHeader`/`ChatInputBar` for the shape).

Requires a built debug APK (`./gradlew assembleDebug`) and `dexdump` from the
Android SDK build-tools (auto-discovered from `ANDROID_SDK_ROOT`,
`ANDROID_HOME`, or `android/local.properties`'s `sdk.dir` — same three
sources `scripts/gate.sh` already looks at, in the same order).

    scripts/check-compose-registers.py [path-to-apk]
    scripts/check-compose-registers.py --top 30   # print more of the ranking
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

FAIL_THRESHOLD = 220
WARN_THRESHOLD = 180

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_APK = os.path.join(
    REPO_ROOT, "android", "app", "build", "outputs", "apk", "debug", "app-debug.apk"
)

NAME_RE = re.compile(r"^\s*name\s*:\s*'(.*)'\s*$")
REGISTERS_RE = re.compile(r"^\s*registers\s*:\s*(\d+)\s*$")
CLASS_RE = re.compile(r"^\s*Class descriptor\s*:\s*'L(.*);'\s*$")
SCOPE_PREFIX = "org/min/android/"


def sdk_candidates() -> list[str]:
    """Same three sources as `scripts/gate.sh`'s `android_gate`, same order."""
    out = []
    for var in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        v = os.environ.get(var)
        if v:
            out.append(v)
    local_props = os.path.join(REPO_ROOT, "android", "local.properties")
    if os.path.isfile(local_props):
        for line in open(local_props, encoding="utf-8"):
            line = line.strip()
            if line.startswith("sdk.dir="):
                out.append(line.split("=", 1)[1].strip())
    return out


def find_dexdump() -> str | None:
    best = None
    best_key = None
    for sdk in sdk_candidates():
        pattern = os.path.join(sdk, "build-tools", "*", "dexdump")
        for path in glob.glob(pattern):
            version = os.path.basename(os.path.dirname(path))
            key = tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.\-]", version))
            if best is None or key > best_key:
                best, best_key = path, key
    return best


def extract_dex(apk_path: str, workdir: str) -> list[str]:
    with zipfile.ZipFile(apk_path) as z:
        names = [n for n in z.namelist() if re.match(r"classes\d*\.dex$", n)]
        if not names:
            print(f"check-compose-registers: no classes*.dex inside {apk_path}", file=sys.stderr)
            return []
        z.extractall(workdir, members=names)
    return [os.path.join(workdir, n) for n in names]


def methods_in_dex(dexdump: str, dex_path: str) -> list[tuple[str, str, int]]:
    """`[(class_descriptor, method_name, registers)]` for every method with code."""
    out = subprocess.run([dexdump, "-d", dex_path], capture_output=True)
    if out.returncode != 0:
        print(f"check-compose-registers: dexdump failed on {dex_path}:\n{out.stderr.decode('utf-8', errors='replace')}", file=sys.stderr)
        return []
    # dexdump embeds raw string-pool bytes in its disassembly (e.g. non-UTF-8
    # literals some code holds as constants) — replace, don't fail the whole
    # dex over one unreadable byte in an unrelated method.
    methods = []
    cur_class = None
    cur_name = None
    for line in out.stdout.decode("utf-8", errors="replace").splitlines():
        m = CLASS_RE.match(line)
        if m:
            cur_class = m.group(1)
            cur_name = None
            continue
        m = NAME_RE.match(line)
        if m:
            cur_name = m.group(1)
            continue
        m = REGISTERS_RE.match(line)
        if m and cur_class is not None and cur_name is not None:
            if cur_class.startswith(SCOPE_PREFIX):
                methods.append((cur_class, cur_name, int(m.group(1))))
            cur_name = None
    return methods


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("apk", nargs="?", default=DEFAULT_APK)
    ap.add_argument("--top", type=int, default=15, help="how many top methods to print")
    args = ap.parse_args()

    if not os.path.isfile(args.apk):
        print(f"check-compose-registers: no APK at {args.apk} — run ./gradlew assembleDebug first", file=sys.stderr)
        return 2

    dexdump = find_dexdump()
    if not dexdump:
        print("check-compose-registers: no dexdump found under ANDROID_SDK_ROOT/ANDROID_HOME/local.properties sdk.dir", file=sys.stderr)
        return 2

    workdir = tempfile.mkdtemp(prefix="check-compose-registers-")
    try:
        dex_files = extract_dex(args.apk, workdir)
        if not dex_files:
            return 2
        all_methods: list[tuple[str, str, int]] = []
        for dex_path in dex_files:
            all_methods.extend(methods_in_dex(dexdump, dex_path))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    if not all_methods:
        print(f"check-compose-registers: parsed 0 methods under {SCOPE_PREFIX} — dexdump output format may have changed, or the package name moved", file=sys.stderr)
        return 2

    all_methods.sort(key=lambda t: -t[2])
    top = all_methods[: args.top]
    print(f"check-compose-registers: {len(all_methods)} methods across {len(dex_files)} dex file(s), top {len(top)}:")
    for cls, name, regs in top:
        print(f"  {regs:4d}  {cls}.{name}")

    over_fail = [m for m in all_methods if m[2] >= FAIL_THRESHOLD]
    over_warn = [m for m in all_methods if WARN_THRESHOLD <= m[2] < FAIL_THRESHOLD]

    if over_warn:
        print(f"check-compose-registers: WARN — {len(over_warn)} method(s) at {WARN_THRESHOLD}-{FAIL_THRESHOLD - 1} registers (trending toward the ceiling, not failing yet)")

    if over_fail:
        print(
            f"check-compose-registers: FAIL — {len(over_fail)} method(s) at >= {FAIL_THRESHOLD} registers "
            f"(a screen above 256 has crashed as it opened: ART rejected the method). Extract a private sub-@Composable to shed registers.",
            file=sys.stderr,
        )
        return 1

    print(f"check-compose-registers: max {all_methods[0][2]} registers — clear of the {FAIL_THRESHOLD} gate threshold")
    return 0


if __name__ == "__main__":
    sys.exit(main())
