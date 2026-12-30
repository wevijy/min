#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every architecture in the APK carries the Min core.

Dependencies ship their native libraries for more architectures than the core
is built for. Android picks one `lib/<abi>/` folder at install time and does
not look inside it, so a folder without `libmin_ffi.so` lets the app install
on a phone where it cannot load the core. `ndk.abiFilters` in
`android/app/build.gradle.kts` keeps such folders out; this check is red when
one comes back, or when the phones' own architecture is missing.

A release build is one APK per architecture; pass them together, and the
phones' architecture has to be in one of them.

    scripts/check-apk-abis.py [path-to-apk ...]    default: the debug APK
"""
import sys
import zipfile
from pathlib import Path

CORE = "libmin_ffi.so"
PHONES = "arm64-v8a"
DEFAULT_APK = (
    Path(__file__).resolve().parent.parent
    / "android/app/build/outputs/apk/debug/app-debug.apk"
)


def libraries(apk: Path) -> dict[str, set[str]]:
    """`{abi: {library file names}}` of an APK."""
    abis: dict[str, set[str]] = {}
    with zipfile.ZipFile(apk) as z:
        for name in z.namelist():
            parts = name.split("/")
            if len(parts) == 3 and parts[0] == "lib":
                abis.setdefault(parts[1], set()).add(parts[2])
    return abis


def problems(build: list[dict[str, set[str]]]) -> list[str]:
    """What is wrong with a build, given `libraries()` of each of its APKs."""
    found = [
        f"lib/{abi}/ has no {CORE}: {', '.join(sorted(libs))}"
        for abis in build
        for abi, libs in sorted(abis.items())
        if CORE not in libs
    ]
    found += ["an APK has no native libraries at all" for abis in build if not abis]
    if not any(PHONES in abis for abis in build):
        found.append(f"no lib/{PHONES}/: the build does not run on phones")
    return found


def main() -> int:
    apks = [Path(arg) for arg in sys.argv[1:]] or [DEFAULT_APK]
    missing = [apk for apk in apks if not apk.is_file()]
    for apk in missing:
        print(f"check-apk-abis: no APK at {apk}", file=sys.stderr)
    if missing:
        return 1
    build = [libraries(apk) for apk in apks]
    found = problems(build)
    for problem in found:
        print(f"check-apk-abis: {problem}", file=sys.stderr)
    for apk, abis in zip(apks, build):
        print(f"check-apk-abis: {len(abis)} ABI(s) in {apk.name}: {', '.join(sorted(abis))}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
