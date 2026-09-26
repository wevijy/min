#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CVE-проверка Android-зависимостей по базе OSV.

Читает разрешённый граф из `android/**/gradle.lockfile`, а не список прямых
координат из build.gradle.kts: прямых зависимостей 17, разрешается 123, и CVE
обычно прячется именно в транзитивных. Без lock-файлов скрипт падает, а не
проверяет что найдёт — «проверено 17 из 123» читается как «проверено».

Сеть нужна (api.osv.dev), поэтому в offline-цепочку gate.sh не входит.

    scripts/check-maven-cve.py        # 0 = чисто, 1 = находки, 2 = не смог
"""

import glob
import json
import os
import sys
import urllib.error
import urllib.request

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_lockfiles() -> dict[tuple[str, str], set[str]]:
    """Координаты вида group:artifact -> версия, со списком файлов-источников."""
    found: dict[tuple[str, str], set[str]] = {}
    pattern = os.path.join(TREE, "android", "**", "gradle.lockfile")
    for path in glob.glob(pattern, recursive=True):
        rel = os.path.relpath(path, TREE)
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                parts = line.split("=")[0].split(":")
                if len(parts) != 3:
                    continue
                group, artifact, version = parts
                found.setdefault((f"{group}:{artifact}", version), set()).add(rel)
    return found


def query_osv(coords: list[tuple[str, str]]) -> list[dict]:
    payload = {
        "queries": [
            {"package": {"name": name, "ecosystem": "Maven"}, "version": version}
            for name, version in coords
        ]
    }
    request = urllib.request.Request(
        OSV_BATCH,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=90) as response:
        return json.load(response)["results"]


def main() -> int:
    found = read_lockfiles()
    if not found:
        print(
            "check-maven-cve: gradle.lockfile не найден.\n"
            "  Замок включается в android/build.gradle.kts и пишется прогоном:\n"
            "    cd android && ./gradlew assembleDebug --write-locks",
            file=sys.stderr,
        )
        return 2

    coords = sorted(found)
    print(f"check-maven-cve: {len(coords)} координат из {len(set().union(*found.values()))} lock-файлов")

    try:
        results = query_osv(coords)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"check-maven-cve: OSV недоступен ({exc}) — проверка НЕ выполнена", file=sys.stderr)
        return 2

    hits = 0
    for (name, version), result in zip(coords, results):
        ids = [vuln["id"] for vuln in result.get("vulns", [])]
        if not ids:
            continue
        hits += 1
        where = ", ".join(sorted(found[(name, version)]))
        print(f"  CVE  {name}:{version}  ->  {', '.join(ids)}   [{where}]")

    if hits:
        print(f"check-maven-cve: находок {hits}", file=sys.stderr)
        return 1
    print("check-maven-cve: находок 0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
