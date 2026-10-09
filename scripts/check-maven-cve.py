#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CVE check of the Android dependencies against the OSV database.

Reads the resolved graph from `android/**/gradle.lockfile`, not the list of direct
coordinates from build.gradle.kts: there are 17 direct dependencies, 123 resolve, and a CVE
usually hides in the transitive ones. Without lock files the script fails rather than
checking whatever it finds — "checked 17 of 123" reads as "checked".

It needs the network (api.osv.dev), so it is not part of the offline gate.sh chain.

    scripts/check-maven-cve.py        # 0 = clean, 1 = findings, 2 = could not check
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
    """Coordinates of the form group:artifact -> version, with the list of source files."""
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
            "check-maven-cve: gradle.lockfile not found.\n"
            "  Locking is enabled in android/build.gradle.kts and written by running:\n"
            "    cd android && ./gradlew assembleDebug --write-locks",
            file=sys.stderr,
        )
        return 2

    coords = sorted(found)
    print(f"check-maven-cve: {len(coords)} coordinates from {len(set().union(*found.values()))} lock files")

    try:
        results = query_osv(coords)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"check-maven-cve: OSV unavailable ({exc}) — the check was NOT performed", file=sys.stderr)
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
        print(f"check-maven-cve: findings {hits}", file=sys.stderr)
        return 1
    print("check-maven-cve: findings 0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
