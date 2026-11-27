# SPDX-License-Identifier: Apache-2.0
"""The security floors of android/build.gradle.kts hold in the locks.

A floor lives in `securityFloors` and is applied at resolution; the lock
files are what ships. A lock rewritten without the floor (or a floor
dropped) would bring the old version back silently — this keeps the two in
step (TASK-603).
"""

import glob
import os
import re
import unittest

TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLOOR = re.compile(r'^\s*"([^"]+)" to "([^"]+)",', re.M)


def parts(version: str) -> list[int]:
    """Numeric parts of a version without its flavor (-android, -jre, .Final)."""
    return [int(p) for p in re.findall(r"\d+", version.split("-")[0])]


def below(version: str, floor: str) -> bool:
    """Whether `version` is under `floor`."""
    have, need = parts(version), parts(floor)
    width = max(len(have), len(need))
    return have + [0] * (width - len(have)) < need + [0] * (width - len(need))


def floors() -> dict[str, str]:
    """`securityFloors` of the root build script: key → floor version."""
    with open(os.path.join(TREE, "android", "build.gradle.kts"), encoding="utf-8") as fh:
        text = fh.read()
    block = text.split("val securityFloors = mapOf(", 1)[1].split("\n)", 1)[0]
    return dict(FLOOR.findall(block))


def locked() -> list[tuple[str, str, str]]:
    """(group, name, version) of every lock line."""
    out = []
    for path in glob.glob(os.path.join(TREE, "android", "**", "gradle.lockfile"), recursive=True):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                coord = line.split("=", 1)[0].strip()
                if coord.count(":") == 2 and not coord.startswith("#"):
                    out.append(tuple(coord.split(":")))
    return out


class SecurityFloors(unittest.TestCase):
    def test_no_lock_line_sits_below_a_security_floor(self):
        rules = floors()
        self.assertIn("com.google.guava:guava", rules, "the guava floor (TASK-603) is gone")
        lines = locked()
        checked = 0
        for group, name, version in lines:
            floor = rules.get(f"{group}:{name}") or rules.get(group)
            if floor is None:
                continue
            checked += 1
            self.assertFalse(below(version, floor), f"{group}:{name}:{version} under its floor {floor}")
        self.assertGreater(checked, 0, f"no lock line of {len(lines)} met a floor")

    def test_the_comparison_sees_an_old_version(self):
        # Live control: the old guava of the release runtime is below the floor.
        self.assertTrue(below("33.3.1-android", "33.7.2-jre"))
        self.assertFalse(below("33.7.2-android", "33.7.2-jre"))
        self.assertTrue(below("4.5.6", "4.5.14"))
        self.assertFalse(below("4.1.138.Final", "4.1.138.Final"))


if __name__ == "__main__":
    unittest.main()
