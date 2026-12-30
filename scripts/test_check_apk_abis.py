#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for check-apk-abis.py (TASK-932).

Run: python3 -m unittest discover -s scripts -p 'test_*.py'
"""

import importlib.util
import tempfile
import unittest
import zipfile
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "check_apk_abis", Path(__file__).with_name("check-apk-abis.py")
)
check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check)

CORE = "libmin_ffi.so"


class TestCheckApkAbis(unittest.TestCase):
    def problems(self, *names: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "app.apk"
            with zipfile.ZipFile(apk, "w") as z:
                for name in names:
                    z.writestr(name, b"x")
            return check.problems(check.libraries(apk))

    def test_abi_without_core_is_red(self):
        found = self.problems(
            f"lib/arm64-v8a/{CORE}",
            "lib/arm64-v8a/libjnidispatch.so",
            f"lib/x86_64/{CORE}",
            "lib/armeabi-v7a/libjnidispatch.so",
        )
        self.assertEqual(len(found), 1)
        self.assertIn("armeabi-v7a", found[0])

    def test_every_abi_with_core_is_green(self):
        self.assertEqual(
            self.problems(f"lib/arm64-v8a/{CORE}", f"lib/x86_64/{CORE}", "classes.dex"), []
        )

    def test_phones_abi_missing_is_red(self):
        found = self.problems(f"lib/x86_64/{CORE}")
        self.assertEqual(len(found), 1)
        self.assertIn("arm64-v8a", found[0])

    def test_apk_without_libraries_is_red(self):
        self.assertTrue(self.problems("classes.dex"))


if __name__ == "__main__":
    unittest.main()
