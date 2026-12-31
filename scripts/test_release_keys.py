#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""deploy/release-keys.sh: one passphrase closes and opens all three keys.

Run: python3 scripts/test_release_keys.py
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "release-keys.sh"
KINDS = ("ssh-ed25519", "ssh-rsa", "ml-dsa-65")


def has_ml_dsa() -> bool:
    try:
        said = subprocess.run(["openssl", "list", "-signature-algorithms"], capture_output=True, text=True)
    except FileNotFoundError:
        return False
    return "ML-DSA-65" in said.stdout.upper()


@unittest.skipUnless(has_ml_dsa(), "OpenSSL 3.5 or newer is needed")
class OnePassphrase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.keys = Path(cls.tmp.name) / "keys"
        cls.made = cls.run_script("make", cls.keys, said="four plain words\nfour plain words\n")

    @staticmethod
    def run_script(*args, said: str = "", **env) -> subprocess.CompletedProcess:
        clean = {k: v for k, v in os.environ.items() if not k.startswith("RELEASE_KEYS_")}
        # Without a terminal: a second question would find nobody to ask.
        return subprocess.run([SCRIPT, *map(str, args)], input=said, capture_output=True, text=True,
                              env=clean | env, start_new_session=True, timeout=60)

    def sign(self, name: str, **how) -> tuple[subprocess.CompletedProcess, list[Path]]:
        file = Path(self.tmp.name) / name
        file.write_text("a release\n")
        ran = self.run_script("sign", self.keys, file, **how)
        return ran, [Path(f"{file}.{kind}.sig") for kind in KINDS]

    def test_make_asks_once_and_closes_every_key(self) -> None:
        self.assertEqual(self.made.returncode, 0, self.made.stderr)
        for kind in KINDS:
            opened = subprocess.run(
                ["openssl", "pkey", "-in", self.keys / kind, "-passin", "pass:", "-noout"] if kind == "ml-dsa-65"
                else ["ssh-keygen", "-y", "-P", "", "-f", self.keys / kind], capture_output=True)
            self.assertNotEqual(opened.returncode, 0, f"{kind} opens without the passphrase")

    def test_no_key_is_left_open_when_the_passphrase_cannot_be_handed_over(self) -> None:
        # ssh-keygen that gets no answer goes on with an empty passphrase.
        deaf = Path(self.tmp.name) / "deaf.sh"
        deaf.write_text(SCRIPT.read_text())
        deaf.chmod(0o600)
        made = Path(self.tmp.name) / "open"
        env = os.environ | {"RELEASE_KEYS_PASS": "four plain words"}
        ran = subprocess.run(["bash", deaf, "make", made], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                             env=env, start_new_session=True, timeout=60)
        self.assertNotEqual(ran.returncode, 0)
        self.assertFalse(made.exists(), "keys without a passphrase stayed on the disk")

    def test_sign_asks_once_or_takes_the_variable(self) -> None:
        for name, how in (("asked", {"said": "four plain words\n"}), ("given", {"RELEASE_KEYS_PASS": "four plain words"})):
            ran, sigs = self.sign(name, **how)
            self.assertEqual(ran.returncode, 0, ran.stderr)
            self.assertTrue(all(s.stat().st_size for s in sigs))

    def test_a_wrong_passphrase_signs_nothing(self) -> None:
        ran, sigs = self.sign("wrong", RELEASE_KEYS_PASS="something else")
        self.assertNotEqual(ran.returncode, 0)
        self.assertEqual([s.name for s in sigs if s.exists()], [])

    def test_two_different_answers_make_nothing(self) -> None:
        other = Path(self.tmp.name) / "other"
        ran = self.run_script("make", other, said="one passphrase\nanother one\n")
        self.assertNotEqual(ran.returncode, 0)
        self.assertFalse(other.exists())


if __name__ == "__main__":
    unittest.main()
