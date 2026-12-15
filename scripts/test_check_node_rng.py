#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for check-node-rng.py (TASK-767).

Run: python3 -m unittest discover -s scripts -p 'test_*.py'

Each kind of unseeded draw, put into production code, is found; the same
text in a comment, a literal or test code is not; the real tree passes with
its named exceptions, and a site added to or removed from an allowed file is
red. The counts are printed, so a green run shows what it looked at.
"""

import importlib.util
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "check_node_rng", Path(__file__).with_name("check-node-rng.py")
)
check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check)

# One violation of each kind in `check.PATTERNS`.
VIOLATIONS = {
    "rand::rng": "let j = rand::rng().random_range(0..=500);",
    "thread_rng": "let mut r = rand::thread_rng();",
    "rand::random": "let j: u64 = rand::random();",
    "use rand::{..}": "use rand::{random, Rng};",
    "OsRng": "let k = Key::generate(&mut OsRng);",
    "SysRng": "UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut b);",
    "from_os_rng": "let r = StdRng::from_os_rng();",
    "from_entropy": "let r = SmallRng::from_entropy();",
    "getrandom": "getrandom::fill(&mut b).unwrap();",
    "fastrand": "let j = fastrand::u64(..);",
}


def production(line: str) -> str:
    return f"fn tick() {{\n    {line}\n}}\n"


class TestScan(unittest.TestCase):
    def test_every_kind_has_a_violation_sample(self):
        self.assertEqual(set(VIOLATIONS), set(check.PATTERNS))

    def test_each_kind_in_production_is_found(self):
        found = 0
        for kind, line in VIOLATIONS.items():
            hits = check.scan(production(line))
            self.assertIn((kind, 2), hits, f"{kind}: {hits}")
            found += 1
        print(f"\ncheck-node-rng tests: violations found {found} of {len(VIOLATIONS)} kinds")

    def test_the_same_text_outside_production_is_not(self):
        quiet = 0
        for kind, line in VIOLATIONS.items():
            for text in [
                f"// {line}\nfn f() {{}}\n",
                f"/* {line} */\nfn f() {{}}\n",
                f'const DOC: &str = "{line.replace(chr(34), "")}";\n',
                f"#[cfg(test)]\nmod tests {{\n    fn t() {{ {line} }}\n}}\n",
            ]:
                self.assertEqual(check.scan(text), [], f"{kind}: {text!r}")
                quiet += 1
        print(f"\ncheck-node-rng tests: quiet outside production {quiet} of "
              f"{4 * len(VIOLATIONS)}")

    def test_a_seeded_generator_is_not_a_draw(self):
        text = production("let j = rng.random_range(0..=500); let r = StdRng::seed_from_u64(7);")
        self.assertEqual(check.scan(text), [])

    def test_lines_are_counted_after_a_cut_test_item(self):
        text = "#[cfg(test)]\nfn t() {\n    rand::rng();\n}\n" + production(VIOLATIONS["rand::rng"])
        self.assertEqual(check.scan(text), [("rand::rng", 6)])


class TestCompare(unittest.TestCase):
    def test_a_site_beyond_the_allowed_count_is_fresh(self):
        fresh, healed = check.compare({("a.rs", "rand::rng"): [3, 9]},
                                      {("a.rs", "rand::rng"): (1, "id", "x")})
        self.assertEqual([f[:3] for f in fresh], [(("a.rs", "rand::rng"), 2, 1)])
        self.assertEqual(healed, [])

    def test_a_site_in_an_unlisted_file_is_fresh(self):
        fresh, _ = check.compare({("b.rs", "OsRng"): [4]}, {})
        self.assertEqual(len(fresh), 1)

    def test_an_allowed_site_that_went_away_is_healed(self):
        fresh, healed = check.compare({}, {("a.rs", "rand::rng"): (1, "id", "x")})
        self.assertEqual(fresh, [])
        self.assertEqual(healed, [(("a.rs", "rand::rng"), 0, 1)])


class TestTree(unittest.TestCase):
    """Live control: the real tree, with its named exceptions."""

    def test_the_tree_passes_with_its_exceptions(self):
        found, files = check.scan_tree()
        fresh, healed = check.compare(found, check.ALLOWED)
        sites = sum(len(v) for v in found.values())
        print(f"\ncheck-node-rng tests: tree files {files}, draws {sites}, "
              f"allowed {sum(v[0] for v in check.ALLOWED.values())}")
        self.assertGreater(files, 100)
        self.assertGreater(sites, 0, "the exceptions were found, not skipped")
        self.assertEqual((fresh, healed), ([], []))

    def test_an_injected_site_in_the_tree_is_red(self):
        found, _ = check.scan_tree()
        key = ("crates/min-node/src/node/path_retry.rs", "rand::rng")
        found.setdefault(key, []).append(580)
        fresh, _ = check.compare(found, check.ALLOWED)
        self.assertEqual([f[0] for f in fresh], [key])

    def test_crypto_draws_are_exceptions_not_blind_spots(self):
        # The red line holds because these are listed, not because the scan
        # misses them: drop one entry and it is red.
        found, _ = check.scan_tree()
        allowed = dict(check.ALLOWED)
        del allowed[("crates/min-node/src/link/initiator.rs", "rand::rng")]
        fresh, _ = check.compare(found, allowed)
        self.assertEqual([f[0] for f in fresh],
                         [("crates/min-node/src/link/initiator.rs", "rand::rng")])


if __name__ == "__main__":
    unittest.main()
