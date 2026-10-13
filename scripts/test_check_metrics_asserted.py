#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for the test-code cut of check-metrics-asserted.py.

Run: python3 -m unittest discover -s scripts -p 'test_*.py'

The cut used to take everything after the first `#[cfg(test)]`; a test helper
above production then turned the rest of the file into "tests", and a comment
in production counted as a reader (CHECKERS-FIRST-CFG-TEST-CUTOFF).
"""

import importlib.util
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "check_metrics_asserted", Path(__file__).with_name("check-metrics-asserted.py")
)
check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check)

SAMPLE = """\
#[cfg(test)]
fn past_stamp() -> u8 { b'{' as u8 }

fn handle() {
    let s = "}#[cfg(test)]";
    // production_counter is bumped here
}

#[cfg(test)]
mod tests {
    fn t() { let _ = 1; } // test_counter
}
"""


def test_text(text: str) -> str:
    return "\n".join(text[a:b] for a, b in check.test_spans(text))


class TestSpans(unittest.TestCase):
    def test_production_below_a_test_helper_is_not_test_code(self):
        tests = test_text(SAMPLE)
        self.assertIn("past_stamp", tests)
        self.assertIn("test_counter", tests)
        self.assertNotIn("production_counter", tests)
        self.assertNotIn("fn handle", tests)

    def test_the_first_marker_cut_would_have_caught_production(self):
        # Control: the sample discriminates — the old cut reads production as tests.
        old = SAMPLE[SAMPLE.index(check.TEST_ATTR):]
        self.assertIn("production_counter", old)

    def test_each_span_is_one_item(self):
        spans = check.test_spans(SAMPLE)
        self.assertEqual(len(spans), 2)
        for a, b in spans:
            self.assertTrue(SAMPLE.startswith(check.TEST_ATTR, a))
            self.assertEqual(SAMPLE[b - 1], "}")

    def test_items_ending_in_semicolon_or_comma(self):
        text = "#[cfg(test)]\nmod tests;\nfn f() {}\nstruct S {\n    #[cfg(test)]\n    a: u8,\n    b: u8,\n}\n"
        tests = test_text(text)
        self.assertIn("mod tests;", tests)
        self.assertIn("a: u8,", tests)
        self.assertNotIn("fn f", tests)
        self.assertNotIn("b: u8", tests)

    def test_markers_in_comments_and_raw_strings_open_nothing(self):
        text = '// #[cfg(test)]\nconst A: &str = r#"#[cfg(test)] {"#;\nfn f() {}\n'
        self.assertEqual(check.test_spans(text), [])



class TestFiles(unittest.TestCase):
    """Which whole files count as test code. A named test module moved out of
    line (`#[cfg(test)] mod channel_post_tests;` -> `channel_post_tests.rs`,
    TASK-322) is as much test code as `tests.rs`."""

    def test_out_of_line_test_modules_are_test_code(self):
        for path in [
            "crates/min-node/src/node/tests.rs",
            "crates/min-node/src/handlers/channel_post_tests.rs",
            "crates/min-node/tests/relay_e2e.rs",
        ]:
            self.assertTrue(check.is_test_file(Path(path)), path)

    def test_production_files_are_not(self):
        for path in [
            "crates/min-node/src/relay.rs",
            "crates/min-node/src/contests.rs",
            "crates/min-node/src/tests_helper.rs",
        ]:
            self.assertFalse(check.is_test_file(Path(path)), path)


if __name__ == "__main__":
    unittest.main()
