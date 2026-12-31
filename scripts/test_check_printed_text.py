#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for check-printed-text.py.

Run: python3 -m unittest discover -s scripts -p 'test_*.py'

A label of every kind is found in a text each kind of source prints, and not in
its comments, debug lines and tests; words that only look like one are left
alone; the real tree is clean. The counts are printed, so a green run shows
what it looked at.
"""

import importlib.util
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "check_printed_text", Path(__file__).with_name("check-printed-text.py")
)
check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check)

# One text of each kind in `check.PATTERNS`, most of them once printed.
LABELLED = {
    "task number": ["TASK-458: up to 8 interfaces"],
    "name of a plan item": ["WIDTH-DRIFT: the sizes differ", "MSGR-NOTIFY: missed=2"],
    "code of a plan item": ["F5: not kept", "refused (S2)", "A-S4c2: Link upgraded",
                            "Contact-delete S2: done", "F5 group_inbox_insert failed"],
    "step of a plan": ["listen, Step 1c", "the node id, item 6", "see AC#1"],
    "section of a document": ["not verified (§3.8.2)"],
    "unpublished document": ["see plans/node.md", "read AGENTS.md first"],
}
PLAIN = [
    "ML-KEM-1024 and ML-DSA-65 keys", "SHA-256 of a UTF-8 text", "a BIP-39 phrase",
    "VS1: the commit's sender is not a member", "M2 part A", "HTTP: 404 (GET)",
    "MIT, BSD and Apache-2.0 §4", "docs/sim-coverage-matrix.md (§2 table)",
    "app/build/tasks/list", "^[A-Za-z0-9_-]+$",
]


def found(texts) -> list[str]:
    return [label for _, text in texts for _, label in check.labels(text)]


class TestLabels(unittest.TestCase):
    def test_every_kind_is_found(self):
        self.assertEqual(set(LABELLED), set(check.PATTERNS))
        for kind, texts in LABELLED.items():
            for text in texts:
                self.assertIn(kind, [k for k, _ in check.labels(text)], text)

    def test_a_word_that_looks_like_a_label_is_not_one(self):
        for text in PLAIN:
            self.assertEqual(check.labels(text), [], text)


class TestSources(unittest.TestCase):
    """What a source prints is read; its comments and debug lines are not."""

    def test_rust(self):
        code = '''
// TASK-1 a comment /* TASK-2 */
fn f() {
    info!(a = g("TASK-10"), "TASK-11: up {}", x);
    debug!("TASK-3: quiet"); trace!(b = h("TASK-4"), "TASK-5");
    bail!(r#"TASK-12 "raw""#); let c = '"'; anyhow!("TASK-13 \\
        and on");
}
#[error("TASK-14: refused")]
struct E;
#[cfg(test)]
mod tests { fn t() { assert!(x, "TASK-6"); } }
#[cfg(test)]
const T: &str = "TASK-7";
const U: &str = "TASK-15";
'''
        texts = check.rust_texts(code)
        self.assertEqual(found(texts), [f"TASK-{n}" for n in range(10, 16)])
        self.assertEqual([line for line, text in texts if "TASK-12" in text], [6])

    def test_kotlin(self):
        code = '''
/** TASK-1 */ // TASK-2
fun `TASK-3 name`() {
    Timber.w("TASK-10: ${if (a) "TASK-11" else "}"} left")
    Timber.d("TASK-4: quiet ${b}")
    val c = '"'; val d = """TASK-12
        "TASK-13" """
}
'''
        # The text inside `${...}` is read on its own and with the one around it.
        self.assertEqual(sorted(set(found(check.kotlin_texts(code)))),
                         [f"TASK-{n}" for n in range(10, 14)])

    def test_shell(self):
        code = '''#!/usr/bin/env bash
# TASK-10: what it does.
#   usage
# TASK-1: a note to the reader.
case x in *) sed -n '2,3p' "$0" ;; esac  # TASK-2
echo "TASK-11 # not a comment"
'''
        self.assertEqual(found(check.shell_texts(code)), ["TASK-10", "TASK-11"])

    def test_python(self):
        body = '"""First line, TASK-10.\n\nTASK-11 below."""\n# TASK-1\ndef f():\n    "TASK-2"\n    print(f"TASK-12 {f}")\n'
        self.assertEqual(found(check.python_texts(body)), ["TASK-12"])
        self.assertEqual(sorted(found(check.python_texts(body + "print(__doc__)\n"))),
                         ["TASK-10", "TASK-11", "TASK-12"])
        self.assertEqual(sorted(found(check.python_texts(body + "print(__doc__.splitlines()[0])\n"))),
                         ["TASK-10", "TASK-12"])

    def test_markup_and_yaml(self):
        page = '<!-- TASK-1\nTASK-2 -->\n<p>TASK-10</p>\n<script>/* TASK-3 */\n// TASK-4\n</script>\n'
        self.assertEqual(check.markup_texts(page)[0], (3, "<p>TASK-10</p>"))
        self.assertEqual(found(check.markup_texts(page)), ["TASK-10"])
        self.assertEqual(found(check.yaml_texts("# TASK-1\nname: TASK-10  # TASK-2\n")), ["TASK-10"])


class TestTree(unittest.TestCase):
    def test_nothing_printed_carries_a_label(self):
        hits, count, met = check.scan_tree()
        print(f"\ncheck-printed-text tests: {count}")
        self.assertEqual(hits, [])
        self.assertEqual(met, set(check.ALLOWED), "an allowed text is gone")
        for name, floor in check.FLOOR.items():
            self.assertGreaterEqual(count[name][0], floor, name)


if __name__ == "__main__":
    unittest.main()
