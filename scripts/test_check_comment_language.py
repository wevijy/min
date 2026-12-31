#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for check-comment-language.py.

Run: python3 -m unittest discover -s scripts -p 'test_*.py'

Russian is found in a comment of every kind of source and left alone in a
string; the real tree is clean.
"""

import importlib.util
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "check_comment_language", Path(__file__).with_name("check-comment-language.py")
)
check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check)


class TestComments(unittest.TestCase):
    def lines(self, name, text):
        return [line for line, _ in check.russian(name, text)]

    def test_rust_and_kotlin(self):
        code = (
            '/// Имя\nlet a = "имя // имя"; // имя\nlet b = \'я\';\n/* one\n два */\n'
            'let c = r#"имя " // имя"#;\nlet d = """имя\n// имя""";\nfn f<\'a>() {} // имя\n'
        )
        self.assertEqual(self.lines("a.rs", code), [1, 2, 5, 9])
        self.assertEqual(self.lines("a.kt", code), [1, 2, 5, 9])

    def test_shell_and_yaml(self):
        code = "# имя\nsay 'имя # имя' # имя\necho ${#имя}\n"
        self.assertEqual(self.lines("a.sh", code), [1, 2])
        self.assertEqual(self.lines("a.yml", code), [1, 2])

    def test_python(self):
        code = '"""Имя."""\nx = "имя # имя"  # имя\n\n\ndef f():\n    """Имя."""\n    return """имя"""\n'
        self.assertEqual(self.lines("a.py", code), [1, 2, 6])

    def test_markup(self):
        self.assertEqual(self.lines("strings.xml", "<a>имя</a>\n<!-- one\nимя -->\n"), [3])

    def test_the_russian_documents_are_russian(self):
        self.assertFalse(check.is_read("docs/README.ru.md"))
        self.assertFalse(check.is_read("docs/README.md"), "documents have their own check")


class TestTree(unittest.TestCase):
    def test_comments_are_in_english(self):
        hits, files = check.scan_tree()
        print(f"\ncheck-comment-language tests: {files} files read")
        self.assertGreaterEqual(files, check.FLOOR)
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
