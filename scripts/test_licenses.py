#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for licenses.py — the in-app licence asset and its guard.

Run: python3 -m unittest discover -s scripts -p 'test_licenses.py'

Each red test asserts the exit verdict AND that the message names the
offending crate or coordinate: a red that cannot say what is missing costs
more than it saves. The live test asserts the printed counts as well as the
zero, because a check that compared nothing also returns zero.
"""

import contextlib
import importlib.util
import io
import unittest
from pathlib import Path
from unittest import mock

_SPEC = importlib.util.spec_from_file_location(
    "licenses", Path(__file__).with_name("licenses.py")
)
licenses = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(licenses)


def pkg(name, version="1.0.0", links=None, build=()):
    """A cargo-metadata package record with only the fields the guard reads."""
    return {
        "name": name,
        "version": version,
        "links": links,
        "dependencies": [{"name": b, "kind": "build"} for b in build],
    }


OVERLAY = {
    "component": [
        {"name": "libzstd", "crate": "zstd-sys", "license": "BSD-3-Clause"},
        {
            "name": "OpenSSL",
            "crate": "openssl-src",
            "covers": ["openssl-sys"],
            "license": "Apache-2.0",
        },
    ],
    "no_native": {"rayon-core": "uniqueness marker only"},
}


def asset(entries, texts=None):
    texts = texts if texts is not None else {"t1": "licence body"}
    return {"entries": entries, "texts": texts}


def entry(kind, name, version, texts=("t1",)):
    return {
        "kind": kind,
        "name": name,
        "version": version,
        "license": "MIT",
        "texts": [{"file": "LICENSE", "id": t} for t in texts],
    }


class NativeGuard(unittest.TestCase):
    def test_links_crate_outside_overlay_is_red(self):
        graph = [pkg("evil-sys", links="evil")]
        problems = licenses.native_violations(graph, OVERLAY)
        self.assertEqual(len(problems), 1)
        self.assertIn("evil-sys", problems[0])

    def test_cc_build_dependency_outside_overlay_is_red(self):
        graph = [pkg("sneaky", build=["cc"])]
        problems = licenses.native_violations(graph, OVERLAY)
        self.assertEqual(len(problems), 1)
        self.assertIn("sneaky", problems[0])

    def test_covered_crates_are_green(self):
        graph = [
            pkg("zstd-sys", links="zstd", build=["cc"]),
            pkg("openssl-sys", links="openssl", build=["cc"]),
            pkg("rayon-core", links="rayon-core"),
            pkg("serde"),
        ]
        self.assertEqual(licenses.native_violations(graph, OVERLAY), [])

    def test_overlay_naming_a_crate_outside_the_graph_is_red(self):
        graph = [pkg("zstd-sys", links="zstd"), pkg("openssl-sys", links="openssl")]
        problems = licenses.stale_overlay(graph, {"zstd-sys", "openssl-src"}, OVERLAY)
        self.assertEqual(len(problems), 1)
        self.assertIn("rayon-core", problems[0])


class AssetDrift(unittest.TestCase):
    EXPECTED = [("rust", "serde", "1.0.0"), ("maven", "androidx.core:core", "1.19.1")]

    def test_matching_asset_is_green(self):
        doc = asset([entry(*k) for k in self.EXPECTED])
        self.assertEqual(licenses.asset_drift(self.EXPECTED, doc), [])

    def test_crate_in_graph_but_not_in_asset_is_red(self):
        doc = asset([entry("maven", "androidx.core:core", "1.19.1")])
        problems = licenses.asset_drift(self.EXPECTED, doc)
        self.assertEqual(len(problems), 1)
        self.assertIn("serde", problems[0])

    def test_entry_in_asset_but_not_in_graph_is_red(self):
        doc = asset([entry(*k) for k in self.EXPECTED] + [entry("rust", "gone", "0.1.0")])
        problems = licenses.asset_drift(self.EXPECTED, doc)
        self.assertEqual(len(problems), 1)
        self.assertIn("gone", problems[0])

    def test_entry_without_text_is_red(self):
        doc = asset([entry("rust", "serde", "1.0.0", texts=())])
        problems = licenses.asset_integrity(doc)
        self.assertEqual(len(problems), 1)
        self.assertIn("serde", problems[0])

    def test_dangling_text_id_is_red(self):
        doc = asset([entry("rust", "serde", "1.0.0", texts=("missing",))])
        problems = licenses.asset_integrity(doc)
        self.assertEqual(len(problems), 1)
        self.assertIn("missing", problems[0])


class Notice(unittest.TestCase):
    """The lists in NOTICE are written by the script, so they cannot lag behind."""

    META = {
        ("serde", "1.0.0"): {"name": "serde", "version": "1.0.0", "license": "MIT", "source": "registry"},
        ("rand", "0.8.1"): {"name": "rand", "version": "0.8.1", "license": "MIT", "source": "registry"},
        ("rand", "0.10.0"): {"name": "rand", "version": "0.10.0", "license": "MIT", "source": "registry"},
        ("min-node", "0.1.0"): {"name": "min-node", "version": "0.1.0", "license": "Apache-2.0", "source": None},
    }
    ASSET = asset([entry("maven", "androidx.core:core", "1.19.1"), entry("rust", "serde", "1.0.0")])
    BLANK = "Min\n[rust packages]\n[end]\nby hand\n[android libraries]\n[end]\ntail\n"

    def filled(self):
        return licenses.fill_notice(self.BLANK, self.META, self.ASSET)

    def test_every_third_party_package_is_listed_and_the_rest_is_kept(self):
        self.assertEqual(
            self.filled(),
            "Min\n[rust packages]\n  rand 0.8.1, 0.10.0 -- MIT\n  serde 1.0.0 -- MIT\n[end]\nby hand\n"
            "[android libraries]\n  androidx.core:core 1.19.1 -- MIT\n[end]\ntail\n",
        )

    def test_a_current_notice_is_green(self):
        self.assertEqual(licenses.notice_drift(self.filled(), self.META, self.ASSET), [])

    def test_an_old_version_is_red_and_named(self):
        old = self.filled().replace("serde 1.0.0", "serde 0.9.0")
        problems = licenses.notice_drift(old, self.META, self.ASSET)
        self.assertEqual(len(problems), 2)
        self.assertTrue(all("serde" in p for p in problems), problems)

    def test_a_notice_without_a_list_is_red(self):
        problems = licenses.notice_drift("Min\n", self.META, self.ASSET)
        self.assertIn("[rust packages]", problems[0])


class CargoCalls(unittest.TestCase):
    def test_a_fresh_clone_may_fetch_but_only_what_the_lock_names(self):
        done = mock.Mock(stdout='{"packages": []}')
        with mock.patch.object(licenses.subprocess, "run", return_value=done) as run:
            licenses.cargo_metadata("tree")
            licenses.cargo_tree("tree", "normal")
        calls = [call.args[0] for call in run.call_args_list]
        self.assertEqual(len(calls), 1 + len(licenses.ANDROID_TARGETS))
        for argv in calls:
            self.assertIn("--locked", argv)
            self.assertNotIn("--offline", argv)


class LiveTree(unittest.TestCase):
    def test_checked_in_asset_matches_the_tree(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = licenses.check(licenses.TREE)
        self.assertEqual(rc, 0, out.getvalue())
        counts = licenses.parse_summary(out.getvalue())
        self.assertGreater(counts["rust"], 0, out.getvalue())
        self.assertGreater(counts["maven"], 0, out.getvalue())
        self.assertGreater(counts["native"], 0, out.getvalue())


if __name__ == "__main__":
    unittest.main()
