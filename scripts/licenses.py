#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Licence texts shipped inside the APK, and the guard that keeps them true.

An APK is a binary distribution: MIT, BSD and Apache-2.0 §4 require the
licence texts and notices to travel with it. This script builds
`android/app/src/main/assets/licenses.json` (read by the Licences screen)
from what the APK actually contains:

  * Rust crates linked into libmin_ffi.so — `cargo tree -p min-ffi -e normal`
    for both Android targets, the same package selection
    `scripts/build-android.sh` builds. Licence files are read from each
    crate's source directory; a crate that ships none gets the canonical text
    of its SPDX id.
  * native code those crates vendor, which crate metadata does not describe —
    the hand overlay `android/app/licenses/overlay.toml`;
  * Maven artifacts on the release runtime classpath —
    `android/app/gradle.lockfile`, licences from the POMs in Gradle's cache.

The same run fills the two lists of NOTICE: every third-party package of
Cargo.lock and the Android libraries of the release. The words around the
lists are written by hand.

    scripts/licenses.py generate   rewrite both (needs a Gradle build
                                   for the POM cache, and crate sources)
    scripts/licenses.py check      0 = both match the tree, 1 = drift

`check` needs neither the POM cache nor licence files: it compares the
asset's entry list with the graph and the lockfile, and it turns red when a
crate of the Android graph carries native code (`links` key, or a cc/cmake
build dependency) without an overlay entry — crate metadata is structurally
blind to vendored C, so a new `*-sys` crate must be looked at by hand.
"""

import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET

TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OVERLAY = "android/app/licenses/overlay.toml"
ASSET = "android/app/src/main/assets/licenses.json"
NOTICE = "NOTICE"
NOTICE_LISTS = ("rust packages", "android libraries")
LOCKFILE = "android/app/gradle.lockfile"
FFI_CRATE = "min-ffi"
ANDROID_TARGETS = ("aarch64-linux-android", "x86_64-linux-android")
RELEASE_CLASSPATH = "releaseRuntimeClasspath"
NATIVE_BUILD_DEPS = {"cc", "cmake"}
LICENCE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE)", re.I)
GRADLE_CACHE = os.path.expanduser("~/.gradle/caches/modules-2/files-2.1")
POM_NS = "{http://maven.apache.org/POM/4.0.0}"
APP_NAME = "Min"
KINDS = ("app", "native", "rust", "maven")


# ── inputs ────────────────────────────────────────────────────────────────


def run_cargo(tree: str, *args: str) -> str:
    """Stdout of a `--locked` cargo call; cargo itself says why it failed."""
    return subprocess.run(
        ["cargo", *args, "--locked"], cwd=tree, stdout=subprocess.PIPE, text=True, check=True,
    ).stdout


def cargo_metadata(tree: str) -> dict[tuple[str, str], dict]:
    """Every package of Cargo.lock, keyed by (name, version).

    Not `--offline`: a fresh clone has no crate sources yet, and cargo fetches
    what is missing. With the sources in place it does not touch the network.
    """
    out = run_cargo(tree, "metadata", "--format-version", "1")
    return {(p["name"], p["version"]): p for p in json.loads(out)["packages"]}


def cargo_tree(tree: str, edges: str) -> set[tuple[str, str]]:
    """(name, version) of the min-ffi graph over both Android targets."""
    found = set()
    for target in ANDROID_TARGETS:
        out = run_cargo(tree, "tree", "-p", FFI_CRATE, "--target", target, "-e", edges,
                        "--prefix", "none", "--no-dedupe", "-f", "{p}")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                found.add((parts[0], parts[1].removeprefix("v")))
    return found


def release_coordinates(tree: str) -> list[tuple[str, str]]:
    """(group:artifact, version) on the app's release runtime classpath."""
    coords = []
    with open(os.path.join(tree, LOCKFILE), encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("#") or "=" not in line:
                continue
            coord, confs = line.split("=", 1)
            if RELEASE_CLASSPATH not in confs.split(","):
                continue
            group, artifact, version = coord.split(":")
            coords.append((f"{group}:{artifact}", version))
    return sorted(coords)


def load_overlay(tree: str, path: str = OVERLAY) -> dict:
    with open(os.path.join(tree, path), "rb") as fh:
        return tomllib.load(fh)


# ── the guard (pure functions, unit-tested) ───────────────────────────────


def overlay_covered(overlay: dict) -> set[str]:
    """Graph crates the overlay answers for."""
    covered = set(overlay.get("no_native", {}))
    for comp in overlay.get("component", []):
        covered.add(comp["crate"])
        covered.update(comp.get("covers", []))
    return covered


def carries_native_code(package: dict) -> bool:
    build = {d["name"] for d in package["dependencies"] if d["kind"] == "build"}
    return bool(package.get("links")) or bool(build & NATIVE_BUILD_DEPS)


def native_violations(graph: list[dict], overlay: dict) -> list[str]:
    """Graph crates with native code that the overlay does not name."""
    covered = overlay_covered(overlay)
    return [
        f"{p['name']} {p['version']}: native code (links={p.get('links')!r} or "
        f"cc/cmake build dependency) without an entry in {OVERLAY}"
        for p in graph
        if carries_native_code(p) and p["name"] not in covered
    ]


def stale_overlay(graph: list[dict], lock_names: set[str], overlay: dict) -> list[str]:
    """Overlay entries that point at crates no longer present."""
    graph_names = {p["name"] for p in graph}
    problems = []
    for comp in overlay.get("component", []):
        if comp["crate"] not in lock_names:
            problems.append(f"component {comp['name']}: crate {comp['crate']} is not in Cargo.lock")
        for name in comp.get("covers", []):
            if name not in graph_names:
                problems.append(f"component {comp['name']}: covers {name}, not in the Android graph")
    for name in overlay.get("no_native", {}):
        if name not in graph_names:
            problems.append(f"no_native {name}: not in the Android graph")
    return problems


def entry_key(entry: dict) -> tuple[str, str, str]:
    return (entry["kind"], entry["name"], entry["version"])


def asset_drift(expected: list[tuple[str, str, str]], asset: dict) -> list[str]:
    """Entries the tree has and the asset lacks, and the other way round."""
    have = {entry_key(e) for e in asset["entries"]}
    want = set(expected)
    missing = [f"missing from the asset: {k} {n} {v}" for k, n, v in sorted(want - have)]
    extra = [f"in the asset but not in the build: {k} {n} {v}" for k, n, v in sorted(have - want)]
    return missing + extra


def asset_integrity(asset: dict) -> list[str]:
    """Every entry carries a text, and every text id resolves."""
    problems = []
    texts = asset["texts"]
    for e in asset["entries"]:
        if not e["texts"]:
            problems.append(f"{e['kind']} {e['name']} {e['version']}: no licence text")
        for ref in e["texts"]:
            if ref["id"] not in texts:
                problems.append(f"{e['name']} {e['version']}: text id {ref['id']} not in the asset")
    return problems


# ── expected inventory ────────────────────────────────────────────────────


def inventory(tree: str, overlay: dict):
    """Live inputs: (metadata, shipped crates, native-check graph, Maven coords)."""
    meta = cargo_metadata(tree)
    shipped = sorted(
        k for k in cargo_tree(tree, "normal") if meta[k]["source"] is not None
    )
    native_graph = [meta[k] for k in sorted(cargo_tree(tree, "normal,build"))]
    return meta, shipped, native_graph, release_coordinates(tree)


def component_version(meta: dict, crate: str) -> str:
    versions = sorted(v for n, v in meta if n == crate)
    if len(versions) != 1:
        raise SystemExit(f"licenses: component crate {crate} resolves to {versions or 'nothing'}")
    return versions[0]


def expected_keys(meta, shipped, coords, overlay) -> list[tuple[str, str, str]]:
    keys = [("app", APP_NAME, "")]
    keys += [("native", c["name"], component_version(meta, c["crate"])) for c in overlay["component"]]
    keys += [("rust", n, v) for n, v in shipped]
    keys += [("maven", n, v) for n, v in coords]
    return keys


# ── generate ──────────────────────────────────────────────────────────────


def normalise(text: str) -> str:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(line.rstrip() for line in lines).strip("\n") + "\n"


class Texts:
    """Licence bodies stored once each, keyed by a content hash."""

    def __init__(self):
        self.bodies: dict[str, str] = {}

    def add(self, file_label: str, body: str) -> dict:
        body = normalise(body)
        tid = hashlib.sha256(body.encode()).hexdigest()[:12]
        self.bodies[tid] = body
        return {"file": file_label, "id": tid}

    def add_path(self, file_label: str, path: str) -> dict:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return self.add(file_label, fh.read())


def spdx_ids(expression: str) -> list[str]:
    tokens = re.split(r"[\s()/]+", expression)
    return [t for t in tokens if t and t not in ("OR", "AND", "WITH")]


def canonical_refs(tree, texts, overlay, expression, who) -> list[dict]:
    """Canonical texts for a licence expression. For a choice (OR, `/`) the
    first id with a known text is enough; otherwise every id is needed."""
    known = overlay["spdx"]
    ids = spdx_ids(expression)
    is_choice = " AND " not in expression and (" OR " in expression or "/" in expression)
    wanted = [next((i for i in ids if i in known), None)] if is_choice else ids
    refs = []
    for spdx in wanted:
        if spdx not in known:
            raise SystemExit(f"licenses: {who} ({expression}) needs a canonical text for "
                             f"{spdx or ids}; add it to [spdx] in {OVERLAY}")
        refs.append(texts.add_path(f"{spdx} (standard text)", os.path.join(tree, known[spdx])))
    return refs


def crate_entry(tree, texts, overlay, package) -> dict:
    src = os.path.dirname(package["manifest_path"])
    files = sorted(f for f in os.listdir(src)
                   if LICENCE_FILE.match(f) and os.path.isfile(os.path.join(src, f)))
    entry = {
        "kind": "rust",
        "name": package["name"],
        "version": package["version"],
        "license": package["license"] or "",
        "source": package.get("repository")
        or f"https://crates.io/crates/{package['name']}/{package['version']}",
    }
    if files:
        entry["texts"] = [texts.add_path(f, os.path.join(src, f)) for f in files]
    else:
        authors = ", ".join(package.get("authors") or []) or f"the {package['name']} authors"
        entry["note"] = (f"The crate ships no licence file; the standard text is "
                         f"reproduced. Authors per its manifest: {authors}.")
        entry["texts"] = canonical_refs(tree, texts, overlay, entry["license"], package["name"])
    return entry


def component_entry(tree, texts, overlay, meta, comp) -> dict:
    version = component_version(meta, comp["crate"])
    src = os.path.dirname(meta[(comp["crate"], version)]["manifest_path"])
    refs = [texts.add_path(os.path.basename(f), os.path.join(src, f)) for f in comp.get("files", [])]
    for spdx in comp.get("spdx", []):
        refs.append(texts.add_path(f"{spdx} (standard text)",
                                   os.path.join(tree, overlay["spdx"][spdx])))
    return {
        "kind": "native",
        "name": comp["name"],
        "version": version,
        "license": comp["license"],
        "source": f"{comp['crate']} {version}",
        "note": comp["note"],
        "texts": refs,
    }


def pom_licences(group: str, artifact: str, version: str, depth: int = 0) -> list[str]:
    """Licence names from the artifact's POM, or from its nearest parent's."""
    poms = glob.glob(os.path.join(GRADLE_CACHE, group, artifact, version, "*",
                                  f"{artifact}-{version}.pom"))
    if not poms:
        raise SystemExit(f"licenses: no POM for {group}:{artifact}:{version} in {GRADLE_CACHE}"
                         " — run a Gradle build first")
    root = ET.parse(poms[0]).getroot()

    def find(el, tag):
        hit = el.find(POM_NS + tag)
        return hit if hit is not None else el.find(tag)

    block = find(root, "licenses")
    if block is not None and len(block):
        return [find(lic, "name").text.strip() for lic in block]
    parent = find(root, "parent")
    if parent is None or depth > 5:
        raise SystemExit(f"licenses: {group}:{artifact}:{version} declares no licence")
    return pom_licences(find(parent, "groupId").text, find(parent, "artifactId").text,
                        find(parent, "version").text, depth + 1)


def maven_entry(tree, texts, overlay, name, version) -> dict:
    maven = overlay["maven"]
    entry = {"kind": "maven", "name": name, "version": version,
             "source": f"https://mvnrepository.com/artifact/{name.replace(':', '/')}/{version}"}
    choice = maven.get("choice", {}).get(name)
    if choice:
        entry["license"] = choice["license"]
        entry["note"] = choice["note"]
    else:
        names = pom_licences(*name.split(":"), version)
        unknown = [n for n in names if n not in maven["names"]]
        if unknown or len(names) != 1:
            raise SystemExit(f"licenses: {name}:{version} licences {names}; map them in "
                             f"[maven.names] or decide in [maven.choice] of {OVERLAY}")
        entry["license"] = maven["names"][names[0]]
    entry["texts"] = canonical_refs(tree, texts, overlay, entry["license"], name)
    return entry


def build_asset(tree: str, overlay: dict) -> dict:
    meta, shipped, _, coords = inventory(tree, overlay)
    texts = Texts()
    entries = [{
        "kind": "app", "name": APP_NAME, "version": "", "license": "Apache-2.0",
        "source": "LICENSE", "texts": [texts.add_path("LICENSE", os.path.join(tree, "LICENSE"))],
    }]
    entries += [component_entry(tree, texts, overlay, meta, c) for c in overlay["component"]]
    entries += [crate_entry(tree, texts, overlay, meta[k]) for k in shipped]
    entries += [maven_entry(tree, texts, overlay, n, v) for n, v in coords]
    return {"generated_by": "scripts/licenses.py generate", "entries": entries,
            "texts": dict(sorted(texts.bodies.items()))}


# ── NOTICE ────────────────────────────────────────────────────────────────


def notice_list(packages: list[tuple[str, str, str]]) -> str:
    """One line for a name and its licence, with every version of it."""
    versions: dict[tuple[str, str], list[str]] = {}
    for name, version, licence in packages:
        versions.setdefault((name, licence), []).append(version)
    by_number = lambda v: [int(n) for n in re.findall(r"\d+", v)]
    return "".join(f"  {name} {', '.join(sorted(vs, key=by_number))} -- {licence}\n"
                   for (name, licence), vs in sorted(versions.items()))


def notice_block(title: str) -> re.Pattern:
    return re.compile(rf"(?<=^\[{re.escape(title)}\]\n)(?:  .*\n)*(?=\[end\]$)", re.M)


def notice_lists(meta: dict[tuple[str, str], dict], asset: dict) -> dict[str, str]:
    rust = [(p["name"], p["version"], p["license"]) for p in meta.values() if p["source"]]
    maven = [(e["name"], e["version"], e["license"]) for e in asset["entries"] if e["kind"] == "maven"]
    return dict(zip(NOTICE_LISTS, (notice_list(rust), notice_list(maven))))


def fill_notice(notice: str, meta, asset) -> str:
    for title, lines in notice_lists(meta, asset).items():
        notice = notice_block(title).sub(lambda _: lines, notice)
    return notice


def notice_drift(notice: str, meta, asset) -> list[str]:
    problems = []
    for title, lines in notice_lists(meta, asset).items():
        found = notice_block(title).search(notice)
        if not found:
            problems.append(f"{NOTICE}: no list between [{title}] and [end]")
            continue
        have, want = set(found[0].splitlines()), set(lines.splitlines())
        problems += [f"{NOTICE}: not in the tree:{line}" for line in sorted(have - want)]
        problems += [f"{NOTICE}: missing:{line}" for line in sorted(want - have)]
    return problems


def generate(tree: str) -> int:
    asset = build_asset(tree, load_overlay(tree))
    path = os.path.join(tree, ASSET)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(asset, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    path = os.path.join(tree, NOTICE)
    with open(path, encoding="utf-8") as fh:
        notice = fill_notice(fh.read(), cargo_metadata(tree), asset)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(notice)
    print(f"licenses: wrote {NOTICE} and {ASSET}: {summary(asset)}")
    return 0


# ── check ─────────────────────────────────────────────────────────────────


def summary(asset: dict) -> str:
    counts = {k: sum(e["kind"] == k for e in asset["entries"]) for k in KINDS}
    parts = " ".join(f"{k}={counts[k]}" for k in KINDS)
    return f"{parts} texts={len(asset['texts'])}"


def parse_summary(output: str) -> dict[str, int]:
    return {k: int(v) for k, v in re.findall(r"\b(\w+)=(\d+)\b", output)}


def check(tree: str, overlay_path: str = OVERLAY) -> int:
    overlay = load_overlay(tree, overlay_path)
    meta, shipped, native_graph, coords = inventory(tree, overlay)
    problems = native_violations(native_graph, overlay)
    problems += stale_overlay(native_graph, {n for n, _ in meta}, overlay)
    try:
        with open(os.path.join(tree, ASSET), encoding="utf-8") as fh:
            asset = json.load(fh)
    except (OSError, ValueError) as exc:
        problems.append(f"{ASSET}: cannot read ({exc})")
        asset = None
    if asset is not None:
        problems += asset_drift(expected_keys(meta, shipped, coords, overlay), asset)
        problems += asset_integrity(asset)
        with open(os.path.join(tree, NOTICE), encoding="utf-8") as fh:
            problems += notice_drift(fh.read(), meta, asset)
    if problems:
        for p in problems:
            print(f"licenses: {p}", file=sys.stderr)
        print(f"licenses: FAIL, {len(problems)} problem(s); fix the overlay if named, "
              f"then run scripts/licenses.py generate", file=sys.stderr)
        return 1
    print(f"licenses: ok, graph crates checked for native code={len(native_graph)}, "
          f"asset {summary(asset)}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[1] == "generate":
        return generate(TREE)
    if len(argv) >= 2 and argv[1] == "check":
        return check(TREE, *argv[2:3])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
