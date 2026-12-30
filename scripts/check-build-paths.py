#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A published file does not say whose computer built it.

    scripts/check-build-paths.py FILE...    APKs, libraries, programs

Run it on the computer that built them: it looks for the home directory of the
one who runs it. Ready-made libraries carry the paths of their own authors.

Rust writes the path of a source file into every panic message, and OpenSSL
the directory it was built in, so a release library carried the user name of
its builder 415 times. Archives are read unpacked: inside an APK the libraries
are compressed and a search of the file itself finds nothing.
"""
import re
import sys
import zipfile
from collections.abc import Iterator
from pathlib import Path

HOME = re.compile(re.escape(str(Path.home()).encode()) + rb"/[\x21-\x7e]*")


def contents(file: Path) -> Iterator[tuple[str, bytes]]:
    if not zipfile.is_zipfile(file):
        yield file.name, file.read_bytes()
        return
    with zipfile.ZipFile(file) as archive:
        for name in archive.namelist():
            yield f"{file.name}: {name}", archive.read(name)


def main() -> int:
    files = [Path(arg) for arg in sys.argv[1:]]
    if not files:
        sys.exit(__doc__)
    looked = size = bad = 0
    for file in files:
        for name, data in contents(file):
            looked, size = looked + 1, size + len(data)
            if found := HOME.findall(data):
                bad += 1
                print(f"check-build-paths: {name}: {len(found)} paths of your home directory, e.g. {found[0][:120].decode()}", file=sys.stderr)
    print(f"check-build-paths: {looked} files inside {len(files)}, {size >> 20} MB, with a home path: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
