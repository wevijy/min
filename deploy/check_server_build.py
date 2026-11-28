#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""TASK-628 acceptance of the server build, run by hand (not in the gate:
it builds an image, minutes of compiling).

    python3 deploy/check_server_build.py [--engine podman|docker|both] [--image NAME]

The image must be built first (`deploy/README.md`). Each check prints what it
measured and exits non-zero on the first failure:

- ``server_build_is_static`` — the binary taken out of the image links
  nothing at run time (``ldd`` says so) and runs on this host; its size is
  printed.
- ``server_image_keeps_the_node_link`` — a container on a fresh volume prints
  a node link; a new container on the same volume, with no role flag, prints
  the same link; control: a container on another fresh volume prints another
  one, so the comparison sees the node and not a constant. Then the same
  with a port mapping instead of the host network: the first container is
  told ``--port`` and ``--host``, the next one neither.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
import uuid

HOST = "203.0.113.7"
# The port of the port-mapping scene, published on the host.
MAPPED_PORT = "18443"
LINK_PREFIX = "min://node?"
# How long a container may take to print its link, and to stop on SIGTERM.
LINK_WAIT_SECS = 30
STOP_WAIT_SECS = 10


def run(*cmd: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def server_build_is_static(engine: str, image: str) -> None:
    """AC#1: no dynamic linking, and the file runs here as it is."""
    box = f"min-t628-static-{uuid.uuid4().hex[:8]}"
    with tempfile.TemporaryDirectory() as tmp:
        binary = os.path.join(tmp, "min")
        run(engine, "create", "--name", box, image)
        try:
            run(engine, "cp", f"{box}:/min", binary)
        finally:
            run(engine, "rm", "-f", "-v", box, check=False)
        ldd = run("ldd", binary, check=False)
        said = (ldd.stdout + ldd.stderr).strip()
        if "not a dynamic executable" not in said and "statically linked" not in said:
            sys.exit(f"server_build_is_static: ldd says {said!r}")
        version = run(binary, "--version").stdout.strip()
        size = os.path.getsize(binary)
        print(f"ok server_build_is_static: ldd {said!r}; {version}; {size} bytes "
              f"({size / 2**20:.1f} MiB)")


def start_and_read_link(engine: str, image: str, volume: str, *flags: str,
                        network: tuple[str, ...] = ("--network", "host")) -> str:
    box = f"min-t628-{uuid.uuid4().hex[:8]}"
    run(engine, "run", "-d", "--name", box, *network,
        "-v", f"{volume}:/data", image, *flags)
    try:
        deadline = time.monotonic() + LINK_WAIT_SECS
        while time.monotonic() < deadline:
            # The link is the container's stdout; its log goes to stderr.
            out = run(engine, "logs", box).stdout
            lines = [ln for ln in out.splitlines() if ln.strip()]
            if lines:
                if len(lines) != 1 or not lines[0].startswith(LINK_PREFIX):
                    sys.exit(f"stdout is not one link line: {lines!r}")
                stopped = time.monotonic()
                run(engine, "stop", "-t", str(STOP_WAIT_SECS), box)
                took = time.monotonic() - stopped
                if took >= STOP_WAIT_SECS:
                    sys.exit(f"the node did not stop on SIGTERM ({took:.1f} s)")
                print(f"   {engine}: link printed, stopped on SIGTERM in {took:.1f} s")
                return lines[0]
            time.sleep(0.5)
        err = run(engine, "logs", box).stderr
        sys.exit(f"no link in {LINK_WAIT_SECS} s; log:\n{err}")
    finally:
        run(engine, "rm", "-f", "-v", box, check=False)


def server_image_keeps_the_node_link(engine: str, image: str) -> None:
    """AC#2: the node is the volume; the container is disposable."""
    vol = f"min-t628-{uuid.uuid4().hex[:8]}"
    other = f"{vol}-other"
    try:
        first = start_and_read_link(engine, image, vol, "--host", HOST, "--role", "mail")
        again = start_and_read_link(engine, image, vol, "--host", HOST)
        if again != first:
            sys.exit(f"server_image_keeps_the_node_link: {first} != {again}")
        if "&id=" not in again:
            sys.exit("the remembered role is not mail: no id= in the link")
        control = start_and_read_link(engine, image, other, "--host", HOST, "--role", "mail")
        if control == first:
            sys.exit("control: another volume printed the same link")
        print(f"ok server_image_keeps_the_node_link ({engine}): {first}")
    finally:
        run(engine, "volume", "rm", "-f", vol, other, check=False)

    # A port mapping: inside, the node sees only the container's address.
    mapped = f"{vol}-mapped"
    publish = ("-p", f"{MAPPED_PORT}:{MAPPED_PORT}")
    try:
        first = start_and_read_link(engine, image, mapped, "--host", HOST,
                                    "--port", MAPPED_PORT, network=publish)
        again = start_and_read_link(engine, image, mapped, network=publish)
        if again != first:
            sys.exit(f"port mapping: {first} != {again}")
        if f"h={HOST}&p={MAPPED_PORT}&" not in again:
            sys.exit(f"port mapping: not the named address and port: {again}")
        print(f"ok server_image_keeps_the_node_link ({engine}, port mapping)")
    finally:
        run(engine, "volume", "rm", "-f", mapped, check=False)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--engine", choices=["podman", "docker", "both"], default="both")
    ap.add_argument("--image", default="localhost/min-node:latest")
    a = ap.parse_args()
    engines = ["podman", "docker"] if a.engine == "both" else [a.engine]
    server_build_is_static(engines[0], a.image)
    for engine in engines:
        server_image_keeps_the_node_link(engine, a.image)


if __name__ == "__main__":
    main()
