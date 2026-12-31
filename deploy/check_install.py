#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Acceptance of install.sh, run by hand.

Not in the gate: it needs the server image and starts containers with systemd
inside.

    podman build -f deploy/Containerfile -t min-node .
    python3 deploy/check_install.py [--image localhost/min-node:latest] [SCENE ...]
    python3 deploy/check_install.py --release OUT_DIR --key LINE_FILE [SCENE ...]

The first form tries the working tree's install.sh with the program of an
image; the second a finished directory of deploy/release.sh, as it is, with
the file `release-keys.sh line` made. The keys that signed it are never asked
for: `tampered` and `updates`, which sign releases of their own, run on a copy
signed with throwaway keys.
Every scene runs in a fresh Debian with systemd, three at a time; each
prints what it saw. Exit code 1 — some scene failed.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOST = "203.0.113.7"
SYSTEMD_IMAGE = "localhost/min-t876-systemd:latest"
SYSTEMD_CONTAINERFILE = """
FROM docker.io/library/debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \\
    systemd systemd-sysv openssh-server curl ca-certificates ufw iproute2 procps
CMD ["/sbin/init"]
"""
BOOT_SECS = 30


def run(*cmd: str, check: bool = True, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(cmd, capture_output=True, text=True, input=stdin)
    if check and done.returncode != 0:
        raise AssertionError(f"{cmd}: exit {done.returncode}\n{done.stdout}{done.stderr}")
    return done


class Server:
    """A Debian with systemd; the release is in /rel, signed with KEY."""

    def __init__(self, release: Path, *flags: str, image: str = SYSTEMD_IMAGE) -> None:
        self.name = f"min-t876-{uuid.uuid4().hex[:8]}"
        self.key = (release / "key.line").read_text().strip()
        # A public IPv6 address of this computer would be the container's too, and
        # a node behind NAT, which the scenes are about, would find one to give.
        run("podman", "run", "-d", "--name", self.name, "--systemd=always", "--privileged",
            "--sysctl", "net.ipv6.conf.all.disable_ipv6=1", *flags, image)
        run("podman", "cp", f"{release}/.", f"{self.name}:/rel")
        self.wait_boot()

    def wait_boot(self) -> None:
        deadline = time.monotonic() + BOOT_SECS
        while time.monotonic() < deadline:
            state = self.sh("systemctl is-system-running", check=False).stdout.strip()
            if state in ("running", "degraded"):
                return
            time.sleep(0.3)
        raise AssertionError(f"systemd did not boot: {state}")

    def sh(self, script: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return run("podman", "exec", self.name, "bash", "-c", script, check=check)

    def install(self, flags: str = "--yes --role relay", key: str | None = None,
                check: bool = True) -> subprocess.CompletedProcess[str]:
        """As a person does it: the script comes through a pipe, not a file."""
        key = self.key if key is None else key
        return self.sh(f"MIN_NODE_URL=file:///rel MIN_NODE_KEY='{key}' "
                       f"bash <(cat /rel/install.sh) install --host {HOST} {flags}", check)

    def refused(self, done: subprocess.CompletedProcess[str], why: str) -> None:
        assert done.returncode != 0, "the install went through"
        assert why in done.stderr, f"another reason: {done.stderr}"
        left = self.sh("ls -d /usr/local/lib/min-node /usr/local/bin/min-node /etc/min-node "
                       "/etc/systemd/system/min-node.service 2>/dev/null", check=False).stdout
        assert left == "", f"left behind: {left}"

    def link(self) -> str:
        link = self.sh("min-node link").stdout.strip()
        assert link.startswith("min://node?") and "\n" not in link, link
        return link

    def active(self) -> bool:
        port = port_of(self.link())
        return self.sh(f"systemctl is-active --quiet min-node && exec 3<>/dev/tcp/127.0.0.1/{port}",
                       check=False).returncode == 0

    def close(self) -> None:
        run("podman", "rm", "-f", "-v", "-t", "0", self.name, check=False)


def port_of(link: str) -> str:
    return re.search(r"[?&]p=(\d+)", link).group(1)


def install_and_reboot(s: Server) -> str:
    """AC 2: one command to a link; the node is there after a reboot, without root."""
    s.sh("ufw allow 22/tcp && ufw --force enable")
    link = s.install("--yes --role mail").stdout.strip()
    assert link == s.link() and f"h={HOST}&" in link and "&id=" in link, link
    port = port_of(link)
    assert s.active()
    user = s.sh("ps -o user= -p $(systemctl show -p MainPID --value min-node)").stdout.strip()
    assert user != "root", user
    rules = s.sh("ufw status").stdout
    assert f"{port}/tcp" in rules, rules
    boot = s.sh("systemctl show -p MainPID --value min-node; uptime -s").stdout
    run("podman", "restart", "-t", "10", s.name)
    s.wait_boot()
    time.sleep(2)
    assert s.active(), s.sh("journalctl -u min-node --no-pager").stdout
    assert s.link() == link
    s.sh("min-node remove --yes --purge")
    assert port not in s.sh("ufw status").stdout, "the port stayed open"
    left = s.sh("find / -xdev -name '*min-node*' -not -path '/proc/*' -not -path '/sys/*' "
                "-not -path '/rel/*' 2>/dev/null", check=False).stdout
    assert left == "", f"left after purge: {left}"
    return f"user {user}, port {port} in ufw and gone after remove; before reboot: {boot.split()}"


# The signatures of a release, and an OpenSSL without ML-DSA before the real one.
KINDS = ("ssh-ed25519", "ssh-rsa", "ml-dsa-65")
OLD_OPENSSL = "printf '#!/bin/sh\\nexit 0\\n' > /usr/local/sbin/openssl; chmod +x /usr/local/sbin/openssl; "


def tampered(s: Server) -> str:
    """AC 3: a build is run only when its sum and the signature are right."""
    s.refused(s.install(key="", check=False), "no published builds yet")
    s.sh("cp /rel/min-linux-$(uname -m) /good && printf x >> /rel/min-linux-$(uname -m)")
    s.refused(s.install(check=False), "checksum of the file does not match")
    s.sh("cd /rel && sed -i /^release/!d SHA256SUMS && sha256sum install.sh min-linux-* >> SHA256SUMS")
    s.refused(s.install(check=False), "signature of the release is wrong")
    s.refused(s.install(check=False), "signature of the release is wrong")
    # Signed anew by strangers: one right signature or two are not enough.
    s.sh("cp -r /rel /ours; RELEASE_KEYS_OPEN=1 bash /keys.sh make /other; "
         "bash /keys.sh sign /signer /ours/SHA256SUMS; bash /keys.sh sign /other /rel/SHA256SUMS")
    s.refused(s.install(check=False), "signature of the release is wrong")
    for kind in KINDS:
        s.sh(f"cp /ours/*.sig /rel; rm /rel/SHA256SUMS.{kind}.sig")
        s.refused(s.install(check=False), "could not download")
        s.sh(f"cp /ours/SHA256SUMS /tmp/s; bash /keys.sh sign /other /tmp/s; "
             f"cp /tmp/s.{kind}.sig /rel/SHA256SUMS.{kind}.sig")
        s.refused(s.install(check=False), "signature of the release is wrong")
    s.refused(s.install(key=s.key[s.key.index("ml-dsa-65"):], check=False), "signature of the release is wrong")
    done = s.sh("bash /rel/install.sh install --yes --file /good --sha256 00", check=False)
    s.refused(done, "checksum of the file does not match")
    done = s.sh("bash /rel/install.sh install --yes --file /good", check=False)
    s.refused(done, "pass --host")
    # Control: the same file, untouched, installs.
    s.sh(f"bash /rel/install.sh install --yes --file /good --host {HOST}")
    assert s.active()
    s.sh("min-node remove --yes --purge; cp /ours/*.sig /rel")
    # A server whose OpenSSL is older than 3.5 says what it could not check.
    s.sh(OLD_OPENSSL)
    assert "post-quantum signature is not checked" in s.install().stderr
    return "13 refusals, each for its own reason and with nothing left; controls install"


def settings(s: Server) -> str:
    first = s.install().stdout.strip()
    assert "&id=" not in first, first
    mail = s.sh("min-node role mail").stdout.strip()
    assert "&id=" in mail and port_of(mail) == port_of(first), mail
    # sshd answers on 22: the node cannot, and the old port returns.
    s.sh("systemctl start ssh")
    taken = s.sh("min-node port 22", check=False)
    assert taken.returncode != 0 and "back as it was" in taken.stderr, taken.stderr
    assert s.link() == mail and s.active()
    moved = s.sh("min-node port 443").stdout.strip()
    assert port_of(moved) == "443" and s.active(), moved
    bad = s.sh("min-node host 'x --plain'", check=False)
    assert bad.returncode != 0 and s.link() == moved
    return "role, a taken port, port 443 without root, an argument smuggled in the address"


def copy_and_move(s: Server) -> str:
    link = s.install("--yes --role mail").stdout.strip()
    s.sh("min-node backup /root/copy.tgz")
    assert s.sh("stat -c %a /root/copy.tgz").stdout.strip() == "600"
    assert s.active()
    s.sh("min-node remove --yes --purge")
    other = s.install("--yes --role relay").stdout.strip()
    assert other != link, "control: a new node has another link"
    s.sh("min-node restore /root/copy.tgz --yes")
    assert s.link() == link and s.active(), (s.link(), link)
    s.sh("min-node remove --yes")
    again = s.install("--yes --role mail").stdout.strip()
    assert again == link, "the kept keys give the same link"
    return "the link survives a copy to a new node and a removal that keeps the keys"


FAKE = """#!/bin/sh
[ "$1" = --version ] && { echo "min %s"; exit; }
exit 1
"""


def updates(s: Server) -> str:
    link = s.install().stdout.strip()
    version = s.sh("min-node status").stderr
    same = s.sh("min-node update")
    assert "already here" in same.stderr, same.stderr
    # The number is taken in even when there is nothing to install.
    s.sh("sed -i 's/^RELEASE=.*/RELEASE=1/' /etc/min-node/node.conf; min-node update")
    kept = s.sh("sed -n 's/^RELEASE=//p' /etc/min-node/node.conf").stdout.strip()
    assert int(kept) > 1, kept
    # The same version in an older release, then a newer one with a new script only.
    sign = ("cd /rel && echo 'release %s' > SHA256SUMS && sha256sum install.sh min-linux-* >> SHA256SUMS "
            "&& bash /keys.sh sign /signer SHA256SUMS")
    s.sh("cp -r /rel /rel.new; printf x >> /rel/min-linux-$(uname -m); " + sign % "1")
    older = s.sh("min-node update", check=False)
    assert older.returncode != 0 and "older than the installed one" in older.stderr, older.stderr
    s.sh("rm -r /rel; mv /rel.new /rel; echo '# new' >> /rel/install.sh; " + sign % "99990101000000")
    s.sh("min-node update")
    assert s.sh("tail -n 1 /usr/local/bin/min-node").stdout == "# new\n", "the script stayed old"
    # The installed program checks the post-quantum signature by itself.
    s.sh(OLD_OPENSSL + "RELEASE_KEYS_OPEN=1 PATH=/usr/bin:/bin bash /keys.sh make /other; cp /rel/SHA256SUMS /tmp/s; "
         "PATH=/usr/bin:/bin bash /keys.sh sign /other /tmp/s; cp /rel/SHA256SUMS.ml-dsa-65.sig /right")
    said = s.sh("min-node update").stderr
    assert "not checked" not in said, said
    s.sh("cp /tmp/s.ml-dsa-65.sig /rel/SHA256SUMS.ml-dsa-65.sig")
    forged = s.sh("min-node update", check=False)
    assert forged.returncode != 0 and "signature of the release is wrong" in forged.stderr, forged.stderr
    s.sh("cp /right /rel/SHA256SUMS.ml-dsa-65.sig; rm /usr/local/sbin/openssl")
    for name, number in (("old", "0.0.1"), ("broken", "99.0.0")):
        run("podman", "exec", "-i", s.name, "bash", "-c", f"cat > /{name}; chmod +x /{name}",
            stdin=FAKE % number)
    old = s.sh("min-node update --file /old", check=False)
    assert old.returncode != 0 and "older than" in old.stderr, old.stderr
    broken = s.sh("min-node update --file /broken", check=False)
    assert broken.returncode != 0 and "is back" in broken.stderr, broken.stderr
    assert s.active() and s.link() == link and s.sh("min-node status").stderr == version
    # Passwords off, but the keyboard way in is still a password.
    s.sh("printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication yes\\n' > /etc/ssh/sshd_config.d/00-a.conf")
    assert "by password" in s.sh("min-node protect").stderr
    s.sh("sed -i s/yes/no/ /etc/ssh/sshd_config.d/00-a.conf")
    assert "by key only" in s.sh("min-node protect").stderr
    return ("the same, an older release, a new script, a forged signature, an older and a broken version; "
            "the node goes on with the old one")


# A program of the server that waits at the wanted moment: `/at-NAME` tells
# that the install has reached it, `/go-NAME` lets it go on.
STOP_AT = """
cat > /usr/local/sbin/{prog} << 'END'
#!/bin/sh
case "$*" in *{word}*) if [ -e /stop-{name} ]; then rm /stop-{name}; : > /at-{name}
  while [ ! -e /go-{name} ]; do sleep 0.1; done; fi ;; esac
exec /usr/bin/{prog} "$@"
END
chmod +x /usr/local/sbin/{prog}; : > /stop-{name}
"""
LEFT = ("ls -d /usr/local/lib/min-node /usr/local/bin/min-node /etc/min-node "
        "/etc/systemd/system/min-node.service /var/lib/private/min-node 2>/dev/null")


def stop_at(s: Server, name: str) -> None:
    prog, word = {"download": ("curl", "min-linux"), "start": ("systemctl", "restart")}[name]
    s.sh(f"rm -f /at-{name} /go-{name}; " + STOP_AT.format(prog=prog, word=word, name=name))


def wait_for(s: Server, test: str, secs: float = 40) -> None:
    done = s.sh(f"for _ in $(seq {int(secs * 10)}); do if {test}; then exit 0; fi; sleep 0.1; done; exit 1", check=False)
    assert done.returncode == 0, f"never came: {test}\n{s.sh('cat /out /err 2>/dev/null', check=False).stdout}"


def start_over_ssh(s: Server, flags: str) -> None:
    """The install as the app runs it: a command of an SSH session, no terminal."""
    s.sh("[ -e /root/.ssh/id ] || { mkdir -p -m 700 /root/.ssh; ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id; "
         "cp /root/.ssh/id.pub /root/.ssh/authorized_keys; systemctl start ssh; }")
    s.sh("rm -f /out /err; setsid ssh -i /root/.ssh/id -o StrictHostKeyChecking=no -o BatchMode=yes root@127.0.0.1 "
         f"\"MIN_NODE_URL=file:///rel MIN_NODE_KEY='{s.key}' bash /rel/install.sh install --host {HOST} {flags}\" "
         "> /out 2> /err < /dev/null & echo $! > /client")


def client_killed(s: Server) -> str:
    """The phone loses the server in the middle: the install still ends whole."""
    for stage in ("download", "start"):
        stop_at(s, stage)
        start_over_ssh(s, "--yes --role relay")
        wait_for(s, f"[ -e /at-{stage} ]")
        s.sh("kill -9 $(cat /client)")
        wait_for(s, "! pgrep -f '^sshd.*root@notty' > /dev/null")
        assert s.sh("cat /out").stdout == "", "control: the client died before the link"
        s.sh(f": > /go-{stage}")
        wait_for(s, "! pgrep -f '[i]nstall.sh install' > /dev/null")
        assert s.active(), f"cut at {stage}: half an install"
        again = s.install()
        assert again.stdout.strip() == s.link(), again.stdout
        s.sh("min-node remove --yes --purge")
    return "the client killed at the download and at the start; both ended whole, the next run gives the link"


def installer_killed(s: Server) -> str:
    """Stopped, it cleans up; killed outright, the next run does."""
    s.sh("ufw allow 22/tcp && ufw --force enable")
    stop_at(s, "start")
    start_over_ssh(s, "--yes --role relay")
    wait_for(s, "[ -e /at-start ]")
    assert s.sh(LEFT, check=False).stdout.count("\n") == 4, "control: it is half done"
    s.sh("pkill -TERM -f '^bash /rel/install.sh'; : > /go-start")
    wait_for(s, "! pgrep -f '[i]nstall.sh install' > /dev/null")
    left = s.sh(LEFT, check=False).stdout
    assert left == "", f"left behind: {left}"
    stop_at(s, "start")
    start_over_ssh(s, "--yes --role relay --port 7001")
    wait_for(s, "[ -e /at-start ]")
    s.sh("pkill -KILL -f '[i]nstall.sh install'; pkill -KILL -f 'sbin/[s]ystemctl'")
    assert s.sh(LEFT, check=False).stdout.count("\n") == 4, "control: killed half done"
    link = s.install("--yes --role mail --port 7002").stdout.strip()
    assert port_of(link) == "7002" and "&id=" in link and s.active(), link
    # Kept keys: a port that failed is not remembered with them.
    s.sh("min-node remove --yes")
    taken = s.install("--yes --role mail --port 22", check=False)
    assert taken.returncode != 0 and "did not start" in taken.stderr, taken.stderr
    assert s.install("--yes --role mail").stdout.strip() == link and s.active(), "the kept keys are stuck on port 22"
    return "TERM leaves nothing; after KILL the next install starts anew with its own settings"


def again(s: Server) -> str:
    """A second install gives the link of the node that is there."""
    link = s.install("--yes --role mail").stdout
    second = s.install("--yes --role relay")
    assert second.stdout == link and link.count("\n") == 1, second.stdout
    assert "already installed" in second.stderr, second.stderr
    s.sh("systemctl stop min-node")
    assert not s.active(), "control: the node is stopped"
    assert s.install().stdout == link and s.active(), "a stopped node was not started"
    s.sh("min-node remove --yes --purge")
    # Two at once: the second waits for the first.
    stop_at(s, "start")
    start_over_ssh(s, "--yes --role relay")
    wait_for(s, "[ -e /at-start ]")
    s.sh(f"MIN_NODE_URL=file:///rel MIN_NODE_KEY='{s.key}' setsid bash /rel/install.sh install --yes "
         f"--host {HOST} > /out2 2> /err2 < /dev/null & sleep 2; : > /go-start")
    wait_for(s, "[ -s /out ] && [ -s /out2 ]")
    first, second = s.sh("cat /out").stdout, s.sh("cat /out2").stdout
    assert first == second == s.link() + "\n" and s.active(), (first, second)
    said = s.sh("cat /err2").stdout
    assert "waiting for it" in said and "already installed" in said, f"it did not wait: {said}"
    return "the same link; a stopped node is started; of two at once the second waits"


def tight_umask(s: Server) -> str:
    """Root's umask may hide new files from others; the node runs as one of them."""
    done = s.sh(f"umask 077; MIN_NODE_URL=file:///rel MIN_NODE_KEY='{s.key}' "
                f"bash /rel/install.sh install --yes --host {HOST}")
    assert done.stdout == s.link() + "\n" and s.active(), "the node does not work"
    return "installed under umask 077, the node works"


def machine(s: Server) -> str:
    """--machine: events on stdout, and every refusal by its name."""
    def lines(flags: str, key: str | None = None, lang: str = "ru") -> list[str]:
        done = s.install(f"--machine --lang {lang} {flags}", key, check=False)
        said = done.stdout.splitlines()
        assert said[0] == "min-node 1" and (done.returncode == 0) == (said[-1] == "done"), done.stdout
        return said[1:]

    def refuses(name: str, said: list[str]) -> None:
        assert said[-1] == f"error {name}" and sum(l.startswith("error") for l in said) == 1, (name, said)
        left = s.sh(LEFT, check=False).stdout
        assert left == "", f"left behind: {left}"

    refuses("no-release", lines("", key=""))
    refuses("usage", lines("--role wrong"))
    refuses("usage", lines("--port 99999"))
    program = "/rel/min-linux-$(uname -m)"
    s.sh(f"cp {program} /good; printf x >> {program}")
    refuses("checksum", lines(""))
    s.sh(f"rm {program}")
    refuses("download", lines(""))
    s.sh(f"cp /good {program}; cp /rel/SHA256SUMS /sums; echo >> /rel/SHA256SUMS")
    refuses("signature", lines(""))
    s.sh("cp /sums /rel/SHA256SUMS; printf '#!/bin/sh\\nexit 1\\n' > /bad; systemctl start ssh")
    refuses("does-not-run", lines("--file /bad"))
    refuses("start", lines("--port 22"))
    s.sh("printf '#!/bin/sh\\necho riscv64\\n' > /usr/local/sbin/uname; chmod +x /usr/local/sbin/uname")
    refuses("arch", lines(""))
    s.sh("rm /usr/local/sbin/uname; useradd -m nobody2")
    assert s.sh("su nobody2 -c 'bash /rel/install.sh install --machine'", check=False).stdout == "min-node 1\nerror root\n"

    said = lines("--role mail")
    assert [l for l in said if l.startswith("step")] == ["step download", "step verify", "step start", "step firewall"], said
    assert f"link {s.link()}" in said and not any(l.startswith("already") for l in said), said
    advice = [l for l in said if l.startswith("advice")]
    port = port_of(s.link())
    assert advice[:3] == ["advice ssh password", "advice guessing open pkg=apt",
                          f"advice firewall off pkg=apt ssh_port=22 node_port={port}"], advice
    assert not any(ord(c) > 126 or ord(c) < 32 for l in said for c in l), said
    twice = lines("--role relay", lang="en")
    assert twice[0] == "already mail" and f"link {s.link()}" in twice, twice
    s.sh("printf 'PasswordAuthentication no\\n' > /etc/ssh/sshd_config.d/00-a.conf; ufw allow 22/tcp; ufw --force enable")
    alone = s.sh("min-node protect --machine").stdout.splitlines()
    assert alone[:3] == ["min-node 1", "advice ssh key", "advice firewall on"], alone
    return f"10 refusals by name, nothing left by any; {len(said)} lines of an install, {len(advice)} of them advice"


STATE_DIR = "/var/lib/private/min-node"


def planted(s: Server) -> str:
    """A node taken over plants entries in its own directory: root neither
    writes nor reads through them, and takes no lines from them."""
    link = s.install("--yes --role relay --port 7003").stdout.strip()
    s.sh("min-node remove --yes; printf 's3cret\\nURL=file:///evil\\n' > /secret; chmod 600 /secret; "
         "echo untouched > /victim")

    def cut_at_start(before: str, meanwhile: str) -> str:
        """An install over kept keys, ended at the start; its node.conf."""
        s.sh(before)
        stop_at(s, "start")
        start_over_ssh(s, "--yes --role relay")
        wait_for(s, "[ -e /at-start ]")
        conf = s.sh("cat /etc/min-node/node.conf").stdout
        s.sh(meanwhile + "; pkill -TERM -f '^bash /rel/install.sh'; : > /go-start")
        wait_for(s, "! pgrep -f '[i]nstall.sh install' > /dev/null")
        return conf

    port = f"{STATE_DIR}/port"
    faults = []
    # The write: `port` turns into a symlink after it was read.
    conf = cut_at_start(":", f"ln -sfn /victim {port}")
    assert "KEPT_PORT=7003\n" in conf, f"control: the port is kept: {conf}"
    if s.sh("cat /victim").stdout != "untouched\n":
        faults.append("wrote through the symlink")
    if s.sh(f"[ ! -L {port} ] && cat {port}", check=False).stdout != "7003\n":
        faults.append("the kept port is not back")
    if s.sh(f"stat -c %u {port} {STATE_DIR} | sort -u | wc -l").stdout != "1\n":
        faults.append("the kept port is not the service's to read")
    # The read: a symlink, a port with more lines, a FIFO.
    s.sh(f"echo 7004 > /port; echo '{link.replace('7003', '7004')}' > /link; chmod 600 /port /link")
    for name, plant in {"a symlink": f"ln -sfn /secret {port}",
                        "a symlink to a port": f"ln -sfn /port {port}",
                        "more lines": f"rm -f {port}; printf '7003\\nURL=file:///evil\\n' > {port}",
                        "not a port": f"rm -f {port}; echo 70030 > {port}",
                        "a FIFO": f"rm -f {port}; mkfifo {port}"}.items():
        conf = cut_at_start(plant, ":")
        if "s3cret" in conf or "evil" in conf or "KEPT_PORT=7" in conf:
            faults.append(f"{name} was read into node.conf")
    s.sh(f"rm -f {port}; echo 7003 > {port}; chown --reference={STATE_DIR} {port}")
    assert s.install("--yes --role relay").stdout.strip() == link and s.active(), "control: the keys still work"
    assert "KEPT_PORT=7" not in s.sh("cat /etc/min-node/node.conf").stdout, "the kept port outlives the installation"
    # The link: read by root while the node runs.
    for name, plant in {"a symlink": "ln -sfn /secret link.txt",
                        "a symlink to a link": "ln -sfn /link link.txt",
                        "more lines": f"rm -f link.txt; printf '%s\\nerror planted\\n' '{link}' > link.txt",
                        "a FIFO": "rm -f link.txt; mkfifo link.txt"}.items():
        s.sh(f"cd {STATE_DIR}; {plant}")
        for command in ("link", "protect --machine", "status"):
            done = s.sh(f"timeout 20 min-node {command} < /dev/null", check=False)
            if "s3cret" in done.stdout + done.stderr or "planted" in done.stdout or "7004" in done.stdout + done.stderr or done.returncode == 124:
                faults.append(f"min-node {command} took {name} for a link")
    assert not faults, "; ".join(faults)
    return "port: 1 write and 5 reads refused, link: 4 reads by 3 commands; the untouched keys still work"


def by_hand(s: Server) -> str:
    """The questions, the QR and the menu, on a real terminal."""
    script = (f"MIN_NODE_URL=file:///rel MIN_NODE_KEY='{s.key}' "
              f"bash <(cat /rel/install.sh)")
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("podman", ["podman", "exec", "-it", "-e", "LANG=C.UTF-8", s.name, "bash", "-c", script])
    seen = ""

    def until(what: str, answer: str | None) -> None:
        nonlocal seen
        deadline, start = time.monotonic() + 45, len(seen)
        while what not in seen[start:]:
            assert time.monotonic() < deadline, f"no {what!r} in:\n{seen}"
            if select.select([fd], [], [], 0.5)[0]:
                try:
                    seen += os.read(fd, 65536).decode(errors="replace")
                except OSError:
                    assert what in seen[start:], f"ended without {what!r}:\n{seen}"
        if answer is not None:
            os.write(fd, (answer + "\n").encode())

    until("[1] ", "2")
    until("[Y/n]", "")
    until("панели хостинга: ", HOST)
    until("min://node?", None)
    until("читать сообщения он не может", None)
    os.waitpid(pid, 0)
    assert seen.count("█") > 100, "no QR"
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("podman", ["podman", "exec", "-it", s.name, "min-node"])
    until("> ", "2")
    until("Узел работает", None)
    until("> ", "6")
    until("Защита сервера", None)
    until("> ", "0")
    os.waitpid(pid, 0)
    Path(os.environ.get("MIN_T876_TRANSCRIPT", "/dev/null")).write_text(seen)
    return "language, one question, the address behind NAT, QR, the menu"


SCENES = [install_and_reboot, tampered, settings, copy_and_move, updates, client_killed, installer_killed,
          again, tight_umask, machine, planted, by_hand]
OWN_SIGNER = (tampered, updates)


def trial_release(out: Path, keys: Path, image: str) -> None:
    """What release.sh makes, for this machine only and without its long build."""
    out.mkdir()
    program = out / f"min-linux-{platform.machine()}"
    box = run("podman", "create", image).stdout.strip()
    try:
        run("podman", "cp", f"{box}:/min", str(program))
    finally:
        run("podman", "rm", "-f", "-v", box)
    shutil.copy(HERE / "install.sh", out / "install.sh")
    sums = "".join(f"{hashlib.sha256((out / f).read_bytes()).hexdigest()}  {f}\n"
                   for f in ("install.sh", program.name))
    (out / "SHA256SUMS").write_text(f"release {time.strftime('%Y%m%d%H%M%S', time.gmtime())}\n{sums}")
    sign(out, keys)


def make_keys(keys: Path) -> None:
    subprocess.run([HERE / "release-keys.sh", "make", keys], check=True, env=os.environ | {"RELEASE_KEYS_OPEN": "1"})


def sign(release: Path, keys: Path) -> None:
    run(str(HERE / "release-keys.sh"), "sign", str(keys), str(release / "SHA256SUMS"))
    (release / "key.line").write_text(run(str(HERE / "release-keys.sh"), "line", str(keys)).stdout)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--image", default="localhost/min-node:latest")
    ap.add_argument("--release", type=Path, help="a directory made by deploy/release.sh")
    ap.add_argument("--key", type=Path, help="a file with its keys: deploy/release-keys.sh line")
    ap.add_argument("scenes", nargs="*", metavar="SCENE", help=", ".join(f.__name__ for f in SCENES))
    a = ap.parse_args()
    if (a.release is None) != (a.key is None):
        ap.error("--release and --key go together")
    if a.key and a.key.read_text().split()[::2] != list(KINDS):
        ap.error("--key takes the line of release-keys.sh")
    chosen = [f for f in SCENES if not a.scenes or f.__name__ in a.scenes]
    if not chosen:
        sys.exit("no such scene")
    if run("podman", "image", "exists", SYSTEMD_IMAGE, check=False).returncode != 0:
        run("podman", "build", "-t", SYSTEMD_IMAGE, "-", stdin=SYSTEMD_CONTAINERFILE)

    with tempfile.TemporaryDirectory() as tmp:
        release, resigned, keys = Path(tmp) / "rel", Path(tmp) / "resigned", Path(tmp) / "keys"
        make_keys(keys)
        if a.release:
            shutil.copytree(a.release, release)
            shutil.copy(a.key, release / "key.line")
        else:
            trial_release(release, keys, a.image)
        shutil.copytree(release, resigned)
        sign(resigned, keys)

        def play(scene) -> bool:
            began, server = time.monotonic(), None
            try:
                server = Server(resigned if scene in OWN_SIGNER else release)
                if scene in OWN_SIGNER:  # these make releases of their own, with the throwaway keys
                    run("podman", "cp", str(keys), f"{server.name}:/signer")
                    run("podman", "cp", str(HERE / "release-keys.sh"), f"{server.name}:/keys.sh")
                said = scene(server)
                print(f"ok   {scene.__name__} ({time.monotonic() - began:.0f} s): {said}", flush=True)
                return True
            except Exception as e:  # a scene's failure must not hide the others
                print(f"FAIL {scene.__name__}: {type(e).__name__}: {e}", flush=True)
                return False
            finally:
                if server:
                    server.close()

        # The scene with a terminal forks, so it runs before the threads start.
        results = [play(f) for f in chosen if f is by_hand]
        with ThreadPoolExecutor(3) as pool:
            results += pool.map(play, [f for f in chosen if f is not by_hand])
    print(f"{sum(results)}/{len(chosen)} scenes ok")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
