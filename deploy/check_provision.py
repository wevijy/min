#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""TASK-877 acceptance: the app's calls put a node on a server over SSH. Run by
hand (not in the gate: it starts containers with systemd and sshd inside).

    podman build -f deploy/Containerfile -t min-node .
    cargo build -p min-ffi --example install_node
    python3 deploy/check_provision.py [--os NAME ...] [SCENE ...]

The client is crates/min-ffi/examples/install_node.rs: what the phone runs,
minus the screens. The servers listen on 127.0.0.1 only; every password and key
is made for the run. `--os` tries the first scene on other systems too.
"""

from __future__ import annotations

import argparse
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_install import LEFT, SYSTEMD_CONTAINERFILE, SYSTEMD_IMAGE, Server, run, stop_at, trial_release, wait_for  # noqa: E402

CLIENT = Path(__file__).resolve().parent.parent / "target/debug/examples/install_node"
APT = ("apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv "
       "openssh-server openssh-client sudo curl ca-certificates iproute2 procps {}")
SYSTEMS = {  # name: (base image, how to install)
    "debian13": (SYSTEMD_IMAGE, "apt-get update && apt-get install -y --no-install-recommends sudo fish tcsh "
                                "openssh-client"),
    "debian12": ("docker.io/library/debian:bookworm-slim", APT.format("")),
    "ubuntu2204": ("docker.io/library/ubuntu:22.04", APT.format("")),
    "ubuntu2404": ("docker.io/library/ubuntu:24.04", APT.format("")),
    "ubuntu2604": ("docker.io/library/ubuntu:26.04", APT.format("sudo-rs")),
    "alma9": ("docker.io/library/almalinux:9", "dnf install -y systemd openssh-server openssh-clients sudo "
                                               "iproute procps-ng util-linux"),
}
# What the distributions offer, checked with `sshd -T` in clean images.
ML_KEM, SNTRUP = {"debian13", "ubuntu2604"}, {"debian12", "ubuntu2204", "ubuntu2404"}
STEPS = ["Connect", "Login", "Prepare", "Download", "Verify", "Start", "Firewall"]


def image(system: str) -> str:
    return f"localhost/min-t877-{system}:latest"


def build(system: str) -> None:
    if run("podman", "image", "exists", image(system), check=False).returncode == 0:
        return
    base, setup = SYSTEMS[system]
    if base == SYSTEMD_IMAGE and run("podman", "image", "exists", base, check=False).returncode != 0:
        run("podman", "build", "-t", base, "-", stdin=SYSTEMD_CONTAINERFILE)
    run("podman", "build", "-t", image(system), "-",
        stdin=f"FROM {base}\nENV DEBIAN_FRONTEND=noninteractive\nRUN {setup}\nCMD [\"/sbin/init\"]\n")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Said:
    """The client's lines."""

    def __init__(self, text: str) -> None:
        self.lines = text.splitlines()

    def all(self, word: str) -> list[str]:
        return [l.split(" ", 1)[1] for l in self.lines if l.startswith(word + " ")]

    def one(self, word: str) -> str:
        found = self.all(word)
        assert len(found) == 1, f"no single `{word}`: {self.lines}"
        return found[0]


class Vps(Server):
    """A server as a hosting hands it out: an address, root and a password."""

    def __init__(self, release: Path, tmp: Path, system: str = "debian13") -> None:
        self.node_port, self.password = free_port(), f"pw-{secrets.token_hex(12)}"
        super().__init__(release, "-p", "127.0.0.1::22",
                         "-p", f"127.0.0.1:{self.node_port}:{self.node_port}", image=image(system))
        self.port = run("podman", "port", self.name, "22/tcp").stdout.strip().rsplit(":", 1)[1]
        self.dir = tmp / self.name
        self.dir.mkdir()
        self.log = self.dir / "client.log"
        self.user("root", self.password)
        self.sh("mkdir -p /etc/ssh/sshd_config.d; "
                "printf 'PermitRootLogin yes\\nPasswordAuthentication yes\\n' > /etc/ssh/sshd_config.d/00-hosting.conf; "
                "ssh-keygen -A > /dev/null; systemctl restart ssh || systemctl restart sshd")

    def user(self, name: str, password: str, flags: str = "") -> str:
        """The password goes by the input: on a command line `ps` would show it."""
        if name != "root":
            self.sh(f"useradd -m {flags} {name}")
        run("podman", "exec", "-i", self.name, "chpasswd", stdin=f"{name}:{password}\n")
        return password

    def client(self, **env: object) -> subprocess.Popen[str]:
        base = {"PATH": os.environ["PATH"], "HOST": "127.0.0.1", "PORT": self.port, "LOG": self.log,
                "LOGIN": "root", "PASSWORD": self.password, "NODE_PORT": self.node_port,
                "RELEASE_URL": "file:///rel", "RELEASE_KEY": self.key} | env
        return subprocess.Popen([CLIENT], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env={k: str(v) for k, v in base.items()})

    def ask(self, **env: object) -> Said:
        client = self.client(**env)
        out, err = client.communicate(timeout=120)
        assert client.returncode == 0, err
        return Said(out)

    def fingerprint(self, **env: object) -> str:
        return self.ask(LOGIN="", **env).one("key").split()[0]

    def install(self, **env: object) -> Said:  # type: ignore[override]
        if "FINGERPRINT" not in env:
            env["FINGERPRINT"] = self.fingerprint()
        return self.ask(**env)

    def refuses(self, kind: str, **env: object) -> None:
        said = self.install(**env)
        assert said.all("error") == [kind], f"not {kind}: {said.lines}"
        left = self.sh(LEFT, check=False).stdout
        assert left == "", f"left behind: {left}"

    def purge(self) -> None:
        self.sh("min-node remove --yes --purge")

    def logins(self) -> list[str]:
        """What sshd says of the logins it was offered."""
        said = self.sh("journalctl --no-pager -o cat").stdout.splitlines()
        return [l for l in said if l.startswith(("Accepted ", "Failed password", "Failed publickey", "Invalid user"))]


def installed(s: Vps, said: Said, already: bool = False) -> str:
    """A finished installation, checked the way the app would."""
    link = said.one("link")
    assert said.all("error") == [], said.lines
    assert said.one("already").startswith(str(already).lower()), said.lines
    assert said.all("other") == [], f"another address: {said.lines}"
    assert said.one("answers") == "true", "the node of the link does not answer"
    assert link == s.link() and f"h=127.0.0.1&p={s.node_port}&" in link, link
    return link


def by_password(s: Vps) -> str:
    """An address and a password become a node, and the password is nowhere."""
    key = s.ask(LOGIN="").one("key").split()
    ours = s.sh("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[1]
    assert key == [ours, "ssh-ed25519", "mlkem768x25519-sha256", "true"], (key, ours)
    assert s.logins() == [], "a login before the confirmation"

    stop_at(s, "start")
    client = s.client(FINGERPRINT=ours)
    wait_for(s, "[ -e /at-start ]")
    procs = s.sh("cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null | tr '\\0' '\\n'").stdout
    assert "install.sh" in procs and "--role" in procs, "control: the installer is seen running"
    s.sh(": > /go-start")
    out, err = client.communicate(timeout=60)
    said = Said(out)
    link = installed(s, said)
    assert said.all("step") == STEPS, said.lines
    assert "SshKeyOnly Some(false) None" in said.all("advice"), said.lines
    files = s.sh("cat /root/.*history /home/*/.*history 2>/dev/null; journalctl --no-pager; "
                 "grep -rslF 'min-node 1' /tmp /var/tmp || true; ls /tmp").stdout
    log = s.log.read_text()
    assert "russh" in log and "node installed over SSH" in log, "control: the log is caught"
    for where, text in {"the link": link, "the processes": procs, "the server's files": files,
                        "the client's log": log, "the client's words": out + err}.items():
        assert s.password not in text, f"the password is in {where}"
    assert "min-node 1" not in files and "install.sh" not in s.sh("ls -R /tmp").stdout, "the script stayed in /tmp"
    assert "root" not in link and link not in log and ours[7:] not in log, "the log names the server's key or the link"
    # The app's own transport names the node's address when it checks the finished node.
    ssh_part = [l for l in log.splitlines() if "min_transport" not in l]
    assert len(ssh_part) > 20 and not any("127.0.0.1" in l for l in ssh_part), "the SSH part logs the address"
    again = s.install(RELAY=1)
    assert installed(s, again, already=True) == link
    assert again.one("already") == "true Some(true)", "the earlier node keeps its role"
    return f"{len(STEPS)} steps, a node that answers; the password in none of 5 places; the second run gives the link"


def by_key(s: Vps) -> str:
    """Keys of three kinds, one of them locked, and a key the server does not know."""
    s.sh("printf 'PasswordAuthentication no\\n' > /etc/ssh/sshd_config.d/00-hosting.conf; mkdir -p -m 700 /root/.ssh; "
         "systemctl restart ssh")
    s.refuses("PasswordLoginOff")
    keys = {}
    for name, flags in {"ed25519": "-t ed25519", "rsa": "-t rsa -b 2048 -m PEM", "ecdsa": "-t ecdsa",
                        "stranger": "-t ed25519"}.items():
        keys[name] = s.dir / name
        phrase = "locked-by-this" if name == "ed25519" else ""
        run("ssh-keygen", "-q", *flags.split(), "-N", phrase, "-C", "", "-f", str(keys[name]))
        if name != "stranger":
            run("podman", "exec", "-i", s.name, "sh", "-c", "cat >> /root/.ssh/authorized_keys",
                stdin=Path(f"{keys[name]}.pub").read_text())
    s.refuses("KeyRejected", KEY_FILE=keys["stranger"])
    s.refuses("KeyNeedsPassphrase", KEY_FILE=keys["ed25519"])
    s.refuses("KeyUnreadable", KEY_FILE=f"{keys['rsa']}.pub")
    link = installed(s, s.install(KEY_FILE=keys["ed25519"], PASSPHRASE="locked-by-this"))
    for name in ("rsa", "ecdsa"):
        assert installed(s, s.install(KEY_FILE=keys[name]), already=True) == link
    secret = [l for l in keys["rsa"].read_text().splitlines() if len(l) == 64]
    assert len(secret) > 10 and not any(l in s.log.read_text() for l in secret), "the key is in the log"
    return "a locked ed25519, an RSA and an ECDSA key log in; 4 refusals by name"


def by_sudo(s: Vps) -> str:
    """A login that is not root, with four shells and every answer of sudo."""
    done, password_of = 0, {}
    for shell in ("bash", "dash", "fish", "tcsh"):
        name = f"u{shell}"
        password = password_of[name] = s.user(name, f"pw-{secrets.token_hex(8)}", f"-s $(command -v {shell}) -G sudo")
        s.sh(f"echo 'echo greeting from {shell}' >> /home/{name}/.bashrc")
        installed(s, s.install(LOGIN=name, PASSWORD=password))
        assert password not in s.sh("journalctl --no-pager").stdout + s.log.read_text()
        s.purge()
        done += 1
    # The strictest case for a login's other programs: one sudo ticket for all of them.
    s.sh("echo 'Defaults timestamp_type=global' > /etc/sudoers.d/global")
    installed(s, s.install(LOGIN="ubash", PASSWORD=password_of["ubash"]))
    assert s.sh("runuser -u ubash -- sudo -n true", check=False).returncode != 0, "root is left open to the login"
    s.purge()
    free = s.user("free", f"pw-{secrets.token_hex(8)}")
    s.sh("echo 'free ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/free")
    installed(s, s.install(LOGIN="free", PASSWORD=free))
    s.purge()
    plain = s.user("plain", f"pw-{secrets.token_hex(8)}")
    s.refuses("SudoRefused", LOGIN="plain", PASSWORD=plain)
    both = s.user("both", f"pw-{secrets.token_hex(8)}", "-G sudo")
    s.refuses("SudoWrongPassword", LOGIN="both", PASSWORD=both, SUDO_PASSWORD="not-this")
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(s.dir / "k"))
    run("podman", "exec", "-i", s.name, "sh", "-c", "mkdir -p -m 700 /home/both/.ssh; cat > /home/both/.ssh/authorized_keys; "
        "chown -R both: /home/both/.ssh", stdin=(s.dir / "k.pub").read_text())
    s.refuses("SudoPasswordNeeded", LOGIN="both", KEY_FILE=s.dir / "k")
    installed(s, s.install(LOGIN="both", KEY_FILE=s.dir / "k", SUDO_PASSWORD=both))
    return f"{done} shells with a sudo password, one without, a key with a sudo password; 3 refusals by name"


def refusals(s: Vps) -> str:
    """Every refusal a person can cause, by name and with nothing left."""
    s.refuses("WrongPassword", PASSWORD="not-this")
    s.refuses("WrongPassword", LOGIN="nobody-like-that")
    s.refuses("NoRelease", RELEASE_URL="")
    s.refuses("Unreachable", PORT=free_port(), FINGERPRINT="SHA256:x")
    s.refuses("DownloadFailed", RELEASE_URL="file:///nowhere")
    s.refuses("NodeDidNotStart", NODE_PORT=22)
    s.sh("printf x >> /rel/min-linux-$(uname -m)")
    s.refuses("BadRelease")
    s.sh("sed -i 's/UsePAM.*//' /etc/ssh/sshd_config; printf 'UsePAM yes\\n' >> /etc/ssh/sshd_config; "
         "systemctl restart ssh")
    old = s.user("old", f"pw-{secrets.token_hex(8)}", "-G sudo")
    s.sh("chage -d 0 old")
    s.refuses("PasswordExpired", LOGIN="old", PASSWORD=old)
    return "8 refusals by name, nothing left by any"


def changed_key(s: Vps) -> str:
    """Another host key than the confirmed one gets no password."""
    was = s.fingerprint()
    s.sh("rm /etc/ssh/ssh_host_*; ssh-keygen -A > /dev/null; systemctl restart ssh")
    s.refuses("HostKeyChanged", FINGERPRINT=was)
    assert s.logins() == [], s.logins()
    installed(s, s.install())
    assert s.logins()[0].startswith("Accepted password for root"), "control: a login would be seen"
    return "refused before a login; the new key, confirmed, installs"


def other_address(s: Vps) -> str:
    """A node that was there under another address is not passed off as this one."""
    s.sh(f"MIN_NODE_URL=file:///rel MIN_NODE_KEY='{s.key}' bash /rel/install.sh install --yes "
         f"--host node.example.org --port {s.node_port}")
    said = s.install()
    assert said.one("other") == "node.example.org" and said.one("already").startswith("true"), said.lines
    s.purge()
    installed(s, s.install())
    return "the person is told of node.example.org; without the earlier node it is a plain install"


def cut(s: Vps) -> str:
    """The connection goes in the middle: the install ends whole, a repeat gives the link."""
    print_steps = {"download": "Download", "start": "Start"}
    fingerprint = s.fingerprint()
    ways = {"the app is killed": ("download", lambda c: c.send_signal(signal.SIGKILL)),
            "the server drops the session": ("start", lambda c: s.sh("pkill -KILL -f '^sshd.*root@notty'"))}
    for way, (stage, act) in ways.items():
        stop_at(s, stage)
        client = s.client(FINGERPRINT=fingerprint)
        wait_for(s, f"[ -e /at-{stage} ]")
        act(client)
        out = client.communicate(timeout=60)[0]
        said = Said(out)
        assert said.all("link") == [] and said.all("step")[-1] == print_steps[stage], (way, out)
        assert client.returncode != 0 or said.one("error") == "Disconnected", (way, out)
        s.sh(f": > /go-{stage}")
        wait_for(s, "! pgrep -f '[i]nstall.sh install' > /dev/null")
        assert s.active(), f"{way}: half an install"
        installed(s, s.install(), already=True)
        s.purge()
    # The person changes their mind while the server works.
    stop_at(s, "start")
    said = s.install(CANCEL_AT="Start")
    assert said.one("error") == "Cancelled", said.lines
    s.sh(": > /go-start")
    wait_for(s, "! pgrep -f '[i]nstall.sh install' > /dev/null")
    installed(s, s.install(), already=True)
    left = s.sh("ls -A /tmp | grep '^tmp' || true").stdout
    assert left == "", f"left in /tmp: {left}"
    return "killed, dropped and cancelled in the middle; each time whole on the server and the repeat takes the link"


def classical(s: Vps) -> str:
    """A server without the hybrid is refused until the person agrees."""
    s.sh("echo 'KexAlgorithms curve25519-sha256' "
         "> /etc/ssh/sshd_config.d/00-kex.conf; systemctl restart ssh")
    assert s.ask(LOGIN="").one("error") == "NoPostQuantum"
    s.refuses("NoPostQuantum", FINGERPRINT="SHA256:x")
    assert s.logins() == [], "a login went out"
    key = s.ask(LOGIN="", CLASSICAL=1).one("key").split()
    assert key[2:] == ["curve25519-sha256", "false"], key
    installed(s, s.install(FINGERPRINT=key[0], CLASSICAL=1))
    return "refused before a login; allowed, it installs over curve25519-sha256"


SCENES = [by_password, by_key, by_sudo, refusals, changed_key, other_address, cut, classical]


def on_system(system: str):
    """An installation on another system: as root, then by sudo of its own kind."""
    def scene(s: Vps) -> str:
        flag = {} if system in ML_KEM | SNTRUP else {"CLASSICAL": 1}
        if flag:
            assert s.ask(LOGIN="").one("error") == "NoPostQuantum"
        key = s.ask(LOGIN="", **flag).one("key").split()
        exchange = "mlkem768x25519" if system in ML_KEM else "sntrup761x25519" if system in SNTRUP else "curve25519"
        assert key[2].startswith(exchange), key
        said = s.install(FINGERPRINT=key[0], **flag)
        installed(s, said)
        s.purge()
        group = "wheel" if system.startswith("alma") else "sudo"
        password = s.user("person", f"pw-{secrets.token_hex(8)}", f"-s /bin/bash -G {group}")
        installed(s, s.install(FINGERPRINT=key[0], LOGIN="person", PASSWORD=password, **flag))
        s.purge()
        s.refuses("SudoWrongPassword", FINGERPRINT=key[0], LOGIN="person", PASSWORD=password,
                  SUDO_PASSWORD="not-this", **flag)
        plain = s.user("plain", f"pw-{secrets.token_hex(8)}", "-s /bin/bash")
        s.refuses("SudoRefused", FINGERPRINT=key[0], LOGIN="plain", PASSWORD=plain, **flag)
        sudo = s.sh("sudo --version").stdout.splitlines()[0]
        return f"{key[2]}; root and `{sudo}`; advice {len(said.all('advice'))}"
    scene.__name__ = system
    return scene


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--image", default="localhost/min-node:latest")
    ap.add_argument("--os", nargs="*", default=[], choices=[s for s in SYSTEMS if s != "debian13"])
    ap.add_argument("scenes", nargs="*", metavar="SCENE", help=", ".join(f.__name__ for f in SCENES))
    a = ap.parse_args()
    chosen = [(f, "debian13") for f in SCENES if (not a.scenes and not a.os) or f.__name__ in a.scenes]
    chosen += [(on_system(system), system) for system in a.os]
    if not chosen or len(chosen) < len(a.scenes):
        sys.exit("no such scene")
    if not CLIENT.exists():
        sys.exit("first: cargo build -p min-ffi --example install_node")
    for system in {system for _, system in chosen}:
        build(system)

    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(tmp / "key"))
        trial_release(tmp / "rel", tmp / "key", a.image)

        def play(what) -> bool:
            (scene, system), began, server = what, time.monotonic(), None
            try:
                server = Vps(tmp / "rel", tmp, system)
                said = scene(server)
                print(f"ok   {scene.__name__} ({time.monotonic() - began:.0f} s): {said}", flush=True)
                return True
            except Exception as e:  # a scene's failure must not hide the others
                print(f"FAIL {scene.__name__}: {type(e).__name__}: {e}", flush=True)
                return False
            finally:
                if server:
                    server.close()

        with ThreadPoolExecutor(3) as pool:
            results = list(pool.map(play, chosen))
    print(f"{sum(results)}/{len(chosen)} scenes ok")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
