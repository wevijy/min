# Running a Min node on a server

A Min node is one program and one directory. It relays the traffic of the
people who add it; in the `mail` role it also keeps sealed letters for those
who are offline. It cannot read anyone's messages, but it does see the IP
addresses of the devices that connect and when they are online.

You need a server with a public IP address (any cheap VPS will do; a domain
is not needed). Every way below ends the same — with a `min://node?…` link
and a QR code to add the node in the app.

## The install script (recommended)

It needs a Linux with systemd (Debian, Ubuntu, Fedora and the like) and root:

    curl -fsSLO https://github.com/wevijy/min/releases/latest/download/install.sh && sudo bash install.sh

The script downloads the node from the latest release. What it downloads runs
only if the checksum and three signatures are right: Ed25519, RSA-4096 and the
post-quantum ML-DSA-65. A server with OpenSSL older than 3.5 cannot check the
third at the first installation and says so; on updates the installed program
checks it itself.

To install a build of your own (the next section makes `min`), run the script
next to this file: `sudo bash install.sh --file ./min`.

The script asks whether to keep messages for those who are offline, sets up a
service (without root, starts by itself after a reboot), opens the port in ufw
or firewalld if one of them is on, and shows the QR. From then on `min-node`
runs the node: alone it is a menu, with a word it does the thing at once:

| | |
|---|---|
| `min-node link` | the link and the QR |
| `min-node status`, `min-node log` | state and log |
| `min-node update` | update; if the new version does not start, the old one returns |
| `min-node role mail` or `relay` | keep messages, or only relay |
| `min-node host …`, `min-node port …` | change the address or the port in the link |
| `min-node backup`, `min-node restore …` | a copy of the keys, a move to another server |
| `min-node protect` | advice on protecting the server; it changes nothing |
| `min-node remove` | remove the node |

Without questions: `sudo bash install.sh --yes --role mail`; the
link is all that goes to stdout. Such an installation goes on to the end even if
the connection to the server is lost. One that asks its questions at a terminal
is then undone whole, like any installation that is stopped; if it was killed
outright, the next run cleans up. Run again
on a server that has a node, it gives that node's link. `--machine` is for a
program that starts it: stdout then has a line for every step, for each piece
of advice and for the reason of a failure. If the hosting has a firewall of its own,
open the port in its panel too. The three ways below do without the script.

## 1. Just the program

Build the static binary once (Docker or Podman does the compiling, the file
then runs on any Linux):

    podman build -f deploy/Containerfile -t min-node .
    podman create --name min-tmp min-node && podman cp min-tmp:/min ./min && podman rm min-tmp

Copy `min` to the server and start it:

    ./min serve --role mail      # or without --role: a plain relay

The first start makes the node in `~/.local/share/min/serve` and picks a
random port; later starts need no flags and print the same link. Open that
TCP port in the firewall. `./min serve --show-link` prints the link again.

## 2. Docker

    docker build -f deploy/Containerfile -t min-node .
    docker run -d --name min --restart unless-stopped --network host \
        -v min-node:/data min-node --role mail
    docker logs min

`--network host` lets the node see the server's own address and use its
random port without a port mapping. The volume `min-node` *is* the node:
remove and recreate the container freely, the link stays the same. To move
the node, move the volume.

With a port mapping instead, name the port and the address on the first
start; both are remembered, so later containers need neither:

    docker run -d --name min --restart unless-stopped -p 443:443 \
        -v min-node:/data min-node --role mail --port 443 --host <server ip>

## 3. Podman

The same commands with `podman` in place of `docker`; it runs without root.

## Notes

- Back up the node's directory (or volume): it holds the node's keys. Lose
  it and the link changes; everyone has to add the node again.
- Behind NAT, or if the address found is not public, pass `--host <ip>`.
- `--host`, `--port` and `--role relay|mail`, given once, are remembered.
  An address the node found by itself is not: if the server's address
  changes, the next start finds the new one. `--label`
  names who hands out the link; `--plain` (no TLS wrapper) is for tests.
- Check a built image: `python3 deploy/check_server_build.py`; the install
  script: `python3 deploy/check_install.py` (Podman). The same over SSH, the way
  the app does it: `python3 deploy/check_provision.py`.
- The build leaves the Rust build image (about 1 GB) in the engine's cache;
  it is only needed to build again. Free the space with
  `podman rmi docker.io/library/rust:1.97.1-alpine` and `podman image prune`
  (or the same with `docker`).
