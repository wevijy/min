# Running a Min node on a server

A Min node is one program and one directory. It relays the traffic of the
people who add it; in the `mail` role it also keeps sealed letters for those
who are offline. It cannot read anyone's messages, but it does see the IP
addresses of the devices that connect and when they are online.

You need a server with a public IP address (any cheap VPS will do; a domain
is not needed). Pick one of the three ways below; all of them print the
same thing — a `min://node?…` link and a QR code to add the node in the app.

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
- Check a built image: `python3 deploy/check_server_build.py`.
- The build leaves the Rust build image (about 1 GB) in the engine's cache;
  it is only needed to build again. Free the space with
  `podman rmi docker.io/library/rust:1.97.1-alpine` and `podman image prune`
  (or the same with `docker`).
