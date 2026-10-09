#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reference-client test: a full Reticulum client via the RNS API connects to rnsd,
makes an announce, sends an encrypted packet to the recipient. Compare with the behaviour of `min send`.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time

import RNS


def write_config(cfg_dir: str, rnsd_host: str, rnsd_port: int) -> None:
    os.makedirs(cfg_dir, exist_ok=True)
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write(f"""[reticulum]
  enable_transport = no
  share_instance = no
  shared_instance_port = 37448
  instance_control_port = 37449

[logging]
  loglevel = 6

[interfaces]
  [[Min Test Sender]]
    type = TCPClientInterface
    enabled = yes
    target_host = {rnsd_host}
    target_port = {rnsd_port}
    dynamic_mtu = no
""")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--rnsd", required=True)
    p.add_argument("--to-dest", required=True, help="hex destination_hash of the recipient")
    p.add_argument("--to-pub", required=True, help="hex 64-byte public key of the recipient")
    p.add_argument("--text", required=True)
    p.add_argument("--wait", type=float, default=8.0)
    args = p.parse_args()

    host, port_s = args.rnsd.split(":")
    cfg = tempfile.mkdtemp(prefix="min-rns-sender-")
    write_config(cfg, host, int(port_s))
    print(f"sender config: {cfg}", file=sys.stderr)

    RNS.Reticulum(configdir=cfg, loglevel=6)
    time.sleep(1.5)  # give the interface time to come up

    # Sender identity.
    sender_id = RNS.Identity()
    print(f"sender identity hash: {sender_id.hexhash}", file=sys.stderr)

    sender_dest = RNS.Destination(
        sender_id, RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "delivery"
    )
    sender_dest.announce(app_data=b"py-sender")
    time.sleep(2.0)

    # Recipient identity (public only).
    recipient_pub_bytes = bytes.fromhex(args.to_pub)
    recipient_id = RNS.Identity(create_keys=False)
    recipient_id.load_public_key(recipient_pub_bytes)
    print(f"recipient identity hash: {recipient_id.hexhash}", file=sys.stderr)
    expected_dest = RNS.Destination.hash(recipient_id, "lxmf", "delivery")
    print(f"expected dest from pub: {expected_dest.hex()}", file=sys.stderr)
    print(f"provided dest:          {args.to_dest}", file=sys.stderr)

    # Outbound destination to the recipient.
    recipient_dest = RNS.Destination(
        recipient_id, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery"
    )

    payload = args.text.encode("utf-8")
    packet = RNS.Packet(recipient_dest, payload, packet_type=RNS.Packet.DATA, create_receipt=False)
    packet.send()
    print(f"py-sender sent {len(payload)} bytes plaintext to {recipient_dest.hexhash}", file=sys.stderr)

    time.sleep(args.wait)
    print("done", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
