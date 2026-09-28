# Min protocol specifications

These documents describe the protocol as the code implements it, for a
reviewer who checks the code against them or for someone writing a second
implementation. Where a spec and the code disagree, the code is the authority
and the spec is the bug. For a first read, start with the overview in
[`../how-min-works.md`](../how-min-works.md).

| Spec | What it covers |
|---|---|
| [identity.md](identity.md) | Keys, addresses, announces, the PQ bundle, wire suites |
| [link-pq-upgrade.md](link-pq-upgrade.md) | Upgrading a Reticulum Link to the hybrid post-quantum handshake |
| [prekey-rotation.md](prekey-rotation.md) | Signed prekeys for offline mail: issue, rotate, prune, trial-open |
| [group-roles.md](group-roles.md) | Owners, admins and heirs in MLS groups, and who may commit what |
| [prop-peer-sync.md](prop-peer-sync.md) | Propagation nodes: store-and-forward and node-to-node sync |

Normative words (MUST, SHOULD, MAY) follow RFC 2119.
