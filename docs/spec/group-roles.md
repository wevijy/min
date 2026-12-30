# Group roles and authorization over MLS

Status: describes the code as implemented. The app hides groups and channels
for now; the code below is in the core and is tested. Normative words (MUST,
MUST NOT, SHOULD, MAY) follow RFC 2119.

## 1. Purpose and scope

MLS (RFC 9420, implemented here by `openmls` 0.10) authenticates members but
does not decide who may add, remove or promote whom; RFC 9750 leaves
authorization to the application. This document specifies how Min builds that
layer:

- the **owner binding** and the **role registry**, two GroupContext
  extensions that every member holds identically at every epoch;
- **F**, a pure function from group state to roles;
- **V**, the validation every member runs over a commit before merging it;
- the node-side gate (`can(role, action)`), the Welcome rules for joining, the
  consent flow for invitations nobody scanned, and the QR invitation.

Out of scope: the MLS key schedule itself, message transport (see
[how-min-works](../how-min-works.md)), and identity keys (see
[identity](identity.md)).

## 2. Terms

| Term | Meaning |
|---|---|
| Owned group | A group whose GroupContext carries the owner binding extension. Every group Min creates is owned. |
| Signature key | A member's MLS leaf signature key, Ed25519, 32 bytes. In an owned group the MLS credential MUST equal it (rule R6). |
| Dest | An LXMF destination address, 24 bytes (`min_identity::ADDRESS_LEN`). |
| Binding key | `sign_pub` in the owner binding: the creator's signature key. |
| Root | The key that currently holds the owner's powers: the binding key while its leaf is in the tree, otherwise the first heir-chain key whose leaf is in the tree (§5.2). |
| Owner / co-owner | Effective role `Owner`. The root is Owner; a co-owner is a registry entry with role byte 0 (or the live heir entry) that holds (§5.3). |
| Admin | Effective role `Admin`, from a registry entry with role byte 1 that holds. |
| Member | Every other leaf. |
| Heir entry | A registry entry with role byte 2, signed by the previous root; a chain of them names successive roots. |
| Epoch | The MLS epoch of the state being judged. |
| F | `min_ratchet::role_registry::roles` (§5). |
| V | `min_ratchet::role_registry::validate_commit` (§6). |
| Pin | A record "the next Welcome for group G must be signed by key K", armed by scanning a QR invitation (§9). |

## 3. Wire formats

Both extensions use types from the RFC 9420 §17.3 private-use range. Their
bytes live in the GroupContext, so every member and every newcomer (through
the Welcome's GroupInfo) sees the same bytes. All integers are big-endian.

### 3.1 Owner binding, extension type `0xFF4D`

| Field | Size (B) | Meaning |
|---|---|---|
| version | 1 | MUST be `1`. |
| sign_pub | 32 | Binding key: the creator's Ed25519 signature key. |
| owner_dest | 24 | The creator's LXMF dest. |

Total 57 bytes. A decoder MUST reject any other length or version
(`MalformedOwnerBinding`). The binding is written once at creation and V
forbids any commit from changing it (§6, V1).

`owner_dest` is a claim made by whoever built the group: nothing ties the
address to `sign_pub`. Join rules therefore compare **keys**, never addresses
alone (§8, §9).

### 3.2 Role registry, extension type `0xFF50`

The design calls this layout "format v2"; its version byte is `1`.

Header:

| Field | Size (B) | Meaning |
|---|---|---|
| version | 1 | MUST be `1`. |
| count | 1 | Number of entries that follow. |

Then `count` entries, sorted by `subject_key` in strictly ascending byte
order:

| Field | Size (B) | Meaning |
|---|---|---|
| subject_key | 32 | Signature key of the member the entry is about. |
| subject_dest | 24 | That member's LXMF dest. |
| role | 1 | `0` Owner (co-owner), `1` Admin, `2` Heir. |
| since | 8 | Epoch at which the entry was written (u64). |
| issuer_key | 32 | Signature key of the committer who wrote it. |
| signature | 64 | Present **only** when `role = 2`. Ed25519 signature (§3.3). |

An entry is 97 bytes, or 161 bytes for an Heir. An entry with an unknown role
byte is read as 97 bytes, so a decoder can walk past it. Such an entry never
gives a role, and only the root may remove it.

Syntax errors are limited to these. A decoder MUST reject:

- a missing or short header;
- a wrong version;
- a length that does not match `count`;
- keys that are not strictly ascending.

A strictly ascending order already rules out duplicate subject keys. Every
other defect is semantic and is judged per entry by F, which means one bad
entry never takes down the others.

F reads a malformed payload as an empty registry
(`Registry::decode_or_empty`). V refuses a commit that installs a malformed
payload (`RegistrySyntax`).

### 3.3 Heir signature

The heir signature is signed by the key that was the root when the entry was
made. That is the binding key for the first link, and the previous link's
subject for every later one. The signed message is:

```
"min-group-role-registry-heir-v1"      (label, ASCII, no terminator)
‖ u32 BE  len(group_id)
‖ group_id
‖ the entry's first 97 bytes (subject_key … issuer_key)
```

The signature is Ed25519, verified through the MLS crypto provider. Because
the group id is bound in, a link cannot be replayed into another group.

### 3.4 QR invitation URI (Android)

```
min://invite?gid=<hex>&inviter=<dest hex>&key=<64 hex>&token=<64 hex>
```

| Parameter | Meaning |
|---|---|
| gid | MLS group id, non-empty hex. |
| inviter | Inviter's LXMF dest. |
| key | Inviter's Ed25519 signature key (32 B). **Mandatory.** |
| token | One-shot invite token (32 B, `QR_INVITE_TOKEN_LEN`). |

The parser lowercases the output. A URI without `key` does not parse, which
makes this a hard cutover. `looksLikeInvite` still recognises such a code as a Min
invitation, so the failure to parse it is not reported as "not a Min QR".

## 4. Group creation and capabilities

`create_owned_group` installs these GroupContext extensions, in this order:

1. **RequiredCapabilities**, naming the extension types `0xFF4D` and
   `0xFF50`. `openmls` refuses a GroupContextExtensions proposal that
   installs a non-default type the required capabilities do not list.
   Without this entry the registry could never be updated.
2. The owner binding.
3. An empty registry (`version=1, count=0`).

Every leaf advertises capabilities for both types (`leaf_capabilities`), which
openmls requires of any member of a group with these required capabilities. A
KeyPackage that lacks them is refused by the adding member before any commit
is built.

Leaves MUST NOT carry any non-standard extension (rule **V0**). This applies
to KeyPackages being added, to Update proposals, to the committer's
UpdatePath leaf, and to every leaf of the tree a newcomer joins. The check
exists so that no role can be smuggled in through a leaf, since only the
GroupContext is shared state.

## 5. F: roles as a function of state

Input (`GroupState`): group id, owner binding, registry, the set of leaf
signature keys in the tree, and the epoch. F reads no clock, no local records
and no order of arrival, so two members at the same epoch always compute the
same roles.

F MUST NOT enforce the size ceilings (§10). A registry over a ceiling may have
been written by a build with different ceilings, and that is not a reason to
strip everyone's role. Only V enforces the ceilings, and only when an entry is
added.

### 5.1 Repeated dests

If two or more entries share a `subject_dest`, none of those entries gives
anything. The other entries are unaffected.

### 5.2 Heir chain and the root

The walk starts at `signer = binding.sign_pub` and repeats at most
`MAX_HEIR_CHAIN_DEPTH` (8) times:

1. Collect the heir entries whose `issuer_key = signer`. If there is not
   exactly one, stop.
2. The link is sound when all of these hold:
   - `subject_key ≠ binding.sign_pub`;
   - `subject_dest ≠ owner_dest`;
   - its dest is not repeated (§5.1);
   - `since < epoch`;
   - the §3.3 signature verifies under `signer`.

   If the link is not sound, stop.
3. Append the link and set `signer = subject_key`.

This gives a key sequence `[binding.sign_pub, link1.subject, link2.subject, …]`.
The **root** is the first key in that sequence whose leaf is in the tree.
The **heir** is the next such key after the root. If no key in the sequence
has a leaf, the group has no root, and V does not invent one.

Keys before the root are gone, but their links stay in the registry because
the root's own link is verified through them.

### 5.3 When an entry holds

`holds(entry)` is true when all of these are true:

- the entry's subject is not the root;
- its subject key has a leaf in the tree;
- its `subject_dest ≠ owner_dest`;
- its dest is not repeated;
- `since < epoch`.

The `since < epoch` condition means an entry takes effect only from the epoch
after the commit that wrote it.

"Issued by a root" means the issuer is the binding key, or any chain key up to
and including the current root.

- **Co-owner seats.** An entry with role 0 that holds and was issued by a
  root. In addition, the live heir's entry (role 2) that holds. A key has at
  most one entry, so the heir record doubles as its subject's co-owner
  record. Other chain links hold no seat.
- **Admins.** An entry with role 1 that holds, and whose issuer is either a
  root or a co-owner who holds with `co_owner.since < admin.since`.
- **Effective role** (`role_of_key`, `role_of_dest`):
  - Owner for the root and for co-owners;
  - Admin for admins;
  - Member for everyone else.

  `dest_of_key` returns a dest only for an entry that holds. For the root it
  is `owner_dest` or the root's own chain link.

When the root's leaf leaves the tree, the next epoch's F makes the heir the
root. No commit is needed to hand over, and the registry survives the
handover. The activated heir has every power of the root and names the next
heir by signing with his own key.

Dropping an issuer's leaf drops the delegations it issued (through the
`holds` and issuer conditions) with no commit at all. V then requires the
registry to be cleaned up at the next commit that touches it (§6).

## 6. V: commit validation before merge

`Session::apply_commit_gated` processes an incoming commit in this order:

1. `openmls` `process_message` (inside `catch_unwind`; a panic is an error).
2. In an owned group, **R6 and V0** over every leaf the commit brings in
   (UpdatePath leaf, Updates, Adds). Failure: `CredentialNotSignatureKey` or
   `ForbiddenLeafExtension`.
3. Compute commit facts:
   - committer key;
   - added and removed keys, and self-removals;
   - post-commit leaf keys;
   - whether the committer's key changed;
   - the pre and new GroupContext extension lists.
4. The node gate (§7). If it refuses, the result is `Unauthorized`.
5. **V** over the pre-state. If it refuses, the result is
   `RegistryDenied(Denial)`.
6. Merge.

The committer runs the same V over its own pending commit before sending it,
and clears the pending commit if V refuses.

V MUST refuse a commit on the first rule that fails, in this order:

| Rule | Denial | Refuse when |
|---|---|---|
| VS1 | `SenderNotMember` | The commit's sender is not a member (external commit). |
| VS2 | `ProposalNotAllowed` | A proposal is not Add, Remove or GroupContextExtensions, or a proposal's sender is not a member. |
| V0 | `LeafExtension(t)` | A new leaf carries any extension `t`. |
| V6a | `ReAddedRemovedKey` | A key is both removed and added by this commit, voluntary exits included. |
| V7a | `OwnerLeafRemoved` | The binding key or the root is removed, except by itself (self-remove, or it is the committer). |
| V7b | `CoOwnerRemoval` | A co-owner (effective Owner) is removed by a committer who is not the root. |
| V7d | `ForeignAdminRemoval` | An admin is removed by a committer who is not the root, unless the committer is an Owner and the admin's entry was issued by the committer or by the root. |
| V8a | `RootKeyChanged` | The committer changes his own leaf key while he is the binding key or the root. |
| V4 | `RegistryNotCleaned` | There is no GCE proposal, but the mechanical cleanup (below) would change the registry. |
| V1 | `GceNotFromCommitter` | The GCE proposal is not the committer's own by-value proposal. |
| V1 | `GroupContextChanged` | The GCE adds or drops an extension type, changes any byte of a non-registry extension, or has no registry. |
| — | `RegistrySyntax` | The installed registry fails §3.2 syntax. |
| V8 | `KeyChangeCarriesMore` | The committer changed his key, and the commit adds members or installs anything other than exactly the cleanup. |
| V5 | `UnauthorizedRemoval` | An entry of the cleaned registry is missing or changed in the new one, and the committer may not drop it (below). |
| V5 | `CascadeIncomplete` | A co-owner (or heir) entry was dropped, but an admin entry it issued remains. |
| V5 | `EntryNotFresh` | A new or changed entry does not have `since = pre.epoch` and `issuer_key = committer`. |
| V5 | `UnauthorizedAddition` | An Owner or Heir entry is added by a committer who is not the root, an Admin entry by a non-Owner, or an entry with an unknown role by anyone. |
| V5 | `EntryNotEffective` | A new entry's subject has no leaf after the commit. |
| V5 | `TooManyHeirs` | *(additions only)* One issuer has two heir entries. |
| V5 | `HeirChainTooDeep` | *(additions only)* There are more than `MAX_HEIR_CHAIN_DEPTH` heir entries. |
| V5 | `TooManyEntries` | *(additions only)* There are more than `MAX_ROLE_REGISTRY_ENTRIES` entries. |
| V5 | `TooManyCoOwners` | *(additions only)* F at `epoch+1` over the new state gives more than `MAX_CO_OWNERS` co-owner seats. |
| I1/I2 | `EntryNotEffective` | Any entry of the new registry does not hold (is not effective) under F at `epoch+1`. |

**Who may drop an entry (V5).**

| Entry | May be dropped by |
|---|---|
| Owner or Heir entry | The root, or the subject (resignation). |
| Admin entry | The root; the subject; or an Owner who issued it, or whose issuer is the root. |
| Unknown-role entry | Only the root. |

A changed entry counts as a drop followed by an addition.

**Mechanical cleanup** (`cleanup(registry, keys_post)`) runs in three steps:

1. Keep each entry whose subject still has a leaf.
2. Also keep an heir entry whose subject issued a heir entry that is kept.
   This is computed to a fixpoint, so the chain stays verifiable.
3. Drop admins whose issuer was a co-owner dropped in step 1.

A removed leaf and a leaf that changed its key are treated alike as gone.

**Remove, Invite and Kick policy are not in V.** Those depend on node policy
(openness), so they are checked by the node gate (§7) over the role F gives.

**Every V refusal is final and fails closed.** The group is not merged. On
the receiving node, the session is rolled back to its pre-processing
snapshot, because `process_message` has already consumed the epoch secret.
The error is returned and the commit is not queued. V is a pure function of
the pre-state, so the same bytes are refused again at the same epoch.

## 7. Node gate and `can(role, action)`

### 7.1 The permission matrix (`min_node::roles::can`)

`Role` bytes are stable on the wire and in storage:

| Role | Byte | Rank |
|---|---|---|
| Owner | 0 | 2 |
| Admin | 1 | 1 |
| Member | 2 | 0 |

Bytes 3 and 4 are reserved and decode to `None`. Callers treat `None` as
fail-closed.

| Action | Owner | Admin | Member |
|---|---|---|---|
| Invite | yes | yes | only if the group is `Open` |
| Write | yes | yes | only if the kind is `Group` (not `Channel`) |
| Reaction | yes | yes | yes |
| Kick target T | rank(T) ≤ 2 | rank(T) ≤ 1 | no |
| PromoteDemote target T | rank(T) < 2 | rank(T) < 1 | no |

A Kick or PromoteDemote with no target is `false`. `can` does not judge the
*new* role in a promotion; `change_role` does (§7.3).

### 7.2 Incoming commit gate

For each incoming `min:mls_commit` the node does the following:

1. A commit from a future epoch is deferred (per-group queue,
   `DEFERRED_COMMITS_PER_GROUP_MAX`), not judged.
2. The committer's role is F over the session **before** the commit. In a
   group with no registry, the binding key is Owner and every other key is
   Member.
3. The gate refuses when a row of the table below matches. Every row is
   **final**: the refused commit is dropped, not queued, because no later
   packet can change the state these bytes apply to.

| Row | Refusal | Condition |
|---|---|---|
| 1–2 | `NotPermitted` | The commit has an Add and `can(committer, Invite)` is false; or it removes another member T and `can(committer, Kick, role(T))` is false. |
| 3 | `NotAMember` | The sender is not a member. |
| 4 | `OffListProposal` | A proposal is outside {Add, Remove, GCE}. |
| 5 | `SignerIsNotSender` | The LXMF sender's signature key is not the MLS committer's (checked first). |
| 6 | `TouchesGce` | The commit rewrites GroupContext extensions in a group with no registry for V to check against. |
| 7 | `RemovesTheBindingOwner` | The commit removes the binding key on anyone's behalf but its own. |

The checks run in this order: 5, 3, 4, 6, the Add part of 1–2, 7, then the
Remove part of 1–2.

"Removes another member" excludes the committer and members who proposed
their own removal.

Refusals raised outside the gate (V denials, R6, V0, openmls errors) also
roll the session back. They are returned as errors and are not queued either.

### 7.3 Changing a role (`change_role`)

The acting node builds a new registry and commits it with a GCE commit
(`commit_role_registry`). MLS requires a path on such a commit, so the epoch
advances. The node allows the change when one of these holds:

- the actor is the binding owner, and the target is not the pinned owner;
- the actor is resigning his own entry (new role Member);
- `can(actor, PromoteDemote, target)` holds, `rank(new) ≤ rank(actor)`, and
  `new ≠ Owner`.

A target holding the heir seat is refused. Dropping a co-owner drops his
admins in the same commit. A new entry carries `since = current epoch` and
`issuer = own key`.

V then re-judges the commit at every member. The node check is a convenience
and does not replace V.

Removing a role holder (`remove_member_by_identity`) puts the cleanup GCE into
the same commit as the Remove, since V4 would refuse it otherwise.

### 7.4 Adding a member

The inviter re-checks `can(own role, Invite)` before building the Add. An
owned group accepts a KeyPackage only if it satisfies R6 and V0 and advertises
the capabilities from §4.

`add_member_within` clears the pending commit, and the node reports "invite
too large", if either of these is over its cap:

- the Welcome is over `MAX_WELCOME_CARRIED_BYTES` (128 KiB);
- the commit is over `MAX_COMMIT_CARRIED_BYTES` (48 KiB).

## 8. Joining by Welcome

### 8.0 Delivery

The owner sends one add burst (`min:mls_commit` + `min:mls_welcome_relay`)
with the same payload to every recipient, the newcomer included. The relay
field is `[target, welcome, group_id, forwarders]`; `forwarders` holds
exactly `WELCOME_FORWARDERS` (3) addresses, chosen at random for each join
among the burst's other recipients, members who acked their own Welcome
first, and padded by repetition. A recipient that is not the target
forwards the Welcome as a plain `min:mls_welcome` only if it is a member of
the group and is named in `forwarders`: with every member forwarding, one join
would cost the group's size squared on the wire. Forwarding grants nothing: the
newcomer reads the owner from the binding (below), not from whoever carried the
Welcome.

`Session::join_owned_group` MUST refuse a Welcome in any of these cases:

- It has no owner binding (`MissingOwnerBinding`), or the binding is malformed.
- Any staged member violates R6.
- Any leaf of the joined tree carries an extension (V0).

The **signer** is the leaf that signed the Welcome's GroupInfo, which openmls
has checked against the tree. The node (`join_welcome`) then MUST refuse the
Welcome unless one of these holds:

- the signer is the binding key; or
- F over the joined state gives the signer a role with
  `can(role, Invite)` under `Closed` openness (Owner or Admin), and a dest
  from `dest_of_key`.

`Closed` is the strictest reading, used because the newcomer cannot yet know
the group's openness.

Beyond that, the node MUST refuse the Welcome in two more cases:

- it does not satisfy an armed QR pin (§9). With pins armed, the pin for the
  inviter's dest MUST match both the signer key and the group id;
- the node is already a member of that group. This protects against rollback,
  because a replayed Welcome would reset the group to its joining epoch.

A member that holds a newcomer's KeyPackage can add him to a group it builds
itself. That group's binding can name any address. The key checks above tell
such a group apart from the real one; the address alone cannot.

**Staging on a copy.** Deciding whether to ask the user requires reading the
Welcome first. `StagedWelcome::new_from_welcome` consumes the KeyPackage's
private init key, so the preview (`peek_owned_welcome`) stages on
`identity.try_clone()`. If it staged on the node's identity, the real join
after the user says "yes" could no longer decrypt the Welcome.
The preview returns:

- the signer key;
- the group id;
- `owner_dest`, which is a claim and not a proof.

## 9. Invitations: pinned and unpinned

### 9.1 QR path (pinned)

The inviter generates a random 32-byte token that is valid for
`PENDING_INVITE_TTL_MS` (1 hour) and consumed on first use. The inviter shows
it in the §3.4 URI.

On scanning, the invitee's node does the following:

1. It arms and persists the pin (`signing_key = key`, `group_id = gid`,
   expiry `PENDING_INVITE_TTL_MS`) **before** sending anything, whether or
   not the token can be sent. The pin is persisted because an empty pin map
   means "nothing to compare". Losing the map on restart would fail open.
2. It looks up the inviter's dest in the path table. If there is no path, it
   stops; the UI retries when an announce arrives.
3. If the announce holding that dest carries a signing key other than the
   QR's `key`, the node withholds the token and drops the unverified slot from
   both the store and the path table. The node MUST NOT send the token to a
   slot whose key differs from the key the user read off the inviter's
   screen: whoever occupied the slot would join with it.
4. Otherwise the node sends `min:qr_invite` with the token. The inviter
   consumes the token and runs the normal Add.

A Welcome whose signer and group id match an armed pin
(`welcome_is_pinned`) is joined without asking the user.

### 9.2 Unpinned Welcome: ask, do not join

A Welcome that no pin names is **not** joined. The node previews it on a
copy (§8) and files a question, which the UI shows with `owner_unverified =
true`. The queue is bounded:

| Limit | Value | Kind |
|---|---|---|
| Questions per sender | 1 (`UNPINNED_INVITE_PROMPTS_PER_SENDER`) | Holds by construction: the queue is keyed by sender. |
| Questions in total | 16 (`UNPINNED_INVITE_PROMPTS_MAX`) | A chosen value. It bounds the prompts shown and the Welcome bytes in the pre-join snapshot (16 × 8192 B when each Welcome came in one packet, 16 × 128 KiB at most, §10). |
| From strangers | 4 (`UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX`) | A stranger is a sender the user has never written to (nothing in the outbox to them). A flood from strangers can take at most these slots; the remaining slots stay reachable to people the user has written to. |
| Lifetime | `PENDING_INVITE_TTL_MS` | Expired questions release their KeyPackages. |

The rules are:

- A new Welcome from a sender who already has a question replaces it. The
  counter `superseded` goes up, the stranger flag is kept, and no KeyPackage
  is released.
- A new sender is refused when the queue is full, or when the sender is a
  stranger and the strangers' share is full.

  A refusal:
  - is recorded;
  - sends nothing back;
  - never evicts a waiting question.
- Questions survive a restart. They are persisted in the pre-join snapshot.

On "no", the held KeyPackages are forgotten. On "yes", the node runs the full
§8 join. With no pins at all, the pin check in §8 passes, and the group is
marked as having an **unverified owner**.

## 10. Limits and wire cost

| Constant | Value |
|---|---|
| Registry entries | 16 (`MAX_ROLE_REGISTRY_ENTRIES`), enforced by V on additions only |
| Co-owner seats | 2 (`MAX_CO_OWNERS`), counted over F's seats, additions only. A live heir occupies one of them. |
| Heir chain depth | 8 (`MAX_HEIR_CHAIN_DEPTH`) |
| Entry size | 97 B; heir entry 161 B; header 2 B |
| Owner binding | 57 B |
| Single-packet Welcome / commit | 8192 B each (`MAX_WELCOME_BYTES`, `MAX_COMMIT_BYTES`) |
| Carried (multi-packet) Welcome / commit | 128 KiB / 48 KiB |
| Deferred commits per group | 8 |
| Pending KeyPackages | 64 (`MAX_PENDING_KEY_PACKAGES`) |

The ceilings apply only to additions, so a registry written under larger
ceilings can still be cleaned up.

Measured cost (test `group_wire_size_gate`,
`a_full_role_registry_rides_under_the_single_packet_caps`). The group is the
root plus 17 members, with a full registry of 16 entries (2 co-owners and 14
admins).

- The largest registry commit is 3601 B.
- The Welcome for the next member is 6195 B.
- With an empty registry the same Welcome is 4642 B, so a full registry costs
  1553 B.

All three values are under the 8192 B single-packet caps.

## 11. Security properties

- **Agreement.** F depends only on state that MLS makes identical across
  members. Every member therefore judges a commit against the same roles, and
  a newcomer computes the same roles from the Welcome. Without this, a
  commit accepted by some members and refused by others would fork the group.
- **No authority outside the GroupContext.** V0 empties leaf extensions and
  V1 freezes every GroupContext extension except the registry. The registry
  is the only place a role can come from, and only V can change it.
- **Fresh, attributable entries.** Every new entry names the commit that
  wrote it (`since = epoch`, `issuer = committer`) and takes effect only at
  the next epoch. A committer cannot backdate a delegation or issue one in
  someone else's name.
- **The owner cannot be pushed out.** V7a and gate row 7 stop anyone but the
  owner from removing the owner's or the root's leaf. V8a stops the root from
  rotating its key, which would otherwise break the heir chain's signature
  path or trigger heir activation.
- **Succession without a live owner.** Heir links are signed by the previous
  root and bound to the group id, so the heir can take over when the root's
  leaf leaves, with no commit from the departing root and no party that could
  forge the handover.
- **Refusals are final.** Roles are a function of the pre-state, so no later
  message can turn a refusal into an admission. Refused commits are dropped,
  and the session rolls back so the epoch secret is not lost.
- **Joining checks keys, not addresses.** The Welcome signer is compared with
  the binding key, the registry, and the scanned QR key. A QR token is never
  sent to a path-table slot whose key differs from the scanned one.
- **Flood resistance of consent.** Unpinned invitations cost the attacker
  nothing to send, so strangers are confined to a fixed share of the queue.
  The rest of the queue cannot be reached by construction.

## 12. Known limitations and not implemented

- **Naming an heir** is supported by `min-ratchet`: `Entry::heir` builds the
  entry and `commit_role_registry` writes it. However, `min-node`'s
  `change_role` refuses the heir seat, and no node command or FFI call names
  an heir. Outside `min-ratchet` and its tests, nothing constructs an heir
  entry. Receivers nevertheless implement the whole of F and V for heir
  chains, so a registry written by a future build is judged correctly.
- **Unpinned groups.** A KeyPackage holder can still invite the user into a
  group of his own making. The user is asked instead of being joined
  silently, and the owner is shown as unverified. There is no cryptographic
  check of `owner_dest` in that case.
- **Queue values.** `UNPINNED_INVITE_PROMPTS_MAX` and
  `UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX` are chosen values, not
  derived ones. The code documents them as open to revision.
- **Reserved roles.** `Role` bytes 3 and 4 (Moderator, Observer) are reserved
  and not implemented.
- **Openness** is node policy (`can(Invite)`). Because it is not in the
  GroupContext, V does not see it, and a newcomer judges the inviter under
  `Closed`.

## 13. Code map

| Concern | Symbol |
|---|---|
| Registry format, F, V, cleanup | `min_ratchet::role_registry` (`roles`, `validate_commit`, `cleanup`, `Registry`, `Entry`, `Denial`) |
| Registry constants | `min_ratchet::role_registry::{ROLE_REGISTRY_EXTENSION_TYPE, ROLE_REGISTRY_VERSION, REGISTRY_HEADER_LEN, ROLE_BYTE_OWNER, ROLE_BYTE_ADMIN, ROLE_BYTE_HEIR, ENTRY_LEN, HEIR_ENTRY_LEN, MAX_ROLE_REGISTRY_ENTRIES, MAX_CO_OWNERS, MAX_HEIR_CHAIN_DEPTH, HEIR_SIGNATURE_LABEL}` |
| Owner binding, capabilities, R6 | `min_ratchet::owner_binding` (`OWNER_BINDING_EXTENSION_TYPE`, `OWNER_BINDING_VERSION`, `OWNER_BINDING_LEN`) |
| Gated apply, own-commit check, registry commit, joins | `min_ratchet::Session::{apply_commit_gated, commit_role_registry, remove_member_by_identity, add_member_within, peek_owned_welcome, join_owned_group}`, `min_ratchet::CommitAuthInfo`, `min_ratchet::RatchetError::RegistryDenied` |
| Ciphersuite | `min_ratchet::BASELINE_CIPHERSUITE` (MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519) |
| Permission matrix | `min_node::roles::{Role, Action, Openness, GroupKind, GroupCtx, can}` |
| Node gate, role change, Welcome, consent queue | `min_node::group::session` (`authorize_commit`, `CommitRefusal`, `change_role`, `receive_welcome`, `answer_group_invite`, `welcome_is_pinned`, `welcome_owner_allowed`, `generate_invite_token`, `consume_invite_token`) |
| Consent and TTL constants | `min_node::group::session::{PENDING_INVITE_TTL_MS, UNPINNED_INVITE_PROMPTS_PER_SENDER, UNPINNED_INVITE_PROMPTS_MAX, UNPINNED_INVITE_PROMPTS_FROM_STRANGERS_MAX, DEFERRED_COMMITS_PER_GROUP_MAX}` |
| QR scan, key check | `min_node::node::command` (`AcceptInviteByQr`), `min_node::handlers::drop_unverified_slot` |
| Size caps, QR token | `min_lxmf::consts::{MAX_WELCOME_BYTES, MAX_COMMIT_BYTES, MAX_WELCOME_CARRIED_BYTES, MAX_COMMIT_CARRIED_BYTES, QR_INVITE_TOKEN_LEN}` |
| QR URI | `android/app/src/main/kotlin/org/min/android/uri/InviteUri.kt` |
| Tests | `crates/min-ratchet/tests/role_registry.rs`, `crates/min-ratchet/tests/role_registry_mls.rs`, `crates/min-node/tests/group_unpinned_invite_consent.rs`, `crates/min-node/tests/welcome_owner_binding.rs`, `crates/min-node/tests/group_wire_size_gate.rs` |
