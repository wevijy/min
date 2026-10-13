// SPDX-License-Identifier: Apache-2.0
//! Which LXMF delivery address belongs to an identity: our own, any public
//! identity's, and a group member's by its MLS credential, read from the
//! announce-verified path table. Moved out of `node.rs` verbatim
//! (TASK-322).

use super::*;

/// GROUP-FS F4: the LXMF dest_hash of our identity (a helper for the GroupCreated event).
pub(super) fn my_lxmf_dest_hash(me: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    lxmf_dest_hash_of(&me.public())
}

/// The LXMF delivery-destination hash of an arbitrary public identity. It matches what now
/// travels in `lxmf.source_hash` (see `min_lxmf::lxmf_source_hash`) and the announce
/// destination_hash of this node. It is used for the sender check of channel-post and
/// roster-leave (source_hash is compared with the dest-hash, NOT the identity-hash).
/// Fail-closed: an invalid pubkey ⇒ zeros (matches nothing).
pub(super) fn lxmf_dest_hash_of(pub_id: &min_identity::PublicIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(pub_id, "lxmf", &["delivery"])
        .map(|d| d.hash)
        .unwrap_or([0u8; ADDRESS_LEN])
}

/// TASK-293: a group member's LXMF delivery address and identity, by its MLS
/// credential (the raw Ed25519 key), from the announce-verified `path_table`.
/// One identity announces `lxmf.delivery` and `lxmf.propagation` alike, and
/// the first entry with the key was whichever the table yielded, sending a
/// Commit to the propagation address about four times in ten. The address
/// cannot be recomputed from the key: it commits to the ML-DSA key the slim
/// card does not carry. What names the entry is the `name_hash` its signed
/// announce carried, or, for an entry bound to its PQ key, the address
/// recomputed from it. An entry named something else is never taken; one
/// that names nothing (a disk seed of a core-only identity) is taken only
/// when nothing names delivery.
pub(super) fn member_delivery(
    path_table: &PathTable,
    cred: &[u8],
) -> Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> {
    let mut unnamed = None;
    for (dest, entry) in path_table.destinations() {
        if entry.public_identity.sign_pub_bytes().as_slice() != cred {
            continue;
        }
        match names_delivery(dest, entry) {
            Some(true) => return Some((*dest, entry.public_identity.clone())),
            Some(false) => {}
            None => {
                unnamed.get_or_insert((*dest, entry.public_identity.clone()));
            }
        }
    }
    unnamed
}

/// Whether a path entry is its identity's `lxmf.delivery`; `None` when the
/// entry holds nothing that says.
fn names_delivery(dest: &[u8; ADDRESS_LEN], entry: &min_path::PathEntry) -> Option<bool> {
    let delivery =
        min_identity::Destination::single_input(&entry.public_identity, "lxmf", &["delivery"])
            .ok()?
            .name_hash;
    if let Some(card) = entry
        .announce_wire
        .as_deref()
        .and_then(|wire| min_packet::AnnouncePacket::from_bytes(wire).ok())
    {
        return Some(card.name_hash == delivery);
    }
    let identity_hash = entry.identity_hash()?;
    Some(min_identity::compute_destination_hash_from_name_hash(&delivery, &identity_hash) == *dest)
}
