// SPDX-License-Identifier: Apache-2.0
//! ROSTER-DESTHASH: the address by which the UI addresses the roster's wire signals.
//! Non-circular: the expected value is built by an independent path
//! (`Destination::single_input`), not by the same helper.
use super::*;

fn lxmf_dest_of(id: &PrivateIdentity) -> String {
    Destination::single_input(&id.public(), LXMF_APP, LXMF_ASPECTS)
        .unwrap()
        .hex_hash()
}

#[test]
fn dest_hash_is_lxmf_delivery_dest_not_identity_hash() {
    let id = PrivateIdentity::generate();
    let got = lxmf_dest_hash_hex(&id.public_hybrid_bytes()).unwrap();

    assert_eq!(got, lxmf_dest_of(&id), "address = LXMF delivery-dest");
    assert_eq!(got.len(), ADDRESS_LEN * 2);
    // Counter-example to the dead Kotlin mirror: it computed the identity hash
    // (`SHA-256(pubkey)[..ADDRESS_LEN]`). A value of the same width, but in
    // path_table it is absent — the signal would go "nowhere", and the compiler
    // would not catch the substitution (both are `[u8; ADDRESS_LEN]`).
    assert_ne!(
        got,
        id.public().hex_hash(),
        "identity hash is NOT an address",
    );
}

#[test]
fn dest_hash_rejects_core_only_identity() {
    // A core-only (64B) identity is not bound to ML-DSA ⇒ its `hash()` is not an address
    // (see the `PublicIdentity::hash` doc). It cannot silently compute "something".
    let id = PrivateIdentity::generate();
    assert!(lxmf_dest_hash_hex(&id.public().to_bytes()).is_err());
}

#[test]
fn roster_records_carry_addressable_dest_hash() {
    // Through the store: both the owner and the member record return a ready address.
    let owner = PrivateIdentity::generate();
    let member = PrivateIdentity::generate();
    let store = min_store::Store::open_in_memory().unwrap();
    let rid = store
        .roster_create(
            &owner.public_hybrid_bytes(),
            "ch",
            RosterPolicy::Group,
            1_000,
        )
        .unwrap();
    store
        .roster_add_member(
            &rid,
            &member.public_hybrid_bytes(),
            RosterRole::Member,
            2_000,
        )
        .unwrap();

    let row = store.roster_get(&rid).unwrap().unwrap();
    let info = row_to_info(&row).unwrap();
    assert_eq!(info.owner_dest_hash_hex, lxmf_dest_of(&owner));
    // Key material and address are fields of different lengths; confusing them and
    // was the defect (the UI took the identity hex for the address).
    assert_eq!(
        info.owner_identity_hex.len(),
        min_identity::HYBRID_PUBLIC_LEN * 2,
    );

    // `roster_create` adds the owner as a member itself ⇒ we look for exactly the invitee.
    let members = store.roster_list_members(&rid).unwrap();
    let m = members
        .iter()
        .find(|m| m.member_identity == member.public_hybrid_bytes())
        .expect("invited member in the list");
    let dest = lxmf_dest_hash_hex(&m.member_identity).unwrap();
    assert_eq!(dest, lxmf_dest_of(&member));
}

#[test]
fn wire_member_identity_is_core_64_from_either_form() {
    // The receiving side (`min-node::parse_member_identity_hex`) parses exactly
    // 128 hex; the store returns a hybrid 4032 — normalization must be here.
    let id = PrivateIdentity::generate();
    let core_hex = hex::encode(id.public().to_bytes());
    let hybrid_hex = hex::encode(id.public_hybrid_bytes());

    assert_eq!(wire_member_identity_hex(&hybrid_hex).unwrap(), core_hex);
    assert_eq!(wire_member_identity_hex(&core_hex).unwrap(), core_hex);
    assert_eq!(
        wire_member_identity_hex(&hybrid_hex).unwrap().len(),
        min_identity::CORE_PUBLIC_LEN * 2,
    );
    assert!(wire_member_identity_hex("aabb").is_err());
}
