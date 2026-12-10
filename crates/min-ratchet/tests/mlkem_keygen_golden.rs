// SPDX-License-Identifier: Apache-2.0
//! TASK-694 (MLKEM-KEYGEN-GOLDEN): the offline ML-KEM-1024 keys are derived,
//! not stored, so their derivation is frozen. A changed HKDF `info` silently
//! gives a new key, and every offline envelope already sealed to the old one
//! (waiting on a node, or sealed to a slot a peer still holds) stops opening.
//!
//! The tests in `src/pqxdh.rs` and `tests/prekey_rotation.rs` check properties
//! (determinism, "another seed — another key", the pair opens a seal); a
//! changed `info` passes all of them. This test pins the outputs as hex.
//!
//! Provenance: the expected values were produced by running the code at commit
//! `28dc3a7b` once; they are a snapshot of that code, not an external vector.
//! If this test goes red, the derivation changed — do not update the values,
//! revert the change.
//!
//! Pinned:
//! - epoch 0 (identity-derived, decrypt-only): phrase → `mlkem_derivation_seed()`
//!   → `derive_static_mlkem_from_seed` → SHA-256 of the 1568-byte encapsulation
//!   key; pins `OFFLINE_MLKEM_KEYGEN_INFO`. The phrase and seed are the ones
//!   pinned in `min-identity/tests/identity_derivation_golden.rs`, so the
//!   chain phrase → seed → key is pinned end to end; the seed is re-checked
//!   here so a red test says on which side of the crate boundary it broke.
//! - a rotation slot: a fixed slot seed, loaded through
//!   `OfflinePrekeyStore::from_bytes`, → SHA-256 of the slot's encapsulation
//!   key (pins `SLOT_MLKEM_INFO` together with `OFFLINE_MLKEM_KEYGEN_INFO`)
//!   and the slot's X25519 public key (pins `SLOT_X25519_INFO`). The slot keys
//!   depend on the seed only, not on the epoch or `issued_at`.

use min_identity::PrivateIdentity;
use min_ratchet::pqxdh::derive_static_mlkem_from_seed;
use min_ratchet::prekey_rotation::{
    OfflinePrekeyStore, PREKEY_EPOCH_FIRST, PREKEY_OPK_COUNT, PREKEY_STORE_FORMAT_VER,
};
use sha2::{Digest, Sha256};

/// Trezor BIP39 256-bit vector (entropy `7f` × 32), the same phrase as in
/// `min-identity/tests/identity_derivation_golden.rs`.
const PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";

/// `mlkem_derivation_seed()` of [`PHRASE`]; equal to `MLKEM_SEED_HEX` of
/// `identity_derivation_golden.rs`.
const MLKEM_SEED_HEX: &str = "5ca492f841fae4034db9ec1eeb077c4f1109fdbbda366cb4dc97688f5f7fc704";
const IDENTITY_MLKEM_EK_SHA256_HEX: &str =
    "20d25306cc52bfa859a946e6be2b19400844d7499e0d2a857ea073c6a0e3fa18";

/// Slot seed `00 01 02 … 1f`.
const SLOT_SEED: [u8; 32] = {
    let mut s = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        s[i] = i as u8;
        i += 1;
    }
    s
};
/// Any moment: the slot keys do not depend on it.
const SLOT_ISSUED_AT: u64 = 1_700_000_000;

const SLOT_MLKEM_EK_SHA256_HEX: &str =
    "c5415918ab25629f5780c2180893d739fb3e47772282a92af7aaeaeb7bb7d93e";
const SLOT_X25519_PUB_HEX: &str =
    "d6a89ae189e5706e4ad695e09bbad9fb569d734b18b4a683c0cd7ae788e57335";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A one-slot store in the Tier-1 format: `ver ‖ opk_count ‖ slot_count(2 BE)
/// ‖ epoch(4 BE) ‖ issued_at(8 BE) ‖ seed(32)`.
fn one_slot_store(seed: &[u8; 32]) -> OfflinePrekeyStore {
    let mut bytes = vec![PREKEY_STORE_FORMAT_VER, PREKEY_OPK_COUNT];
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&PREKEY_EPOCH_FIRST.to_be_bytes());
    bytes.extend_from_slice(&SLOT_ISSUED_AT.to_be_bytes());
    bytes.extend_from_slice(seed);
    OfflinePrekeyStore::from_bytes(&bytes).expect("a well-formed one-slot store")
}

#[test]
fn a_fixed_seed_derives_a_fixed_mlkem_key() {
    let id = PrivateIdentity::from_mnemonic(PHRASE).expect("valid 24-word phrase");
    let seed = id.mlkem_derivation_seed();
    assert_eq!(
        hex(&seed[..]),
        MLKEM_SEED_HEX,
        "ML-KEM-1024 derivation seed (min-identity side)"
    );
    let (_dk, ek) = derive_static_mlkem_from_seed(&seed);
    assert_eq!(
        hex(&Sha256::digest(ek)),
        IDENTITY_MLKEM_EK_SHA256_HEX,
        "SHA-256 of the epoch-0 ML-KEM-1024 encapsulation key"
    );

    let slot = one_slot_store(&SLOT_SEED).current();
    assert_eq!(
        hex(&Sha256::digest(slot.mlkem_ek)),
        SLOT_MLKEM_EK_SHA256_HEX,
        "SHA-256 of the rotation slot's ML-KEM-1024 encapsulation key"
    );
    assert_eq!(
        hex(&slot.x25519_pub),
        SLOT_X25519_PUB_HEX,
        "rotation slot's X25519 public key"
    );
}
