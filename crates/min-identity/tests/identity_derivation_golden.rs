// SPDX-License-Identifier: Apache-2.0
//! TASK-689 (IDENTITY-DERIVATION-GOLDEN): key derivation from the recovery
//! phrase is frozen forever (`plans/user-data-migration.md` §4.3). A changed
//! HKDF `salt`/`info` string would silently give every user a new address and
//! make every written-down phrase restore a stranger.
//!
//! `mnemonic_golden.rs` pins phrase ↔ entropy against external vectors; the
//! tests in `src/tests.rs` compare a key with itself within one run. This test
//! pins what the phrase derives, as hex.
//!
//! Provenance: the expected values were produced by running the code at commit
//! `77794960` once; they are a snapshot of that code, not an external vector.
//! If this test goes red, the derivation changed — do not update the values,
//! revert the change (or plan an identity move, §4.3).
//!
//! Pinned, each value one derivation output:
//! - `private_bytes()` — the 64-byte identity file (`X25519 seed ‖ Ed25519 seed`);
//!   pins `HKDF_SALT`, `INFO_ENC`, `INFO_SIGN` and the storage layout.
//! - `public_bytes()` — X25519 pub ‖ Ed25519 pub (wire core of the announce).
//! - SHA-256 of the ML-DSA-65 public key (1952 B on the wire); pins `MLDSA_SEED_INFO`.
//! - `mlkem_derivation_seed()` — base seed of the offline ML-KEM-1024 pre-key;
//!   pins `MLKEM_SEED_INFO`.
//! - `hash()` — the identity address (commits to all three public keys).
//! - the `lxmf.delivery` destination hash — the address a contact sees.
//!
//! Left out: the ML-KEM-1024 encapsulation key itself — it is derived from the
//! seed in `min-ratchet` (`derive_static_mlkem_from_seed`, its own `info`), and
//! `min-identity` must not depend on `ml-kem`. Signatures (Ed25519, ML-DSA-65)
//! are not derivation outputs: they pin the signing algorithms, not the keys.

use min_identity::{Destination, PrivateIdentity};
use sha2::{Digest, Sha256};

/// Trezor BIP39 256-bit vector (entropy `7f` × 32), already pinned
/// against the external source in `mnemonic_golden.rs`.
const PHRASE: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";

const PRIVATE_BYTES_HEX: &str = "27100cf068b503fee75bbcf9d7e4ae57aa32fbb1d4d348d9407731cb23a9389cac2c731701e953827f1e69ab2a16f0530bd886464642802db85a458aaf12de58";
const PUBLIC_BYTES_HEX: &str = "d6094e9ada0612f6b9713787863fab4a7e107e1651c3027a52e182159dc9c720196cf601d1b8a8705fb293044cd81a0d5bfe76f609cb5b88eb050b0f2389b91d";
const MLDSA_PUB_SHA256_HEX: &str =
    "7a4953effa7689388d647200f784665c5cd02a3e0e2e0f98bcb2d4ff8faecf52";
const MLKEM_SEED_HEX: &str = "5ca492f841fae4034db9ec1eeb077c4f1109fdbbda366cb4dc97688f5f7fc704";
const IDENTITY_HASH_HEX: &str = "33c5509eb78ae814ad946b0141ba1e1388ca5a3769502daf";
const LXMF_DELIVERY_HASH_HEX: &str = "a7628023adf08d6f74d668a460b19ad9106ad6b299f69e2b";

#[test]
fn a_fixed_phrase_derives_fixed_keys() {
    let id = PrivateIdentity::from_mnemonic(PHRASE).expect("valid 24-word phrase");

    assert_eq!(
        hex::encode(&id.private_bytes()[..]),
        PRIVATE_BYTES_HEX,
        "identity file bytes (phrase → X25519/Ed25519 seeds)"
    );
    assert_eq!(
        hex::encode(id.public_bytes()),
        PUBLIC_BYTES_HEX,
        "X25519 pub ‖ Ed25519 pub"
    );
    assert_eq!(
        hex::encode(Sha256::digest(id.mldsa_public_bytes())),
        MLDSA_PUB_SHA256_HEX,
        "SHA-256 of the ML-DSA-65 public key"
    );
    assert_eq!(
        hex::encode(&id.mlkem_derivation_seed()[..]),
        MLKEM_SEED_HEX,
        "ML-KEM-1024 derivation seed"
    );
    assert_eq!(
        hex::encode(id.hash()),
        IDENTITY_HASH_HEX,
        "identity address"
    );
    let lxmf = Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("valid destination name");
    assert_eq!(
        lxmf.hex_hash(),
        LXMF_DELIVERY_HASH_HEX,
        "lxmf.delivery address"
    );
}
