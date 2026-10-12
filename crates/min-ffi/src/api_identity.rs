// SPDX-License-Identifier: Apache-2.0
//! Identity exports of `NodeApi`: creating, loading and renaming an identity, the mnemonic, public keys, the intro card, and binding a BLE peer to an identity.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J).

use super::*;

#[uniffi::export]
impl NodeApi {
    /// Create an identity. SEC-17: `high_security=true` → 256-bit entropy
    /// (24 words, BIP39). `false` = 128-bit default (12 words, byte-identical to
    /// pre-SEC-17). Curve-bound seeds stay ≈128-bit — the gain in
    /// the floor of the backup leg arm-M' under Grover (2⁶⁴ → 2¹²⁸).
    pub fn identity_create(
        &self,
        name: String,
        force: bool,
        high_security: bool,
    ) -> Result<IdentityInfo, FfiError> {
        let path = self.identity_path(&name)?;
        let (id, phrase) = if high_security {
            PrivateIdentity::generate_with_mnemonic_hs()
        } else {
            PrivateIdentity::generate_with_mnemonic()
        };
        // TASK-273: what can refuse the seed is checked before the key is
        // written — a key on disk whose mnemonic was never shown has no backup.
        if self.dek_unlocked()?.is_some() && !force {
            let seed = self.seed_path(&name)?;
            if seed.exists() {
                return Err(FfiError::AlreadyExists(seed.display().to_string()));
            }
        }
        self.write_identity(&path, &id, force)?;
        // Persist the sealed entropy → the backup mnemonic can be shown again
        // (M4 / IdentityScreen "Show" / downstream #3). Only with
        // a device DEK: plaintext entropy at-rest is not allowed (honestly: without
        // a DEK the mnemonic is handed out only now and cannot be recovered again).
        if let Err(e) = self.write_sealed_entropy(&name, &phrase, force) {
            // An I/O failure past the checks: the key goes with it.
            if let Err(rm) = std::fs::remove_file(&path) {
                tracing::warn!(error = %rm, "identity_create: key left without its seed");
            }
            return Err(e);
        }
        build_identity_info(&name, &id, Some(phrase))
    }

    /// Load an existing identity by name. `mnemonic` is always `None` here;
    /// fails with `NotFound` if there is no such identity.
    pub fn identity_load(&self, name: String) -> Result<IdentityInfo, FfiError> {
        let path = self.identity_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(name));
        }
        let id = self.read_identity(&path)?;
        build_identity_info(&name, &id, None)
    }

    /// FT-4: rename an identity (`old_name` → `new_name`). The name is the primary
    /// key: the hashed stem of the file `<hashed_stem(name)>.{identity,seed}` and the directory
    /// of the store `<config_dir>/<name>/messages.db` are derived from the name. Sealed blob
    /// **name-agnostic** (the HKDF domain is the constant `ID_AT_REST_DOMAIN`, the name is not in
    /// AAD/KDF) — so this is a pure file-level rename, without decrypt/reseal.
    ///
    /// Portable artifacts: `.identity` + `.seed` (hashed stem) + the directory
    /// `<name>/` (messages.db, plaintext name; SEC-13 for the store directory — carry).
    ///
    /// CONTRACT (caller): there must be no active writer on
    /// `<old_name>/messages.db` — stop the node for this identity before the call.
    /// On one filesystem a directory rename is atomic and keeps the inode (an open fd
    /// of the node follows the move), but a repeated `open_store(old_name)` after
    /// the rename will recreate an empty stale directory — therefore after renaming the active
    /// identity the node restarts under the new name (Android side).
    ///
    /// Errors: `InvalidArgument` (bad name), `NotFound` (no `old_name`),
    /// `AlreadyExists` (the target `.identity`/directory is taken). A partial failure
    /// of the rename is rolled back best-effort (not a transaction, but without data loss
    /// on one filesystem).
    pub fn identity_rename(
        &self,
        old_name: String,
        new_name: String,
    ) -> Result<IdentityInfo, FfiError> {
        validate_identity_name(&old_name)?;
        validate_identity_name(&new_name)?;
        if old_name == new_name {
            return self.identity_load(new_name);
        }
        // Bring the legacy `{old}.identity`/`.seed` to the hashed stem, so that
        // the rename source matches identity_file_path(old).
        migrate_legacy_pair_if_needed(&self.config_dir, &old_name)?;

        let old_id = identity_file_path(&self.config_dir, &old_name)?;
        if !old_id.exists() {
            return Err(FfiError::NotFound(old_name));
        }
        let new_id = identity_file_path(&self.config_dir, &new_name)?;
        if new_id.exists() {
            return Err(FfiError::AlreadyExists(new_name));
        }
        let old_seed = seed_file_path(&self.config_dir, &old_name)?;
        let new_seed = seed_file_path(&self.config_dir, &new_name)?;
        let old_db_dir = self.config_dir.join(&old_name);
        let new_db_dir = self.config_dir.join(&new_name);
        if new_db_dir.exists() {
            return Err(FfiError::AlreadyExists(new_db_dir.display().to_string()));
        }

        let io = |e: std::io::Error| FfiError::Io(e.to_string());
        // 1) the identity file (presence marker) — first.
        std::fs::rename(&old_id, &new_id).map_err(io)?;
        // 2) seed (may be absent for a legacy/imported identity).
        if old_seed.exists() {
            if let Err(e) = std::fs::rename(&old_seed, &new_seed) {
                let _ = std::fs::rename(&new_id, &old_id); // rollback (1)
                return Err(FfiError::Io(e.to_string()));
            }
        }
        // 3) the messages.db directory (may be absent if the chat has not been opened yet).
        if old_db_dir.exists() {
            if let Err(e) = std::fs::rename(&old_db_dir, &new_db_dir) {
                if new_seed.exists() {
                    let _ = std::fs::rename(&new_seed, &old_seed); // rollback (2)
                }
                let _ = std::fs::rename(&new_id, &old_id); // rollback (1)
                return Err(FfiError::Io(e.to_string()));
            }
        }
        let id = self.read_identity(&new_id)?;
        build_identity_info(&new_name, &id, None)
    }

    /// Show the backup mnemonic again (the identity was created with model A and
    /// there is a device DEK). Legacy/imported (no `.seed`) → `NotFound`.
    /// FFI-exported (in the `#[uniffi::export]` impl next to identity_load).
    pub fn identity_mnemonic(&self, name: String) -> Result<String, FfiError> {
        let path = self.seed_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(format!(
                "{name}: no recoverable mnemonic (legacy/imported identity)"
            )));
        }
        // SEC-9: dek_unlocked() — a short Mutex lock; locked ⇒ DekLocked.
        let dek = self
            .dek_unlocked()?
            .ok_or_else(|| FfiError::Identity("sealed mnemonic, but DEK not provided".into()))?;
        let buf = std::fs::read(&path).map_err(|e| FfiError::Io(e.to_string()))?;
        let entropy_bytes = unseal_file(
            &path,
            &buf,
            &dek,
            MNEMONIC_AT_REST_DOMAIN,
            MNEMONIC_AT_REST_PLACE,
        )?;
        // SEC-17: entropy of variable length (16 or 32). entropy_to_phrase
        // takes a slice — yields 12 or 24 words respectively.
        if entropy_bytes.len() != mnemonic::ENTROPY_LEN
            && entropy_bytes.len() != mnemonic::ENTROPY_LEN_HS
        {
            return Err(FfiError::Identity(format!(
                "sealed entropy bad len {} (expected 16 or 32)",
                entropy_bytes.len()
            )));
        }
        Ok(mnemonic::entropy_to_phrase(&entropy_bytes))
    }

    /// SEC-BLE: get the identity's public keys, separately (Ed25519 + X25519).
    /// The Kotlin BLE peripheral uses these 64 bytes in the AUTH_RESPONSE payload
    /// (sig(64) || ed_pub(32) || x25519_pub(32)). The identity is loaded from disk
    /// and unsealed with the device DEK exactly as in `identity_load`.
    pub fn identity_public_keys(&self, name: String) -> Result<IdentityPublicKeys, FfiError> {
        let path = self.identity_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(name));
        }
        let id = self.read_identity(&path)?;
        let pub_id = id.public();
        Ok(IdentityPublicKeys {
            ed25519_pub: pub_id.sign_pub_bytes().to_vec(),
            x25519_pub: pub_id.encryption_pub_bytes().to_vec(),
        })
    }

    /// ONBOARD-1-NFC: assemble YOUR OWN contact card for a "hand to hand" carrier.
    ///
    /// It contains everything that an introduction is: the address, core keys, part A
    /// (the address becomes verifiable) and part B (an offline pre-key). Over
    /// the air this travels by three different paths and at different times — part B only
    /// from a LIVE peer; a carrier with no capacity ceiling has nothing to share out.
    ///
    /// `display_name` — an unverified UI label (like `name=` in the contact QR),
    /// truncated to 64 B at a character boundary. The card's bytes are NOT secret: this is
    /// public material, the same that goes out on a bundle request.
    ///
    /// The node is not needed for the call — the identity file and the offline-slot file are read.
    ///
    /// `PREKEY-ROTATION` S2: part B signs the current epoch of the node's own
    /// prekey slots (the store's sidecar). Missing slots are created here and
    /// the node loads them at boot; this call never rotates, because a running
    /// node holds the slots in RAM and rotates them itself.
    pub fn intro_card_export(
        &self,
        identity: String,
        display_name: String,
    ) -> Result<Vec<u8>, FfiError> {
        let path = self.identity_path(&identity)?;
        if !path.exists() {
            return Err(FfiError::NotFound(identity));
        }
        let id = self.read_identity(&path)?;
        let dest = Destination::single_input(&id.public(), LXMF_APP, LXMF_ASPECTS)
            .map_err(|e| FfiError::Identity(format!("lxmf destination: {e}")))?;
        let store = self.open_store(&identity)?;
        let now_secs = u64::try_from(current_time_ms() / 1000).unwrap_or(0);
        let spk = min_node::pq_bundle_session::load_own_prekeys(&store, now_secs)
            .map_err(|e| FfiError::Store(e.to_string()))?
            .current();
        Ok(min_node::pq_bundle_session::build_own_intro_card(
            &id,
            &dest,
            &spk,
            &display_name,
        ))
    }

    /// ONBOARD-1-NFC: accept a peer's card — verify it and put it into
    /// `known_destinations` together with the offline pre-key.
    ///
    /// A refusal (`InvalidArgument`) means "these bytes are not a card of THIS address"
    /// and writes nothing: both part A and part B are checked against the address BEFORE the write.
    /// The record is visible to the live node at once — it reads `known_destinations` on
    /// demand, rather than caching it at startup.
    ///
    /// Returns the peer's address (48 hex characters) and its unverified label.
    pub fn intro_card_import(
        &self,
        identity: String,
        card: Vec<u8>,
    ) -> Result<IntroCardPeer, FfiError> {
        let store = self.open_store(&identity)?;
        let bound =
            min_node::pq_bundle_session::bind_verified_intro_card(&card, &store, current_time_ms())
                .map_err(intro_card_error_to_ffi)?;
        Ok(IntroCardPeer {
            dest_hash_hex: hex::encode(bound.dest_hash),
            display_name: bound.display_name,
        })
    }

    /// SEC-BLE: sign the BLE-auth challenge with the identity's own Ed25519 part.
    ///
    /// `name` — the identity name (the same as in `start_ble`). `nonce` — the 32-byte
    /// challenge the peer sent in AUTH_CHALLENGE WRITE. Returns
    /// the 64-byte Ed25519 signature over the bound payload
    /// `BLE_AUTH_SIG_DOMAIN || own_ed_pub || own_x25519_pub || nonce`
    /// (see [`ble_auth_sig_payload`]); the same payload is rebuilt by the verifier
    /// from [`identity_verify_ble_auth`]. Binding the keys inside the signature closes
    /// a relay of another identity over the same channel.
    pub fn identity_sign_ble_auth(
        &self,
        name: String,
        nonce: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        if nonce.len() != 32 {
            return Err(FfiError::InvalidArgument(format!(
                "nonce must be 32 bytes (got {})",
                nonce.len()
            )));
        }
        let path = self.identity_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(name));
        }
        let id = self.read_identity(&path)?;
        let pub_id = id.public();
        let ed_pub = pub_id.sign_pub_bytes();
        let xk_pub = pub_id.encryption_pub_bytes();
        let payload = ble_auth_sig_payload(&ed_pub, &xk_pub, &nonce);
        Ok(id.sign(&payload).to_vec())
    }

    /// `BLE-AUTH-HASH-PQ-MISMATCH`: check the address declared by the peer against the key pair
    /// presented in `AUTH_RESPONSE`.
    ///
    /// **A method, not a free function next to [`identity_verify_ble_auth`],
    /// out of necessity:** the address can be checked only knowing the peer's ML-DSA key,
    /// and that lives in the store — together with the DEK and the identity name.
    ///
    /// The rule is the same as at the card layer (`handle_incoming_announce`), and this is
    /// not a coincidence but a decision: making BLE stricter than cards is no help —
    /// for an attacker, sending a card is enough to get the same entry in the path table,
    /// BLE is not needed for that. If we know the address's PQ-bound identity ⇒ we compute
    /// `SHA-256(x‖ed‖mldsa)[:ADDRESS_LEN]` from the PRESENTED pair and require
    /// a match. If we do not know it ⇒ [`BleIdentityBinding::UnknownPeer`], the peer goes
    /// on unverified, and the bundle (A4) will close the identity.
    ///
    /// The address is computed via `PublicIdentity::hash()`, not via its own `sha2` chain:
    /// a second copy of the address equation is how `BLE-AUTH-HASH-PQ-MISMATCH`
    /// arose (Kotlin computed `SHA256(x‖ed)`, class A1).
    ///
    /// The signature is NOT checked here — that is the step [`identity_verify_ble_auth`], and it is
    /// mandatory: without it the check says only "the address and keys are from one
    /// set", but not "the peer owns these keys".
    pub fn ble_identity_binding(
        &self,
        identity: String,
        claimed_dest_hash_hex: String,
        peer_ed25519_pub: Vec<u8>,
        peer_x25519_pub: Vec<u8>,
    ) -> Result<BleIdentityBinding, FfiError> {
        let claimed = parse_dest_hash(&claimed_dest_hash_hex)?;
        let ed = <[u8; 32]>::try_from(peer_ed25519_pub.as_slice()).map_err(|_| {
            FfiError::InvalidArgument(format!(
                "peer_ed25519_pub must be 32 bytes (got {})",
                peer_ed25519_pub.len()
            ))
        })?;
        let xk = <[u8; 32]>::try_from(peer_x25519_pub.as_slice()).map_err(|_| {
            FfiError::InvalidArgument(format!(
                "peer_x25519_pub must be 32 bytes (got {})",
                peer_x25519_pub.len()
            ))
        })?;

        let store = self.open_store(&identity)?;
        let Some(known) = min_node::pq_bundle_session::bound_identity_on_disk(&claimed, &store)
        else {
            return Ok(BleIdentityBinding::UnknownPeer);
        };
        // `bound_identity_on_disk` has already filtered by `is_pq_bound`, so
        // the branch is unreachable. But panicking in FFI on another crate's invariant
        // is not allowed, and "no key" honestly reads as "nothing to check against".
        let Some(mldsa) = known.mldsa_public() else {
            return Ok(BleIdentityBinding::UnknownPeer);
        };

        let core = min_identity::join_core_public(&xk, &ed);
        // Parsing the pair may fail (a non-canonical point) — this is also a substitution,
        // not "nothing to check against": the address is declared as a known one.
        let Ok(candidate) = PublicIdentity::from_core_and_mldsa(&core, mldsa) else {
            return Ok(BleIdentityBinding::Mismatch);
        };
        Ok(if candidate.hash() == claimed {
            BleIdentityBinding::Verified
        } else {
            BleIdentityBinding::Mismatch
        })
    }

    // ──────────────── ROSTER R-S3 — owner-managed channels/groups ────────────
}
