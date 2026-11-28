// SPDX-License-Identifier: Apache-2.0
//! `PREKEY-ROTATION` S1: our own offline key material no longer derives
//! from the identity seed.
//!
//! Design decisions (decided 2026-08-06) this module must conform to:
//!
//! 1. **`T = 7 days`, grace `G = 14 days`** ([`PREKEY_ROTATION_PERIOD_SECS`],
//!    [`PREKEY_GRACE_SECS`]).
//! 2. **`N = 0`**: a batch of one-time keys is not shipped, but the counter `N`
//!    is built into the format right away ([`OfflinePrekeyStore::opk_count`]); raising it
//!    later must be a configuration change, not a format change.
//! 3. **Do not hand keys to the node**: neither one-time keys nor the middle SPK. Hence
//!    there is no export or serialization "for someone else": [`OfflinePrekeyStore::to_bytes`]
//!    carries PRIVATE seeds and is meant strictly for the local Tier-1.
//! 4. **Slots do not go into the backup**: for the same reason the format is local and does not
//!    reach the backup envelope (`min-ffi`, `VACUUM INTO` over `messages.db`).
//!
//! ## Why this fixes forward secrecy at all
//!
//! Today's offline pre-key is derived deterministically from the identity seed
//! ([`crate::pqxdh::derive_static_mlkem_from_seed`] over
//! `PrivateIdentity::mlkem_derivation_seed()`). This is recorded as a property
//! ("the pre-key is recreated from the recovery mnemonic"), and the property has
//! exactly one consequence: **a leak of the mnemonic reveals every offline envelope ever
//! written**.
//! Such a key cannot be erased: the seed would return it.
//!
//! The slots of this module are born from `getrandom`, not from the identity, and die
//! together with their own seed. After the epoch leaves the grace window, the material with
//! which
//! the envelope was opened is physically absent.
//!
//! ## Both halves, not one
//!
//! A slot carries BOTH an ML-KEM-1024 ek AND a **separate** X25519 pub, not the long-term
//! identity encryption key. Otherwise after rotation all forward secrecy
//! would rest solely on ML-KEM: the X25519 half would be handed over by the same
//! seed leak. The AND composition in [`crate::pqxdh`] requires BOTH halves, and both must be
//! rotated
//! too. The price is 32 B per slot (2% of 1568).
//!
//! The address is not affected: `identity_hash` commits to the long-term X25519
//! of the identity, while a slot is a separate key that the address does not commit to (just as
//! it does not
//! commit to the ML-KEM pre-key). The hard constraint "do not touch the address equation"
//! is respected.
//!
//! ## Epoch 0: decrypt-only
//!
//! The key derived from the identity seed remains **opening** and stops being
//! **announced**. It costs nothing (it is derived, not stored), and keeping it makes
//! the transition free for mail already sitting on the node.
//!
//! ## Sans-io
//!
//! No clock and no storage: `now_unix_secs` is supplied by the caller, like
//! `freshness` in [`crate::pq_bundle`]. Rotation is a pure function of time,
//! so its transition is **executed in a test**, not simulated with a sleep.

use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use min_identity::{PrivateIdentity, ADDRESS_LEN};

use crate::offline_envelope::{open_offline_envelope_keyed, open_offline_envelope_with_keys_keyed};
use crate::pair_secret::PAIR_CLOCK_SKEW_SECS;
use crate::pqxdh::{derive_static_mlkem_from_seed, OfflineDecapKey, MLKEM1024_EK_LEN};
use crate::RatchetError;

// ─────────────────────────── thresholds and periods ───────────────────────────
//
// The single owning module: `T` and `G` are a product decision of
// 2026-08-06, and literals scattered across call sites would silently drift apart.

/// `T` — SPK rotation period. Decision 2026-08-06: **7 days**.
/// A week is long enough that almost any peer appears at least once, so the share of
/// "printing a stale key" stays low.
pub const PREKEY_ROTATION_PERIOD_SECS: u64 = 7 * 24 * 60 * 60;

/// `G` — grace window: how long the epoch still **opens** after it stopped
/// being current. Decision 2026-08-06: **14 days**. A direct trade-off
/// "forward secrecy ↔ not losing a message": until the window closes, FS
/// for these envelopes has not yet taken effect, and the value must be named, not hidden.
pub const PREKEY_GRACE_SECS: u64 = 14 * 24 * 60 * 60;

/// `N` — how many one-time pre-keys (OPK) are shipped in a batch.
/// Decision 2026-08-06: **0**. A slot would cost 1600 B; a batch of `N=8` would be
/// 16 200 B per acquaintance, which is three times what `BUNDLE-B-LAZY-PULL` saved.
/// The counter nevertheless lives in the format
/// ([`OfflinePrekeyStore::opk_count`]) so that raising `N` is a configuration change.
pub const PREKEY_OPK_COUNT: u8 = 0;

/// Seed length of a slot. A slot is stored as a **seed**, not as a pair of keys: 32 B
/// versus 3168 B for the ML-KEM dk alone, and erasing the slot = erasing
/// the seed, one step.
pub const PREKEY_SLOT_SEED_LEN: usize = 32;

/// SPK epoch number. Increases by 1 per rotation.
pub type PrekeyEpoch = u32;

/// Epoch `0` is reserved for the key derived from the identity seed.
/// Slots of this module start at [`PREKEY_EPOCH_FIRST`]; they cannot overlap with it, and
/// "epoch 0" in an
/// opening report reads unambiguously: the decrypt-only fallback fired,
/// not a live slot.
pub const PREKEY_EPOCH_LEGACY: PrekeyEpoch = 0;

/// First epoch of our own (not identity-derived) material.
pub const PREKEY_EPOCH_FIRST: PrekeyEpoch = 1;

// HKDF `info` for the two halves of a slot. Distinct domains are mandatory: two
// independent primitives are derived from one seed, and matching domains would make
// them correlated.
const SLOT_MLKEM_INFO: &[u8] = b"min/prekey-slot/mlkem1024/v1";
const SLOT_X25519_INFO: &[u8] = b"min/prekey-slot/x25519/v1";

// ─────────────────────────── at-rest format ───────────────────────────

/// Version of the local slot storage format.
pub const PREKEY_STORE_FORMAT_VER: u8 = 1;

/// `epoch(4 BE) ‖ issued_at(8 BE) ‖ seed(32)`.
const SLOT_RECORD_LEN: usize = 4 + 8 + PREKEY_SLOT_SEED_LEN;

/// `ver(1) ‖ opk_count(1) ‖ slot_count(2 BE)`.
const STORE_HEADER_LEN: usize = 1 + 1 + 2;

/// Parser for the local slot storage. A separate type, not a variant of
/// [`RatchetError`]: "a broken slot file" and "an envelope did not open" are different
/// events, and the log must read them differently.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrekeyStoreError {
    /// The format byte is not [`PREKEY_STORE_FORMAT_VER`].
    #[error("slot store: unsupported version {got} (expected {PREKEY_STORE_FORMAT_VER})")]
    UnsupportedVersion {
        /// The format byte read.
        got: u8,
    },
    /// The bytes are shorter than the header, or not the length the header's
    /// slot count calls for.
    #[error("slot store: invalid length (got {got}, expected {want})")]
    BadLength {
        /// Length read, in bytes.
        got: usize,
        /// Length required, in bytes.
        want: usize,
    },
    /// The header's slot count is zero; a store always holds a current epoch.
    #[error("slot store: empty — not a single epoch")]
    Empty,
}

// ─────────────────────────── slot ───────────────────────────

/// One slot: epoch, issue moment and a 32-byte seed from which both
/// private halves are derived.
struct PrekeySlot {
    epoch: PrekeyEpoch,
    issued_at: u64,
    seed: Zeroizing<[u8; PREKEY_SLOT_SEED_LEN]>,
}

impl PrekeySlot {
    fn new_random(epoch: PrekeyEpoch, issued_at: u64) -> Self {
        let mut seed = Zeroizing::new([0u8; PREKEY_SLOT_SEED_LEN]);
        getrandom::fill(seed.as_mut()).expect("getrandom fill of a slot");
        Self {
            epoch,
            issued_at,
            seed,
        }
    }

    /// The moment after which the slot stops being **current** (`issued_at + T`).
    /// This same value goes on the wire as `valid_until` of part B1 when it
    /// appears: the sender must consider the SPK stale exactly from here.
    fn retire_at(&self) -> u64 {
        self.issued_at.saturating_add(PREKEY_ROTATION_PERIOD_SECS)
    }

    /// The moment after which the slot stops **opening** (`issued_at + T + G`).
    fn accept_until(&self) -> u64 {
        self.retire_at().saturating_add(PREKEY_GRACE_SECS)
    }

    /// Private halves. Derived from the seed on demand; the struct
    /// holds only the seed.
    fn secrets(&self) -> (OfflineDecapKey, X25519Secret) {
        let (dk, _ek) = derive_static_mlkem_from_seed(&expand32(&self.seed, SLOT_MLKEM_INFO));
        let x_priv = X25519Secret::from(*expand32(&self.seed, SLOT_X25519_INFO));
        (dk, x_priv)
    }

    fn public(&self) -> PrekeyPublic {
        let (_dk, ek) = derive_static_mlkem_from_seed(&expand32(&self.seed, SLOT_MLKEM_INFO));
        let x_priv = X25519Secret::from(*expand32(&self.seed, SLOT_X25519_INFO));
        PrekeyPublic {
            epoch: self.epoch,
            valid_until: self.retire_at(),
            x25519_pub: X25519Pub::from(&x_priv).to_bytes(),
            mlkem_ek: ek,
        }
    }
}

/// HKDF-SHA256 (extract without salt, then expand) of the seed into 32 bytes
/// under the given domain.
fn expand32(seed: &[u8; PREKEY_SLOT_SEED_LEN], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(info, out.as_mut())
        .expect("HKDF-SHA256 expand 32B does not fail");
    out
}

/// The public half of a slot is exactly what the sender puts into
/// [`crate::offline_envelope::seal_offline_envelope`], plus the epoch and the deadline.
#[derive(Clone, PartialEq, Eq)]
pub struct PrekeyPublic {
    /// Epoch number (≥ [`PREKEY_EPOCH_FIRST`]).
    pub epoch: PrekeyEpoch,
    /// `issued_at + T`: the moment from which the sender must treat the key
    /// as stale and fetch a fresh one.
    pub valid_until: u64,
    /// Medium-term X25519 pub of the slot (NOT the identity's encryption key).
    pub x25519_pub: [u8; 32],
    /// ML-KEM-1024 encapsulation key of the slot.
    pub mlkem_ek: [u8; MLKEM1024_EK_LEN],
}

impl std::fmt::Debug for PrekeyPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrekeyPublic")
            .field("epoch", &self.epoch)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

// ─────────────────────────── storage ───────────────────────────

/// What [`OfflinePrekeyStore::rotate_if_due`] did. Returned as an object, not as a
/// `bool`, because the caller needs both halves of the outcome: "epoch N issued" and
/// "epochs [..] died", and the test needs them as a **proof of
/// execution**: the transition happened, rather than "did not fail".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RotationOutcome {
    /// Number of the new epoch, if the deadline passed and it was issued.
    pub rotated_to: Option<PrekeyEpoch>,
    /// Epochs whose grace window has ended; their seeds are already zeroed.
    pub pruned: Vec<PrekeyEpoch>,
}

impl RotationOutcome {
    /// Rotation happened (as opposed to "called, but the deadline has not passed").
    pub fn rotated(&self) -> bool {
        self.rotated_to.is_some()
    }
}

/// Result of opening an offline envelope together with rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedOfflineEnvelope {
    /// Which epoch opened it. [`PREKEY_EPOCH_LEGACY`] means the decrypt-only
    /// fallback to the key derived from the identity seed fired.
    pub epoch: PrekeyEpoch,
    /// The recipient address from the envelope header.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// The opened plaintext body.
    pub body: Vec<u8>,
    /// TASK-618: the key that has the storage node erase a mailbox
    /// envelope; `None` for an addressed one.
    pub delete_key: Option<[u8; min_crypto::propagation::MAILBOX_DELETE_KEY_LEN]>,
    /// Until when the opening slot accepts: a pair transferred under it
    /// expires no later (`plans/pq-pair-envelope.md` §3.2 step 5). `0` for
    /// [`PREKEY_EPOCH_LEGACY`], which carries no pair.
    pub accept_until: u64,
    /// The X25519 public key that opened it: the slot's SPK, the one a
    /// sender records the transfer on (TASK-236), or the identity's for
    /// [`PREKEY_EPOCH_LEGACY`].
    pub x25519_pub: [u8; 32],
}

/// The epoch-0 key is the one derived from the identity seed. Decrypt-only: it is used
/// to open what was already sent, but it is no longer announced.
pub struct LegacyEpochZero<'a> {
    /// This node's identity; its X25519 key is the epoch-0 X25519 half.
    pub me: &'a PrivateIdentity,
    /// The ML-KEM decapsulation key derived from the identity seed.
    pub mlkem_dk: &'a OfflineDecapKey,
}

/// Our own offline slots (Tier-1).
///
/// **Why Tier-1 and not `messages.db`.** The private half is needed to receive
/// mail while the DEK is LOCKED: incoming messages are decrypted in RAM and spooled,
/// because writing to the Store is not allowed. A slot that ended up in the DEK-sealed
/// storage would break delivery in the background, and delivery must keep working
/// (accepted policy: locking the DEK does not drop incoming messages). Hence only bytes live
/// here
/// ([`OfflinePrekeyStore::to_bytes`]), and the caller decides where to put them.
pub struct OfflinePrekeyStore {
    /// Epochs in ascending order; the last one is the current one.
    slots: Vec<PrekeySlot>,
    /// `N` from decision 2. Today always [`PREKEY_OPK_COUNT`] = 0; it lives in the
    /// format so that raising `N` is not a format change.
    opk_count: u8,
}

impl OfflinePrekeyStore {
    /// Create the storage with its first epoch. The seed comes from `getrandom`, NOT from
    /// the identity: that is the whole point.
    pub fn new(now_unix_secs: u64) -> Self {
        Self {
            slots: vec![PrekeySlot::new_random(PREKEY_EPOCH_FIRST, now_unix_secs)],
            opk_count: PREKEY_OPK_COUNT,
        }
    }

    /// `N`: how many one-time pre-keys are shipped. Today 0.
    pub fn opk_count(&self) -> u8 {
        self.opk_count
    }

    /// The current epoch is the one announced to peers.
    pub fn current(&self) -> PrekeyPublic {
        self.slots
            .last()
            .expect("the store is never empty: new() adds an epoch, prune spares the current one")
            .public()
    }

    /// The current epoch's number, without copying its keys.
    pub fn current_epoch(&self) -> PrekeyEpoch {
        self.slots
            .last()
            .expect("the store is never empty: new() adds an epoch, prune spares the current one")
            .epoch
    }

    /// How many epochs are currently able to open (the current one plus those in grace).
    pub fn live_epoch_count(&self) -> usize {
        self.slots.len()
    }

    /// Epochs that currently open, in ascending order. An examined-count
    /// for reports: "zero openings" without it means "not visible", not "nothing to try".
    pub fn live_epochs(&self) -> Vec<PrekeyEpoch> {
        self.slots.iter().map(|s| s.epoch).collect()
    }

    /// Deadline passed ⇒ issue a new epoch; whose grace window has ended ⇒
    /// erase. Idempotent: a second call with the same `now` does not rotate again.
    ///
    /// The current slot issued more than [`PAIR_CLOCK_SKEW_SECS`] ahead of
    /// `now` is due as well (`plans/pq-pair-envelope.md` §3.0, the owner's
    /// clock went back): otherwise its `retire_at` would put the rotation off
    /// by the whole drift, and part B would keep carrying a slot from the
    /// future. The old slot opens until its own `accept_until`, so forward
    /// secrecy is put off by the drift — named, not cured.
    ///
    /// The order "issue first, then erase" matters: prune spares
    /// the current epoch, and in the reverse order the only epoch with a long-expired
    /// grace would take the storage down to an empty state.
    pub fn rotate_if_due(&mut self, now_unix_secs: u64) -> RotationOutcome {
        let mut outcome = RotationOutcome::default();

        let due = self
            .slots
            .last()
            .map(|s| {
                now_unix_secs >= s.retire_at()
                    || s.issued_at > now_unix_secs.saturating_add(PAIR_CLOCK_SKEW_SECS)
            })
            .unwrap_or(true);
        if due {
            let next = self
                .slots
                .last()
                .map(|s| s.epoch.saturating_add(1))
                .unwrap_or(PREKEY_EPOCH_FIRST);
            self.slots.push(PrekeySlot::new_random(next, now_unix_secs));
            outcome.rotated_to = Some(next);
        }

        // The current (last) one is never touched: its grace has not started yet.
        let keep_from = self.slots.len().saturating_sub(1);
        let mut kept = Vec::with_capacity(self.slots.len());
        for (idx, slot) in std::mem::take(&mut self.slots).into_iter().enumerate() {
            if idx < keep_from && now_unix_secs >= slot.accept_until() {
                outcome.pruned.push(slot.epoch);
                // the seed is zeroed by the `Zeroizing` Drop right here: this is
                // the moment at which forward secrecy takes effect.
                drop(slot);
            } else {
                kept.push(slot);
            }
        }
        self.slots = kept;

        outcome
    }

    /// These slots, issued in memory while the store was locked, laid over
    /// `disk`, the slots the store held: `disk`'s first, then these as the
    /// newest, numbered on from `disk`'s current epoch (step 4g, §7.3 "dead
    /// SPK"). Replacing `disk` instead would drop the slots that envelopes
    /// already in flight were sealed to. The renumbered epoch changes part B
    /// but not the key in it. A slot `disk` already holds — these were
    /// loaded from it and rotated while locked (TASK-221) — is laid once.
    pub fn laid_over(self, disk: OfflinePrekeyStore) -> OfflinePrekeyStore {
        let mut slots = disk.slots;
        let mut next = slots
            .last()
            .map_or(PREKEY_EPOCH_FIRST, |s| s.epoch.saturating_add(1));
        let fresh: Vec<PrekeySlot> = self
            .slots
            .into_iter()
            .filter(|slot| !slots.iter().any(|held| *held.seed == *slot.seed))
            .collect();
        for mut slot in fresh {
            slot.epoch = next;
            next = next.saturating_add(1);
            slots.push(slot);
        }
        OfflinePrekeyStore {
            slots,
            opk_count: disk.opk_count,
        }
    }

    /// Trial-open over the live slots, then the epoch-0 key (decrypt-only).
    ///
    /// The search goes from newer epochs to older ones: a fresh envelope opens on the
    /// first attempt, and the cost of the search is borne only by a late one.
    ///
    /// The error carries an **examined count** (how many epochs were tried): without it
    /// "did not open" is indistinguishable from "there was nothing to try".
    pub fn open_offline_envelope(
        &self,
        legacy: LegacyEpochZero<'_>,
        bytes: &[u8],
    ) -> Result<OpenedOfflineEnvelope, RatchetError> {
        let mut tried = 0usize;
        for slot in self.slots.iter().rev() {
            tried += 1;
            let (dk, x_priv) = slot.secrets();
            if let Ok(opened) = open_offline_envelope_with_keys_keyed(&x_priv, &dk, bytes) {
                return Ok(OpenedOfflineEnvelope {
                    epoch: slot.epoch,
                    dest_hash: opened.dest_hash,
                    body: opened.body,
                    delete_key: opened.delete_key,
                    accept_until: slot.accept_until(),
                    x25519_pub: X25519Pub::from(&x_priv).to_bytes(),
                });
            }
        }

        // Epoch 0: not announced, but it opens. It removes the loss of mail
        // left hanging on the node before the transition.
        match open_offline_envelope_keyed(legacy.me, legacy.mlkem_dk, bytes) {
            Ok(opened) => Ok(OpenedOfflineEnvelope {
                epoch: PREKEY_EPOCH_LEGACY,
                dest_hash: opened.dest_hash,
                body: opened.body,
                delete_key: opened.delete_key,
                accept_until: 0,
                x25519_pub: legacy.me.public().encryption_pub_bytes(),
            }),
            Err(e) => Err(RatchetError::OfflineEnvelope(format!(
                "could not be opened by any live epoch (tried {tried}) nor by the epoch 0 key: {e}"
            ))),
        }
    }

    /// Serialize for Tier-1 storage. **Carries the private seeds**: write
    /// only to where identity keys live, and never hand it to the node
    /// (decision 3) or to the backup envelope (decision 4). The buffer is
    /// sized up front and zeroes on drop (TASK-302).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            STORE_HEADER_LEN + self.slots.len() * SLOT_RECORD_LEN,
        ));
        out.push(PREKEY_STORE_FORMAT_VER);
        out.push(self.opk_count);
        let count = u16::try_from(self.slots.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&count.to_be_bytes());
        for slot in &self.slots {
            out.extend_from_slice(&slot.epoch.to_be_bytes());
            out.extend_from_slice(&slot.issued_at.to_be_bytes());
            out.extend_from_slice(slot.seed.as_ref());
        }
        out
    }

    /// Parse it back. Fail-closed: version or length mismatch ⇒ `Err`, not
    /// "as much as could be parsed".
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PrekeyStoreError> {
        if bytes.len() < STORE_HEADER_LEN {
            return Err(PrekeyStoreError::BadLength {
                got: bytes.len(),
                want: STORE_HEADER_LEN,
            });
        }
        if bytes[0] != PREKEY_STORE_FORMAT_VER {
            return Err(PrekeyStoreError::UnsupportedVersion { got: bytes[0] });
        }
        let opk_count = bytes[1];
        let count = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if count == 0 {
            return Err(PrekeyStoreError::Empty);
        }
        let want = STORE_HEADER_LEN + count * SLOT_RECORD_LEN;
        if bytes.len() != want {
            return Err(PrekeyStoreError::BadLength {
                got: bytes.len(),
                want,
            });
        }

        let mut slots = Vec::with_capacity(count);
        for i in 0..count {
            let at = STORE_HEADER_LEN + i * SLOT_RECORD_LEN;
            let epoch =
                PrekeyEpoch::from_be_bytes(bytes[at..at + 4].try_into().expect("slice of 4 bytes"));
            let issued_at =
                u64::from_be_bytes(bytes[at + 4..at + 12].try_into().expect("slice of 8 bytes"));
            let mut seed = Zeroizing::new([0u8; PREKEY_SLOT_SEED_LEN]);
            seed.copy_from_slice(&bytes[at + 12..at + SLOT_RECORD_LEN]);
            slots.push(PrekeySlot {
                epoch,
                issued_at,
                seed,
            });
        }
        Ok(Self { slots, opk_count })
    }
}
