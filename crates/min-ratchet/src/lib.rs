// SPDX-License-Identifier: Apache-2.0
//! Forward-secrecy ratchet (A-track, slice A-S1).
//!
//! Thin sans-io facade over [`openmls`] 0.8: 1:1 (MLS-of-2) and group
//! sessions with a TreeKEM ratchet, forward/backward secrecy. External APIs
//! accept only serialized bytes: openmls types do NOT leak out of the
//! public surface (easier to move to another library if needed).
//!
//! Baseline ciphersuite — [`BASELINE_CIPHERSUITE`]
//! (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`). The choice is motivated by:
//! - X25519/Ed25519 match the primitives of `min-identity` ⇒ identity binding
//!   via `BasicCredential` over the raw Ed25519 pubkey (A-S4), with no new keys;
//! - ChaCha20-Poly1305 is a 256-bit AEAD (TLS 1.3 / Signal / IETF), fully
//!   consistent with the principle "symmetric is no weaker than AES-256"
//!   at the inner ratchet level (the outer layer is XChaCha20-Poly1305 under
//!   suite `0x02`);
//! - the "128" in the ciphersuite name refers to the classical security strength
//!   of X25519/SHA-256, not to the AEAD key length (see RFC 9420 §17.1).
//!
//! Alternative `MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448` would require a new
//! X448/Ed448 identity pair: it breaks the binding to the existing `min-identity`
//! and brings no benefit (X25519 at ≥128-bit classical security is enough until PQ-S2).
//!
//! A-S1 scope (advisor-cap):
//! - in-process round-trip (Alice/Bob, app message);
//! - in-memory provider (test scaffold; binding to `min-store` deferred to A-S3+);
//! - NO `min-node` integration, NO `ml-kem` (PQXDH = A-S2).

#![warn(missing_docs)]

pub mod handshake;
pub mod link_upgrade;
pub mod offline_envelope;
pub mod owner_binding;
pub mod pair_registry;
pub mod pair_secret;
pub mod pq_bundle;
pub mod pqxdh;
pub mod prekey_rotation;
pub mod role_registry;

mod ratchet_tree;

mod state;

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::Mutex;

use openmls::group::{
    GroupId, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, ProcessedWelcome, StagedCommit,
    StagedWelcome,
};
use openmls::prelude::GroupContext;
use openmls::prelude::{
    BasicCredential, Ciphersuite, Credential, CredentialWithKey, Extension, Extensions, KeyPackage,
    KeyPackageBundle, KeyPackageIn, LeafNode, LeafNodeIndex, MlsMessageBodyIn, MlsMessageIn,
    MlsMessageOut, ProcessMessageError, ProcessedMessageContent, Proposal, ProposalOrRefType,
    ProtocolMessage, ProtocolVersion, QueuedProposal, Sender, UnknownExtension, ValidationError,
    Welcome,
};
use openmls::schedule::{ExternalPsk, PreSharedKeyId, Psk};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::storage::StorageProvider as _;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use role_registry::{CommitFacts, GceFacts, Registry, Roles, SigningKey};
use thiserror::Error;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

/// Base ciphersuite for A-S1: ChaCha20-Poly1305 + X25519 + Ed25519 + SHA-256.
/// PQ variants (A-S2) are added as alternative ciphersuites.
pub const BASELINE_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// `KP-MINT-UNBOUNDED`: how many issued but not yet claimed
/// KeyPackages a node keeps in pre-join storage.
///
/// Every incoming `min:kp_req` mints a new KeyPackage, and its private
/// init-key sits in storage until a Welcome arrives. Measured:
/// **1996 B per KeyPackage** in serialized form (the `KeyPackage` record
/// of the provider, exactly one per issue; the issue writes nothing else: base
/// identity 603 B, `SignatureKeyPair`). Without a limit this grows linearly with the
/// number of foreign requests: 200 requests = 404 KB, a million = ~2 GB.
///
/// 64 is not "how much fits in memory" (64 × 2 KB = 128 KB; two orders of magnitude more
/// would fit too), but "how many invitations can honestly be in flight
/// at the same time". The order of magnitude in a legitimate scenario is single digits:
/// an invitation lives for `PENDING_INVITE_TTL_MS` and is retired by its Welcome.
/// The tenfold margin is taken because eviction here is **irrecoverable**:
/// an evicted KeyPackage's Welcome can no longer be decrypted, and the inviter
/// would not guess to re-request it.
///
/// The estimate of "one unit" has been correct since a repeat from one source stopped
/// minting a new one (`KP-REQ-NO-RATE-LIMIT`, `GroupRegistry::handle_kp_request`).
/// **Before that it was wrong**: the inviter repeats `kp_req` every 5 s,
/// and one stuck invite cycled through the whole cap in about five minutes, by itself,
/// without foreign traffic.
///
/// A residual cost accepted deliberately: a flood from 64+ DIFFERENT addresses that managed to fit
/// into the window "KeyPackage issued → Welcome arrived" will still evict an invitation.
/// A per-source limit does not help here by construction: each source sits under its own cap;
/// one would have to fight the number of sources.
pub const MAX_PENDING_KEY_PACKAGES: usize = 64;

/// Storage label under which `openmls_memory_storage` holds the issued
/// KeyPackage bundles (`KEY_PACKAGE_LABEL` in the provider is a private
/// constant, so it is duplicated here).
///
/// The value does not verify itself, and a check is needed: a single wrong letter here and
/// the filter stops finding records, the queue stays empty, there is nothing
/// to evict, and the cap turns off **silently**. Therefore the pin is not on the constant but on
/// the observable consequence: `minting_is_bounded`
/// (`tests/keypackage_cap.rs`) mints 200 KeyPackages and requires that
/// storage not grow beyond the cap. A wrong label will break it.
const KEY_PACKAGE_STORAGE_LABEL: &[u8] = b"KeyPackage";

/// Every failure the ratchet facade reports; openmls errors arrive here as text.
#[derive(Debug, Error)]
pub enum RatchetError {
    /// An openmls (or ML-KEM) call failed or panicked, or a session method
    /// was called out of order; the string carries the cause.
    #[error("openmls error: {0}")]
    Library(String),
    /// Input bytes did not decode: a TLS-codec error, or a wrong length,
    /// magic or version in this crate's own wire formats.
    #[error("tls codec error: {0}")]
    Codec(String),
    /// The bytes decoded to an MLS message of another kind than the call
    /// expects.
    #[error("unexpected MLS message body (expected {expected})")]
    UnexpectedBody {
        /// Name of the message kind the call expected (e.g. `"Welcome"`).
        expected: &'static str,
    },
    /// The message processed to content the called method does not handle
    /// (e.g. a proposal passed where a commit or application message was
    /// expected).
    #[error("unsupported processed-content")]
    UnsupportedContent,
    /// HUNT-C2: the `authorize` closure of [`Session::apply_commit_gated`] rejected
    /// the commit (the author has no rights to the Add/Remove action it contains). The group
    /// state is NOT mutated: the staged commit is discarded before merge.
    #[error("commit not authorized (actor lacks rights for the action)")]
    Unauthorized,
    /// `X25519-LOW-ORDER-UNCHECKED`: the X25519 half of the hybrid gave a zero
    /// shared secret: the peer point is low-order (RFC 7748 §6.1). The ML-KEM half
    /// would hold on its own, but a hybrid by definition requires BOTH, and
    /// a silent degradation to KEM-only is a quiet downgrade of the class.
    #[error("X25519 half of the hybrid is degenerate (the peer's small-order point)")]
    DegenerateX25519,
    /// PQ-BODY-1 P3-B.4: an offline PQ envelope (ver=3) was not parsed / not opened
    /// (broken format, unknown prefix/version, or the AEAD tag did not match:
    /// tamper / foreign key / wrong pre-key).
    #[error("offline envelope: {0}")]
    OfflineEnvelope(String),
    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: the Welcome's GroupContext
    /// carries no owner binding; an owned-group join fails closed.
    #[error("group context carries no owner binding")]
    MissingOwnerBinding,
    /// The owner binding payload is not a v1 binding of the exact length.
    #[error("malformed owner binding: {0}")]
    MalformedOwnerBinding(&'static str),
    /// A leaf of an owned group carries a credential that is not its own
    /// signature key (design R6): the gate matches members by credential
    /// bytes, so such a leaf would read as whoever's key it claims.
    #[error("leaf credential is not its signature key")]
    CredentialNotSignatureKey,
    /// Design V0: a leaf of an owned group carries an extension; the allowed
    /// list is empty.
    #[error("leaf carries a forbidden extension type {0:#06x}")]
    ForbiddenLeafExtension(u16),
    /// A handshake `Welcome` does not carry the PQXDH external PSK the
    /// responder registered (TASK-198): joining would give a classical-only
    /// session, so the join is refused.
    #[error("handshake welcome lacks the registered PQXDH psk")]
    MissingHandshakePsk,
    /// `V` refused the commit (design §5.2). Its own variant rather than
    /// [`RatchetError::Unauthorized`], because the two verdicts differ in
    /// what a node may do next: the node's gate reads records that can still
    /// arrive, while a registry denial is a property of the bytes and is
    /// final — the same commit refused now is refused on every later read.
    #[error("role registry: {0}")]
    RegistryDenied(#[from] role_registry::Denial),
    /// [`Session::add_member_within`]: the Add's Welcome or Commit is over
    /// what the caller can carry. The commit was cleared, not merged, so the
    /// group is still at its epoch: an Add nobody can receive must not move
    /// the committer alone.
    #[error("add over the carrier: welcome {welcome_len} B, commit {commit_len} B")]
    AddTooLarge {
        /// Serialized size of the Add's Welcome, in bytes.
        welcome_len: usize,
        /// Serialized size of the Add's Commit, in bytes.
        commit_len: usize,
    },
    /// An application message the group refused to open for a named reason
    /// (TASK-170 §5): the node counts each kind apart, and every other
    /// refusal stays [`RatchetError::Library`].
    #[error("group decrypt: {0:?}")]
    Decrypt(DecryptFailure),
}

/// Why a group application message did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptFailure {
    /// The sender's generation is behind the out-of-order window.
    TooFarPast,
    /// The sender's generation is past the forward window.
    TooFarFuture,
    /// The message belongs to another epoch than the group's.
    WrongEpoch,
    /// TASK-177: the sender's generation was opened here already and its
    /// key deleted — a copy of that message, or another message a
    /// rolled-back sender sealed under the same key.
    Reused,
}

/// HUNT-C2: a summary of WHAT the incoming commit will do to the group's membership, for
/// app-layer authz BEFORE merge. Extracted from `StagedCommit` after
/// openmls `process_message` has already checked the signature/epoch/committer position, but
/// BEFORE the change is applied to the tree.
///
/// Identities are `Credential::serialized_content()` (in our convention
/// `from_min_identity` = the member's raw Ed25519 pubkey). The caller maps them to LXMF
/// dest_hash / roles through its own storage (`GroupEntry`).
pub struct CommitAuthInfo {
    /// The committer (who signed the commit): `serialized_content()` of its credential.
    pub committer: Vec<u8>,
    /// Credentials of the added members (Add proposals). Non-empty ⇒ `Invite` is required.
    pub added: Vec<Vec<u8>>,
    /// Credentials of the removed members (Remove proposals), including self-leave
    /// (when the sole removed == committer).
    pub removed: Vec<Vec<u8>>,
    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: a subset of [`Self::removed`]: those
    /// whom their OWN Remove proposal removes
    /// ([`Session::propose_self_leave`]), while the commit merely covers the exit.
    ///
    /// Kept separate from "removed == committer" because the committer here is
    /// another participant: without this field a voluntary exit would be read as
    /// a `Kick` and would require rights that the covering party may not have.
    pub self_removed: Vec<Vec<u8>>,
    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: the committer's leaf signature
    /// key — what the owner binding and the role registry name.
    pub committer_signature_key: Vec<u8>,
    /// The commit carries a GroupContextExtensions proposal, i.e. it can
    /// rewrite the owner binding.
    pub touches_gce: bool,
    /// The commit's signer is a member (`Sender::Member`). `false`
    /// is an external commit (`Sender::NewMemberCommit`): its signer joins
    /// through his own ExternalInit and UpdatePath, with no Add proposal for
    /// an Invite check to read. Min builds no external commit.
    pub sender_is_member: bool,
    /// Every proposal the commit carries is an Add, a Remove or a
    /// GroupContextExtensions proposal, and a member sent each one. An honest
    /// Min node sends a group nothing else; openmls leaves some of the rest
    /// to the application (`ProposalQueue::filter_proposals`: a Custom
    /// proposal is "checked by the application instead").
    pub proposals_on_allow_list: bool,
    /// C2: the same commit as the role registry reads it — dead keys, the
    /// keys the tree is left with, the GroupContextExtensions proposal and
    /// whether the committer rotated his own leaf key. `None` outside an
    /// owned group, where there is no registry to judge against.
    ///
    /// The node's gate is handed this so that C3 can read roles off it; in
    /// C2 `V` has already run over it by the time the gate sees it.
    pub facts: Option<CommitFacts>,
}

impl CommitAuthInfo {
    /// A commit adds at least one member ⇒ requires `Invite` rights.
    pub fn has_add(&self) -> bool {
        !self.added.is_empty()
    }

    /// Removed members, EXCEPT those who left of their own will: the committer itself
    /// (self-leave in a single commit) and those whose exit is covered by
    /// their own proposal ([`Self::self_removed`]). Each remaining one
    /// requires `can(actor, Kick, target_role)`.
    pub fn removed_others(&self) -> impl Iterator<Item = &[u8]> {
        self.removed
            .iter()
            .filter(move |c| c.as_slice() != self.committer.as_slice())
            .filter(move |c| !self.self_removed.contains(c))
            .map(Vec::as_slice)
    }
}

fn lib_err<E: std::fmt::Display>(e: E) -> RatchetError {
    RatchetError::Library(e.to_string())
}

/// Names the refusal of an application message (TASK-170 §5). A message of
/// another epoch is [`DecryptFailure::WrongEpoch`] whatever openmls says: no
/// past epoch secrets are kept, so a past epoch surfaces as a secret-tree
/// "too distant in the past" and would otherwise read as a generation miss.
fn decrypt_err<S: std::fmt::Display>(e: ProcessMessageError<S>, other_epoch: bool) -> RatchetError {
    use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};
    if other_epoch {
        return RatchetError::Decrypt(DecryptFailure::WrongEpoch);
    }
    match e {
        ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
            MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInThePast),
        )) => RatchetError::Decrypt(DecryptFailure::TooFarPast),
        ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
            MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInTheFuture),
        )) => RatchetError::Decrypt(DecryptFailure::TooFarFuture),
        ProcessMessageError::ValidationError(ValidationError::UnableToDecrypt(
            MessageDecryptionError::SecretTreeError(SecretTreeError::SecretReuseError),
        )) => RatchetError::Decrypt(DecryptFailure::Reused),
        other => lib_err(other),
    }
}

/// A-S1-persist-startup-wiring S1: shared-state fingerprint for restore-LR
/// drift detection. `epoch` goes on the wire as u64 BE; `fingerprint` is 16 bytes
/// (SHA-256 truncated from `epoch_authenticator` with a domain separator, NOT
/// raw secret). See [`Session::state_fingerprint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateFingerprint {
    /// `MlsGroup::epoch().as_u64()`, incremented on every Commit.
    pub epoch: u64,
    /// `SHA-256(domain-sep ‖ epoch_authenticator)[:16]`. Identical between
    /// two peers with synchronized state; diverges on any drift.
    pub fingerprint: [u8; 16],
}

pub(crate) fn codec_err<E: std::fmt::Display>(e: E) -> RatchetError {
    RatchetError::Codec(e.to_string())
}

/// Cryptographic identity of a ratchet participant.
///
/// Holds the provider (= storage for the private parts), the signer (Ed25519) and
/// the credential-with-key. Binding to the existing `min-identity` (A-S4)
/// goes through substituting the signer with the key from `PrivateIdentity`; right now the
/// scaffold generates a fresh Ed25519 for the test.
pub struct Identity {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    /// `KP-MINT-UNBOUNDED`: storage keys of the issued KeyPackages in issue
    /// order. Overflow of [`MAX_PENDING_KEY_PACKAGES`] evicts from the head.
    ///
    /// Order = issue order, and it is also the LRU: a KeyPackage is one-shot, its
    /// only "use" is the arrival of the Welcome, which removes the entry.
    /// The entry never has accesses that refresh its age.
    ///
    /// `Mutex`, not `&mut self`: [`Identity::keypackage`] takes `&self`
    /// (it is called from ~30 sites, including crates outside this change), and the
    /// provider's storage is already behind an `RwLock` anyway.
    issued_keypackages: Mutex<KeyPackageLedger>,
}

/// Accounting of issued KeyPackages: a queue of storage keys + an eviction counter.
#[derive(Debug, Default)]
struct KeyPackageLedger {
    /// Storage keys of the live KeyPackage records, head = the oldest.
    queue: VecDeque<Vec<u8>>,
    /// How many records the cap has evicted over the identity's lifetime. A non-zero
    /// value means the node receives `kp_req` faster than it can join;
    /// a key spam signal (mirror of `PathTable::evictions`).
    evicted: u64,
}

/// Descriptor of an external PSK registered in the identity's provider.
/// Contains the serialized `PreSharedKeyId` (publishable), which is passed
/// to the other side to register under the same id (with the same hybrid secret).
pub struct ExternalPskHandle {
    psk_id: PreSharedKeyId,
}

impl ExternalPskHandle {
    /// Serializes the id (publishable). Secret material is NOT included.
    pub fn id_bytes(&self) -> Result<Vec<u8>, RatchetError> {
        self.psk_id.tls_serialize_detached().map_err(codec_err)
    }
}

impl Identity {
    /// Creates a new identity with an arbitrary label (it ends up in the credential).
    ///
    /// **TEST/SCAFFOLD only.** Generates a fresh Ed25519 ⇒ the MLS credential is NOT
    /// bound to the existing `min-identity`. For production use
    /// [`Identity::from_min_identity`]; otherwise a wire MITM is not detected
    /// (the attacker replaces the KeyPackage with their own fresh Ed25519, the lock icon
    /// stays lit, security = 0).
    pub fn new(label: &[u8]) -> Result<Self, RatchetError> {
        let provider = OpenMlsRustCrypto::default();
        let credential: Credential = BasicCredential::new(label.to_vec()).into();
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(lib_err)?;
        signer.store(provider.storage()).map_err(lib_err)?;
        let credential_with_key = CredentialWithKey {
            credential,
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self {
            provider,
            signer,
            credential_with_key,
            issued_keypackages: Mutex::default(),
        })
    }

    /// A-S4a: creates an identity reusing the Ed25519 from an existing
    /// [`min_identity::PrivateIdentity`]. This binding is mandatory for
    /// production; without it the handshake is MITM-able (see the docstring of `new`).
    ///
    /// The internal `BasicCredential` stores the **bytes of the Ed25519 pubkey** in
    /// `serialized_content()`, the same bytes that go into `min-identity::
    /// PublicIdentity::sign_pub`. This is the invariant the identity binding rests on: the
    /// recipient checks KeyPackage.signature_key
    /// against the known Ed25519 of the peer (announce/contact book); a mismatch =
    /// the handshake is rejected.
    pub fn from_min_identity(
        identity: &min_identity::PrivateIdentity,
    ) -> Result<Self, RatchetError> {
        let sign_key_bytes = identity.sign_key_bytes();
        let pub_key_bytes = identity.public().sign_pub_bytes().to_vec();

        let provider = OpenMlsRustCrypto::default();
        // BasicCredential = Ed25519 pubkey bytes (the identification invariant).
        let credential: Credential = BasicCredential::new(pub_key_bytes.clone()).into();
        let signer = SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            sign_key_bytes.to_vec(),
            pub_key_bytes.clone(),
        );
        signer.store(provider.storage()).map_err(lib_err)?;
        let credential_with_key = CredentialWithKey {
            credential,
            signature_key: pub_key_bytes.into(),
        };
        Ok(Self {
            provider,
            signer,
            credential_with_key,
            issued_keypackages: Mutex::default(),
        })
    }

    /// Returns the Ed25519 pubkey bytes used in the credential. For
    /// `from_min_identity` this coincides with `PrivateIdentity::public().sign_pub`.
    /// Used for matching peer→session in A-S4c and for checking
    /// identity binding on the receiving side.
    pub fn credential_pubkey(&self) -> Vec<u8> {
        self.signer.to_public_vec()
    }

    /// Deep copy of the identity together with ALL the private material in the
    /// storage (`F4-MULTI-GROUP-IDENTITY`).
    ///
    /// Why it is needed: [`Session::join_from_welcome`] takes the `Identity` **by
    /// value**; otherwise openmls cannot hand the provider over to the group as
    /// its own. While the pre-join identity is one per node, the first Welcome
    /// carried it off whole, together with the private init-keys of all the other
    /// issued KeyPackages. The caller gives the join a copy and keeps
    /// the original for itself.
    ///
    /// `#[derive(Clone)]` does not fit here: `OpenMlsRustCrypto` implements
    /// `Clone` only under the `test-utils` feature, which must not be enabled in a
    /// production build. We copy through the already existing and test-covered
    /// snapshot round-trip: zero new dependencies.
    /// Hence the `try_`: serialization is fallible.
    pub fn try_clone(&self) -> Result<Self, RatchetError> {
        Self::restore_state(&self.serialize_state()?)
    }

    /// A-S1-persistence-shim: serializes the MLS state (credential label +
    /// signer pubkey + storage map) into opaque bytes. The caller must pass
    /// the result into a Tier-2 sealed slot + a monotonic version counter (see
    /// min-store `mls_state`). Magic = `b"mls-snap-v1\0"`.
    pub fn serialize_state(&self) -> Result<Vec<u8>, RatchetError> {
        let label = self
            .credential_with_key
            .credential
            .serialized_content()
            .to_vec();
        let pub_key = self.signer.to_public_vec();
        let map = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| lib_err("storage RwLock poisoned"))?
            .clone();
        let snap = state::Snapshot {
            label,
            pub_key,
            map,
        };
        state::encode(&snap)
    }

    /// A-S1-persistence-shim: restores an Identity from snapshot bytes.
    /// Magic mismatch / truncated / trailing bytes → `RatchetError::Codec`.
    /// The signer is read from the restored storage by pubkey; the private
    /// material is NOT stored separately in the snapshot.
    pub fn restore_state(bytes: &[u8]) -> Result<Self, RatchetError> {
        let snap = state::decode(bytes)?;
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider
                .storage()
                .values
                .write()
                .map_err(|_| lib_err("storage RwLock poisoned"))?;
            *values = snap.map;
        }
        let signer =
            SignatureKeyPair::read(provider.storage(), &snap.pub_key, SignatureScheme::ED25519)
                .ok_or_else(|| lib_err("snapshot: signer pubkey not found in restored storage"))?;
        let credential: Credential = BasicCredential::new(snap.label.clone()).into();
        let credential_with_key = CredentialWithKey {
            credential,
            signature_key: snap.pub_key.into(),
        };
        // `KP-MINT-UNBOUNDED`: the queue is restored from the storage itself, and
        // is not started empty. Otherwise the cap would count 0 with a non-empty map:
        // exactly the hole the cap was introduced for. The snapshot does not store the
        // issue order, so we take a deterministic one (by key): for
        // one-shot records this only picks the eviction victim, not
        // correctness.
        let issued = Self::keypackage_storage_keys(&provider)?;
        Ok(Self {
            provider,
            signer,
            credential_with_key,
            issued_keypackages: Mutex::new(KeyPackageLedger {
                queue: issued.into_iter().collect(),
                evicted: 0,
            }),
        })
    }

    /// Storage keys of all live KeyPackage records of the provider, sorted
    /// (determinism: the snapshot is taken from a `HashMap`).
    fn keypackage_storage_keys(provider: &OpenMlsRustCrypto) -> Result<Vec<Vec<u8>>, RatchetError> {
        let values = provider
            .storage()
            .values
            .read()
            .map_err(|_| lib_err("storage RwLock poisoned"))?;
        let mut keys: Vec<Vec<u8>> = values
            .keys()
            .filter(|k| k.starts_with(KEY_PACKAGE_STORAGE_LABEL))
            .cloned()
            .collect();
        keys.sort_unstable();
        Ok(keys)
    }

    /// How many issued KeyPackages still sit in storage (tests +
    /// diagnostics). The ceiling is [`MAX_PENDING_KEY_PACKAGES`].
    pub fn pending_keypackage_count(&self) -> usize {
        self.issued_keypackages
            .lock()
            .map(|l| l.queue.len())
            .unwrap_or(0)
    }

    /// How many KeyPackages the cap has evicted over the identity's lifetime.
    /// `> 0` ⇒ more incoming `kp_req` than the node can hold.
    pub fn evicted_keypackage_count(&self) -> u64 {
        self.issued_keypackages
            .lock()
            .map(|l| l.evicted)
            .unwrap_or(0)
    }

    /// `KP-MINT-UNBOUNDED`: remove from the head of the queue everything that does not fit into
    /// [`MAX_PENDING_KEY_PACKAGES`], deleting the private material from storage.
    fn evict_keypackages_over_cap(&self) -> Result<(), RatchetError> {
        let mut ledger = self
            .issued_keypackages
            .lock()
            .map_err(|_| lib_err("issued_keypackages Mutex poisoned"))?;
        while ledger.queue.len() > MAX_PENDING_KEY_PACKAGES {
            let Some(oldest) = ledger.queue.pop_front() else {
                break;
            };
            self.provider
                .storage()
                .values
                .write()
                .map_err(|_| lib_err("storage RwLock poisoned"))?
                .remove(&oldest);
            ledger.evicted += 1;
        }
        Ok(())
    }

    /// `KP-MINT-UNBOUNDED`: drop from storage the KeyPackages that
    /// this Welcome consumed, and align the queue with it.
    ///
    /// openmls deletes the claimed KeyPackage itself
    /// (`keys_for_welcome` → `delete_key_package`), but it does so in the
    /// provider that received the join, and after `4e8e8bb` the join receives a
    /// **copy**. In the singleton the consumed init-key therefore stays alive, and
    /// the natural GC, which the previous revision of the backlog implicitly relied on, has
    /// disappeared together with `take()`. We return it explicitly.
    ///
    /// Returns the number of records deleted. A Welcome parse error is not an
    /// error of the call: if the Welcome did not parse, the join on it did not
    /// happen either, so there is nothing to delete.
    pub fn forget_welcome_keypackages(&self, welcome_bytes: &[u8]) -> Result<usize, RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes).map_err(codec_err)?;
        let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
            return Err(RatchetError::UnexpectedBody {
                expected: "Welcome",
            });
        };
        for secrets in welcome.secrets() {
            self.provider
                .storage()
                .delete_key_package(&secrets.new_member())
                .map_err(lib_err)?;
        }
        // The queue holds storage keys, but we delete by hash-ref ⇒
        // we check against the map, instead of recomputing the key by hand (the key format is
        // a private detail of the provider).
        let live: HashSet<Vec<u8>> = Self::keypackage_storage_keys(&self.provider)?
            .into_iter()
            .collect();
        let mut ledger = self
            .issued_keypackages
            .lock()
            .map_err(|_| lib_err("issued_keypackages Mutex poisoned"))?;
        let before = ledger.queue.len();
        ledger.queue.retain(|k| live.contains(k));
        Ok(before - ledger.queue.len())
    }

    /// Registers a new external PSK (for example, the hybrid secret of PQXDH) in the
    /// identity's provider. `psk_id_bytes` is a public identifier (it ends up
    /// on the wire); `psk_secret` is shared secret material that MUST be
    /// identical on the other side.
    pub fn register_new_external_psk(
        &self,
        psk_id_bytes: Vec<u8>,
        psk_secret: &[u8],
    ) -> Result<ExternalPskHandle, RatchetError> {
        let psk = Psk::External(ExternalPsk::new(psk_id_bytes));
        let psk_id = PreSharedKeyId::new(BASELINE_CIPHERSUITE, self.provider.rand(), psk)
            .map_err(lib_err)?;
        psk_id.store(&self.provider, psk_secret).map_err(lib_err)?;
        Ok(ExternalPskHandle { psk_id })
    }

    /// Registers the same external PSK on the other side under the serialized
    /// id obtained from [`ExternalPskHandle::id_bytes`]. `psk_secret`
    /// must match the one registered by the initiator.
    pub fn import_external_psk(
        &self,
        id_bytes: &[u8],
        psk_secret: &[u8],
    ) -> Result<ExternalPskHandle, RatchetError> {
        let psk_id = PreSharedKeyId::tls_deserialize_exact(id_bytes).map_err(codec_err)?;
        psk_id.store(&self.provider, psk_secret).map_err(lib_err)?;
        Ok(ExternalPskHandle { psk_id })
    }

    /// Creates a fresh KeyPackage and puts its private parts into its own
    /// storage. Returns the serialized public part for sending.
    ///
    /// `KP-MINT-UNBOUNDED`: the issue is accounted in the queue, and on overflow of
    /// [`MAX_PENDING_KEY_PACKAGES`] the oldest record is evicted together with its
    /// private init-key. Without this every incoming `min:kp_req` added
    /// ~2 KB to memory forever.
    pub fn keypackage(&self) -> Result<Vec<u8>, RatchetError> {
        // We learn the storage key of the new record by the before/after difference, not by
        // building
        // the key from the formula: the key format is a private detail of the provider, and
        // repeating it would mean creating a second source of truth.
        let before: HashSet<Vec<u8>> = Self::keypackage_storage_keys(&self.provider)?
            .into_iter()
            .collect();
        let kp_bundle = KeyPackage::builder()
            .leaf_node_capabilities(owner_binding::leaf_capabilities())
            .build(
                BASELINE_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(lib_err)?;
        for key in Self::keypackage_storage_keys(&self.provider)? {
            if !before.contains(&key) {
                self.issued_keypackages
                    .lock()
                    .map_err(|_| lib_err("issued_keypackages Mutex poisoned"))?
                    .queue
                    .push_back(key);
            }
        }
        self.evict_keypackages_over_cap()?;

        let kp: KeyPackage = kp_bundle.key_package().clone();
        kp.tls_serialize_detached().map_err(codec_err)
    }

    /// TASK-225: whether the private half of `kp_bytes`, a KeyPackage
    /// [`Self::keypackage`] minted, is still held — that is, whether a
    /// Welcome to it would still open. A join, a declined invitation and
    /// an eviction past the cap all release it.
    pub fn holds_keypackage(&self, kp_bytes: &[u8]) -> Result<bool, RatchetError> {
        let crypto = self.provider.crypto();
        let kp = KeyPackageIn::tls_deserialize_exact(kp_bytes)
            .map_err(codec_err)?
            .validate(crypto, ProtocolVersion::Mls10)
            .map_err(lib_err)?;
        let hash_ref = kp.hash_ref(crypto).map_err(lib_err)?;
        let held: Option<KeyPackageBundle> = self
            .provider
            .storage()
            .key_package(&hash_ref)
            .map_err(lib_err)?;
        Ok(held.is_some())
    }
}

/// Artifacts of inviting a new member.
pub struct WelcomeArtifacts {
    /// `Welcome` message for the invitee (contains the keys to the group).
    pub welcome: Vec<u8>,
    /// `Commit` message for the already existing members (fan-out).
    pub commit: Vec<u8>,
}

/// What an unopened Welcome says about itself, read without joining.
///
/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: a node that has no QR pin for
/// the sender must ask its user before it joins, and the question needs the
/// three things below. Reading them costs key material (see
/// [`Session::peek_owned_welcome`]), so the group this preview describes may
/// still be joined afterwards only from the identity that did **not** pay.
#[derive(Debug, Clone, PartialEq)]
pub struct WelcomePreview {
    /// Signature key of the leaf that signed the GroupInfo.
    pub signer_signature_key: Vec<u8>,
    /// `group_id` of the group the Welcome invites into.
    pub group_id: Vec<u8>,
    /// LXMF dest the owner binding claims. It is a claim, not a proof: the
    /// address in a binding is not tied to the key beside it, which is why
    /// a group entered this way is shown with an unverified owner.
    pub owner_dest: [u8; min_identity::ADDRESS_LEN],
}

/// What a joiner learns from the verified Welcome of an owned group.
#[derive(Debug, Clone, PartialEq)]
pub struct WelcomeProvenance {
    /// Signature key of the leaf that signed the GroupInfo — the committer
    /// that produced the Welcome, not necessarily the owner.
    pub signer_signature_key: Vec<u8>,
    /// The owner binding from the GroupContext.
    pub binding: owner_binding::OwnerBinding,
}

/// Active ratchet session (MLS group).
pub struct Session {
    identity: Identity,
    group: MlsGroup,
}

impl Session {
    /// Creates an empty group for the initiator.
    pub fn create_group(identity: Identity) -> Result<Self, RatchetError> {
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(BASELINE_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        let group = MlsGroup::new(
            &identity.provider,
            &identity.signer,
            &cfg,
            identity.credential_with_key.clone(),
        )
        .map_err(lib_err)?;
        Ok(Self { identity, group })
    }

    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: creates a group whose
    /// GroupContext binds the creator's signature key to `owner_dest`.
    pub fn create_owned_group(
        identity: Identity,
        owner_dest: [u8; min_identity::ADDRESS_LEN],
    ) -> Result<Self, RatchetError> {
        let binding = owner_binding::OwnerBinding {
            sign_pub: identity
                .signer
                .to_public_vec()
                .try_into()
                .map_err(|_| lib_err("owner signature key is not Ed25519"))?,
            owner_dest,
        };
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(BASELINE_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .capabilities(owner_binding::leaf_capabilities())
            .with_group_context_extensions(binding.group_context_extensions(&Registry::default())?)
            .build();
        let group = MlsGroup::new(
            &identity.provider,
            &identity.signer,
            &cfg,
            identity.credential_with_key.clone(),
        )
        .map_err(lib_err)?;
        Ok(Self { identity, group })
    }

    /// The owner binding in the current GroupContext, if any.
    pub fn owner_binding(&self) -> Option<owner_binding::OwnerBinding> {
        owner_binding::OwnerBinding::from_extensions(self.group.extensions())
            .ok()
            .flatten()
    }

    /// C2: the role registry in the current GroupContext. An owned group
    /// always carries the extension (`create_owned_group` installs an empty
    /// one), so `None` means "not an owned group", never "no roles".
    ///
    /// A payload that is not a registry decodes as empty, deliberately: the
    /// syntax of one entry is not a reason to take everyone's role away
    /// (design §4.2), and `V` refuses a commit that would install such bytes
    /// in the first place.
    pub fn role_registry(&self) -> Option<Registry> {
        let payload = self
            .group
            .extensions()
            .unknown(role_registry::ROLE_REGISTRY_EXTENSION_TYPE)?;
        Some(Registry::decode_or_empty(Some(&payload.0)))
    }

    /// C2: `F` over the current state — who holds which role right now.
    /// `None` outside an owned group.
    pub fn group_roles(&self) -> Option<Roles> {
        let binding = self.owner_binding()?;
        let registry = self.role_registry()?;
        Some(role_registry::roles(&role_registry::GroupState {
            group_id: self.group.group_id().as_slice(),
            binding: &binding,
            registry: &registry,
            leaf_keys: &self.leaf_signature_keys(),
            epoch: self.group.epoch().as_u64(),
        }))
    }

    /// Signature key of every leaf in the tree — the `keys` of design §5.1.
    pub fn leaf_signature_keys(&self) -> BTreeSet<SigningKey> {
        self.group
            .members()
            .filter_map(|m| SigningKey::try_from(m.signature_key.as_slice()).ok())
            .collect()
    }

    /// A-S1-persistence-shim: the bytes of the `GroupId` (opaque). Passed to S2
    /// upsert next to the blob: on restore the caller knows which group to load
    /// from the restored storage.
    pub fn group_id_bytes(&self) -> Vec<u8> {
        self.group.group_id().as_slice().to_vec()
    }

    /// GROUP-FS F6: the current MLS epoch of the group (`GroupEpoch::as_u64`).
    /// The owner is incremented to 1 after `add_member`, to 2 after one more
    /// add, and so on. The receiver catches up to the same epoch after `apply_commit`. Used for
    /// the `GroupCommitApplied` event emission.
    pub fn current_epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// A-S1-persist-startup-wiring S1: shared-state fingerprint for
    /// restore-LR drift detection. Identical for two peers with
    /// synchronized MLS state (same epoch + same Commit chain).
    ///
    /// Source: `MlsGroup::epoch_authenticator()` (RFC 9420 §8.5.1 —
    /// an HKDF-derived secret from epoch_secret with the label "authentication",
    /// deterministic across members). The raw authenticator is NOT put on the
    /// wire (a privacy leak: it would let an eavesdropper confirm "these two nodes are in one
    /// group at this epoch"): we hash with SHA-256 using
    /// a domain separator and truncate to 16 B.
    pub fn state_fingerprint(&self) -> StateFingerprint {
        use sha2::{Digest, Sha256};
        const DOMAIN_SEP: &[u8] = b"min-a-s1-restore-fingerprint-v1";
        let auth = self.group.epoch_authenticator().as_slice();
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN_SEP);
        hasher.update(auth);
        let digest = hasher.finalize();
        let mut fingerprint = [0u8; 16];
        fingerprint.copy_from_slice(&digest[..16]);
        StateFingerprint {
            epoch: self.group.epoch().as_u64(),
            fingerprint,
        }
    }

    /// A-S1-persistence-shim: snapshot of the identity state. A proxy to
    /// [`Identity::serialize_state`]: the Session API does not expose Identity
    /// outward, so the caller gets the snapshot through the session.
    pub fn identity_state(&self) -> Result<Vec<u8>, RatchetError> {
        self.identity.serialize_state()
    }

    /// A-S1-persistence-shim: restores a Session, loading the MlsGroup from
    /// `identity.provider.storage` by `group_id_bytes`. `identity` must
    /// be restored via [`Identity::restore_state`] before this call.
    pub fn reload(identity: Identity, group_id_bytes: &[u8]) -> Result<Self, RatchetError> {
        let gid = GroupId::from_slice(group_id_bytes);
        let group = MlsGroup::load(identity.provider.storage(), &gid)
            .map_err(lib_err)?
            .ok_or_else(|| lib_err("reload: MlsGroup not found in restored storage"))?;
        Ok(Self { identity, group })
    }

    /// A-S1-persistence-shim: self-contained snapshot of a Session
    /// (`identity_state` + `group_id` in one blob). The caller passes the
    /// result into a Tier-2 sealed slot without knowing the internal format.
    /// Magic = `b"mls-sess-v1\0"`.
    pub fn snapshot(&self) -> Result<Vec<u8>, RatchetError> {
        let gid = self.group.group_id().as_slice();
        let identity_bytes = self.identity.serialize_state()?;
        let gid_len = u32::try_from(gid.len()).map_err(|_| codec_err("group_id > u32"))?;
        let mut out =
            Vec::with_capacity(state::SESSION_MAGIC.len() + 4 + gid.len() + identity_bytes.len());
        out.extend_from_slice(state::SESSION_MAGIC);
        out.extend_from_slice(&gid_len.to_be_bytes());
        out.extend_from_slice(gid);
        out.extend_from_slice(&identity_bytes);
        Ok(out)
    }

    /// A-S1-persistence-shim: restores a Session from a self-contained
    /// snapshot ([`Session::snapshot`]). Magic mismatch / truncated → Err.
    pub fn from_snapshot(bytes: &[u8]) -> Result<Self, RatchetError> {
        if bytes.len() < state::SESSION_MAGIC.len() + 4 {
            return Err(codec_err("session-snapshot: truncated header"));
        }
        let (magic, rest) = bytes.split_at(state::SESSION_MAGIC.len());
        if magic != state::SESSION_MAGIC {
            return Err(codec_err("session-snapshot: magic mismatch"));
        }
        let (gid_len_bytes, rest) = rest.split_at(4);
        let gid_len = u32::from_be_bytes([
            gid_len_bytes[0],
            gid_len_bytes[1],
            gid_len_bytes[2],
            gid_len_bytes[3],
        ]) as usize;
        if rest.len() < gid_len {
            return Err(codec_err("session-snapshot: truncated group_id"));
        }
        let (group_id, identity_bytes) = rest.split_at(gid_len);
        let identity = Identity::restore_state(identity_bytes)?;
        Session::reload(identity, group_id)
    }

    /// Joins a group using the received `Welcome` message.
    pub fn join_from_welcome(
        identity: Identity,
        welcome_bytes: &[u8],
    ) -> Result<Self, RatchetError> {
        let staged = stage_welcome(&identity, welcome_bytes)?;
        let group = staged.into_group(&identity.provider).map_err(lib_err)?;
        Ok(Self { identity, group })
    }

    /// Joins by a handshake `Welcome` that must carry the external PSK
    /// `psk_id` (a TLS-serialized `PreSharedKeyId`, see
    /// [`ExternalPskHandle::id_bytes`]). Without it the key schedule has no
    /// PQXDH secret and the session would be classical — TASK-198.
    pub fn join_from_welcome_with_psk(
        identity: Identity,
        welcome_bytes: &[u8],
        psk_id: &[u8],
    ) -> Result<Self, RatchetError> {
        let processed = ProcessedWelcome::new_from_welcome(
            &identity.provider,
            &welcome_join_config(),
            parse_welcome(welcome_bytes)?,
        )
        .map_err(lib_err)?;
        let carries_psk = processed
            .psks()
            .iter()
            .any(|p| p.tls_serialize_detached().is_ok_and(|b| b == psk_id));
        if !carries_psk {
            return Err(RatchetError::MissingHandshakePsk);
        }
        let staged = processed
            .into_staged_welcome(&identity.provider, None)
            .map_err(lib_err)?;
        let group = staged.into_group(&identity.provider).map_err(lib_err)?;
        Ok(Self { identity, group })
    }

    /// Reads an owned Welcome **without joining**: who signed its GroupInfo,
    /// the group it names and the owner its binding claims.
    ///
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the question put to the user
    /// is about the contents of the Welcome, and openmls 0.8 has no API that
    /// reads those contents without a provider —
    /// `StagedWelcome::new_from_welcome` "will consume the key material for
    /// decrypting the Welcome message, even if the caller does not turn the
    /// StagedWelcome into an MlsGroup". So the choice is not whether to spend
    /// the private init key but **whose** copy of it to spend: this reads the
    /// Welcome on a throwaway [`Identity::try_clone`] and drops it, leaving
    /// the caller's own key material untouched for the join that a "yes"
    /// will start. Staging on the node's own identity instead would consume
    /// exactly the key that join needs, and the question would become a
    /// button that cannot work (measured by arm D2 of
    /// `min-node/tests/group_unpinned_invite_consent.rs`).
    ///
    /// The cost is one `serialize_state`/`restore_state` pair per Welcome
    /// that has no pin — that is, per Welcome that leads to a question.
    pub fn peek_owned_welcome(
        identity: &Identity,
        welcome_bytes: &[u8],
    ) -> Result<WelcomePreview, RatchetError> {
        let copy = identity.try_clone()?;
        Self::preview_welcome_on(&copy, welcome_bytes)
    }

    /// Counterfactual instrument for arm D2: the same read, but on the
    /// identity handed in, whose private init key it consumes. Test-only —
    /// `test_only_api_stays_test_only` fails if production ever calls it,
    /// and that gate is the third proof that the copy is real.
    pub fn peek_owned_welcome_on_this_identity_for_test(
        identity: &Identity,
        welcome_bytes: &[u8],
    ) -> Result<WelcomePreview, RatchetError> {
        Self::preview_welcome_on(identity, welcome_bytes)
    }

    fn preview_welcome_on(
        identity: &Identity,
        welcome_bytes: &[u8],
    ) -> Result<WelcomePreview, RatchetError> {
        let staged = stage_welcome(identity, welcome_bytes)?;
        let binding =
            owner_binding::OwnerBinding::from_extensions(staged.group_context().extensions())?
                .ok_or(RatchetError::MissingOwnerBinding)?;
        let signer_signature_key = staged
            .welcome_sender()
            .map_err(lib_err)?
            .signature_key()
            .as_slice()
            .to_vec();
        Ok(WelcomePreview {
            signer_signature_key,
            group_id: staged.group_context().group_id().as_slice().to_vec(),
            owner_dest: binding.owner_dest,
        })
    }

    /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`: joins an owned group and
    /// returns who signed the Welcome and whom the GroupContext names as
    /// owner. Fails closed without a binding.
    pub fn join_owned_group(
        identity: Identity,
        welcome_bytes: &[u8],
    ) -> Result<(Self, WelcomeProvenance), RatchetError> {
        // Everything is read from the staged Welcome: openmls has verified
        // the GroupInfo signature with the signer's leaf key and the tree
        // hash against the GroupContext by now.
        let staged = stage_welcome(&identity, welcome_bytes)?;
        let binding =
            owner_binding::OwnerBinding::from_extensions(staged.group_context().extensions())?
                .ok_or(RatchetError::MissingOwnerBinding)?;
        for member in staged.members() {
            owner_binding::require_credential_is_signature_key(
                &member.credential,
                &member.signature_key,
            )?;
        }
        let signer_signature_key = staged
            .welcome_sender()
            .map_err(lib_err)?
            .signature_key()
            .as_slice()
            .to_vec();
        let group = staged.into_group(&identity.provider).map_err(lib_err)?;
        // Design V0 over the whole tree. Only the joined group exposes it;
        // a refusal here drops the group before anyone persists it.
        for (_, leaf) in ratchet_tree::tree_leaves(&group)? {
            require_no_leaf_extensions(&leaf.extensions)?;
        }
        let provenance = WelcomeProvenance {
            signer_signature_key,
            binding,
        };
        Ok((Self { identity, group }, provenance))
    }

    /// A-S2: adds a PSK proposal to the group's pending list. On the next
    /// [`Session::add_member`] this proposal enters the commit and the `Welcome`
    /// message, mixing the PSK secret into the epoch-1 key schedule.
    pub fn propose_external_psk(&mut self, handle: &ExternalPskHandle) -> Result<(), RatchetError> {
        self.group
            .propose_pre_shared_key(
                &self.identity.provider,
                &self.identity.signer,
                handle.psk_id.clone(),
            )
            .map_err(lib_err)?;
        Ok(())
    }

    /// Adds a member by its serialized KeyPackage.
    /// The local commit is merged at once (1:1 case: the sole member).
    pub fn add_member(
        &mut self,
        keypackage_bytes: &[u8],
    ) -> Result<WelcomeArtifacts, RatchetError> {
        self.add_member_within(keypackage_bytes, usize::MAX, usize::MAX)
    }

    /// [`Session::add_member`], but the commit is merged only if the Welcome
    /// and the Commit fit `max_welcome` and `max_commit` bytes. Otherwise
    /// the pending commit is cleared and [`RatchetError::AddTooLarge`]
    /// names both lengths; the epoch does not move.
    pub fn add_member_within(
        &mut self,
        keypackage_bytes: &[u8],
        max_welcome: usize,
        max_commit: usize,
    ) -> Result<WelcomeArtifacts, RatchetError> {
        let kp = self.validated_keypackage(keypackage_bytes)?;
        let (commit_out, welcome_out, _group_info) = self
            .group
            .add_members(
                &self.identity.provider,
                &self.identity.signer,
                core::slice::from_ref(&kp),
            )
            .map_err(lib_err)?;
        let artifacts = WelcomeArtifacts {
            welcome: serialize_out(&welcome_out)?,
            commit: serialize_out(&commit_out)?,
        };
        if artifacts.welcome.len() > max_welcome || artifacts.commit.len() > max_commit {
            self.group
                .clear_pending_commit(self.identity.provider.storage())
                .map_err(lib_err)?;
            return Err(RatchetError::AddTooLarge {
                welcome_len: artifacts.welcome.len(),
                commit_len: artifacts.commit.len(),
            });
        }
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        Ok(artifacts)
    }

    /// A KeyPackage about to be added: validated by openmls and, in an owned
    /// group, bound (R6) and carrying no leaf extension (V0).
    fn validated_keypackage(&self, keypackage_bytes: &[u8]) -> Result<KeyPackage, RatchetError> {
        let kp_in = KeyPackageIn::tls_deserialize_exact(keypackage_bytes).map_err(codec_err)?;
        let kp = kp_in
            .validate(self.identity.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(lib_err)?;
        if self.required_binding()?.is_some() {
            require_leaf_valid(kp.leaf_node())?;
        }
        Ok(kp)
    }

    /// The binding of an owned group; `None` for a group without one. A
    /// group that carries the extension but cannot decode it is an error, so
    /// a garbled binding cannot switch the owned-group checks off.
    fn required_binding(&self) -> Result<Option<owner_binding::OwnerBinding>, RatchetError> {
        if !owner_binding::is_owned(self.group.extensions()) {
            return Ok(None);
        }
        owner_binding::OwnerBinding::from_extensions(self.group.extensions())?
            .ok_or(RatchetError::MissingOwnerBinding)
            .map(Some)
    }

    /// A-S3: applies a received commit (Add/Remove/Update) to the local
    /// group and advances the epoch. Existing members MUST call this
    /// on every commit from others, otherwise they get stuck in the old epoch and lose
    /// the decryption keys. The creator of a commit already merges it inside
    /// `add_member`/`remove_member_by_identity`, so calling `apply_commit`
    /// again on its own side is NOT needed (and not allowed: the own commit does not arrive via
    /// `process_message`).
    pub fn apply_commit(&mut self, commit_bytes: &[u8]) -> Result<(), RatchetError> {
        // Ungated: applies any valid commit (1:1 ratchet + tests, where
        // authz is not needed). The group receive path goes through
        // [`Session::apply_commit_gated`] (HUNT-C2 authz).
        self.apply_commit_gated(commit_bytes, |_| true)
    }

    /// HUNT-C2: applies a commit, but only if `authorize(&CommitAuthInfo)` →
    /// `true`. `process_message` has already checked the signature/epoch/committer position;
    /// `authorize` adds the app-layer check of **authority** (the author's role
    /// against the Add/Remove action): MLS itself carries no roles (RFC 9750),
    /// so without this gate ANY member could add or remove anyone.
    ///
    /// `authorize` is called AFTER `StagedCommit` is built, but BEFORE merge:
    /// on refusal the group state stays untouched and
    /// [`RatchetError::Unauthorized`] is returned. Self-actions (rotate own key = update-
    /// only commit; self-leave = removed == committer) the caller must always
    /// let through: they carry no `added`/`removed_others`.
    pub fn apply_commit_gated<F>(
        &mut self,
        commit_bytes: &[u8],
        authorize: F,
    ) -> Result<(), RatchetError>
    where
        F: FnOnce(&CommitAuthInfo) -> bool,
    {
        let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes).map_err(codec_err)?;
        let protocol_message: ProtocolMessage = match msg_in.extract() {
            MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "Commit (Public/Private)",
                })
            }
        };
        // SEC-1 P0: openmls 0.8.1 contains `debug_assert!(false, ...)` in
        // `private_message_in.rs:136` on the AEAD-decrypt-fail path (a crafted
        // ciphertext with a broken tag panics the debug build). We wrap
        // `process_message` in catch_unwind: panic → `RatchetError::Library`,
        // and the caller (handler) quietly drops the event via the existing `match`.
        // `AssertUnwindSafe` is needed: `&mut MlsGroup` does not implement UnwindSafe.
        // Safe: the panic happens BEFORE any mutation of MLS state (inside the AEAD
        // verify), so the group state stays consistent.
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.group
                .process_message(&self.identity.provider, protocol_message)
        }))
        .map_err(|_| {
            RatchetError::Library("openmls panic in process_message (apply_commit)".into())
        })?
        .map_err(lib_err)?;
        // The committer: before `into_content` (it consumes `processed`).
        let committer = processed.credential().serialized_content().to_vec();
        // The key that verified the commit: the sender's leaf before merge.
        let sender_index = match processed.sender() {
            Sender::Member(index) => Some(*index),
            _ => None,
        };
        let committer_signature_key = sender_index
            .and_then(|index| self.group.members().find(|m| m.index == index))
            .map(|m| m.signature_key)
            .unwrap_or_default();
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let owned = self.required_binding()?;
                if owned.is_some() {
                    require_commit_leaves_valid(&staged)?;
                }
                // C2: the summary the registry rules read. It is built
                // before the gate so the caller sees the same commit `V`
                // will judge; `V` itself runs after the gate, below.
                let registry = self.role_registry();
                let facts = match (&owned, &registry) {
                    (Some(_), Some(_)) => {
                        // An external commit has no member leaf, so there is
                        // no key to read. Zero stands in, and VS1 refuses the
                        // commit before anything reads it.
                        let committer_key =
                            SigningKey::try_from(committer_signature_key.as_slice())
                                .unwrap_or([0u8; min_identity::ED25519_PUB_LEN]);
                        Some(self.commit_facts(&staged, committer_key, sender_index)?)
                    }
                    _ => None,
                };
                let touches_gce = staged
                    .queued_proposals()
                    .any(|p| matches!(p.proposal(), Proposal::GroupContextExtensions(_)));
                let proposals_on_allow_list = proposals_on_allow_list(&staged);
                // Add targets: the credential of each added key package.
                let added: Vec<Vec<u8>> = staged
                    .add_proposals()
                    .map(|p| {
                        p.add_proposal()
                            .key_package()
                            .leaf_node()
                            .credential()
                            .serialized_content()
                            .to_vec()
                    })
                    .collect();
                // Remove targets: the leaf's credential by index (still in the tree before
                // merge). `GROUP-SELF-REMOVE-NO-PROPOSAL`: the sender of a
                // Remove proposal matching the leaf being removed is a voluntary
                // exit, not a Kick.
                let mut removed: Vec<Vec<u8>> = Vec::new();
                let mut self_removed: Vec<Vec<u8>> = Vec::new();
                for p in staged.remove_proposals() {
                    let idx = p.remove_proposal().removed();
                    let Some(cred) = self.group.member(idx) else {
                        continue;
                    };
                    let cred = cred.serialized_content().to_vec();
                    if matches!(p.sender(), Sender::Member(from) if *from == idx) {
                        self_removed.push(cred.clone());
                    }
                    removed.push(cred);
                }
                let info = CommitAuthInfo {
                    committer,
                    added,
                    removed,
                    self_removed,
                    committer_signature_key,
                    touches_gce,
                    sender_is_member: sender_index.is_some(),
                    proposals_on_allow_list,
                    facts,
                };
                if !authorize(&info) {
                    // Refusal BEFORE merge ⇒ the group is not mutated.
                    return Err(RatchetError::Unauthorized);
                }
                // C2: `V` (design §5.2). It decides on the bytes alone, so a
                // refusal here is final and travels as its own error — the
                // node must not queue it for a later read, the way it queues
                // a gate refusal that a missing record caused.
                if let (Some(binding), Some(registry), Some(facts)) =
                    (&owned, &registry, &info.facts)
                {
                    let state = role_registry::GroupState {
                        group_id: self.group.group_id().as_slice(),
                        binding,
                        registry,
                        leaf_keys: &self.leaf_signature_keys(),
                        epoch: self.group.epoch().as_u64(),
                    };
                    role_registry::validate_commit(&state, facts)?;
                }
                self.group
                    .merge_staged_commit(&self.identity.provider, *staged)
                    .map_err(lib_err)?;
                Ok(())
            }
            _ => Err(RatchetError::UnsupportedContent),
        }
    }

    /// C2: what this commit does, as the role registry rules read it
    /// (design §5.2), off the `StagedCommit` openmls has already verified and
    /// before anything is merged.
    ///
    /// **This is the one place the design could not settle by reading.** C1
    /// built `V` against facts handed to it directly, so nothing until now
    /// witnessed that openmls actually yields these fields — `keys_post` and
    /// `committer_key_changed` above all. Both are read off the tree the
    /// commit leaves behind rather than deduced from the proposal list, and
    /// `commit_facts_match_the_merged_tree` (tests/role_registry_mls.rs) is
    /// the instrument: it applies the commit and compares this `keys_post`
    /// with the keys of the merged tree.
    fn commit_facts(
        &self,
        staged: &StagedCommit,
        committer_key: SigningKey,
        sender_index: Option<LeafNodeIndex>,
    ) -> Result<CommitFacts, RatchetError> {
        // Index → key, because that is how the tree changes: an Update or an
        // UpdatePath replaces the key AT a leaf, and a Remove empties one.
        // Set arithmetic over "added" and "removed" alone gets a rotation
        // wrong.
        let mut leaves: std::collections::BTreeMap<u32, SigningKey> = self
            .group
            .members()
            .filter_map(|m| {
                SigningKey::try_from(m.signature_key.as_slice())
                    .ok()
                    .map(|key| (m.index.u32(), key))
            })
            .collect();
        let key_at =
            |index: LeafNodeIndex| -> Option<SigningKey> { leaves.get(&index.u32()).copied() };

        let mut added: Vec<SigningKey> = Vec::new();
        let mut removed: Vec<SigningKey> = Vec::new();
        let mut self_removed: Vec<SigningKey> = Vec::new();
        let mut new_leaf_extensions: Vec<u16> = Vec::new();
        let mut updates: Vec<(u32, SigningKey)> = Vec::new();
        let mut removed_indices: Vec<u32> = Vec::new();

        for add in staged.add_proposals() {
            let leaf = add.add_proposal().key_package().leaf_node();
            collect_leaf_extension_types(leaf, &mut new_leaf_extensions);
            added.push(signing_key(leaf.signature_key().as_slice())?);
        }
        for update in staged.update_proposals() {
            let leaf = update.update_proposal().leaf_node();
            collect_leaf_extension_types(leaf, &mut new_leaf_extensions);
            if let Sender::Member(index) = update.sender() {
                updates.push((index.u32(), signing_key(leaf.signature_key().as_slice())?));
            }
        }
        for remove in staged.remove_proposals() {
            let index = remove.remove_proposal().removed();
            let Some(key) = key_at(index) else { continue };
            // `GROUP-SELF-REMOVE-NO-PROPOSAL`: a Remove whose sender is the
            // removed leaf is a voluntary exit, not a kick.
            if matches!(remove.sender(), Sender::Member(from) if *from == index) {
                self_removed.push(key);
            }
            removed.push(key);
            removed_indices.push(index.u32());
        }

        let mut committer_key_changed = false;
        if let Some(leaf) = staged.update_path_leaf_node() {
            collect_leaf_extension_types(leaf, &mut new_leaf_extensions);
            let fresh = signing_key(leaf.signature_key().as_slice())?;
            committer_key_changed = fresh != committer_key;
            if let Some(index) = sender_index {
                updates.push((index.u32(), fresh));
            }
        }

        for (index, key) in updates {
            leaves.insert(index, key);
        }
        for index in removed_indices {
            leaves.remove(&index);
        }
        let mut keys_post: BTreeSet<SigningKey> = leaves.into_values().collect();
        keys_post.extend(added.iter().copied());

        let gce = self.gce_facts(staged, sender_index)?;
        Ok(CommitFacts {
            sender_is_member: sender_index.is_some(),
            proposals_on_allow_list: proposals_on_allow_list(staged),
            committer_key,
            committer_key_changed,
            added,
            removed,
            self_removed,
            new_leaf_extensions,
            keys_post,
            gce,
        })
    }

    /// The GroupContextExtensions proposal a commit carries, if it carries
    /// one: the extension list before it, the list it installs, and whether
    /// the committer proposed it himself by value (design §5.2, V1).
    fn gce_facts(
        &self,
        staged: &StagedCommit,
        sender_index: Option<LeafNodeIndex>,
    ) -> Result<Option<GceFacts>, RatchetError> {
        let Some(queued) = staged
            .queued_proposals()
            .find(|p| matches!(p.proposal(), Proposal::GroupContextExtensions(_)))
        else {
            return Ok(None);
        };
        let Proposal::GroupContextExtensions(proposal) = queued.proposal() else {
            return Ok(None);
        };
        let by_committer = matches!(queued.proposal_or_ref_type(), ProposalOrRefType::Proposal)
            && matches!((queued.sender(), sender_index), (Sender::Member(from), Some(index)) if *from == index);
        Ok(Some(GceFacts {
            extensions_pre: extension_pairs(self.group.extensions())?,
            extensions_new: extension_pairs(proposal.extensions())?,
            proposed_by_committer: by_committer,
        }))
    }

    /// C2: `V` over a commit this session is about to send, before it is
    /// merged and before the bytes leave. Without this the committer would
    /// move an epoch alone while every honest member refuses the same bytes
    /// — the argument that already guards the v1 certificate path.
    fn validate_own_pending_commit(&mut self) -> Result<(), RatchetError> {
        let Some(binding) = self.required_binding()? else {
            return Ok(());
        };
        let Some(registry) = self.role_registry() else {
            return Ok(());
        };
        let own_key = signing_key(&self.identity.signer.to_public_vec())?;
        let own_index = self.group.own_leaf_index();
        let staged = self
            .group
            .pending_commit()
            .ok_or_else(|| lib_err("no pending commit to validate"))?;
        let facts = self.commit_facts(staged, own_key, Some(own_index))?;
        let state = role_registry::GroupState {
            group_id: self.group.group_id().as_slice(),
            binding: &binding,
            registry: &registry,
            leaf_keys: &self.leaf_signature_keys(),
            epoch: self.group.epoch().as_u64(),
        };
        role_registry::validate_commit(&state, &facts)?;
        Ok(())
    }

    /// C2: a GroupContextExtensions commit that installs `new` as the group's
    /// role registry, leaving every other extension byte for byte.
    ///
    /// MLS requires a path on a GroupContextExtensions commit
    /// (`O/messages/proposals.rs:160-170`), so the epoch moves whether or not
    /// the registry changed. The commit is checked by `V` here before it is
    /// merged: a commit no member would accept must not move the committer's
    /// own epoch.
    pub fn commit_role_registry(&mut self, new: &Registry) -> Result<Vec<u8>, RatchetError> {
        let binding = self
            .required_binding()?
            .ok_or(RatchetError::MissingOwnerBinding)?;
        let extensions = binding.group_context_extensions(new)?;
        let (commit_out, _welcome, _group_info) = self
            .group
            .update_group_context_extensions(
                &self.identity.provider,
                extensions,
                &self.identity.signer,
            )
            .map_err(lib_err)?;
        if let Err(why) = self.validate_own_pending_commit() {
            self.group
                .clear_pending_commit(self.identity.provider.storage())
                .map_err(lib_err)?;
            return Err(why);
        }
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        serialize_out(&commit_out)
    }

    /// A-S3: removes a member by the bytes of its identity label (the one that was
    /// passed to `Identity::new`). Returns the commit to send to the remaining members:
    /// each of them must call [`Session::apply_commit`]. The local
    /// pending commit is merged at once.
    ///
    /// Forward secrecy: after the rotation the removed member loses the
    /// application secret of the next epoch (it has no senders keys in the
    /// new TreeKEM secret), so it CANNOT decrypt messages sent after the removal
    /// even if it intercepts the wire.
    pub fn remove_member_by_identity(&mut self, label: &[u8]) -> Result<Vec<u8>, RatchetError> {
        let target_index = self.find_member_index(label)?;
        // C2, V3 and V4: taking a role holder out without cleaning the
        // registry after him is a commit no member accepts, so the cleanup
        // rides in the same commit rather than a second one. The cascade —
        // the admins a dropped co-owner issued — is part of `cleanup`.
        if let Some(cleaned) = self.cleanup_for_removal(target_index)? {
            return self.remove_with_cleanup(target_index, &cleaned);
        }
        let (commit_out, _welcome, _group_info) = self
            .group
            .remove_members(
                &self.identity.provider,
                &self.identity.signer,
                &[target_index],
            )
            .map_err(lib_err)?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        serialize_out(&commit_out)
    }

    /// The registry this removal leaves behind, or `None` when the removal
    /// changes nothing — an unowned group, or a leaf that holds no role and
    /// issued none.
    fn cleanup_for_removal(
        &self,
        target_index: LeafNodeIndex,
    ) -> Result<Option<Registry>, RatchetError> {
        let Some(registry) = self.role_registry() else {
            return Ok(None);
        };
        let Some(key) = self
            .group
            .members()
            .find(|m| m.index == target_index)
            .and_then(|m| SigningKey::try_from(m.signature_key.as_slice()).ok())
        else {
            return Ok(None);
        };
        let mut left = self.leaf_signature_keys();
        left.remove(&key);
        let cleaned = role_registry::cleanup(&registry, &left);
        Ok((cleaned != registry).then_some(cleaned))
    }

    /// One commit carrying the Remove and the GroupContextExtensions proposal
    /// that cleans the registry after it.
    fn remove_with_cleanup(
        &mut self,
        target_index: LeafNodeIndex,
        cleaned: &Registry,
    ) -> Result<Vec<u8>, RatchetError> {
        let binding = self
            .required_binding()?
            .ok_or(RatchetError::MissingOwnerBinding)?;
        let extensions = binding.group_context_extensions(cleaned)?;
        let bundle = self
            .group
            .commit_builder()
            .propose_removals([target_index])
            .propose_group_context_extensions(extensions)
            .map_err(lib_err)?
            .load_psks(self.identity.provider.storage())
            .map_err(lib_err)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(lib_err)?
            .stage_commit(&self.identity.provider)
            .map_err(lib_err)?;
        let commit_out = bundle.commit().clone();
        if let Err(why) = self.validate_own_pending_commit() {
            self.group
                .clear_pending_commit(self.identity.provider.storage())
                .map_err(lib_err)?;
            return Err(why);
        }
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        serialize_out(&commit_out)
    }

    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: a voluntary exit from the group:
    /// a Remove proposal for one's OWN leaf (RFC 9420 §12.1.3).
    /// Returns the serialized `MlsMessageOut` for sending.
    ///
    /// The epoch is NOT advanced here: the proposal must be covered by a commit from
    /// someone else ([`Session::commit_pending_proposals`]), and until that arrives the group
    /// stays usable for us. The proposal must be sent to
    /// **all** the remaining members, not only to the one who will commit:
    /// a proposal received over the network enters a commit by reference
    /// (`ProposalOrRefType::Reference`), and a member who did not see the original
    /// will not verify such a commit.
    pub fn propose_self_leave(&mut self) -> Result<Vec<u8>, RatchetError> {
        let proposal_out = self
            .group
            .leave_group(&self.identity.provider, &self.identity.signer)
            .map_err(lib_err)?;
        serialize_out(&proposal_out)
    }

    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: accepts the standalone Remove proposal
    /// of the departing member and queues it as a pending proposal. Returns the
    /// `serialized_content()` of the departing member's credential (the caller maps it to
    /// an LXMF dest_hash through its own storage).
    ///
    /// **Fail-closed**: ONLY a self-remove is accepted, i.e. a Remove whose
    /// sender matches the leaf being removed. Any other proposal
    /// (Add / Update / PSK / Remove of someone else's leaf) yields
    /// [`RatchetError::Unauthorized`] and does NOT enter the queue. There is no other way:
    /// the queue is committed as a whole and blindly
    /// ([`Session::commit_pending_proposals`]), so everything let into it
    /// will be applied to the tree.
    pub fn apply_self_leave_proposal(
        &mut self,
        proposal_bytes: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(proposal_bytes).map_err(codec_err)?;
        let protocol_message: ProtocolMessage = match msg_in.extract() {
            MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "Proposal (Public/Private)",
                })
            }
        };
        // SEC-1 P0: the same `debug_assert!(false, ...)` on AEAD-decrypt fail
        // as in `apply_commit_gated`: under the default policy a proposal
        // also travels as a PrivateMessage.
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.group
                .process_message(&self.identity.provider, protocol_message)
        }))
        .map_err(|_| {
            RatchetError::Library("openmls panic in process_message (apply_proposal)".into())
        })?
        .map_err(lib_err)?;
        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(queued) => {
                let leaver = self.self_leave_credential(&queued)?;
                self.group
                    .store_pending_proposal(self.identity.provider.storage(), *queued)
                    .map_err(lib_err)?;
                Ok(leaver)
            }
            _ => Err(RatchetError::UnsupportedContent),
        }
    }

    /// The credential of the departing member, if `queued` is exactly a self-remove; otherwise
    /// [`RatchetError::Unauthorized`]. See [`Session::apply_self_leave_proposal`].
    fn self_leave_credential(&self, queued: &QueuedProposal) -> Result<Vec<u8>, RatchetError> {
        let Proposal::Remove(remove) = queued.proposal() else {
            return Err(RatchetError::Unauthorized);
        };
        let removed = remove.removed();
        let Sender::Member(from) = queued.sender() else {
            return Err(RatchetError::Unauthorized);
        };
        if *from != removed {
            return Err(RatchetError::Unauthorized);
        }
        self.group
            .member(removed)
            .map(|c| c.serialized_content().to_vec())
            .ok_or_else(|| lib_err("self-leave: leaf to remove not found in tree"))
    }

    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`: covers the queue of pending proposals
    /// with one commit, merges it locally and returns the bytes for fan-out to
    /// the remaining members (each must call [`Session::apply_commit`]).
    ///
    /// `None` ⇒ the queue is empty: an empty commit is not created, because it would advance the
    /// epoch for no reason and force everyone to re-encrypt for nothing.
    pub fn commit_pending_proposals(&mut self) -> Result<Option<Vec<u8>>, RatchetError> {
        if !self.group.has_pending_proposals() {
            return Ok(None);
        }
        let (commit_out, _welcome, _group_info) = self
            .group
            .commit_to_pending_proposals(&self.identity.provider, &self.identity.signer)
            .map_err(lib_err)?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        Ok(Some(serialize_out(&commit_out)?))
    }

    /// A-S4c2: returns the bytes of `serialized_content()` of the ONLY other member
    /// of the 1:1 group (i.e. the credential = the peer's Ed25519 pubkey in our
    /// `from_min_identity` convention). Used for identity binding
    /// after `on_response`/`on_welcome`: the caller compares the result with the
    /// peer's long-term Ed25519 from the path_table; a mismatch ⇒ MITM reject.
    ///
    /// GROUP-FS F5: the list of credential.serialized_content() of all members of the
    /// group except oneself. Used for fan-out of application messages
    /// (the sender must turn each pub-key into an LXMF dest_hash
    /// and broadcast one ciphertext per member). A pre-Welcome
    /// group (owner only) gives an empty Vec.
    ///
    /// `RATCHET-IDENTITY-NEW-SELF-IN-ROSTER`: "self" is determined by the INDEX
    /// of one's own leaf in the group's tree, not by comparing the credential with
    /// [`Identity::credential_pubkey`]. The earlier comparison relied on the
    /// `from_min_identity` convention ("the credential holds the Ed25519 pubkey bytes") and
    /// silently broke for [`Identity::new`], which puts an arbitrary label there: the self filter
    /// did not
    /// recognize itself and returned its own record as someone else's, i.e. the node
    /// sent a group message to itself. The leaf index does not require this convention at all.
    pub fn other_members_credentials(&self) -> Vec<Vec<u8>> {
        let me = self.group.own_leaf_index();
        self.group
            .members()
            .filter(|m| m.index != me)
            .map(|m| m.credential.serialized_content().to_vec())
            .collect()
    }

    /// TASK-170 §5: is there a leaf other than ours whose signature key is
    /// `signature_key` and, when `credential` is given, whose credential
    /// content is those bytes — both on the same leaf. openmls checks a
    /// leaf's signature key always (the leaf is signed by it); R6
    /// (credential = signature key) only in an owned group, so this check
    /// holds in a group without an owner too.
    pub fn has_member_signature_key(
        &self,
        signature_key: &[u8],
        credential: Option<&[u8]>,
    ) -> bool {
        let me = self.group.own_leaf_index();
        self.group.members().any(|m| {
            m.index != me
                && m.signature_key == signature_key
                && credential.is_none_or(|c| m.credential.serialized_content() == c)
        })
    }

    /// 1:1 model ⇒ exactly 2 members are expected (own + other). Any other
    /// member count is a contract error (group N>2 is outside the scope of A-S4).
    ///
    /// "Self" is determined by the leaf index: see [`Session::other_members_credentials`].
    pub fn other_member_credential(&self) -> Result<Vec<u8>, RatchetError> {
        let me = self.group.own_leaf_index();
        let mut others = self.group.members().filter(|m| m.index != me);
        let first = others.next().ok_or_else(|| {
            RatchetError::Library("other_member_credential: group has only our own member".into())
        })?;
        if others.next().is_some() {
            return Err(RatchetError::Library(
                "other_member_credential: expected a 1:1 group, found N>2".into(),
            ));
        }
        Ok(first.credential.serialized_content().to_vec())
    }

    fn find_member_index(&self, label: &[u8]) -> Result<LeafNodeIndex, RatchetError> {
        self.group
            .members()
            .find(|m| m.credential.serialized_content() == label)
            .map(|m| m.index)
            .ok_or_else(|| {
                RatchetError::Library(format!(
                    "member with label {:?} not found in group",
                    String::from_utf8_lossy(label)
                ))
            })
    }

    /// Encrypts an application message.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, RatchetError> {
        let out = self
            .group
            .create_message(&self.identity.provider, &self.identity.signer, plaintext)
            .map_err(lib_err)?;
        serialize_out(&out)
    }

    /// Decrypts an application message.
    /// Supports only `PrivateMessage` (application messages).
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, RatchetError> {
        self.decrypt_with_sender(ciphertext).map(|(pt, _)| pt)
    }

    /// `GROUP-CONTROL-NO-APPLY-ACK` S4: mirror [`Session::decrypt`], additionally
    /// returning the MLS credential of the application message's sender —
    /// captured from `processed` BEFORE `.into_content()` consumes it (same
    /// pattern `apply_commit_gated` uses for `committer`). The node-side
    /// caller uses this to narrow which target's outstanding fan-out an
    /// observed decrypt is allowed to ack, instead of the group-wide "any
    /// member reached this epoch" heuristic.
    pub fn decrypt_with_sender(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(ciphertext).map_err(codec_err)?;
        let protocol_message: ProtocolMessage = match msg_in.extract() {
            MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "PrivateMessage",
                })
            }
        };
        let other_epoch = protocol_message.epoch() != self.group.epoch();
        // SEC-1 P0: see the comment in `apply_commit`: the same panic point
        // in `process_message` for a crafted PrivateMessage with a broken AEAD tag.
        // catch_unwind converts the panic into Err; the node handler (group::session
        // F5 path) catches the Err and buffers the ct for retry after the next
        // Commit (existing flow), so there is no cascading effect.
        let processed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.group
                .process_message(&self.identity.provider, protocol_message)
        }))
        .map_err(|_| RatchetError::Library("openmls panic in process_message (decrypt)".into()))?
        .map_err(|e| decrypt_err(e, other_epoch))?;
        // The sender: before `into_content` (it consumes `processed`), mirror
        // `apply_commit_gated`'s `committer`.
        let sender_credential = processed.credential().serialized_content().to_vec();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                Ok((app.into_bytes(), sender_credential))
            }
            _ => Err(RatchetError::UnsupportedContent),
        }
    }
}

/// TASK-220: the epoch a group application message names, read without
/// opening it; `None` for bytes that are not a `PrivateMessage`. A message
/// of an epoch below the member's own never opens: no past epoch secrets
/// are kept (see `decrypt_err`).
pub fn message_epoch(ciphertext: &[u8]) -> Option<u64> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(ciphertext).ok()?;
    match msg_in.extract() {
        MlsMessageBodyIn::PrivateMessage(pm) => Some(ProtocolMessage::from(pm).epoch().as_u64()),
        _ => None,
    }
}

/// Parses and stages a Welcome for `identity` without creating the group.
fn stage_welcome(identity: &Identity, welcome_bytes: &[u8]) -> Result<StagedWelcome, RatchetError> {
    let welcome = parse_welcome(welcome_bytes)?;
    StagedWelcome::new_from_welcome(&identity.provider, &welcome_join_config(), welcome, None)
        .map_err(lib_err)
}

fn parse_welcome(welcome_bytes: &[u8]) -> Result<Welcome, RatchetError> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes).map_err(codec_err)?;
    match msg_in.extract() {
        MlsMessageBodyIn::Welcome(w) => Ok(w),
        _ => Err(RatchetError::UnexpectedBody {
            expected: "Welcome",
        }),
    }
}

fn welcome_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build()
}

/// Designs R6 and V0 for one leaf of an owned group: its credential is its
/// signature key, and it carries no extension.
fn require_leaf_valid(leaf: &LeafNode) -> Result<(), RatchetError> {
    owner_binding::require_credential_is_signature_key(
        leaf.credential(),
        leaf.signature_key().as_slice(),
    )?;
    require_no_leaf_extensions(leaf.extensions())
}

/// Design V0: the allowed list of leaf extensions is empty.
fn require_no_leaf_extensions(extensions: &Extensions<LeafNode>) -> Result<(), RatchetError> {
    match extensions.iter().next() {
        Some(extension) => Err(RatchetError::ForbiddenLeafExtension(u16::from(
            extension.extension_type(),
        ))),
        None => Ok(()),
    }
}

/// R6 and V0 for every leaf a commit brings into the tree — the same three
/// sources `StagedCommit::credentials_to_verify` lists: the UpdatePath leaf,
/// Update proposals, and added KeyPackages.
fn require_commit_leaves_valid(staged: &StagedCommit) -> Result<(), RatchetError> {
    if let Some(leaf) = staged.update_path_leaf_node() {
        require_leaf_valid(leaf)?;
    }
    for update in staged.update_proposals() {
        require_leaf_valid(update.update_proposal().leaf_node())?;
    }
    for add in staged.add_proposals() {
        require_leaf_valid(add.add_proposal().key_package().leaf_node())?;
    }
    Ok(())
}

/// An Ed25519 signature key as the registry holds it.
fn signing_key(bytes: &[u8]) -> Result<SigningKey, RatchetError> {
    SigningKey::try_from(bytes).map_err(|_| lib_err("leaf signature key is not Ed25519"))
}

/// Extension types carried by a leaf the commit brings in (design §5.2, V0).
fn collect_leaf_extension_types(leaf: &LeafNode, out: &mut Vec<u16>) {
    for extension in leaf.extensions().iter() {
        out.push(u16::from(extension.extension_type()));
    }
}

/// A GroupContext extension list as `(type, payload)` pairs — what V1
/// compares.
///
/// An unknown extension hands over its raw payload, because the registry has
/// to be decoded out of it. A known one hands over its own serialization
/// instead: V1 only ever compares those byte for byte, and re-encoding the
/// whole extension is the comparison that cannot drift from what openmls put
/// in the GroupContext.
fn extension_pairs(
    extensions: &Extensions<GroupContext>,
) -> Result<Vec<(u16, Vec<u8>)>, RatchetError> {
    extensions
        .iter()
        .map(|extension| {
            let kind = u16::from(extension.extension_type());
            let payload = match extension {
                Extension::Unknown(_, UnknownExtension(bytes)) => bytes.clone(),
                other => other.tls_serialize_detached().map_err(codec_err)?,
            };
            Ok((kind, payload))
        })
        .collect()
}

/// VS2: every proposal is an Add, a Remove or a
/// GroupContextExtensions, and a member sent each one.
fn proposals_on_allow_list(staged: &StagedCommit) -> bool {
    staged.queued_proposals().all(|p| {
        matches!(p.sender(), Sender::Member(_))
            && matches!(
                p.proposal(),
                Proposal::Add(_) | Proposal::Remove(_) | Proposal::GroupContextExtensions(_)
            )
    })
}

fn serialize_out(out: &MlsMessageOut) -> Result<Vec<u8>, RatchetError> {
    out.tls_serialize_detached().map_err(codec_err)
}

/// GROUP-FS F6: pre-parse `group_id` from a commit/application MLS message
/// **without** provider state. Used by the receiver-side router to
/// direct an incoming `min:mls_commit` to the right `Session` among
/// several groups. Provider state is required only for `process_message`/
/// `apply_commit`, while `group_id` lives in the plaintext headers (TLS codec
/// `FramedContent.group_id`) and is reachable through a plain `tls_deserialize`.
///
/// A pure function: one parse step, zero side effects, zero allocations
/// (besides the returned `Vec<u8>`). Returns `RatchetError::Codec`
/// for invalid/incomplete bytes; the caller treats it as a drop.
pub fn peek_group_id(commit_bytes: &[u8]) -> Result<Vec<u8>, RatchetError> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes).map_err(codec_err)?;
    let protocol_message: ProtocolMessage = match msg_in.extract() {
        MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
        MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
        _ => {
            return Err(RatchetError::UnexpectedBody {
                expected: "PublicMessage/PrivateMessage with group_id",
            })
        }
    };
    Ok(protocol_message.group_id().as_slice().to_vec())
}

/// `KP-RESP-CREDENTIAL-NOT-BOUND-TO-SENDER`: the credential from the received
/// KeyPackage, **without** adding it to the group and without provider state.
///
/// Needed where the decision "splice this leaf in or not" is made BEFORE
/// [`Session::add_member`]: `add_member` itself checks only the KP's self-signature,
/// that is "this KeyPackage is authentic", not "it belongs to whoever sent it".
/// The bytes returned here are exactly the same that
/// will return [`Session::other_members_credentials`] and
/// [`Session::other_member_credential`] (`credential.serialized_content()`),
/// and by the [`Identity::from_min_identity`] convention these are the Ed25519 pubkey bytes.
/// So they can be checked directly against the source's announce-verified `sign_pub`.
///
/// KP validation is the same as in `add_member` (`KeyPackageIn::validate`), so
/// garbage and an expired KP are filtered out right here. A mirror of [`peek_group_id`]:
/// zero side effects, `Codec`/`Library` for unusable bytes.
pub fn peek_keypackage_credential(keypackage_bytes: &[u8]) -> Result<Vec<u8>, RatchetError> {
    let kp_in = KeyPackageIn::tls_deserialize_exact(keypackage_bytes).map_err(codec_err)?;
    let provider = OpenMlsRustCrypto::default();
    let kp = kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(lib_err)?;
    Ok(kp.leaf_node().credential().serialized_content().to_vec())
}

/// `A-S1-DRIFT-AUTHENTICATED-PATH`: the epoch from the **public** header of the message,
/// without decryption and without access to the group state.
///
/// Needed exactly where decryption has already failed: there is no other way to name the
/// sender's epoch, and without it the discrepancy "we are at N, he is at M"
/// is indistinguishable from "we are at N, he is also at N, but the state has diverged", and those
/// are different diagnoses. A mirror of [`peek_group_id`]: one `tls_deserialize`, zero
/// side effects, `Codec` for garbage (the caller treats it as a drop).
pub fn peek_epoch(ciphertext: &[u8]) -> Result<u64, RatchetError> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(ciphertext).map_err(codec_err)?;
    let protocol_message: ProtocolMessage = match msg_in.extract() {
        MlsMessageBodyIn::PublicMessage(pm) => pm.into(),
        MlsMessageBodyIn::PrivateMessage(pm) => pm.into(),
        _ => {
            return Err(RatchetError::UnexpectedBody {
                expected: "PublicMessage/PrivateMessage with epoch",
            })
        }
    };
    Ok(protocol_message.epoch().as_u64())
}

/// Test instruments: a modified client. Min exports no GroupInfo
/// and builds no external commit; these model a member who does export one
/// and an outsider who joins from it. Behind `test-utils`, like `min-lxmf`'s
/// test-only builders, and listed in `min-node`'s
/// `tests/test_only_api_stays_test_only.rs`.
#[cfg(any(test, feature = "test-utils"))]
impl Session {
    /// A GroupInfo with the ratchet tree and `external_pub`.
    pub fn export_group_info_for_test(&self) -> Result<Vec<u8>, RatchetError> {
        let out = self
            .group
            .export_group_info(self.identity.provider.crypto(), &self.identity.signer, true)
            .map_err(lib_err)?;
        serialize_out(&out)
    }

    /// Arm T11c: an Add and a role-registry rewrite in one commit,
    /// merged without `V` — the commit a modified client builds and no
    /// member accepts (V6 forbids a GCE beside an Add).
    pub fn add_member_with_registry_for_test(
        &mut self,
        keypackage_bytes: &[u8],
        registry: &Registry,
    ) -> Result<WelcomeArtifacts, RatchetError> {
        let kp = self.validated_keypackage(keypackage_bytes)?;
        let binding = self
            .required_binding()?
            .ok_or(RatchetError::MissingOwnerBinding)?;
        let extensions = binding.group_context_extensions(registry)?;
        let bundle = self
            .group
            .commit_builder()
            .propose_adds([kp])
            .propose_group_context_extensions(extensions)
            .map_err(lib_err)?
            .load_psks(self.identity.provider.storage())
            .map_err(lib_err)?
            .build(
                self.identity.provider.rand(),
                self.identity.provider.crypto(),
                &self.identity.signer,
                |_| true,
            )
            .map_err(lib_err)?
            .stage_commit(&self.identity.provider)
            .map_err(lib_err)?;
        let welcome = bundle
            .to_welcome_msg()
            .ok_or(RatchetError::UnexpectedBody {
                expected: "Welcome",
            })?;
        let commit = serialize_out(bundle.commit())?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        Ok(WelcomeArtifacts {
            welcome: serialize_out(&welcome)?,
            commit,
        })
    }

    /// Probe: installs `registry` by a GroupContextExtensions commit
    /// merged without `V`. The probe needs a chain of the full depth, which
    /// `V` builds only through eight handovers of the root.
    pub fn install_role_registry_for_test(
        &mut self,
        registry: &Registry,
    ) -> Result<Vec<u8>, RatchetError> {
        let binding = self
            .required_binding()?
            .ok_or(RatchetError::MissingOwnerBinding)?;
        let extensions = binding.group_context_extensions(registry)?;
        let (commit_out, _welcome, _group_info) = self
            .group
            .update_group_context_extensions(
                &self.identity.provider,
                extensions,
                &self.identity.signer,
            )
            .map_err(lib_err)?;
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(lib_err)?;
        serialize_out(&commit_out)
    }

    /// Joins by an external commit (`Sender::NewMemberCommit`) built from
    /// `group_info_bytes`; returns the joiner's session and the commit bytes
    /// the existing members receive.
    pub fn join_by_external_commit_for_test(
        identity: Identity,
        group_info_bytes: &[u8],
    ) -> Result<(Self, Vec<u8>), RatchetError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(group_info_bytes).map_err(codec_err)?;
        let verifiable = match msg_in.extract() {
            MlsMessageBodyIn::GroupInfo(gi) => gi,
            _ => {
                return Err(RatchetError::UnexpectedBody {
                    expected: "GroupInfo",
                })
            }
        };
        let join_cfg = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let (group, bundle) = MlsGroup::external_commit_builder()
            .with_config(join_cfg)
            .build_group(
                &identity.provider,
                verifiable,
                identity.credential_with_key.clone(),
            )
            .map_err(lib_err)?
            .leaf_node_parameters(
                openmls::prelude::LeafNodeParameters::builder()
                    .with_credential_with_key(identity.credential_with_key.clone())
                    .with_capabilities(owner_binding::leaf_capabilities())
                    .build(),
            )
            .load_psks(identity.provider.storage())
            .map_err(lib_err)?
            .build(
                identity.provider.rand(),
                identity.provider.crypto(),
                &identity.signer,
                |_| true,
            )
            .map_err(lib_err)?
            .finalize(&identity.provider)
            .map_err(lib_err)?;
        let commit = serialize_out(bundle.commit())?;
        Ok((Self { identity, group }, commit))
    }
}
