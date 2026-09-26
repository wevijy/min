// SPDX-License-Identifier: Apache-2.0
//! `GROUP-DELEGATED-CERT-DANGLES-AFTER-CO-OWNER-KICK`: group roles as a
//! GroupContext extension (`plans/group-role-certs-v2.md`, format v2).
//!
//! Format v1 kept a role certificate in its holder's own leaf, so removing
//! the leaf that issued it left every certificate it signed dangling: the members
//! disagreed about who is an admin, and the disagreement was not repairable
//! without a shared state. Format v2 moves the assignments into one
//! GroupContext extension (`0xFF50`) that every member holds byte for byte,
//! and turns the two questions into pure functions of that state:
//!
//! - [`roles`] (`F` in the design) answers "who holds which role", reading
//!   nothing but the owner binding, the registry, the leaf keys and the
//!   epoch;
//! - [`validate_commit`] (`V`) answers "may this commit be applied", reading
//!   the state before the commit and a summary of what the commit does.
//!
//! `min-ratchet`'s session runs both on every commit it merges (C2), and the
//! node reads its roles through them (C3).
//!
//! Wire form of the extension payload (design §4.2, §13.2 decision 5):
//!
//! ```text
//! version u8 = 1
//! count   u8
//! entry × count, strictly ascending by subject_key:
//!   subject_key  [32]   Ed25519 signature key of the subject's leaf
//!   subject_dest [24]   LXMF dest of the subject
//!   role         u8     0 = Owner (co-owner), 1 = Admin, 2 = Heir
//!   since        u64 BE epoch of the commit that added the entry
//!   issuer_key   [32]   signature key of the committer who added it
//!   signature    [64]   ONLY for role = Heir: the issuer's signature
//! ```
//!
//! An ordinary entry is 97 B and carries no signature: for members the
//! commit's own MLS signature authenticates it, and for a newcomer the
//! authenticity of the whole group rests on the pinned inviter key
//! (design §4.4, decision 4). The one exception is the `Heir` entry, which
//! says who becomes the root once the owner's leaf is gone: a newcomer reads
//! state and not history, so that entry carries the owner's own signature
//! (161 B) and [`roles`] verifies it.
//!
//! Heir entries form a chain (TASK-136, design §13.3 OQ3): the first is
//! signed by the binding's key, and each next one by the subject of the one
//! before — the root who wrote it. `F` walks the chain from the binding's key,
//! which it reads anyway, so it stays a function of the same state; a
//! newcomer checks every link himself and needs none of the history.

use std::collections::BTreeSet;

use min_identity::{ADDRESS_LEN, ED25519_PUB_LEN, ED25519_SIG_LEN};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use thiserror::Error;

use crate::owner_binding::OwnerBinding;

/// Ed25519 signature key of a leaf — what the registry names a subject and an
/// issuer by (design §4.3: a leaf index does not survive a Remove and an Add).
pub type SigningKey = [u8; ED25519_PUB_LEN];

/// LXMF delivery dest of a subject.
pub type Dest = [u8; ADDRESS_LEN];

/// GroupContext extension type carrying the role registry (RFC 9420 §17.3
/// private-use range). `0xFF4F` is deliberately skipped: it is the "foreign
/// leaf extension" constant of `leaf_extensions_v0.rs`, and that test keeps its
/// meaning only while the value stays unused.
pub const ROLE_REGISTRY_EXTENSION_TYPE: u16 = 0xFF50;

/// The only registry version this build reads or writes.
pub const ROLE_REGISTRY_VERSION: u8 = 1;

/// `version ‖ count`.
pub const REGISTRY_HEADER_LEN: usize = 2;

/// Wire byte of a co-owner entry.
pub const ROLE_BYTE_OWNER: u8 = 0;

/// Wire byte of an admin entry.
pub const ROLE_BYTE_ADMIN: u8 = 1;

/// Wire byte of the heir entry — the one entry that carries a signature.
pub const ROLE_BYTE_HEIR: u8 = 2;

/// Encoded length of an entry without a signature.
pub const ENTRY_LEN: usize = ED25519_PUB_LEN + ADDRESS_LEN + 1 + 8 + ED25519_PUB_LEN;

/// Encoded length of the heir entry: [`ENTRY_LEN`] plus the owner's
/// signature.
pub const HEIR_ENTRY_LEN: usize = ENTRY_LEN + ED25519_SIG_LEN;

/// How many entries a registry may hold at all (design §4.2). Checked by `V`
/// on additions only: `F` never blanks a registry because of its size, so a
/// later change of this ceiling cannot take roles away from a node running an
/// older build.
pub const MAX_ROLE_REGISTRY_ENTRIES: usize = 16;

/// How many `Owner` entries — co-owners — a registry may hold (decision,
/// 2026-09-21: unchanged at 2). Same rule as above: `V` on additions, never
/// `F`.
pub const MAX_CO_OWNERS: usize = 2;

/// How many heir links `F` follows from the binding's key (design §13.3,
/// OQ3). Every link rides in every Welcome at 161 B, so the depth is paid in
/// members: 8 links cost about 6 of the largest group (arithmetic from §7.2,
/// closed by `probe_welcome_cap_group_size_with_a_heir_chain`). A group whose
/// owner changed more often than this is better off as a new group.
pub const MAX_HEIR_CHAIN_DEPTH: usize = 8;

/// Domain label of the heir entry's signed message. Deliberately not the v1
/// certificate label (`min-group-role-cert-v1`): the two statements are
/// different, and a signature over one must never read as a signature over
/// the other.
pub const HEIR_SIGNATURE_LABEL: &[u8] = b"min-group-role-registry-heir-v1";

/// A registry payload that is not syntactically a registry. For [`roles`]
/// such a payload reads as an empty registry, for [`validate_commit`] it is a
/// denial (design §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("malformed role registry: {0}")]
pub struct RegistrySyntaxError(pub &'static str);

/// The role byte of an entry, when it is one this build knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryRole {
    /// Co-owner.
    Owner,
    /// Admin.
    Admin,
    /// Co-owner, and the successor: he becomes the root once the owner's
    /// leaf leaves the tree. Until then this entry is an ordinary co-owner
    /// entry — a key has at most one entry, so the successor statement has
    /// to carry the co-ownership too.
    Heir,
}

impl EntryRole {
    /// Wire byte.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Owner => ROLE_BYTE_OWNER,
            Self::Admin => ROLE_BYTE_ADMIN,
            Self::Heir => ROLE_BYTE_HEIR,
        }
    }

    /// Role for a wire byte; `None` for a byte this build does not know.
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            ROLE_BYTE_OWNER => Some(Self::Owner),
            ROLE_BYTE_ADMIN => Some(Self::Admin),
            ROLE_BYTE_HEIR => Some(Self::Heir),
            _ => None,
        }
    }
}

/// What a key may do in the group, as [`roles`] computes it. `Heir` is not
/// here on purpose: succession is a statement about who the root will be,
/// not a role of its own. Both before and after activation an heir answers
/// [`EffectiveRole::Owner`] — first as a co-owner, then as the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveRole {
    /// The root, or a co-owner.
    Owner,
    /// An admin, either the root's or a co-owner's.
    Admin,
    /// Everyone else.
    Member,
}

/// One assignment.
///
/// `role` is kept as the raw wire byte: a byte this build does not know is
/// not a syntax error (design §4.2), it is an entry [`roles`] drops while the
/// rest of the registry keeps working.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Ed25519 signature key of the subject's leaf.
    pub subject_key: SigningKey,
    /// LXMF dest of the subject.
    pub subject_dest: Dest,
    /// Raw role byte.
    pub role: u8,
    /// Epoch of the commit that added the entry.
    pub since: u64,
    /// Signature key of the committer who added the entry.
    pub issuer_key: SigningKey,
    /// The issuer's signature over [`Entry::signed_message`], carried by the
    /// heir entry and by nothing else.
    pub signature: Option<[u8; ED25519_SIG_LEN]>,
}

/// The decoded registry: entries in the one canonical order, strictly
/// ascending by `subject_key`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registry {
    entries: Vec<Entry>,
}

/// The group state both functions read. `F` is a function of exactly this
/// and nothing else: no clock, no local records, no arrival order.
#[derive(Debug, Clone, Copy)]
pub struct GroupState<'a> {
    /// MLS group id — part of the heir entry's signed message, so that a
    /// heir entry cannot be lifted into another group.
    pub group_id: &'a [u8],
    /// The owner binding from the GroupContext (`0xFF4D`).
    pub binding: &'a OwnerBinding,
    /// The decoded registry.
    pub registry: &'a Registry,
    /// Signature keys of every leaf in the tree.
    pub leaf_keys: &'a BTreeSet<SigningKey>,
    /// Current epoch.
    pub epoch: u64,
}

/// The GroupContextExtensions proposal a commit carries, if it carries one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GceFacts {
    /// The GroupContext extension list before the commit, as
    /// `(type, payload)` pairs.
    pub extensions_pre: Vec<(u16, Vec<u8>)>,
    /// The list the proposal installs.
    pub extensions_new: Vec<(u16, Vec<u8>)>,
    /// The proposal was sent by the committer, by value (design §5.2, V1).
    pub proposed_by_committer: bool,
}

/// What a commit does, as far as the registry rules care. Extracted from the
/// staged commit by the caller; C2 wires this to `CommitAuthInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFacts {
    /// VS1: the commit's sender is `Sender::Member`.
    pub sender_is_member: bool,
    /// VS2: every proposal is an Add, a Remove or a GroupContextExtensions.
    pub proposals_on_allow_list: bool,
    /// Signature key of the committer's leaf as the commit found it.
    pub committer_key: SigningKey,
    /// The commit changes the committer's own leaf key.
    pub committer_key_changed: bool,
    /// Signature keys the Add proposals bring in.
    pub added: Vec<SigningKey>,
    /// Signature keys the Remove proposals take out, including voluntary
    /// exits.
    pub removed: Vec<SigningKey>,
    /// Subset of [`CommitFacts::removed`] that left by their own proposal.
    pub self_removed: Vec<SigningKey>,
    /// Non-standard extension types carried by leaves the commit brings in
    /// (V0). The allowed list is empty.
    pub new_leaf_extensions: Vec<u16>,
    /// Signature keys of the tree the commit leaves behind.
    pub keys_post: BTreeSet<SigningKey>,
    /// The GroupContextExtensions proposal, if any.
    pub gce: Option<GceFacts>,
}

/// Why `V` refused a commit. Every variant names the rule of design §5.2 it
/// comes from: an arm that asserts a bare "refused" cannot tell a rule that
/// fired from a rule that fired for the wrong reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Denial {
    /// VS1: the sender is not a member (an external commit).
    #[error("VS1: the commit's sender is not a member")]
    SenderNotMember,
    /// VS2: the commit carries a proposal type outside the allow list.
    #[error("VS2: the commit carries a proposal outside the allow list")]
    ProposalNotAllowed,
    /// V0: a leaf the commit brings in carries a non-standard extension.
    #[error("V0: a new leaf carries extension {0:#06x}")]
    LeafExtension(u16),
    /// V1: the GroupContextExtensions proposal changes something other than
    /// the registry.
    #[error("V1: the commit changes the GroupContext outside the registry")]
    GroupContextChanged,
    /// V1: the GroupContextExtensions proposal is not the committer's own.
    #[error("V1: the GroupContextExtensions proposal is not the committer's")]
    GceNotFromCommitter,
    /// The registry the commit installs is not syntactically a registry.
    #[error("the commit installs a malformed registry: {0}")]
    RegistrySyntax(RegistrySyntaxError),
    /// V4: the commit takes a role holder out without cleaning the registry.
    #[error("V4: the commit removes a role holder without cleaning up")]
    RegistryNotCleaned,
    /// V5: the committer may not drop this entry.
    #[error("V5: the committer may not drop this entry")]
    UnauthorizedRemoval,
    /// V5: dropping a co-owner leaves the admins he issued behind.
    #[error("V5: dropping a co-owner leaves his admins in the registry")]
    CascadeIncomplete,
    /// V5: the committer may not add this entry.
    #[error("V5: the committer may not add this entry")]
    UnauthorizedAddition,
    /// V5: a new entry does not name this commit as its origin.
    #[error("V5: a new entry does not carry this commit's epoch and issuer")]
    EntryNotFresh,
    /// V5: more than [`MAX_CO_OWNERS`] co-owners after the commit.
    #[error("V5: more than {MAX_CO_OWNERS} co-owners after the commit")]
    TooManyCoOwners,
    /// V5: one key issued more than one heir entry.
    #[error("V5: one key issued more than one heir entry")]
    TooManyHeirs,
    /// V5: more than [`MAX_HEIR_CHAIN_DEPTH`] heir entries after the commit.
    #[error("V5: more than {MAX_HEIR_CHAIN_DEPTH} links in the heir chain")]
    HeirChainTooDeep,
    /// V5: more than [`MAX_ROLE_REGISTRY_ENTRIES`] entries after the commit.
    #[error("V5: more than {MAX_ROLE_REGISTRY_ENTRIES} entries after the commit")]
    TooManyEntries,
    /// V6a: the commit adds a key it removes in the same breath.
    #[error("V6a: the commit adds a key it removes in the same commit")]
    ReAddedRemovedKey,
    /// V7a: someone other than the owner takes the owner's leaf out.
    #[error("V7a: the owner's leaf is removed by someone else")]
    OwnerLeafRemoved,
    /// V7b: a co-owner is removed by someone who is not the root.
    #[error("V7b: only the root removes a co-owner")]
    CoOwnerRemoval,
    /// V7d: an admin is removed by a co-owner who did not issue him.
    #[error("V7d: this admin belongs to another co-owner")]
    ForeignAdminRemoval,
    /// V8: a commit that changes the committer's key carries more than the
    /// mechanical cleanup.
    #[error("V8: a key change carries more than the cleanup")]
    KeyChangeCarriesMore,
    /// V8a: the root changes his own leaf key.
    #[error("V8a: the root does not change his own key")]
    RootKeyChanged,
    /// The registry the commit installs holds an entry `F` would drop at the
    /// next epoch (invariants I1 and I2).
    #[error("V5: an entry of the new registry does not hold at the next epoch")]
    EntryNotEffective,
}

impl Entry {
    /// A co-owner entry.
    pub const fn co_owner(
        subject_key: SigningKey,
        subject_dest: Dest,
        since: u64,
        issuer_key: SigningKey,
    ) -> Self {
        Self {
            subject_key,
            subject_dest,
            role: ROLE_BYTE_OWNER,
            since,
            issuer_key,
            signature: None,
        }
    }

    /// An admin entry.
    pub const fn admin(
        subject_key: SigningKey,
        subject_dest: Dest,
        since: u64,
        issuer_key: SigningKey,
    ) -> Self {
        Self {
            subject_key,
            subject_dest,
            role: ROLE_BYTE_ADMIN,
            since,
            issuer_key,
            signature: None,
        }
    }

    /// An heir entry. `issuer_key` is the root who writes it — the owner
    /// binding's key, or the subject of the link before — and `signature` is
    /// that key's signature over [`Entry::signed_message`]; [`roles`] checks
    /// it and drops the entry when it does not hold.
    pub const fn heir(
        subject_key: SigningKey,
        subject_dest: Dest,
        since: u64,
        issuer_key: SigningKey,
        signature: [u8; ED25519_SIG_LEN],
    ) -> Self {
        Self {
            subject_key,
            subject_dest,
            role: ROLE_BYTE_HEIR,
            since,
            issuer_key,
            signature: Some(signature),
        }
    }

    /// The role byte as a role, when this build knows the byte.
    pub const fn role_kind(&self) -> Option<EntryRole> {
        EntryRole::from_u8(self.role)
    }

    /// Encoded length of this entry: the role byte alone decides it, so that
    /// a decoder can walk entries it does not understand.
    pub const fn encoded_len(&self) -> usize {
        entry_len(self.role)
    }

    /// The bytes an heir entry is signed over: the label, the group id with
    /// its length, and the entry's own fields. The group id is signed so the
    /// entry cannot be lifted into a fabricated group; `since` and
    /// `issuer_key` are signed so it cannot be re-dated or re-attributed.
    pub fn signed_message(&self, group_id: &[u8]) -> Vec<u8> {
        let group_id_len = u32::try_from(group_id.len()).unwrap_or(u32::MAX);
        let mut message =
            Vec::with_capacity(HEIR_SIGNATURE_LABEL.len() + 4 + group_id.len() + ENTRY_LEN);
        message.extend_from_slice(HEIR_SIGNATURE_LABEL);
        message.extend_from_slice(&group_id_len.to_be_bytes());
        message.extend_from_slice(group_id);
        message.extend_from_slice(&self.encode_fields());
        message
    }

    /// The 97 B every entry carries, signature aside.
    fn encode_fields(&self) -> [u8; ENTRY_LEN] {
        let mut out = [0u8; ENTRY_LEN];
        let mut at = 0;
        out[at..at + ED25519_PUB_LEN].copy_from_slice(&self.subject_key);
        at += ED25519_PUB_LEN;
        out[at..at + ADDRESS_LEN].copy_from_slice(&self.subject_dest);
        at += ADDRESS_LEN;
        out[at] = self.role;
        at += 1;
        out[at..at + 8].copy_from_slice(&self.since.to_be_bytes());
        at += 8;
        out[at..at + ED25519_PUB_LEN].copy_from_slice(&self.issuer_key);
        out
    }

    /// Decodes one entry from exactly its own bytes.
    fn decode_fixed(bytes: &[u8]) -> Result<Self, RegistrySyntaxError> {
        if bytes.len() != ENTRY_LEN && bytes.len() != HEIR_ENTRY_LEN {
            return Err(RegistrySyntaxError("entry length"));
        }
        let length = RegistrySyntaxError("entry length");
        let (subject_key, rest) = bytes.split_at(ED25519_PUB_LEN);
        let (subject_dest, rest) = rest.split_at(ADDRESS_LEN);
        let (role, rest) = rest.split_at(1);
        let (since, rest) = rest.split_at(8);
        let (issuer_key, rest) = rest.split_at(ED25519_PUB_LEN);
        let signature = if rest.is_empty() {
            None
        } else {
            Some(rest.try_into().map_err(|_| length)?)
        };
        Ok(Self {
            subject_key: subject_key.try_into().map_err(|_| length)?,
            subject_dest: subject_dest.try_into().map_err(|_| length)?,
            role: role[0],
            since: u64::from_be_bytes(since.try_into().map_err(|_| length)?),
            issuer_key: issuer_key.try_into().map_err(|_| length)?,
            signature,
        })
    }

    /// Appends the encoded entry. A heir entry with no signature is written
    /// with a zero one rather than skipped: the length must follow the role
    /// byte, and a zero signature is one [`roles`] rejects.
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode_fields());
        if self.role == ROLE_BYTE_HEIR {
            out.extend_from_slice(&self.signature.unwrap_or([0u8; ED25519_SIG_LEN]));
        }
    }
}

/// Encoded length of an entry with this role byte. Every byte other than
/// [`ROLE_BYTE_HEIR`] is [`ENTRY_LEN`], including bytes this build does not
/// know: an unknown role must stay walkable, or one junk entry would blank
/// the registry for everyone.
pub const fn entry_len(role: u8) -> usize {
    if role == ROLE_BYTE_HEIR {
        HEIR_ENTRY_LEN
    } else {
        ENTRY_LEN
    }
}

impl Registry {
    /// A registry from entries in any order. Duplicate `subject_key`s are
    /// rejected — the canonical order is strictly ascending, so a duplicate
    /// has no encoding.
    pub fn new(mut entries: Vec<Entry>) -> Result<Self, RegistrySyntaxError> {
        entries.sort_by_key(|entry| entry.subject_key);
        if entries
            .windows(2)
            .any(|w| w[0].subject_key == w[1].subject_key)
        {
            return Err(RegistrySyntaxError("duplicate subject_key"));
        }
        Ok(Self { entries })
    }

    /// The entries, in canonical order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entry naming this subject key, if there is one.
    pub fn get(&self, subject_key: &SigningKey) -> Option<&Entry> {
        self.entries.iter().find(|e| &e.subject_key == subject_key)
    }

    /// Encoded length of the payload.
    pub fn encoded_len(&self) -> usize {
        REGISTRY_HEADER_LEN + self.entries.iter().map(Entry::encoded_len).sum::<usize>()
    }

    /// The extension payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.push(ROLE_REGISTRY_VERSION);
        out.push(u8::try_from(self.entries.len()).unwrap_or(u8::MAX));
        for entry in &self.entries {
            entry.encode_into(&mut out);
        }
        out
    }

    /// Decodes a payload. Syntax is exactly three things (design §4.2): the
    /// version, the length matching the count, and `subject_key` strictly
    /// ascending. Everything else — an unknown role, a subject with no leaf,
    /// a repeated dest — is judged per entry by [`roles`], so that one bad
    /// entry cannot take the others down with it.
    pub fn decode(bytes: &[u8]) -> Result<Self, RegistrySyntaxError> {
        if bytes.len() < REGISTRY_HEADER_LEN {
            return Err(RegistrySyntaxError("header"));
        }
        if bytes[0] != ROLE_REGISTRY_VERSION {
            return Err(RegistrySyntaxError("version"));
        }
        let count = usize::from(bytes[1]);
        let mut entries = Vec::with_capacity(count);
        let mut rest = &bytes[REGISTRY_HEADER_LEN..];
        for _ in 0..count {
            if rest.len() < ENTRY_LEN {
                return Err(RegistrySyntaxError("length"));
            }
            let role = rest[ED25519_PUB_LEN + ADDRESS_LEN];
            let len = entry_len(role);
            if rest.len() < len {
                return Err(RegistrySyntaxError("length"));
            }
            let (encoded, tail) = rest.split_at(len);
            entries.push(Entry::decode_fixed(encoded)?);
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(RegistrySyntaxError("length"));
        }
        if entries
            .windows(2)
            .any(|w| w[0].subject_key >= w[1].subject_key)
        {
            return Err(RegistrySyntaxError("subject_key order"));
        }
        Ok(Self { entries })
    }

    /// The registry [`roles`] reads: a payload that is absent or malformed is
    /// an empty registry, never an error (design §5.1).
    pub fn decode_or_empty(bytes: Option<&[u8]>) -> Self {
        bytes
            .and_then(|bytes| Self::decode(bytes).ok())
            .unwrap_or_default()
    }
}

/// `F`: the role of every key, as a function of the group state (design
/// §5.1).
///
/// Nothing but [`GroupState`] goes in: no clock, no local records, no order
/// of arrival. Two members on the same epoch therefore answer the same, which
/// is what makes a role something a commit can be judged against (G1).
///
/// The ceilings are deliberately not read here. A registry over
/// [`MAX_ROLE_REGISTRY_ENTRIES`] or over [`MAX_CO_OWNERS`] is a registry
/// written by a build with other ceilings, not a reason to take everyone's
/// role away — only [`validate_commit`] enforces them, and only on additions.
pub fn roles(state: &GroupState<'_>) -> Roles {
    let binding_root = state.binding.sign_pub;
    let owner_dest = state.binding.owner_dest;
    let entries = state.registry.entries();

    // A dest that two entries claim identifies nobody, so it gives nobody
    // anything (design §5.1, `dup`).
    let mut repeated: BTreeSet<Dest> = BTreeSet::new();
    for (index, entry) in entries.iter().enumerate() {
        if entries
            .iter()
            .skip(index + 1)
            .any(|other| other.subject_dest == entry.subject_dest)
        {
            repeated.insert(entry.subject_dest);
        }
    }

    // The chain is read first, because the root may be on it. Each link is
    // the one heir entry the key before it issued, signed with that key; the
    // walk starts at `binding.sign_pub` and never at the effective root, or
    // the definition would be circular. A subject key has one entry, so the
    // walk cannot come back to a key it passed, except the binding's.
    let mut chain: Vec<Entry> = Vec::new();
    let mut signer = binding_root;
    while chain.len() < MAX_HEIR_CHAIN_DEPTH {
        let mut issued = entries
            .iter()
            .filter(|e| e.role == ROLE_BYTE_HEIR && e.issuer_key == signer);
        let Some(link) = issued.next().filter(|_| issued.next().is_none()).copied() else {
            break;
        };
        let sound = link.subject_key != binding_root
            && link.subject_dest != owner_dest
            && !repeated.contains(&link.subject_dest)
            && link.since < state.epoch
            && heir_signature_holds(&link, state.group_id, &signer);
        if !sound {
            break;
        }
        signer = link.subject_key;
        chain.push(link);
    }

    // The root is the first key of the chain whose leaf is in the tree, and
    // the heir the next one: he is who the root would be without the root's
    // leaf. Keys before the root are gone; their links stay, because the
    // root's own link is verified through them.
    let keys: Vec<SigningKey> = std::iter::once(binding_root)
        .chain(chain.iter().map(|link| link.subject_key))
        .collect();
    let mut live = (0..keys.len()).filter(|&at| state.leaf_keys.contains(&keys[at]));
    let root_at = live.next();
    let heir_at = live.next();
    let root = root_at.map(|at| keys[at]);
    let root_dest = root_at.map(|at| {
        if at == 0 {
            owner_dest
        } else {
            chain[at - 1].subject_dest
        }
    });
    let heir = heir_at.map(|at| chain[at - 1]);
    chain.truncate(heir_at.or(root_at).unwrap_or(0));

    let holds = |entry: &Entry| -> bool {
        !root.is_some_and(|key| key == entry.subject_key)
            && state.leaf_keys.contains(&entry.subject_key)
            && entry.subject_dest != owner_dest
            && !repeated.contains(&entry.subject_dest)
            && entry.since < state.epoch
    };
    // "Issued by whoever was the root then": the binding's key always counts,
    // because every entry written while the owner was there names it, and so
    // does every key of the chain up to the effective root.
    let past_roots = root_at.map_or(0, |at| at + 1);
    let from_root =
        |issuer: &SigningKey| *issuer == binding_root || keys[..past_roots].contains(issuer);

    let co_owners: Vec<Entry> = entries
        .iter()
        .filter(|entry| match entry.role_kind() {
            Some(EntryRole::Owner) => true,
            // The heir entry is also its subject's co-owner entry: a key has
            // at most one entry (design §4.3), so if the heir record did not
            // carry the co-ownership, naming your co-owner your heir would
            // demote him. The other links of the chain hold no seat.
            Some(EntryRole::Heir) => heir.is_some_and(|h| h == **entry),
            _ => false,
        })
        .filter(|entry| {
            holds(entry) && (entry.role == ROLE_BYTE_HEIR || from_root(&entry.issuer_key))
        })
        .copied()
        .collect();

    let admins: Vec<Entry> = entries
        .iter()
        .filter(|entry| entry.role == ROLE_BYTE_ADMIN && holds(entry))
        .filter(|entry| {
            from_root(&entry.issuer_key)
                || co_owners
                    .iter()
                    .any(|c| c.subject_key == entry.issuer_key && c.since < entry.since)
        })
        .copied()
        .collect();

    Roles {
        root,
        root_dest,
        co_owners,
        admins,
        heir,
        chain,
    }
}

/// What [`roles`] computed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roles {
    root: Option<SigningKey>,
    root_dest: Option<Dest>,
    co_owners: Vec<Entry>,
    admins: Vec<Entry>,
    heir: Option<Entry>,
    chain: Vec<Entry>,
}

impl Roles {
    /// The current root: the owner while his leaf is in the tree, the heir
    /// once it is not, and nobody when there is neither.
    pub fn root(&self) -> Option<SigningKey> {
        self.root
    }

    /// The heir: the link of the chain that names who becomes the root once
    /// the root's leaf is gone.
    pub fn heir(&self) -> Option<&Entry> {
        self.heir.as_ref()
    }

    /// The links of the chain that hold: from the binding's key up to the
    /// root's own link, and the heir's after it.
    pub fn chain(&self) -> &[Entry] {
        &self.chain
    }

    /// Co-owner entries that hold.
    pub fn co_owners(&self) -> &[Entry] {
        &self.co_owners
    }

    /// Admin entries that hold.
    pub fn admins(&self) -> &[Entry] {
        &self.admins
    }

    /// The role of a signature key.
    pub fn role_of_key(&self, key: &SigningKey) -> EffectiveRole {
        if self.root.is_some_and(|root| root == *key) {
            return EffectiveRole::Owner;
        }
        if self.co_owners.iter().any(|e| e.subject_key == *key) {
            return EffectiveRole::Owner;
        }
        if self.admins.iter().any(|e| e.subject_key == *key) {
            return EffectiveRole::Admin;
        }
        EffectiveRole::Member
    }

    /// The role of an LXMF dest — what the `min:member_block` actor asks.
    pub fn role_of_dest(&self, dest: &Dest) -> EffectiveRole {
        if self.root_dest.is_some_and(|root| root == *dest) {
            return EffectiveRole::Owner;
        }
        if self.co_owners.iter().any(|e| e.subject_dest == *dest) {
            return EffectiveRole::Owner;
        }
        if self.admins.iter().any(|e| e.subject_dest == *dest) {
            return EffectiveRole::Admin;
        }
        EffectiveRole::Member
    }

    /// The dest of a signature key, when the state names one. An entry that
    /// does not hold gives no dest either (design §5.1, decision 0).
    pub fn dest_of_key(&self, key: &SigningKey) -> Option<Dest> {
        if self.root.is_some_and(|root| root == *key) {
            return self.root_dest;
        }
        self.co_owners
            .iter()
            .chain(self.admins.iter())
            .find(|e| e.subject_key == *key)
            .map(|e| e.subject_dest)
    }

    /// Whether this entry is one of those that hold — the invariant `V`
    /// checks over the registry a commit installs (I1, I2).
    pub fn is_effective(&self, entry: &Entry) -> bool {
        self.co_owners.contains(entry) || self.admins.contains(entry) || self.chain.contains(entry)
    }
}

/// `V`: may this commit be applied? Returns the registry the group is left
/// with (design §5.2).
///
/// V6 (`can(r, Invite, openness)`) and V7c (`can(r, Kick, role)`) are **not**
/// here: both read node policy, so by design §9 they stay in `min-node`, over
/// the role this function's sibling [`roles`] computes.
pub fn validate_commit(pre: &GroupState<'_>, commit: &CommitFacts) -> Result<Registry, Denial> {
    // VS1 and VS2. Both already hold in the tree (TASK-122); they are
    // restated here because `V` is the one place that decides, and a rule
    // that lives in two places drifts.
    if !commit.sender_is_member {
        return Err(Denial::SenderNotMember);
    }
    if !commit.proposals_on_allow_list {
        return Err(Denial::ProposalNotAllowed);
    }

    // V0: the list of extensions a new leaf may carry is empty.
    if let Some(extension) = commit.new_leaf_extensions.first() {
        return Err(Denial::LeafExtension(*extension));
    }

    // V6a, over `removed` whole and never over "removed others": the fourth
    // form of the bypass is a voluntary exit committed together with an Add
    // of the same key, and it would slip through a check that subtracts
    // voluntary exits.
    if commit.added.iter().any(|key| commit.removed.contains(key)) {
        return Err(Denial::ReAddedRemovedKey);
    }

    let before = roles(pre);
    let committer = commit.committer_key;
    let root = before.root();
    let committer_is_root = root.is_some_and(|key| key == committer);
    let committer_is_owner = before.role_of_key(&committer) == EffectiveRole::Owner;

    // V7. A leaf that leaves by its own proposal — or the committer's own —
    // is nobody's business but its own.
    for removed in &commit.removed {
        if *removed == committer || commit.self_removed.contains(removed) {
            continue;
        }
        if *removed == pre.binding.sign_pub || root.is_some_and(|key| key == *removed) {
            return Err(Denial::OwnerLeafRemoved);
        }
        match before.role_of_key(removed) {
            EffectiveRole::Owner if !committer_is_root => return Err(Denial::CoOwnerRemoval),
            EffectiveRole::Admin if !committer_is_root => {
                let issued_here = pre.registry.get(removed).is_some_and(|entry| {
                    entry.issuer_key == committer || root.is_some_and(|key| key == entry.issuer_key)
                });
                if !(committer_is_owner && issued_here) {
                    return Err(Denial::ForeignAdminRemoval);
                }
            }
            _ => {}
        }
    }

    // V8a, for both keys: the binding's, so that the heir predicate cannot be
    // switched on by a rotation, and the effective root's, so that an
    // activated heir cannot rotate himself out of the tree either.
    if commit.committer_key_changed && (committer == pre.binding.sign_pub || committer_is_root) {
        return Err(Denial::RootKeyChanged);
    }

    // V2 and V3, over the tree the commit leaves: a leaf that was removed and
    // a leaf that changed its key are gone alike.
    let base = cleanup(pre.registry, &commit.keys_post);

    let Some(gce) = commit.gce.as_ref() else {
        // V4: without a GroupContextExtensions proposal the registry cannot
        // change, so a commit that would have to clean it up is refused.
        if base != *pre.registry {
            return Err(Denial::RegistryNotCleaned);
        }
        return Ok(base);
    };

    // V1: the registry is the only thing a GroupContextExtensions proposal
    // may touch. This is the single guard on the GroupContext — openmls
    // checks neither the binding nor the capabilities list (measured).
    if !gce.proposed_by_committer {
        return Err(Denial::GceNotFromCommitter);
    }
    only_the_registry_changed(gce)?;
    let installed = gce
        .extensions_new
        .iter()
        .find(|(kind, _)| *kind == ROLE_REGISTRY_EXTENSION_TYPE)
        .ok_or(Denial::GroupContextChanged)?;
    let reg_new = Registry::decode(&installed.1).map_err(Denial::RegistrySyntax)?;

    // V8: a commit that changes the committer's key carries the cleanup and
    // nothing else.
    if commit.committer_key_changed && (!commit.added.is_empty() || reg_new != base) {
        return Err(Denial::KeyChangeCarriesMore);
    }

    // V5.
    let added_any = validate_registry_diff(pre, commit, &before, &base, &reg_new)?;

    // The closing check of V5: every entry of the new registry has to hold at
    // the next epoch. I1 and I2 are checked, not deduced — the rules above
    // judge one edit at a time and would let a combination through.
    let post = GroupState {
        group_id: pre.group_id,
        binding: pre.binding,
        registry: &reg_new,
        leaf_keys: &commit.keys_post,
        epoch: pre.epoch + 1,
    };
    let after = roles(&post);
    // The co-owner ceiling counts the seats `F` gives, not the role bytes: a
    // link of the chain that is not the heir's holds no seat.
    if added_any && after.co_owners().len() > MAX_CO_OWNERS {
        return Err(Denial::TooManyCoOwners);
    }
    if reg_new
        .entries()
        .iter()
        .any(|entry| !after.is_effective(entry))
    {
        return Err(Denial::EntryNotEffective);
    }
    Ok(reg_new)
}

/// V1: every extension other than the registry is there, byte for byte, and
/// no type was added or dropped.
fn only_the_registry_changed(gce: &GceFacts) -> Result<(), Denial> {
    let kinds =
        |list: &[(u16, Vec<u8>)]| -> BTreeSet<u16> { list.iter().map(|(kind, _)| *kind).collect() };
    if kinds(&gce.extensions_pre) != kinds(&gce.extensions_new) {
        return Err(Denial::GroupContextChanged);
    }
    for (kind, payload) in &gce.extensions_pre {
        if *kind == ROLE_REGISTRY_EXTENSION_TYPE {
            continue;
        }
        let unchanged = gce
            .extensions_new
            .iter()
            .any(|(other, bytes)| other == kind && bytes == payload);
        if !unchanged {
            return Err(Denial::GroupContextChanged);
        }
    }
    Ok(())
}

/// V5: what the committer may have changed between the cleaned-up registry
/// and the one he installs. Returns whether he added anything, which is when
/// the ceilings apply.
fn validate_registry_diff(
    pre: &GroupState<'_>,
    commit: &CommitFacts,
    before: &Roles,
    base: &Registry,
    reg_new: &Registry,
) -> Result<bool, Denial> {
    let committer = commit.committer_key;
    let root = before.root();
    let committer_is_root = root.is_some_and(|key| key == committer);
    let committer_is_owner = before.role_of_key(&committer) == EffectiveRole::Owner;
    let unchanged = |entry: &Entry, registry: &Registry| {
        registry
            .get(&entry.subject_key)
            .is_some_and(|other| other == entry)
    };

    // Dropped entries. A subject whose entry changed counts as dropped and
    // added again, which is what a role change is.
    let mut dropped_co_owners: Vec<SigningKey> = Vec::new();
    for entry in base.entries() {
        if unchanged(entry, reg_new) {
            continue;
        }
        let allowed = match entry.role_kind() {
            // Demotion by the root, or resignation. A co-owner does not
            // demote a co-owner (decision 6), and the heir entry is a
            // co-owner entry.
            Some(EntryRole::Owner | EntryRole::Heir) => {
                committer_is_root || committer == entry.subject_key
            }
            // Decision 9: his own admin, or the root's; never another
            // co-owner's.
            Some(EntryRole::Admin) => {
                committer_is_root
                    || committer == entry.subject_key
                    || (committer_is_owner
                        && (entry.issuer_key == committer
                            || root.is_some_and(|key| key == entry.issuer_key)))
            }
            // An entry this build cannot read is the root's to sweep.
            None => committer_is_root,
        };
        if !allowed {
            return Err(Denial::UnauthorizedRemoval);
        }
        if matches!(entry.role_kind(), Some(EntryRole::Owner | EntryRole::Heir)) {
            dropped_co_owners.push(entry.subject_key);
        }
    }

    // The cascade of V3, restated over the registry the commit installs:
    // dropping a co-owner takes the admins he issued with him.
    if reg_new
        .entries()
        .iter()
        .any(|entry| entry.role == ROLE_BYTE_ADMIN && dropped_co_owners.contains(&entry.issuer_key))
    {
        return Err(Denial::CascadeIncomplete);
    }

    // Added entries.
    let mut added_any = false;
    for entry in reg_new.entries() {
        if unchanged(entry, base) {
            continue;
        }
        added_any = true;
        if entry.since != pre.epoch || entry.issuer_key != committer {
            return Err(Denial::EntryNotFresh);
        }
        let allowed = match entry.role_kind() {
            Some(EntryRole::Owner | EntryRole::Heir) => committer_is_root,
            Some(EntryRole::Admin) => committer_is_owner,
            None => false,
        };
        if !allowed {
            return Err(Denial::UnauthorizedAddition);
        }
        if !commit.keys_post.contains(&entry.subject_key) {
            return Err(Denial::EntryNotEffective);
        }
    }

    // The ceilings ride on additions only, so that a registry written by a
    // build with other ceilings can still be cleaned up.
    // The co-owner ceiling needs the state after the commit and is checked
    // by the caller.
    if added_any {
        let links: Vec<&Entry> = reg_new
            .entries()
            .iter()
            .filter(|entry| entry.role == ROLE_BYTE_HEIR)
            .collect();
        if links.iter().enumerate().any(|(at, link)| {
            links[at + 1..]
                .iter()
                .any(|o| o.issuer_key == link.issuer_key)
        }) {
            return Err(Denial::TooManyHeirs);
        }
        if links.len() > MAX_HEIR_CHAIN_DEPTH {
            return Err(Denial::HeirChainTooDeep);
        }
        if reg_new.entries().len() > MAX_ROLE_REGISTRY_ENTRIES {
            return Err(Denial::TooManyEntries);
        }
    }
    Ok(added_any)
}

/// The mechanical cleanup of design §5.2 (V3), over the leaves the commit
/// leaves behind: entries whose subject has no leaf, and then the admins
/// issued by co-owners dropped in that first step.
///
/// A heir entry whose subject is gone stays while the subject issued a heir
/// entry that stays: the next link is verified against him (design §13.3,
/// OQ3). Once nothing hangs off the chain, it goes link by link.
pub fn cleanup(registry: &Registry, leaf_keys_post: &BTreeSet<SigningKey>) -> Registry {
    let mut kept: Vec<Entry> = registry
        .entries()
        .iter()
        .filter(|entry| entry.role == ROLE_BYTE_HEIR || leaf_keys_post.contains(&entry.subject_key))
        .copied()
        .collect();
    loop {
        let issuers: BTreeSet<SigningKey> = kept
            .iter()
            .filter(|entry| entry.role == ROLE_BYTE_HEIR)
            .map(|entry| entry.issuer_key)
            .collect();
        let before = kept.len();
        kept.retain(|entry| {
            leaf_keys_post.contains(&entry.subject_key) || issuers.contains(&entry.subject_key)
        });
        if kept.len() == before {
            break;
        }
    }
    let dropped_co_owners: Vec<SigningKey> = registry
        .entries()
        .iter()
        .filter(|entry| matches!(entry.role_kind(), Some(EntryRole::Owner | EntryRole::Heir)))
        .filter(|entry| !kept.contains(entry))
        .map(|entry| entry.subject_key)
        .collect();
    kept.retain(|entry| {
        !(entry.role == ROLE_BYTE_ADMIN && dropped_co_owners.contains(&entry.issuer_key))
    });
    Registry { entries: kept }
}

/// Checks the issuer's signature over an heir entry.
fn heir_signature_holds(entry: &Entry, group_id: &[u8], issuer_key: &SigningKey) -> bool {
    let Some(signature) = entry.signature else {
        return false;
    };
    OpenMlsRustCrypto::default()
        .crypto()
        .verify_signature(
            SignatureScheme::ED25519,
            &entry.signed_message(group_id),
            issuer_key,
            &signature,
        )
        .is_ok()
}
