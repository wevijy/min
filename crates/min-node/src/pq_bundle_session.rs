// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A3b: pulling the peer's PQ bundle over an established Link.
//!
//! A3a provided the codec and self-check of the bundle (`min_ratchet::pq_bundle`), but not one
//! byte on the wire. Here is the wiring: **request → response as a Resource → binding
//! of the verified key to the peer's record**.
//!
//! ## Shape of the exchange
//!
//! ```text
//! Alice                                            Bob
//!   │  LinkRequest ──────────────────────────────────▶   classic Link
//!   │  ◀──────────────────────────────────── LinkProof   (X25519+Ed25519)
//!   │  request 27 B, ctx = CONTEXT_PQ_BUNDLE_REQ ────▶   "give part A of address X"
//!   │  ◀──────────────── part A, 1964 B as a Resource   (chunks + ARQ)
//!   │  verify against address X (S8c) → persist
//!   │  request 27 B "give part B" ──────────────────▶   S4: at once, while the Link lives
//!   │  ◀──────────────── part B, 5003 B as a Resource     offline pre-key
//! ```
//!
//! Requests and responses travel on DIFFERENT paths on purpose: 27 B fit into one
//! Link packet, thousands of bytes of key material do not (on BLE that is 39 fragments, and
//! losing any one of them would kill the whole transfer; A3 cures exactly this). `min-resource`
//! (R0..R4d) already gives chunks with retries on top of a Link, so we add no new transport
//! subsystem.
//!
//! ## Why this is safe without additional authentication of the Link
//!
//! The bundle is self-verifying: `verify` recomputes the address from the sent ML-DSA key
//! and compares it with the one **named by the verifier**. So a foreign
//! key material cannot be slipped in, neither from a Link to another peer nor via a MITM —
//! rejection comes from the address binding, not from trust in the channel. Hence also
//! the state structure: [`BundlePull`] remembers WHOSE bundle we await on this
//! link_id, and without this memory there is simply nothing to accept the response with.
//!
//! ## When the pull starts (A4)
//!
//! A3b provided the mechanism and an explicit command (`NodeCommand::RequestPqBundle`); A4
//! added the trigger — [`pq_readiness`]. One rule for both sides: **secure-
//! session only with a VERIFIED identity**, and an unverified one is a reason to pull
//! the bundle, not to refuse.
//!
//! - **Sender** — `node::begin_secure_establish`: before raising a session we ask
//!   the readiness of the addressee; `NeedsBundle` ⇒ the pull first, the handshake
//!   after a successful check (resume on `PqBundleBound`).
//! - **Responder** — the ratchet-packet arm in `node_loop`: `BUNDLE_REQUEST`
//!   names the initiator's address, and this is the first moment when we know WHO is
//!   talking to us. An unverified identity ⇒ we drop `PendingResponder`, pull the bundle and
//!   do not answer; a repeated request (SIM-FIND-6, ~1 s) will find us ready.
//!
//! The second half is not symmetry for its own sake: the signature of an incoming
//! message is checked
//! via `min_lxmf::lxmf_source_hash`, which is derived from the FULL identity
//! of the sender. A core-only peer cannot recompute it ⇒ `verified = false` ⇒ SEC-5
//! strips the body, and the message arrives empty.

use std::time::Duration;

use min_crypto::rendezvous::{card_commitment, CARD_COMMITMENT_LEN, RENDEZVOUS_SECRET_LEN};
use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_path::{PathEntry, PathTable};
use min_ratchet::pair_secret::PAIR_CLOCK_SKEW_SECS;
use min_ratchet::pq_bundle::{
    encode_split_bundle_request, PqBundleCached, PqBundleError, PqBundlePartA, PqBundlePartB,
    PqBundleWant, SignedPrekey, FRESHNESS_LEN, PQ_BUNDLE_PART_A_PREFIX, PQ_BUNDLE_PART_A_WIRE_LEN,
    PQ_BUNDLE_PART_B_PREFIX, PQ_BUNDLE_PART_B_WIRE_LEN,
};
use min_ratchet::prekey_rotation::{
    OfflinePrekeyStore, PrekeyPublic, PrekeyStoreError, RotationOutcome, PREKEY_GRACE_SECS,
    PREKEY_ROTATION_PERIOD_SECS,
};
use min_store::known_dest::PeerPrekey;
use thiserror::Error;
use tracing::{info, warn};

use crate::events::LinkRole;

/// How long one pull attempt lives **without signs of life**. One window for
/// both phases: from outside it is one operation "get the peer's keys", and splitting it
/// into two timers would mean lying about two different failures where the outcome is one —
/// there are no keys.
///
/// 30 s covers the LP (10 s in the [`crate::node`] timers) plus the transfer of ~6.9 KB
/// as a Resource with retries on a slow link.
///
/// `SIM-FIND-13-S3`: the countdown runs from the last PROGRESS, not from the start. The former
/// wall by `created_at` killed a transfer that was steadily going: a measurement of the same
/// scene gave 60 such deaths per run at an average assembly of 34% — and
/// the next attempt started the same 17 parts from zero. Waiting for silence
/// is self-limiting: the Resource's ARQ gives up by itself after `MAX_RETRIES` windows, and
/// then silence arrives naturally.
pub const PQ_BUNDLE_PULL_TTL: Duration = Duration::from_secs(30);

/// `SIM-FIND-13-S3`: a hard lifetime ceiling for one attempt — in case
/// "progress" keeps going while the assembly does not converge (corrupt parts, a malicious peer
/// sending bytes endlessly). Without a ceiling an attempt by silence never expires,
/// and the pull slot for this peer stays occupied (idempotence
/// `initiate_bundle_pull`).
///
/// 120 s = 4 windows: a trial run of the TTL up to this value (A5, before S1/S2) gave
/// −30..45% of frames, so the price of such a tail is already measured and acceptable.
pub const PQ_BUNDLE_PULL_HARD_TTL: Duration = Duration::from_secs(120);

/// `BUNDLE-B-LAZY-PULL`: **why** we pull the bundle — and therefore whether we need
/// part B.
///
/// The discriminator is not cosmetic: the offline envelope is sealed by the SENDER, and
/// the only consumer of the stored pre-key is `offline_target`
/// (`known_dest_prekey`). A side that needs the bundle only to check
/// the signature of an incoming message (`lxmf_source_hash` is derived from the full
/// identity) does not
/// use the pre-key by a single byte — and before this fix it paid for it
/// [`min_ratchet::pq_bundle::PQ_BUNDLE_PART_B_WIRE_LEN`] = 5003 B for every
/// acquaintance.
///
/// The argument is mandatory at the [`crate::node`] call sites on purpose: let a new pull site
/// be enumerated by the compiler, not by a reviewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullIntent {
    /// We are going to WRITE to THIS peer: sending, a group invite,
    /// a held queue, an explicit add to contacts. The pre-key will be needed
    /// when it goes offline — and it can be pulled only while it is here.
    ToSend,
    /// We need only its identity — to verify the signature of a packet already arrived
    /// from it. Part B does not take part in this role.
    ToVerify,
}

/// One running bundle pull, keyed by `link_id` in `node_loop`.
pub struct BundlePull {
    /// Whose bundle we await. This address will be named in `PqBundle::verify` —
    /// the API does not allow accepting "a bundle at all".
    pub peer: [u8; ADDRESS_LEN],
    /// Which part the FIRST request of this pull asks for. `Verify` — the usual path
    /// of first contact (part A, then part B behind the gate); `Prekey` — catching up
    /// the pre-key of a peer whose identity is already verified (`BUNDLE-B-LAZY-PULL`:
    /// the responder learned the identity without part B, and later decided to write itself).
    pub want: PqBundleWant,
    /// When the pull started; [`PQ_BUNDLE_PULL_HARD_TTL`] runs from it.
    pub created_at: tokio::time::Instant,
    /// Where the pull stands.
    pub phase: BundlePullPhase,
    /// ANNOUNCE-A5: the saved pull `LinkRequest` — so it is re-sent on
    /// the announce of a returning peer (SIM-FIND-9 for ratchet-LR, here the same
    /// for the pull LR). Before A5 the path was rare and lived without a re-send;
    /// after the merge EVERY first contact starts with it, and a lost LR costs
    /// a whole window of [`PQ_BUNDLE_PULL_TTL`] silence.
    pub lr_wire: Vec<u8>,
    /// TASK-170 §3.0: the challenge every request of this pull carries. Fixed
    /// for the whole pull (it lives inside `req_wire` and repeats with it);
    /// the owner answering about itself puts it into part B's `freshness`.
    pub challenge: [u8; FRESHNESS_LEN],
    /// When `lr_wire` last went onto the air.
    pub last_lr_sent: tokio::time::Instant,
    /// `SIM-FIND-13-S3`: when the last byte of a response (ADV or part) arrived
    /// for this pull. The countdown is taken from it, not from `created_at`,
    /// [`PQ_BUNDLE_PULL_TTL`].
    pub last_progress: tokio::time::Instant,
    /// TASK-170 §3.0 "what is kept": part A as this pull bound it, so part B
    /// completes a bundle for the cache. `None` on a pull that asked part B
    /// alone: part A came earlier and its bytes were not kept.
    pub part_a: Option<Vec<u8>>,
}

/// Phase of the pull. Mirror of `PathPhase` in [`crate::node`]: the state lives in
/// a variant, not in a pair of mutually exclusive fields.
pub enum BundlePullPhase {
    /// LR sent, awaiting a `LinkProof` with our `link_id`.
    AwaitingLinkProof(Box<crate::link::initiator::PendingLink>),
    /// Link established, request sent, awaiting a Resource with the bundle.
    ///
    /// `SIM-FIND-13-S3`: the request is kept in order to repeat it. It weighs 26 B and
    /// was ONE-SHOT: its loss cost a whole window of [`PQ_BUNDLE_PULL_TTL`]
    /// silence, and then the whole pull again (measurement: 23% of sent requests did not
    /// arrive). The same class as SIM-FIND-6 for LR and `kp_req` in A5.
    AwaitingBundle {
        /// The request packet, kept to repeat it.
        req_wire: Vec<u8>,
        /// When `req_wire` last went onto the air.
        last_req_sent: tokio::time::Instant,
        /// Repeats of `req_wire` so far; the retransmit backoff grows with it.
        attempts: u32,
    },
}

impl BundlePull {
    /// The attempt is dead: either silence longer than [`PQ_BUNDLE_PULL_TTL`], or life
    /// longer than [`PQ_BUNDLE_PULL_HARD_TTL`] (see the constants' docs).
    pub fn expired(&self, now: tokio::time::Instant) -> bool {
        now.saturating_duration_since(self.last_progress) >= PQ_BUNDLE_PULL_TTL
            || now.saturating_duration_since(self.created_at) >= PQ_BUNDLE_PULL_HARD_TTL
    }

    /// Response bytes arrived — shift the silence reference point.
    pub fn note_progress(&mut self, now: tokio::time::Instant) {
        self.last_progress = now;
    }
}

/// ANNOUNCE-A4: what we know about a peer before we encrypt the body for it.
///
/// It distinguishes not "record present / absent" but **whether the identity is verified**. After
/// the merge (A5) a contact card stops being self-sufficient: it cannot be recomputed into
/// an address, because the ML-DSA key is not in it — so the core keys from it are
/// an unverified hint "there is a path to such an address". The verification is closed by
/// the bundle (S8c), and until then a secure session must not be raised.
pub enum PqReadiness {
    /// The address is recomputed from the known keys ⇒ the identity is proven.
    Bound(PublicIdentity),
    /// We know only the core keys. The bundle is needed; a `PublicIdentity` inside is fit
    /// for the classic Link over which we will request it.
    NeedsBundle(PublicIdentity),
    /// Nothing is known about the peer — first the path (`PathRequest`).
    Unknown,
}

/// Decide [`PqReadiness`] from both places where the peer's identity lives: the in-RAM
/// `PathTable` and the `known_destinations` row on disk.
///
/// `bound` is a proven property, not a cache state: if a verified record
/// is found anywhere at all, the peer is verified. The order (RAM, then disk) matters
/// only for the core-only branch, where the fresher one is RAM.
pub fn pq_readiness(
    dest: &[u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
) -> PqReadiness {
    let (from_ram, from_disk) = lookup_identity(dest, path_table, Some(store));
    if let Some(id) = bound_of(&from_ram, &from_disk) {
        return PqReadiness::Bound(id);
    }
    match from_ram.or(from_disk) {
        Some(core) => PqReadiness::NeedsBundle(core),
        None => PqReadiness::Unknown,
    }
}

/// ANNOUNCE-A5: the peer's verified (bound) identity, if we already have it.
///
/// A separate entry point from [`pq_readiness`] is needed by announce reception: there the question
/// is not "are we ready to encrypt" but "is there anything to verify the address in the card".
/// `store` is optional — announce reception works without storage too (CLI mode
/// without persist), then the single authority is the in-RAM one.
pub fn bound_identity(
    dest: &[u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: Option<&min_store::Store>,
) -> Option<PublicIdentity> {
    let (from_ram, from_disk) = lookup_identity(dest, path_table, store);
    bound_of(&from_ram, &from_disk)
}

/// Rule E of `LINK-PQ-UPGRADE` (§5.4): the cores this node holds for `dest`.
/// The proved identity's core when there is one; otherwise every core-only
/// core, RAM and disk. An extra core only withholds a stamp exception, so an
/// error here goes to the safe side.
pub fn peer_cores(
    dest: &[u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: Option<&min_store::Store>,
) -> Vec<[u8; 64]> {
    let (from_ram, from_disk) = lookup_identity(dest, path_table, store);
    if let Some(id) = bound_of(&from_ram, &from_disk) {
        return vec![id.to_bytes()];
    }
    [from_ram, from_disk]
        .into_iter()
        .flatten()
        .map(|id| id.to_bytes())
        .collect()
}

/// Both places where the peer's identity lives: the in-RAM `PathTable` and the
/// `known_destinations` row. One derivation for two consumers — otherwise the rule
/// "verified anywhere = verified" would exist as two copies.
fn lookup_identity(
    dest: &[u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: Option<&min_store::Store>,
) -> (Option<PublicIdentity>, Option<PublicIdentity>) {
    let from_ram = path_table.get(dest).map(|e| e.public_identity.clone());
    (from_ram, identity_on_disk(dest, store))
}

/// The disk half of [`lookup_identity`] — as a separate function, so that
/// a disk-only caller does not rewrite the row parsing as a third copy.
fn identity_on_disk(
    dest: &[u8; ADDRESS_LEN],
    store: Option<&min_store::Store>,
) -> Option<PublicIdentity> {
    store
        .and_then(|s| {
            s.known_dest_get(*dest)
                .inspect_err(
                    |e| warn!(error = %e, "known_dest unreadable, peer treated as unknown"),
                )
                .ok()
                .flatten()
        })
        .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
}

/// The same rule as [`bound_identity`], but over ONE disk — for
/// callers outside `node_loop` (FFI), for which the in-RAM `PathTable` is unavailable.
///
/// **There is no weakening, and this is verified by the code, not assumed:** a bound identity
/// reaches disk in `bind_bundle_part_a` BEFORE it reaches the table
/// (`known_dest_upsert` comes before `path_table.seed`), while a warm start, conversely,
/// seeds the table from disk (`handlers::warm_path_table`). The disk is the same
/// authority, not a subset of it "just in case".
///
/// A miss here means "the peer is unknown" and must lead to a REFUSAL of trust, and
/// not to its release: the caller has no right to collapse `None` into "ok".
pub fn bound_identity_on_disk(
    dest: &[u8; ADDRESS_LEN],
    store: &min_store::Store,
) -> Option<PublicIdentity> {
    bound_of(&None, &identity_on_disk(dest, Some(store)))
}

fn bound_of(
    from_ram: &Option<PublicIdentity>,
    from_disk: &Option<PublicIdentity>,
) -> Option<PublicIdentity> {
    from_ram
        .as_ref()
        .filter(|id| id.is_pq_bound())
        .or_else(|| from_disk.as_ref().filter(|id| id.is_pq_bound()))
        .cloned()
}

// ─────────── SIM-FIND-13 S4: the same seam, but per part ───────────
//
// Codec and motivation — `min_ratchet::pq_bundle`. Here is only the node half:
// how to recognise a part on reception, how to ask for it and where to put it.
//
// The order is set not by convenience but by WHEN each half is needed: part A
// makes the address verifiable and is needed RIGHT NOW (without it no session can be raised),
// part B is needed only when the addressee goes offline — but it can be pulled
// only from a PRESENT peer. Hence "A at once, B in the background while the Link
// is still alive", not "B on demand".

/// Is this the payload of an assembled Resource with part A? The tag **plus** the exact length —
/// for the same reasons as [`is_pq_bundle_part_a_payload`].
pub fn is_pq_bundle_part_a_payload(raw: &[u8]) -> bool {
    raw.len() == PQ_BUNDLE_PART_A_WIRE_LEN && raw.first() == Some(&PQ_BUNDLE_PART_A_PREFIX)
}

/// Is this the payload of an assembled Resource with part B?
pub fn is_pq_bundle_part_b_payload(raw: &[u8]) -> bool {
    raw.len() == PQ_BUNDLE_PART_B_WIRE_LEN && raw.first() == Some(&PQ_BUNDLE_PART_B_PREFIX)
}

/// Seal a request for a bundle part: it names which part is asked for and
/// carries the pull challenge (TASK-170 §3.0).
pub fn seal_split_request(
    wanted: &[u8; ADDRESS_LEN],
    want: PqBundleWant,
    challenge: &[u8; FRESHNESS_LEN],
    link_id: &[u8; 16],
    role: LinkRole,
    link_key: &[u8; 64],
) -> Vec<u8> {
    min_crypto::seal_link(
        link_key,
        link_id,
        role.tx_dir(),
        min_packet::CONTEXT_PQ_BUNDLE_REQ,
        0,
        &encode_split_bundle_request(wanted, want, challenge),
    )
}

/// A fresh challenge for one bundle pull: random bytes only, so the owner's
/// answer carrying it cannot have been issued before the request.
pub fn new_pull_challenge() -> [u8; FRESHNESS_LEN] {
    let mut challenge = [0u8; FRESHNESS_LEN];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut challenge);
    challenge
}

/// Build part A ABOUT ITSELF. It has no signatures — neither RNG nor clock is needed.
pub fn build_own_part_a(me: &PrivateIdentity, my_dest: &Destination) -> Vec<u8> {
    PqBundlePartA::build(me, my_dest).to_bytes()
}

/// `PROP-PEER-KEY-FROM-BUNDLE`: which of this node's own destinations a bundle
/// request names, if that destination answers the part asked for.
///
/// The delivery address answers both parts. The propagation address answers
/// part A only (decision 2026-09-19, F7): part A is how a peer node or a
/// client proves this node's key before talking to its store, and the part is
/// built with the propagation destination's `name_hash`, so it verifies against
/// that address and no other. Part B is not served there: offline envelopes are
/// sealed to delivery addresses, so a prekey signed for the propagation address
/// would have no consumer.
///
/// `None`: not our address, or part B asked of the propagation address — the
/// request is ignored, as a request for a foreign address always was.
pub fn own_bundle_dest<'a>(
    wanted: &[u8; ADDRESS_LEN],
    want: PqBundleWant,
    delivery: &'a Destination,
    propagation: Option<&'a Destination>,
) -> Option<&'a Destination> {
    if wanted == &delivery.hash {
        return Some(delivery);
    }
    propagation.filter(|p| &p.hash == wanted && want == PqBundleWant::Verify)
}

/// `PROP-PEER-KEY-FROM-BUNDLE`, requesting side: does `peer` answer part B at
/// all? Not when it is the propagation address of the identity it has just
/// proved — [`own_bundle_dest`] answers part A only there. A part B request to
/// it would go unanswered: the pull would repeat it, wait out
/// [`PQ_BUNDLE_PULL_TTL`] and report `PqBundleFailed` after a bind that
/// succeeded.
pub fn serves_prekey(peer: &[u8; ADDRESS_LEN], proved: &PublicIdentity) -> bool {
    crate::propagation::peer::propagation_dest_of(proved).as_ref() != Some(peer)
}

/// HKDF info of [`pull_freshness`].
const PULL_FRESHNESS_LABEL: &[u8] = b"min/pq-bundle/pull-freshness/v1";

/// The `freshness` of a part B served for a pull with `challenge`.
///
/// Not the challenge itself: the asker chooses the challenge, and a part B
/// signed over a value of the asker's choice would be signed over a contact
/// card's commitment as readily (TASK-595: `card_commitment` sits in
/// the same field), letting anyone who can reach the owner mint its cards.
/// Through the keyed hash the asker still recognises its own pull and can
/// aim the field at nothing.
pub fn pull_freshness(challenge: &[u8; FRESHNESS_LEN]) -> [u8; FRESHNESS_LEN] {
    *min_crypto::hkdf_kdf::derive_array::<FRESHNESS_LEN>(challenge, None, PULL_FRESHNESS_LABEL)
}

/// Build part B ABOUT ITSELF. The caller provides `freshness` — as with the monolith.
/// A value an outsider chose goes through [`pull_freshness`] first.
///
/// `PREKEY-ROTATION` S2: part B carries the signed prekey `spk` (normally
/// [`OfflinePrekeyStore::current`]), not a key derived from the identity seed.
pub fn build_own_part_b(
    me: &PrivateIdentity,
    my_dest: &Destination,
    spk: &PrekeyPublic,
    freshness: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    PqBundlePartB::build(me, my_dest, spk, freshness).to_bytes()
}

// ─────────── PREKEY-ROTATION S2: own slots on the node ───────────

/// Why this node's own offline prekey slots could not be loaded.
#[derive(Debug, Error)]
pub enum OwnPrekeysError {
    /// The store failed to read or write the sidecar.
    #[error("own prekey slots: store: {0}")]
    Store(#[from] min_store::StoreError),
    /// The saved slots did not decode.
    #[error("own prekey slots: {0}")]
    Format(#[from] PrekeyStoreError),
}

/// Load this node's own offline prekey slots from the store's sidecar. When
/// none were saved yet, issue the first epoch at `now_secs` and persist it
/// before returning, so that a key handed out is a key that survives restart.
/// Never rotates: the caller decides whether it owns rotation
/// ([`boot_own_prekeys`] does; a reader beside a running node must not).
///
/// `PREKEY-ROTATION` S3: the first-epoch creation is race-safe against a
/// concurrent caller doing the same thing for the same store path (FFI's
/// `intro_card_export` vs. the node loop's own boot both call this before
/// either has claimed the sidecar). [`min_store::Store::own_prekeys_save_new`]
/// only writes if the file is still absent; the loser re-reads and adopts the
/// winner's epoch instead of handing out a key that was never the one
/// persisted.
pub fn load_own_prekeys(
    store: &min_store::Store,
    now_secs: u64,
) -> Result<OfflinePrekeyStore, OwnPrekeysError> {
    if let Some(bytes) = store.own_prekeys_load()? {
        return Ok(OfflinePrekeyStore::from_bytes(&bytes)?);
    }
    let fresh = OfflinePrekeyStore::new(now_secs);
    if store.own_prekeys_save_new(&fresh.to_bytes())? {
        return Ok(fresh);
    }
    // Lost the race: someone else created the sidecar between our `load` and
    // our `save_new`. Their epoch is the durable one — use it.
    match store.own_prekeys_load()? {
        Some(bytes) => Ok(OfflinePrekeyStore::from_bytes(&bytes)?),
        None => Ok(fresh), // the winner's file vanished again — fall back to ours
    }
}

/// Node boot: load the slots, rotate if the current epoch is due, persist.
/// The flag is `true` when the slots returned live in memory only — the
/// store was locked or the save failed — and [`settle_own_prekeys`] owes
/// them to the sidecar.
///
/// A sidecar that does not load (sealed under another DEK, corrupt) cannot
/// open anything under this store, so it is replaced by a fresh first epoch;
/// envelopes sealed to the seed-derived epoch 0 still open (decrypt-only).
/// A locked store hides the sidecar the same way, but there the fresh epoch
/// is laid over it on unlock instead of replacing it.
pub fn boot_own_prekeys(store: &min_store::Store, now_secs: u64) -> (OfflinePrekeyStore, bool) {
    let mut unsaved = false;
    let mut own = match load_own_prekeys(store, now_secs) {
        Ok(own) => own,
        Err(e) => {
            warn!(error = %e, "PREKEY-ROTATION: own prekey slots unreadable — issuing a fresh epoch");
            let fresh = OfflinePrekeyStore::new(now_secs);
            if let Err(e) = store.own_prekeys_save(&fresh.to_bytes()) {
                warn!(error = %e, "PREKEY-ROTATION: fresh prekey slots not persisted");
                unsaved = true;
            }
            fresh
        }
    };
    rotate_own_prekeys(&mut own, store, now_secs);
    (own, unsaved)
}

/// TASK-170 step 4г (§7.3 "dead SPK"): slots that live in memory only — a
/// fresh epoch issued while the store was locked — go to the sidecar once it
/// is writable, laid over whatever the sidecar holds
/// ([`OfflinePrekeyStore::laid_over`]) rather than replacing it, since
/// envelopes in flight were sealed to those slots. A sidecar that does not
/// load is replaced, as at boot. `true` when the slots are on disk now; on
/// `false` the store is still locked or the save failed, and `own` is as it
/// was.
pub fn settle_own_prekeys(
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
) -> bool {
    if store.is_locked() {
        return false;
    }
    let memory = match OfflinePrekeyStore::from_bytes(&own.to_bytes()) {
        Ok(memory) => memory,
        Err(e) => {
            warn!(error = %e, "PREKEY-ROTATION: own prekey slots do not round-trip");
            return false;
        }
    };
    let merged = match load_own_prekeys(store, now_secs) {
        Ok(disk) => memory.laid_over(disk),
        Err(e) => {
            warn!(error = %e, "PREKEY-ROTATION: sidecar unreadable on settling — replaced");
            memory
        }
    };
    if let Err(e) = store.own_prekeys_save(&merged.to_bytes()) {
        warn!(error = %e, "PREKEY-ROTATION: in-memory prekey slots still not persisted");
        return false;
    }
    info!(
        epochs = merged.live_epoch_count(),
        "PREKEY-ROTATION: epoch issued while locked persisted over the sidecar"
    );
    *own = merged;
    true
}

/// Rotate (and prune) the node's own slots if due, committing the change only
/// once it is persisted. A rotation kept in RAM alone would hand out a key that
/// the next restart forgets, so while the store is locked, or when the save
/// fails, the slots stay as they were and the returned outcome is empty.
///
/// `PREKEY-ROTATION` S3: this is also the whole policy for "a slot past its
/// window while the DEK is locked" — for this function; the node's tick
/// rotates in memory instead (TASK-221, [`rotate_own_prekeys_on_tick`]),
/// since the sender's rule now refuses an SPK past its life. A locked store neither rotates NOR
/// prunes (both happen together, gated by the same check above), so the
/// overdue epoch simply stays exactly as it was: still served in part B
/// ([`serve_own_part_b`] calls this first, then signs `own.current()`
/// regardless of whether it just rotated), and still live for trial-open
/// ([`OfflinePrekeyStore::open_offline_envelope`] does not consult
/// `valid_until` either — presence in `slots` is the only gate). Nothing
/// anywhere compares a `valid_until` against wall-clock `now` before sealing
/// or opening (`grep valid_until` turns up only the signed wire field and its
/// round-trip, never a staleness check), so a sender who seals against an
/// epoch that is overdue-but-not-yet-pruned always succeeds, and the locked
/// node can still open it — the private half is in RAM, independent of the
/// DEK. The cost is silent: forward secrecy stops advancing for as long as
/// the device stays locked, resuming on unlock (the node loop runs this on
/// `DekUnlock`, step 4г, as well as on boot and tick). This
/// is the considered choice, not a gap — an enforced expiry would trade a
/// benign FS pause for actual delivery failures, the same regression already
/// rejected once for `ONBOARD-1-NFC` (`PREKEY-ROTATION`: "a cutoff today
/// would reject cards with a live key — a pure regression").
pub fn rotate_own_prekeys(
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
) -> RotationOutcome {
    if store.is_locked() {
        return RotationOutcome::default();
    }
    let mut next = match OfflinePrekeyStore::from_bytes(&own.to_bytes()) {
        Ok(next) => next,
        Err(e) => {
            warn!(error = %e, "PREKEY-ROTATION: own prekey slots do not round-trip");
            return RotationOutcome::default();
        }
    };
    let outcome = next.rotate_if_due(now_secs);
    if !outcome.rotated() && outcome.pruned.is_empty() {
        return outcome;
    }
    if let Err(e) = store.own_prekeys_save(&next.to_bytes()) {
        warn!(error = %e, "PREKEY-ROTATION: rotation not persisted — keeping the current epoch");
        return RotationOutcome::default();
    }
    *own = next;
    outcome
}

/// TASK-221: the rotation tick. On an open store it rotates as
/// [`rotate_own_prekeys`] does. On a locked one it rotates in memory and
/// sets `unsaved`, so [`settle_own_prekeys`] lays the slots over the sidecar
/// on unlock: a node locked past the life of its prekey still hands out one
/// that carries a new pair. Serving part B does not do this — it has no
/// `unsaved` to set — so the tick alone rotates while locked.
pub fn rotate_own_prekeys_on_tick(
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
    unsaved: &mut bool,
) -> RotationOutcome {
    if !store.is_locked() {
        return rotate_own_prekeys(own, store, now_secs);
    }
    let outcome = own.rotate_if_due(now_secs);
    if outcome.rotated() || !outcome.pruned.is_empty() {
        *unsaved = true;
    }
    outcome
}

/// Serve part B about ourselves: rotate first if the current epoch is due, then
/// sign the current epoch's key. Part B is the only way a sender learns the
/// key, so it must never carry an epoch that has already been retired.
/// `challenge` is the asker's; the part carries [`pull_freshness`] of it.
pub fn serve_own_part_b(
    me: &PrivateIdentity,
    my_dest: &Destination,
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
    challenge: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    rotate_own_prekeys(own, store, now_secs);
    build_own_part_b(me, my_dest, &own.current(), pull_freshness(&challenge))
}

/// TASK-170 §3.0: this node's own bundle as a cache answer (`0xC9`), so an
/// asker receives the owner and a cache through one path. Rotates first, as
/// [`serve_own_part_b`] does.
pub fn serve_own_cached(
    me: &PrivateIdentity,
    my_dest: &Destination,
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
    challenge: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    rotate_own_prekeys(own, store, now_secs);
    PqBundleCached {
        core_pub: me.public().to_bytes(),
        part_a: PqBundlePartA::build(me, my_dest),
        part_b: PqBundlePartB::build(me, my_dest, &own.current(), pull_freshness(&challenge)),
    }
    .to_bytes()
}

/// A verified signed prekey in its stored form.
fn stored_prekey(spk: &SignedPrekey) -> PeerPrekey {
    PeerPrekey {
        x25519_pub: spk.x25519_pub,
        mlkem_ek: spk.mlkem_ek.to_vec(),
        valid_until: spk.valid_until,
    }
}

/// Verify part A and bind the ML-DSA key to the peer's record.
///
/// **The pre-key of the existing row is kept.** This is not caution but a lesson
/// `ANNOUNCE-A2`: upsert overwrites the row entirely, and "the identity was bound"
/// has no right to erase an already received offline pre-key — otherwise part B,
/// having arrived before a repeated part A, would silently be lost.
///
/// Returns the identity the part proved, so the caller decides what follows
/// (part B or not, [`serves_prekey`]) by the keys just checked, not by a
/// re-read of the row.
pub fn bind_verified_part_a(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    path_table: &mut PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<PublicIdentity, BundleBindError> {
    let part_a = PqBundlePartA::from_bytes(raw).map_err(BundleBindError::Parse)?;

    let row = store
        .known_dest_get(peer)
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let path_entry = path_table.get(&peer).cloned();
    let core = path_entry
        .as_ref()
        .map(|e| e.public_identity.clone())
        .or_else(|| {
            row.as_ref()
                .and_then(|r| PublicIdentity::from_stored_bytes(&r.identity_pub).ok())
        })
        .ok_or_else(|| BundleBindError::UnknownPeer {
            peer: hex::encode(peer),
        })?;

    let bound = part_a
        .verify(&peer, &core)
        .map_err(BundleBindError::Verify)?;

    let (next_hop, hops) = match (&row, &path_entry) {
        (Some(r), _) => (r.next_hop, r.hops),
        (None, Some(e)) => (None, e.hops),
        (None, None) => (None, 0),
    };
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: peer,
            identity_pub: bound.stored_bytes(),
            next_hop,
            hops,
            last_seen_ms: now_ms,
            // Part A knows nothing about the pre-key — carry it over, do not zero it.
            prekey: row.as_ref().and_then(|r| r.prekey.clone()),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;

    if let Some(entry) = path_entry {
        path_table.seed(
            peer,
            PathEntry {
                public_identity: bound.clone(),
                ..entry
            },
        );
    }
    Ok(bound)
}

/// `hops` of a `known_destinations` row that carries an identity and no path.
/// Warm start (`handlers::warm_up_path_table`) seeds no route from such a row;
/// a peer's announce rewrites the path fields as it does for any row.
pub const NO_PATH_HOPS: u8 = u8::MAX;

/// `LINK-PQ-UPGRADE` §6.4 item 6: after M3, keep the hybrid identity the
/// upgrade proved for `dest`, the address M3 recomputed and the claim named.
///
/// Modelled on [`bind_verified_part_a`], with two differences the design names:
/// - the identity proves its own address, so there is no check against a
///   stored core — that check would refuse exactly the first contact;
/// - with neither a row nor a RAM entry the row is written with
///   [`NO_PATH_HOPS`], so that no false direct-neighbour path is seeded from
///   it (revision 5).
///
/// `next_hop`, `hops` and the prekey carry over from the row or the RAM entry
/// (`INSERT OR REPLACE` would erase them); `last_seen_ms` is now. A RAM entry
/// gets the same identity, replacing a forged core-only one.
pub fn bind_proved_identity(
    dest: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    path_table: &mut PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<(), BundleBindError> {
    let row = store
        .known_dest_get(dest)
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let path_entry = path_table.get(&dest).cloned();
    let (next_hop, hops) = match (&row, &path_entry) {
        (Some(r), _) => (r.next_hop, r.hops),
        (None, Some(e)) => (None, e.hops),
        (None, None) => (None, NO_PATH_HOPS),
    };
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: dest,
            identity_pub: identity.stored_bytes(),
            next_hop,
            hops,
            last_seen_ms: now_ms,
            prekey: row.as_ref().and_then(|r| r.prekey.clone()),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    if let Some(entry) = path_entry {
        path_table.seed(
            dest,
            PathEntry {
                public_identity: identity.clone(),
                ..entry
            },
        );
    }
    Ok(())
}

/// Verify part B and store the offline pre-key.
///
/// Requires an already bound identity (part A): the signature commits to the ML-DSA key,
/// and it can be taken from nowhere but `known_destinations`. If the peer is still
/// core-only — this is [`PqBundleError::PeerNotBound`], a separate refusal, not
/// "a bad signature".
///
/// TASK-170 §3.0 order: the signature, then the future ceiling (for any
/// source, the owner included), then forward-only against the held prekey.
/// Part B whose `freshness` is this pull's `challenge` was issued by the
/// owner after the request and replaces the held one whatever its
/// `valid_until`; any other part B with an older `valid_until` is refused and
/// with an equal one changes nothing.
pub fn bind_verified_part_b(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    challenge: &[u8; FRESHNESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<PartBBound, BundleBindError> {
    let part_b = PqBundlePartB::from_bytes(raw).map_err(BundleBindError::Parse)?;

    let row = store
        .known_dest_get(peer)
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let bound = bound_identity(&peer, path_table, Some(store))
        .ok_or(BundleBindError::Verify(PqBundleError::PeerNotBound))?;

    let prekey = part_b
        .verify(&peer, &bound)
        .map_err(BundleBindError::Verify)?;

    let now_secs = u64::try_from(now_ms / 1000).unwrap_or(0);
    let ceiling = part_b_ceiling(now_secs);
    if prekey.valid_until > ceiling {
        return Err(BundleBindError::Future {
            valid_until: prekey.valid_until,
            ceiling,
        });
    }
    let checked = PartBBound {
        identity: bound.clone(),
        valid_until: prekey.valid_until,
        from_owner: part_b.freshness == pull_freshness(challenge),
    };
    let held = row
        .as_ref()
        .and_then(|r| r.prekey.as_ref())
        .map(|p| p.valid_until);
    if let Some(held) = held.filter(|_| !checked.from_owner) {
        if prekey.valid_until < held {
            return Err(BundleBindError::Rollback {
                held,
                got: prekey.valid_until,
            });
        }
        if prekey.valid_until == held {
            return Ok(checked);
        }
    }

    let (next_hop, hops) = match &row {
        Some(r) => (r.next_hop, r.hops),
        None => (None, 0),
    };
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: peer,
            identity_pub: bound.stored_bytes(),
            next_hop,
            hops,
            last_seen_ms: now_ms,
            prekey: Some(stored_prekey(&prekey)),
        })
        .map_err(|e| BundleBindError::Store(e.to_string()))?;
    let held = row.and_then(|r| r.prekey);
    return_letters_of_lost_slot(store, peer, held.as_ref(), &prekey, now_ms);
    Ok(checked)
}

/// TASK-922: whether `new`, the prekey `peer` vouches for now, was issued
/// while the slot of `held` was still current. A node issues a slot when the
/// one before it retires, so an earlier one means that the slot is gone: the
/// peer came back from a backup, which carries no slots, or lost them any
/// other way. Both times are of the peer's clock. (A peer whose clock was put
/// back also reissues early and still opens the old slot; its letters come
/// twice and the copies are dropped.)
fn slot_lost(held: &PeerPrekey, new: &SignedPrekey) -> bool {
    held.x25519_pub != new.x25519_pub
        && held
            .valid_until
            .checked_add(PREKEY_ROTATION_PERIOD_SECS)
            .is_some_and(|next_retires| new.valid_until < next_retires)
}

/// TASK-922: a letter on the storage node written before this is past the
/// queue's default term and is left alone.
pub(crate) fn letters_on_node_since(now_ms: i64) -> i64 {
    let term_ms = i64::try_from(crate::config::DEFAULT_OUTBOX_QUEUE_TTL_SECS * 1000)
        .expect("a week of ms fits");
    now_ms.saturating_sub(term_ms)
}

/// TASK-922: `peer` lost the slot of `held`, so the letters waiting for it on
/// the storage node under that slot open for nobody: send them again.
fn return_letters_of_lost_slot(
    store: &min_store::Store,
    peer: [u8; ADDRESS_LEN],
    held: Option<&PeerPrekey>,
    new: &SignedPrekey,
    now_ms: i64,
) {
    if !held.is_some_and(|held| slot_lost(held, new)) {
        return;
    }
    match store.outbox_return_from_node(peer, letters_on_node_since(now_ms), now_ms) {
        Ok(rows) => info!(
            peer = %hex::encode(peer),
            rows,
            "TASK-922: the peer lost the key it was written to — its letters on the node go again"
        ),
        Err(e) => warn!(error = %e, "TASK-922: letters on the node not sent again"),
    }
}

/// What [`bind_verified_part_b`] checked: enough for the caller to keep the
/// bundle in the cache (§3.0 "what is kept").
#[derive(Debug, Clone)]
pub struct PartBBound {
    /// The identity part B verified against.
    pub identity: PublicIdentity,
    /// Part B's `valid_until`, in Unix seconds.
    pub valid_until: u64,
    /// Part B carries this pull's challenge: the owner issued it after the
    /// request.
    pub from_owner: bool,
}

/// What [`bind_verified_cached`] bound, as the cache keeps it.
#[derive(Debug, Clone)]
pub struct CachedBound {
    /// Part B carries the pull's challenge: the owner answered about itself.
    pub from_owner: bool,
    /// The bundle as the cache stores it.
    pub row: min_store::bundle_cache::CachedBundle,
}

/// TASK-170 §3.0: bind a cache answer `raw` about `peer`, asked with
/// `challenge`. The answer proves its identity by the address equation, so
/// a peer known by nothing but its address is bound as well; its part B then
/// takes the checks of [`bind_verified_part_b`]. `from_owner` when part B
/// carries the challenge: the owner answered about itself.
pub fn bind_verified_cached(
    raw: &[u8],
    peer: [u8; ADDRESS_LEN],
    challenge: &[u8; FRESHNESS_LEN],
    path_table: &mut PathTable,
    store: &min_store::Store,
    now_ms: i64,
) -> Result<CachedBound, BundleBindError> {
    let cached = PqBundleCached::from_bytes(raw).map_err(BundleBindError::Parse)?;
    let (bound, _) = cached.verify(&peer).map_err(BundleBindError::Verify)?;
    bind_proved_identity(peer, &bound, path_table, store, now_ms)?;
    let part_b = cached.part_b.to_bytes();
    let checked = bind_verified_part_b(&part_b, peer, challenge, path_table, store, now_ms)?;
    Ok(CachedBound {
        from_owner: checked.from_owner,
        row: min_store::bundle_cache::CachedBundle {
            dest_hash: peer,
            core_pub: cached.core_pub,
            part_a: cached.part_a.to_bytes(),
            part_b,
            valid_until: checked.valid_until,
        },
    })
}

/// TASK-170 §3.0 future ceiling: the latest `valid_until` an honest part B
/// has at `now_secs` — a slot is valid for `T` from its issue, and the
/// owner's clock may run ahead by the skew.
pub fn part_b_ceiling(now_secs: u64) -> u64 {
    now_secs + PREKEY_ROTATION_PERIOD_SECS + PAIR_CLOCK_SKEW_SECS
}

/// Why a pulled or cached bundle was not bound to its peer.
#[derive(Debug, Error)]
pub enum BundleBindError {
    /// The bundle bytes did not parse.
    #[error("bundle not parsed: {0}")]
    Parse(PqBundleError),
    /// The peer's core keys are unknown — there is nothing to check the bundle against. This
    /// must not happen: the request is sent to an address about which we know something.
    #[error("core keys of peer {peer} unknown — nothing to check the bundle against")]
    UnknownPeer {
        /// The peer's address, hex-encoded.
        peer: String,
    },
    /// The bundle parsed but failed verification against the peer.
    #[error("bundle rejected: {0}")]
    Verify(PqBundleError),
    /// TASK-170 §3.0 future ceiling: no honest slot is valid this far ahead.
    #[error("part B valid until {valid_until}, past the future ceiling {ceiling}")]
    Future {
        /// Part B's `valid_until`, in Unix seconds.
        valid_until: u64,
        /// [`part_b_ceiling`] at the check, in Unix seconds.
        ceiling: u64,
    },
    /// TASK-170 §3.0 forward-only: part B not proven to come from the owner
    /// is older than the held one.
    #[error("part B valid until {got} rolls back the held {held}")]
    Rollback {
        /// `valid_until` of the part B already held, in Unix seconds.
        held: u64,
        /// `valid_until` of the refused part B, in Unix seconds.
        got: u64,
    },
    /// Writing the bound bundle to the store failed; the string is the error.
    #[error("persist failed: {0}")]
    Store(String),
}

// ---------------------------------------------------------------------------
// ONBOARD-1-NFC: the contact card "in one medium"
// ---------------------------------------------------------------------------

/// Magic byte of the contact card. Continues the series `0xC2` (request) / `0xC3` (part A) /
/// `0xC4` (part B), but DOES NOT GO ON THE WIRE: it is a container for a medium
/// (NFC, file, link), not a Reticulum packet.
pub const INTRO_CARD_MAGIC: u8 = 0xC5;

/// Version of the contact-card container. `PREKEY-ROTATION` S2: 2 — the card embeds
/// part B ver=3 (5003 B); a ver=1 card carries a retired part B and is refused.
/// TASK-595: 3 — the card carries the secret of the first contact; a ver=2
/// card has none and is refused. TASK-584: 4 — part B's commitment covers
/// the display name, so the owner signs it; a ver=3 card's name is unsigned
/// and the card is refused.
pub const INTRO_CARD_VER: u8 = 4;

/// Cap on the display name in the card. TASK-584: the name is signed by the
/// card's owner (part B's commitment), so it is the owner's own claim and
/// nobody else's — still a claim, not a fact about the person. The cap
/// bounds the size of the card.
pub const INTRO_CARD_NAME_MAX: usize = 64;

/// Length of the card without the name tail:
/// magic ‖ ver ‖ address ‖ core ‖ A ‖ B ‖ secret ‖ name_len.
pub const INTRO_CARD_FIXED_LEN: usize = 1
    + 1
    + ADDRESS_LEN
    + min_identity::CORE_PUBLIC_LEN
    + PQ_BUNDLE_PART_A_WIRE_LEN
    + PQ_BUNDLE_PART_B_WIRE_LEN
    + RENDEZVOUS_SECRET_LEN
    + 1;

// The card's part B carries the commitment to the card's secret in its
// freshness field.
const _: () = assert!(CARD_COMMITMENT_LEN == FRESHNESS_LEN);

/// Result of accepting a contact card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntroCardBound {
    /// The peer's address — the one the card itself proves.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// The name the card's owner signed into it (may be empty).
    pub display_name: String,
    /// TASK-595: the card's secret became the pair's — the pair had none.
    /// A running node must be told (`NodeCommand::SetRendezvousSecret`).
    pub pair_secret_set: bool,
}

/// Why a contact card was not accepted.
#[derive(Debug, Error)]
pub enum IntroCardError {
    /// The card does not parse (length, magic, version, core keys, name);
    /// the string says what.
    #[error("card not parsed: {0}")]
    Malformed(String),
    /// The core keys in the card do not match its own address. The only thing that
    /// makes the card self-verifying: the keys cannot be replaced while keeping the address.
    #[error("card rejected: {0}")]
    Verify(PqBundleError),
    /// Writing the accepted card to the store failed; the string is the error.
    #[error("persist failed: {0}")]
    Store(String),
    /// `ONBOARD-1`: the card's pre-key is older than `valid_until + PREKEY_GRACE_SECS` —
    /// the epoch it is signed with has already left the peer's grace window
    /// ([`OfflinePrekeyStore::rotate_if_due`] erases such a seed), and a message
    /// sealed to it will never open. Before (until `PREKEY-ROTATION`
    /// S2) this was structurally impossible: the pre-key was derived from the identity seed
    /// and did not expire. The explicit refusal here IS the degradation "expired ⇒ fetch
    /// a fresh one in the announce": a silent write of a dead key would lead to
    /// "sent — not delivered", indistinguishable from a hang.
    #[error(
        "card rejected: pre-key expired {valid_until}+{grace} < {now} — a fresh link is needed"
    )]
    Expired {
        /// The card's pre-key `valid_until`, in Unix seconds.
        valid_until: u64,
        /// The grace window after `valid_until`, in seconds.
        grace: u64,
        /// The local clock at the check, in Unix seconds.
        now: u64,
    },
    /// The card is this node's own: there is nobody to add.
    #[error("card rejected: it is this node's own")]
    Own,
}

/// Build OUR OWN contact card in full: address, core keys, part A and part B.
///
/// Why everything in one: parts A/B are self-verifying only against the address AND
/// the core keys, and the one who sees us for the first time has neither. Over
/// the air the core keys arrive in a separate announce (187 B), and the split there
/// is justified — it saves airtime. A medium like NFC has no capacity cap, and
/// the split would turn into a requirement "first wait for the announce".
///
/// Freshness is drawn here. `PREKEY-ROTATION` S2: the signed prekey `spk` is
/// the caller's current epoch ([`load_own_prekeys`]); it is no longer derived
/// from the identity seed.
///
/// TASK-595: `secret` is the secret of the first contact, fresh for this
/// card. Its holder finds the owner on the addresses derived from it and
/// never on the owner's own address; the caller stores it
/// (`Store::card_secret_add`) so that the node listens there. Unlike the rest
/// of the card it is not public: whoever reads the card can seek the owner
/// until the card is used or revoked. Part B signs a commitment to it (in
/// the freshness field, which a card has no other use for), so a card of
/// this owner with another secret does not verify; it signs under the
/// card's own domain, so a part B served over the wire cannot stand in.
pub fn build_own_intro_card(
    me: &PrivateIdentity,
    my_dest: &Destination,
    spk: &PrekeyPublic,
    display_name: &str,
    secret: &[u8; RENDEZVOUS_SECRET_LEN],
) -> Vec<u8> {
    // The name is cut at a CHARACTER boundary, not a byte: a cut inside a UTF-8
    // sequence would make the card unparseable on reception.
    let mut name = String::new();
    for ch in display_name.chars() {
        if name.len() + ch.len_utf8() > INTRO_CARD_NAME_MAX {
            break;
        }
        name.push(ch);
    }
    // TASK-584: part B signs the secret and the name the card carries.
    let freshness = card_commitment(secret, name.as_bytes());

    let mut out = Vec::with_capacity(INTRO_CARD_FIXED_LEN + name.len());
    out.push(INTRO_CARD_MAGIC);
    out.push(INTRO_CARD_VER);
    out.extend_from_slice(&my_dest.hash);
    out.extend_from_slice(&me.public().to_bytes());
    out.extend_from_slice(&build_own_part_a(me, my_dest));
    out.extend_from_slice(&PqBundlePartB::build_for_card(me, my_dest, spk, freshness).to_bytes());
    out.extend_from_slice(secret);
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out
}

/// [`bind_verified_intro_card`] for a caller that knows whose store this
/// is: a card naming `own` is refused with [`IntroCardError::Own`] before
/// anything is checked or written. Taken in, it made the node's own address
/// a known destination and a "pair" with itself out of the card's secret,
/// which every holder of that card knows.
pub fn bind_intro_card_of_another(
    raw: &[u8],
    store: &min_store::Store,
    now_ms: i64,
    own: &[u8; ADDRESS_LEN],
) -> Result<IntroCardBound, IntroCardError> {
    if raw.get(2..2 + ADDRESS_LEN) == Some(own.as_slice()) {
        return Err(IntroCardError::Own);
    }
    bind_verified_intro_card(raw, store, now_ms)
}

/// Verify the card and store the peer in `known_destinations` — together with
/// the offline pre-key.
///
/// The check is exactly the same as on the wire, and in the same order: part A is checked
/// against the card's address, part B — against the already bound identity. The
/// difference is only in
/// the fact that the core keys are taken from the card itself, not from `path_table` —
/// they cannot be substituted, the address is recomputed from them.
///
/// TASK-595: the card's secret becomes the secret of the pair with its owner
/// when the pair has none. The secret must be the one the owner signed a
/// commitment to, so only a card the owner made carries it. A pair that has
/// a secret keeps it: a card the owner once made can be replayed after it
/// was used, and must not move a working pair onto addresses the owner no
/// longer listens on. The exception is a pair whose secret the owner itself
/// refused (`Store::rendezvous_mark_taken`): it works for nobody, and the
/// next card replaces it.
pub fn bind_verified_intro_card(
    raw: &[u8],
    store: &min_store::Store,
    now_ms: i64,
) -> Result<IntroCardBound, IntroCardError> {
    let card = verify_intro_card(raw, now_ms)?;
    let VerifiedIntroCard {
        dest_hash,
        display_name,
        bound,
        prekey,
        secret,
    } = card;

    // The secret before the contact: a contact written without it would be
    // dialled on its own address, and a secret left without its contact
    // only waits for the import to be repeated.
    // A secret its card's owner refused (somebody else used the card)
    // finds nobody: a later card of that owner replaces it.
    let pair_secret_set = store
        .rendezvous_get(&dest_hash)
        .map_err(|e| IntroCardError::Store(e.to_string()))?
        .is_none()
        || store
            .rendezvous_is_taken(&dest_hash)
            .map_err(|e| IntroCardError::Store(e.to_string()))?;
    if pair_secret_set {
        store
            .rendezvous_set_from_card(&dest_hash, &secret, now_ms)
            .map_err(|e| IntroCardError::Store(e.to_string()))?;
    }

    // One record, not two: both parts are verified before the write, so
    // an intermediate state "identity present, no pre-key" cannot occur here.
    // Existing next_hop/hops are kept — the card knows nothing about the route.
    let row = store
        .known_dest_get(dest_hash)
        .map_err(|e| IntroCardError::Store(e.to_string()))?;
    let (next_hop, hops) = match &row {
        Some(r) => (r.next_hop, r.hops),
        None => (None, 0),
    };
    // TASK-587 item 9: an older card does not roll the prekey back — the
    // same rule as part B's `Rollback`, but the card itself still binds.
    let held = row.and_then(|r| r.prekey);
    let kept = match &held {
        Some(held) if held.valid_until >= prekey.valid_until => held.clone(),
        _ => stored_prekey(&prekey),
    };
    let replaced = kept.x25519_pub == prekey.x25519_pub;
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash,
            identity_pub: bound.stored_bytes(),
            next_hop,
            hops,
            last_seen_ms: now_ms,
            prekey: Some(kept),
        })
        .map_err(|e| IntroCardError::Store(e.to_string()))?;
    if replaced {
        return_letters_of_lost_slot(store, dest_hash, held.as_ref(), &prekey, now_ms);
    }

    Ok(IntroCardBound {
        dest_hash,
        display_name,
        pair_secret_set,
    })
}

/// TASK-584: a card that passed every check, nothing of it written yet.
pub struct VerifiedIntroCard {
    /// The address the card proves.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// The name its owner signed into it.
    pub display_name: String,
    bound: PublicIdentity,
    prekey: SignedPrekey,
    secret: zeroize::Zeroizing<[u8; RENDEZVOUS_SECRET_LEN]>,
}

/// TASK-584: [`verify_intro_card`] for a caller that knows whose card is
/// its own: a card naming `own` is [`IntroCardError::Own`]. Writes nothing —
/// what a pasted link shows before the user confirms it.
pub fn verify_intro_card_of_another(
    raw: &[u8],
    now_ms: i64,
    own: &[u8; ADDRESS_LEN],
) -> Result<VerifiedIntroCard, IntroCardError> {
    if raw.get(2..2 + ADDRESS_LEN) == Some(own.as_slice()) {
        return Err(IntroCardError::Own);
    }
    verify_intro_card(raw, now_ms)
}

/// TASK-584: every check [`bind_verified_intro_card`] makes, and no write.
pub fn verify_intro_card(raw: &[u8], now_ms: i64) -> Result<VerifiedIntroCard, IntroCardError> {
    if raw.len() < INTRO_CARD_FIXED_LEN {
        return Err(IntroCardError::Malformed(format!(
            "intro card shorter than {INTRO_CARD_FIXED_LEN} B (got {})",
            raw.len()
        )));
    }
    if raw[0] != INTRO_CARD_MAGIC {
        return Err(IntroCardError::Malformed(format!(
            "foreign magic 0x{:02x}",
            raw[0]
        )));
    }
    if raw[1] != INTRO_CARD_VER {
        return Err(IntroCardError::Malformed(format!(
            "version {} is not supported",
            raw[1]
        )));
    }

    let mut cur = 2;
    let mut dest_hash = [0u8; ADDRESS_LEN];
    dest_hash.copy_from_slice(&raw[cur..cur + ADDRESS_LEN]);
    cur += ADDRESS_LEN;

    let core = PublicIdentity::from_bytes(&raw[cur..cur + min_identity::CORE_PUBLIC_LEN])
        .map_err(|e| IntroCardError::Malformed(format!("core keys: {e}")))?;
    cur += min_identity::CORE_PUBLIC_LEN;

    let part_a_raw = &raw[cur..cur + PQ_BUNDLE_PART_A_WIRE_LEN];
    cur += PQ_BUNDLE_PART_A_WIRE_LEN;
    let part_b_raw = &raw[cur..cur + PQ_BUNDLE_PART_B_WIRE_LEN];
    cur += PQ_BUNDLE_PART_B_WIRE_LEN;

    let mut secret = zeroize::Zeroizing::new([0u8; RENDEZVOUS_SECRET_LEN]);
    secret.copy_from_slice(&raw[cur..cur + RENDEZVOUS_SECRET_LEN]);
    cur += RENDEZVOUS_SECRET_LEN;

    let name_len = raw[cur] as usize;
    cur += 1;
    if raw.len() != cur + name_len {
        return Err(IntroCardError::Malformed(format!(
            "name tail {name_len} B does not match intro card length {}",
            raw.len()
        )));
    }
    let display_name = String::from_utf8(raw[cur..cur + name_len].to_vec())
        .map_err(|e| IntroCardError::Malformed(format!("name is not UTF-8: {e}")))?;

    let part_a = PqBundlePartA::from_bytes(part_a_raw).map_err(IntroCardError::Verify)?;
    let bound = part_a
        .verify(&dest_hash, &core)
        .map_err(IntroCardError::Verify)?;

    let part_b = PqBundlePartB::from_bytes(part_b_raw).map_err(IntroCardError::Verify)?;
    // The card's own signing domain: a part B the owner served over the
    // wire, for a challenge an asker shaped, is not a card's.
    let prekey = part_b
        .verify_card(&dest_hash, &bound)
        .map_err(IntroCardError::Verify)?;

    // TASK-595: the secret is the one the owner put into this card. Without
    // the check anyone holding the owner's public parts could hand out its
    // card with a secret of their own and watch who seeks the owner on it.
    // TASK-584: and the name is the one the owner gave it.
    if part_b.freshness != card_commitment(&secret, display_name.as_bytes()) {
        return Err(IntroCardError::Malformed(
            "the card's secret or name is not the one its owner signed".to_string(),
        ));
    }

    // `ONBOARD-1`: a card is an offline medium, read days or weeks
    // after issue ("showed the QR, left, writing"), unlike a live wire,
    // where part B is always served by the current epoch (`serve_own_part_b` rotates
    // BEFORE signing). The grace window is the same threshold by which the peer erases its seed
    // (`OfflinePrekeyStore::rotate_if_due`): after it the epoch at the peer is already
    // unavailable, and a silent write of such a pre-key would look from outside
    // like "sent — not delivered", without a single signal about the cause.
    let now_secs = u64::try_from(now_ms).unwrap_or(0) / 1000;
    let dead_since = prekey.valid_until.saturating_add(PREKEY_GRACE_SECS);
    if now_secs > dead_since {
        return Err(IntroCardError::Expired {
            valid_until: prekey.valid_until,
            grace: PREKEY_GRACE_SECS,
            now: now_secs,
        });
    }

    Ok(VerifiedIntroCard {
        dest_hash,
        display_name,
        bound,
        prekey,
        secret,
    })
}

#[cfg(test)]
mod tests;
