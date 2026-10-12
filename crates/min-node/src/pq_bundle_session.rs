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
    AwaitingLinkProof(Box<crate::link_initiator::PendingLink>),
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
    crate::prop_peer::propagation_dest_of(proved).as_ref() != Some(peer)
}

/// Build part B ABOUT ITSELF. The caller provides `freshness` — as with the monolith.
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
pub fn serve_own_part_b(
    me: &PrivateIdentity,
    my_dest: &Destination,
    own: &mut OfflinePrekeyStore,
    store: &min_store::Store,
    now_secs: u64,
    freshness: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    rotate_own_prekeys(own, store, now_secs);
    build_own_part_b(me, my_dest, &own.current(), freshness)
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
    freshness: [u8; FRESHNESS_LEN],
) -> Vec<u8> {
    rotate_own_prekeys(own, store, now_secs);
    PqBundleCached {
        core_pub: me.public().to_bytes(),
        part_a: PqBundlePartA::build(me, my_dest),
        part_b: PqBundlePartB::build(me, my_dest, &own.current(), freshness),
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
        (None, Some(e)) => (e.transport_id, e.hops),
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
        (None, Some(e)) => (e.transport_id, e.hops),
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
        from_owner: part_b.freshness == *challenge,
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
    Ok(checked)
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
pub const INTRO_CARD_VER: u8 = 2;

/// Cap on the display name in the card. The name is NOT part of the verifiable material
/// (`name_hash` of parts A/B is a hash of the destination aspects, not of the name
/// of the user) ⇒ it is just as unverifiable as `name=` in a contact QR.
/// The cap is needed so that the size of the card is bounded from above.
pub const INTRO_CARD_NAME_MAX: usize = 64;

/// Length of the card without the name tail: magic ‖ ver ‖ address ‖ core ‖ A ‖ B ‖ name_len.
pub const INTRO_CARD_FIXED_LEN: usize = 1
    + 1
    + ADDRESS_LEN
    + min_identity::CORE_PUBLIC_LEN
    + PQ_BUNDLE_PART_A_WIRE_LEN
    + PQ_BUNDLE_PART_B_WIRE_LEN
    + 1;

/// Result of accepting a contact card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntroCardBound {
    /// The peer's address — the one the card itself proves.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// Unverifiable UI label from the card (may be empty).
    pub display_name: String,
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
pub fn build_own_intro_card(
    me: &PrivateIdentity,
    my_dest: &Destination,
    spk: &PrekeyPublic,
    display_name: &str,
) -> Vec<u8> {
    let freshness = crate::handlers::generate_random_hash();

    // The name is cut at a CHARACTER boundary, not a byte: a cut inside a UTF-8
    // sequence would make the card unparseable on reception.
    let mut name = String::new();
    for ch in display_name.chars() {
        if name.len() + ch.len_utf8() > INTRO_CARD_NAME_MAX {
            break;
        }
        name.push(ch);
    }

    let mut out = Vec::with_capacity(INTRO_CARD_FIXED_LEN + name.len());
    out.push(INTRO_CARD_MAGIC);
    out.push(INTRO_CARD_VER);
    out.extend_from_slice(&my_dest.hash);
    out.extend_from_slice(&me.public().to_bytes());
    out.extend_from_slice(&build_own_part_a(me, my_dest));
    out.extend_from_slice(&build_own_part_b(me, my_dest, spk, freshness));
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out
}

/// Verify the card and store the peer in `known_destinations` — together with
/// the offline pre-key.
///
/// The check is exactly the same as on the wire, and in the same order: part A is checked
/// against the card's address, part B — against the already bound identity. The
/// difference is only in
/// the fact that the core keys are taken from the card itself, not from `path_table` —
/// they cannot be substituted, the address is recomputed from them.
pub fn bind_verified_intro_card(
    raw: &[u8],
    store: &min_store::Store,
    now_ms: i64,
) -> Result<IntroCardBound, IntroCardError> {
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
    let prekey = part_b
        .verify(&dest_hash, &bound)
        .map_err(IntroCardError::Verify)?;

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
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash,
            identity_pub: bound.stored_bytes(),
            next_hop,
            hops,
            last_seen_ms: now_ms,
            prekey: Some(stored_prekey(&prekey)),
        })
        .map_err(|e| IntroCardError::Store(e.to_string()))?;

    Ok(IntroCardBound {
        dest_hash,
        display_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_ratchet::pqxdh::derive_static_mlkem_from_seed;
    use min_ratchet::prekey_rotation::LegacyEpochZero;
    use min_store::known_dest::KnownDest;

    /// Unix seconds at which test peers issue their first prekey epoch.
    const T0: u64 = 1_800_000_000;

    /// `SIM-FIND-13-S3`: an attempt dies from SILENCE, not from age.
    ///
    /// The former wall by `created_at` cut down a transfer that was steadily going:
    /// the `ble_sparse` r=30 measurement gave 60 such deaths per run at an average
    /// assembly of 34%, and the next attempt started the same 17 parts from zero.
    /// The reverse side is right here: "going, but not converging" must end —
    /// otherwise the pull slot to the peer stays occupied forever.
    #[test]
    fn pull_expires_on_silence_but_hard_ceiling_still_ends_it() {
        let t0 = tokio::time::Instant::now();
        let mut pull = BundlePull {
            peer: [0x11; ADDRESS_LEN],
            want: PqBundleWant::Verify,
            created_at: t0,
            phase: BundlePullPhase::AwaitingBundle {
                req_wire: vec![0xC2],
                last_req_sent: t0,
                attempts: 0,
            },
            lr_wire: Vec::new(),
            challenge: [0; FRESHNESS_LEN],
            last_lr_sent: t0,
            last_progress: t0,
            part_a: None,
        };

        assert!(
            !pull.expired(t0 + PQ_BUNDLE_PULL_TTL - Duration::from_secs(1)),
            "before the end of the silence window the attempt is alive"
        );
        assert!(
            pull.expired(t0 + PQ_BUNDLE_PULL_TTL),
            "the full silence window — dead"
        );

        // Bytes flowed at the 25th second ⇒ at the 50th the attempt is alive, although by the old
        // rule (the wall from created_at) it would already be dead.
        pull.note_progress(t0 + Duration::from_secs(25));
        assert!(
            !pull.expired(t0 + Duration::from_secs(50)),
            "a transfer with progress survives the previous TTL wall"
        );

        // …but not forever: progress 5 s before the ceiling does not cancel it.
        pull.note_progress(t0 + PQ_BUNDLE_PULL_HARD_TTL - Duration::from_secs(5));
        assert!(
            pull.expired(t0 + PQ_BUNDLE_PULL_HARD_TTL),
            "the hard ceiling ends the attempt even with fresh progress"
        );
    }

    struct Peer {
        priv_id: PrivateIdentity,
        dest: Destination,
        spk: PrekeyPublic,
    }

    fn peer() -> Peer {
        let priv_id = PrivateIdentity::generate();
        let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
        let spk = OfflinePrekeyStore::new(T0).current();
        Peer { priv_id, dest, spk }
    }

    /// The stored form a sender must end up with for this signed prekey.
    fn stored(spk: &PrekeyPublic) -> PeerPrekey {
        PeerPrekey {
            x25519_pub: spk.x25519_pub,
            mlkem_ek: spk.mlkem_ek.to_vec(),
            valid_until: spk.valid_until,
        }
    }

    impl Peer {
        fn part_a_wire(&self) -> Vec<u8> {
            build_own_part_a(&self.priv_id, &self.dest)
        }
        fn part_b_wire(&self) -> Vec<u8> {
            build_own_part_b(&self.priv_id, &self.dest, &self.spk, [0x5A; FRESHNESS_LEN])
        }
        fn core(&self) -> PublicIdentity {
            PublicIdentity::from_bytes(&self.priv_id.public().to_bytes()).unwrap()
        }
    }

    /// Record the peer the way the recipient of a slim announce knows it: address, path,
    /// core keys — and no PQ material at all.
    fn seed_core_only(store: &min_store::Store, table: &mut PathTable, p: &Peer, hops: u8) {
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: p.dest.hash,
                identity_pub: p.core().stored_bytes(),
                next_hop: Some([0x42; ADDRESS_LEN]),
                hops,
                last_seen_ms: 1_000,
                prekey: None,
            })
            .unwrap();
        table.seed(
            p.dest.hash,
            PathEntry {
                public_identity: p.core(),
                hops,
                transport_id: Some([0x42; ADDRESS_LEN]),
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
    }

    #[test]
    fn bound_bundle_lands_in_store_and_path_table() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 3);
        assert!(!table.get(&p.dest.hash).unwrap().is_pq_bound());

        bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();
        bind_verified_part_b(
            &p.part_b_wire(),
            p.dest.hash,
            &NO_CHALLENGE,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap();

        // Disk: the row became bound, the pre-key appeared, the path is NOT overwritten.
        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.prekey, Some(stored(&p.spk)));
        assert_eq!(row.next_hop, Some([0x42; ADDRESS_LEN]));
        assert_eq!(row.hops, 3);
        assert_eq!(row.last_seen_ms, NOW_MS);

        // RAM: the same process no longer treats the peer as core-only (otherwise A4
        // would re-trigger the pull in a loop until restart).
        let entry = table.get(&p.dest.hash).unwrap();
        assert!(entry.is_pq_bound());
        assert_eq!(entry.identity_hash(), Some(p.dest.identity_hash));
        assert_eq!(entry.hops, 3);
    }

    /// A challenge no test part B carries (they use `0x5A`).
    const NO_CHALLENGE: [u8; FRESHNESS_LEN] = [0xEE; FRESHNESS_LEN];

    /// The scene's clock: the prekeys under test are issued at [`T0`].
    const NOW_MS: i64 = (T0 * 1000) as i64;

    /// A peer whose part A is bound, ready for part B binds.
    fn bound_peer(store: &min_store::Store, table: &mut PathTable) -> Peer {
        let p = peer();
        seed_core_only(store, table, &p, 1);
        bind_verified_part_a(&p.part_a_wire(), p.dest.hash, table, store, 9_000).unwrap();
        p
    }

    fn part_b_of(p: &Peer, spk: &PrekeyPublic, freshness: [u8; FRESHNESS_LEN]) -> Vec<u8> {
        build_own_part_b(&p.priv_id, &p.dest, spk, freshness)
    }

    fn held_prekey(store: &min_store::Store, p: &Peer) -> Option<PeerPrekey> {
        store.known_dest_get(p.dest.hash).unwrap().unwrap().prekey
    }

    /// TASK-170 §3.0 future ceiling: an honest slot is never valid more than
    /// `T` ahead, so part B past `now + T + PAIR_CLOCK_SKEW` is refused —
    /// from any source, the owner included.
    #[test]
    fn part_b_from_beyond_the_future_ceiling_is_refused() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = bound_peer(&store, &mut table);
        let ahead = OfflinePrekeyStore::new(T0 + PAIR_CLOCK_SKEW_SECS + 60).current();
        let challenge = [0x33; FRESHNESS_LEN];

        let err = bind_verified_part_b(
            &part_b_of(&p, &ahead, challenge),
            p.dest.hash,
            &challenge,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap_err();
        assert!(matches!(err, BundleBindError::Future { .. }), "{err:?}");
        assert_eq!(held_prekey(&store, &p), None);

        // At the edge of the skew the owner's slot is accepted.
        let inside = OfflinePrekeyStore::new(T0 + PAIR_CLOCK_SKEW_SECS).current();
        bind_verified_part_b(
            &part_b_of(&p, &inside, challenge),
            p.dest.hash,
            &challenge,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap();
        assert_eq!(held_prekey(&store, &p), Some(stored(&inside)));
    }

    /// TASK-170 §3.0 forward-only: a part B not proven to come from the owner
    /// never rolls `valid_until` back, and an equal one changes nothing.
    #[test]
    fn relayed_part_b_only_moves_forward() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = bound_peer(&store, &mut table);
        let newer = OfflinePrekeyStore::new(T0 + 3600).current();
        let older = OfflinePrekeyStore::new(T0).current();
        let same_epoch = OfflinePrekeyStore::new(T0 + 3600).current();
        assert_eq!(newer.valid_until, same_epoch.valid_until);
        assert_ne!(newer.x25519_pub, same_epoch.x25519_pub);

        let bind = |spk: &PrekeyPublic| {
            bind_verified_part_b(
                &part_b_of(&p, spk, [0x5A; FRESHNESS_LEN]),
                p.dest.hash,
                &NO_CHALLENGE,
                &table,
                &store,
                NOW_MS,
            )
        };
        bind(&newer).unwrap();
        let err = bind(&older).unwrap_err();
        assert!(matches!(err, BundleBindError::Rollback { .. }), "{err:?}");
        assert_eq!(held_prekey(&store, &p), Some(stored(&newer)));

        bind(&same_epoch).unwrap();
        assert_eq!(
            held_prekey(&store, &p),
            Some(stored(&newer)),
            "an equal valid_until changes nothing"
        );
    }

    fn cached_of(p: &Peer, spk: &PrekeyPublic, freshness: [u8; FRESHNESS_LEN]) -> Vec<u8> {
        PqBundleCached {
            core_pub: p.priv_id.public().to_bytes(),
            part_a: PqBundlePartA::build(&p.priv_id, &p.dest),
            part_b: PqBundlePartB::from_bytes(&part_b_of(p, spk, freshness)).unwrap(),
        }
        .to_bytes()
    }

    /// TASK-170 §3.0: a cache answer binds a peer this node knew only by
    /// address — its identity with no path, and its prekey.
    #[test]
    fn a_cache_answer_binds_a_peer_known_by_address_alone() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        let bound = bind_verified_cached(
            &cached_of(&p, &p.spk, [0x5A; FRESHNESS_LEN]),
            p.dest.hash,
            &NO_CHALLENGE,
            &mut table,
            &store,
            NOW_MS,
        )
        .unwrap();
        assert!(!bound.from_owner, "a relayed answer");
        assert_eq!(bound.row.valid_until, p.spk.valid_until);
        assert_eq!(bound.row.core_pub, p.priv_id.public().to_bytes());
        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.hops, NO_PATH_HOPS, "no path seeded from a cache");
        assert_eq!(row.prekey, Some(stored(&p.spk)));

        let other = peer();
        let row_of = |store: &min_store::Store| {
            store
                .known_dest_get(p.dest.hash)
                .unwrap()
                .map(|r| (r.identity_pub, r.prekey))
        };
        let before = row_of(&store);
        let err = bind_verified_cached(
            &cached_of(&other, &other.spk, [0x5A; FRESHNESS_LEN]),
            p.dest.hash,
            &NO_CHALLENGE,
            &mut table,
            &store,
            NOW_MS,
        )
        .unwrap_err();
        assert!(matches!(err, BundleBindError::Verify(_)), "{err:?}");
        assert!(store.known_dest_get(other.dest.hash).unwrap().is_none());
        assert_eq!(
            row_of(&store),
            before,
            "another address's answer leaves the peer's row as it was"
        );
    }

    /// TASK-170 §3.0: a cache answer moves part B forward only, unless the
    /// owner answered with the challenge.
    #[test]
    fn a_cache_answer_moves_part_b_forward_unless_the_owner_answers() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        let newer = OfflinePrekeyStore::new(T0 + 3600).current();
        let older = OfflinePrekeyStore::new(T0).current();
        let challenge = [0x33; FRESHNESS_LEN];
        let mut bind = |spk: &PrekeyPublic, freshness| {
            bind_verified_cached(
                &cached_of(&p, spk, freshness),
                p.dest.hash,
                &challenge,
                &mut table,
                &store,
                NOW_MS,
            )
        };
        assert!(!bind(&newer, [0x5A; FRESHNESS_LEN]).unwrap().from_owner);
        let err = bind(&older, [0x5A; FRESHNESS_LEN]).unwrap_err();
        assert!(matches!(err, BundleBindError::Rollback { .. }), "{err:?}");
        assert!(
            bind(&older, challenge).unwrap().from_owner,
            "the owner answered"
        );
        assert_eq!(held_prekey(&store, &p), Some(stored(&older)));
    }

    /// TASK-170 §3.0 exception: part B carrying the challenge of this pull
    /// was issued by the owner after the request, and replaces the held one
    /// whatever its `valid_until` — otherwise part B from the owner's own
    /// run-ahead clock (or a restore from backup) locks the real one out.
    #[test]
    fn part_b_with_the_pull_challenge_replaces_a_later_one() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = bound_peer(&store, &mut table);
        let newer = OfflinePrekeyStore::new(T0 + 3600).current();
        let older = OfflinePrekeyStore::new(T0).current();
        let challenge = [0x77; FRESHNESS_LEN];

        for (spk, freshness) in [(&newer, [0x5A; FRESHNESS_LEN]), (&older, challenge)] {
            bind_verified_part_b(
                &part_b_of(&p, spk, freshness),
                p.dest.hash,
                &challenge,
                &table,
                &store,
                NOW_MS,
            )
            .unwrap();
        }
        assert_eq!(held_prekey(&store, &p), Some(stored(&older)));
    }

    /// The load-bearing guarantee of A3b at node level: a bundle taken from a foreign exchange
    /// is not bound to our peer — and writes nothing.
    #[test]
    fn bundle_of_another_peer_is_rejected_and_writes_nothing() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let victim = peer();
        let attacker = peer();
        seed_core_only(&store, &mut table, &victim, 1);

        let err = bind_verified_part_a(
            &attacker.part_a_wire(),
            victim.dest.hash,
            &mut table,
            &store,
            9_000,
        )
        .expect_err("the attacker's bundle must not bind to the victim's address");
        assert!(
            matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
            "expected a refusal by address binding, got: {err}"
        );

        let row = store.known_dest_get(victim.dest.hash).unwrap().unwrap();
        assert!(
            !row.is_pq_bound(),
            "a rejected bundle must not reach the store"
        );
        assert!(row.prekey.is_none());
        assert!(!table.get(&victim.dest.hash).unwrap().is_pq_bound());
    }

    /// For a peer about which nothing is known, there is nothing to check the bundle against —
    /// it is an honest refusal, not a silent record "on trust".
    #[test]
    fn unknown_peer_is_an_honest_failure() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        let err = bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000)
            .expect_err("without core keys verification is impossible");
        assert!(matches!(err, BundleBindError::UnknownPeer { .. }));
        assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());
    }

    /// A propagation node's identity with both of its destinations, as
    /// `node_loop` holds them: `(identity, delivery, propagation)`.
    fn prop_node() -> (PrivateIdentity, Destination, Destination) {
        let id = PrivateIdentity::generate();
        let delivery = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let prop = Destination::single_input(&id.public(), "lxmf", &["propagation"]).unwrap();
        (id, delivery, prop)
    }

    fn core_of(id: &PrivateIdentity) -> PublicIdentity {
        PublicIdentity::from_bytes(&id.public().to_bytes()).unwrap()
    }

    /// Record `core` under `addr` the way a core-only announce leaves it: a
    /// TOFU binding that only a bundle can confirm or refute.
    fn seed_core_at(
        store: &min_store::Store,
        table: &mut PathTable,
        addr: [u8; ADDRESS_LEN],
        core: &PublicIdentity,
    ) {
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: addr,
                identity_pub: core.stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: 1_000,
                prekey: None,
            })
            .unwrap();
        table.seed(
            addr,
            PathEntry {
                public_identity: core.clone(),
                hops: 1,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
    }

    /// `PROP-PEER-KEY-FROM-BUNDLE`, serving side: the propagation address
    /// answers part A and never part B; the delivery address keeps both.
    #[test]
    fn propagation_address_answers_part_a_only() {
        let (_, delivery, prop) = prop_node();
        let pick = |wanted: &[u8; ADDRESS_LEN], want| {
            own_bundle_dest(wanted, want, &delivery, Some(&prop)).map(|d| d.hash)
        };
        assert_eq!(pick(&prop.hash, PqBundleWant::Verify), Some(prop.hash));
        assert_eq!(
            pick(&prop.hash, PqBundleWant::Prekey),
            None,
            "part B is never served for the propagation address"
        );
        assert_eq!(
            pick(&delivery.hash, PqBundleWant::Verify),
            Some(delivery.hash)
        );
        assert_eq!(
            pick(&delivery.hash, PqBundleWant::Prekey),
            Some(delivery.hash)
        );
        // TASK-170 §3.0: a cache answer carries part B, so it follows part B.
        assert_eq!(pick(&prop.hash, PqBundleWant::Cached), None);
        assert_eq!(
            pick(&delivery.hash, PqBundleWant::Cached),
            Some(delivery.hash)
        );
    }

    #[test]
    fn foreign_address_and_a_node_without_propagation_answer_nothing() {
        let (_, delivery, prop) = prop_node();
        let (_, _, other_prop) = prop_node();
        for want in [
            PqBundleWant::Verify,
            PqBundleWant::Prekey,
            PqBundleWant::Cached,
        ] {
            assert!(own_bundle_dest(&other_prop.hash, want, &delivery, Some(&prop)).is_none());
            assert!(
                own_bundle_dest(&prop.hash, want, &delivery, None).is_none(),
                "a node that is not a propagation node does not answer for that address"
            );
        }
    }

    /// Verifying side: part A served for the propagation address binds against
    /// exactly that address, where a later peer session reads it. Part A of the
    /// same node's delivery address does not: it carries the delivery
    /// `name_hash`, so a server that built part A with the wrong name would be
    /// refused here.
    #[test]
    fn propagation_part_a_binds_only_against_the_propagation_address() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let (bob, bob_delivery, bob_prop) = prop_node();
        seed_core_at(&store, &mut table, bob_prop.hash, &core_of(&bob));

        let err = bind_verified_part_a(
            &build_own_part_a(&bob, &bob_delivery),
            bob_prop.hash,
            &mut table,
            &store,
            9_000,
        )
        .expect_err("part A of the delivery address must not bind to the propagation address");
        assert!(
            matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
            "got: {err}"
        );
        assert!(!store
            .known_dest_get(bob_prop.hash)
            .unwrap()
            .unwrap()
            .is_pq_bound());

        let proved = bind_verified_part_a(
            &build_own_part_a(&bob, &bob_prop),
            bob_prop.hash,
            &mut table,
            &store,
            9_000,
        )
        .expect("part A of the propagation address binds to it");
        assert_eq!(proved.hash(), bob_prop.identity_hash);
        let row = store.known_dest_get(bob_prop.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.prekey, None);
        assert_eq!(
            bound_identity(&bob_prop.hash, &table, Some(&store)).map(|id| id.hash()),
            Some(bob_prop.identity_hash),
            "the bound key is where the node reads a peer's proved identity"
        );
    }

    /// F7's attack: Mallory announced Bob's propagation address with her own
    /// core keys, and the TOFU slot is hers. Neither her own part A nor Bob's
    /// genuine one (public bytes, replayable) binds under her core keys: the
    /// address recomputes from the core keys AND the ML-DSA key together.
    #[test]
    fn hijacked_propagation_address_is_refuted_by_part_a() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let (bob, _, bob_prop) = prop_node();
        let (mallory, _, mallory_prop) = prop_node();
        seed_core_at(&store, &mut table, bob_prop.hash, &core_of(&mallory));

        for (label, wire) in [
            (
                "Mallory's own part A",
                build_own_part_a(&mallory, &mallory_prop),
            ),
            ("Bob's part A replayed", build_own_part_a(&bob, &bob_prop)),
        ] {
            let err = bind_verified_part_a(&wire, bob_prop.hash, &mut table, &store, 9_000)
                .expect_err(label);
            assert!(
                matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
                "{label}: {err}"
            );
        }
        assert!(!store
            .known_dest_get(bob_prop.hash)
            .unwrap()
            .unwrap()
            .is_pq_bound());
    }

    /// Requesting side: once part A of a propagation address is bound, part B
    /// is not asked for — it would never be answered.
    #[test]
    fn part_b_is_not_asked_of_a_propagation_address() {
        let (bob, bob_delivery, bob_prop) = prop_node();
        assert!(!serves_prekey(&bob_prop.hash, &bob.public()));
        assert!(
            serves_prekey(&bob_delivery.hash, &bob.public()),
            "the delivery address keeps its part B"
        );
    }

    /// A4: a peer about which only the core keys are known requires the bundle — this is
    /// the trigger of the lazy pull.
    #[test]
    fn core_only_peer_needs_bundle() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 2);

        match pq_readiness(&p.dest.hash, &table, &store) {
            PqReadiness::NeedsBundle(core) => {
                assert_eq!(core.to_bytes(), p.core().to_bytes());
            }
            _ => panic!("a core-only record must require a bundle"),
        }
    }

    /// …and stops requiring it right after binding: the pull is one-off over the
    /// life of the contact, otherwise every send would cost another 6.9 KB.
    #[test]
    fn bound_peer_is_ready_and_pull_is_not_repeated() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 2);
        bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();
        bind_verified_part_b(
            &p.part_b_wire(),
            p.dest.hash,
            &NO_CHALLENGE,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap();

        match pq_readiness(&p.dest.hash, &table, &store) {
            PqReadiness::Bound(id) => assert_eq!(id.hash(), p.dest.identity_hash),
            _ => panic!("after binding the bundle is no longer needed"),
        }
    }

    /// A verified row on disk decides even with an empty RAM table:
    /// after a restart the peer must not turn back into an unverified one.
    #[test]
    fn bound_row_on_disk_survives_empty_path_table() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 2);
        bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();
        bind_verified_part_b(
            &p.part_b_wire(),
            p.dest.hash,
            &NO_CHALLENGE,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap();

        let empty = PathTable::new();
        assert!(matches!(
            pq_readiness(&p.dest.hash, &empty, &store),
            PqReadiness::Bound(_)
        ));
    }

    #[test]
    fn unknown_peer_is_unknown() {
        let store = min_store::Store::open_in_memory().unwrap();
        let table = PathTable::new();
        assert!(matches!(
            pq_readiness(&[0x77; ADDRESS_LEN], &table, &store),
            PqReadiness::Unknown
        ));
    }

    /// Demux of a Resource payload: the format tag AND the exact length.
    ///
    /// The second half is not pedantry. The same Link carries a signed
    /// LXMF wire starting with a random byte of `destination_hash`: on one
    /// tag every 256th message would go to bundle parsing and be lost.
    #[test]
    fn payload_demux_needs_tag_and_exact_length() {
        let p = peer();
        let wire = p.part_a_wire();
        assert!(is_pq_bundle_part_a_payload(&wire));

        // A foreign payload that happened to start with 0xC1 does not count as a bundle.
        let mut lxmf_like = vec![0u8; 512];
        lxmf_like[0] = PQ_BUNDLE_PART_A_PREFIX;
        assert!(!is_pq_bundle_part_a_payload(&lxmf_like));
        // …and vice versa: the right length with a foreign tag is not a bundle either.
        let mut wrong_tag = wire.clone();
        wrong_tag[0] = min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX;
        assert!(!is_pq_bundle_part_a_payload(&wrong_tag));

        assert!(!is_pq_bundle_part_a_payload(&[]));
    }

    // -- PREKEY-ROTATION S2 -------------------------------------------------

    /// TASK-170 §3.0: the owner answers `want = Cached` for its own address,
    /// so an asker has one receive path whoever answers. The answer verifies
    /// for the delivery address with no prior knowledge of the owner, and its
    /// part B is the epoch the serve rotated to, as with plain part B.
    #[test]
    fn own_cached_answer_verifies_and_carries_the_rotated_spk() {
        let owner = peer();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut own = OfflinePrekeyStore::new(T0);
        let wire = serve_own_cached(
            &owner.priv_id,
            &owner.dest,
            &mut own,
            &store,
            T0 + PREKEY_ROTATION_PERIOD_SECS,
            [0x5A; FRESHNESS_LEN],
        );
        assert_eq!(own.current().epoch, 2, "serve rotated before signing");

        let cached = PqBundleCached::from_bytes(&wire).expect("parse");
        assert_eq!(cached.address(), Ok(owner.dest.hash));
        let (bound, prekey) = cached.verify(&owner.dest.hash).expect("verify");
        assert!(bound.is_pq_bound());
        assert_eq!(stored_prekey(&prekey), stored(&own.current()));
    }

    /// T4: the key a sender binds from part B is the receiver's CURRENT rotated
    /// epoch, and an envelope sealed to it still opens after the receiver has
    /// rotated once more. Part B is produced by the node's own serve function,
    /// which rotates first: at `T0 + T` epoch 1 is due, so what goes out is
    /// epoch 2.
    #[test]
    fn sender_binds_the_rotated_spk_and_its_envelope_opens_after_rotation() {
        let receiver = peer();
        let receiver_store = min_store::Store::open_in_memory().unwrap();
        let mut own = OfflinePrekeyStore::new(T0);
        let served_at = T0 + PREKEY_ROTATION_PERIOD_SECS;
        let wire_b = serve_own_part_b(
            &receiver.priv_id,
            &receiver.dest,
            &mut own,
            &receiver_store,
            served_at,
            [0x5A; FRESHNESS_LEN],
        );
        let current = own.current();
        assert_eq!(
            current.epoch, 2,
            "serve rotated the due epoch before signing"
        );

        let sender_store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        seed_core_only(&sender_store, &mut table, &receiver, 1);
        bind_verified_part_a(
            &receiver.part_a_wire(),
            receiver.dest.hash,
            &mut table,
            &sender_store,
            9_000,
        )
        .unwrap();
        bind_verified_part_b(
            &wire_b,
            receiver.dest.hash,
            &NO_CHALLENGE,
            &table,
            &sender_store,
            (served_at * 1000) as i64,
        )
        .unwrap();

        let bound = sender_store
            .known_dest_prekey(receiver.dest.hash)
            .unwrap()
            .expect("part B bound a prekey");
        assert_eq!(bound, stored(&current), "sender holds the current epoch");

        let ek: [u8; min_ratchet::pqxdh::MLKEM1024_EK_LEN] =
            bound.mlkem_ek.as_slice().try_into().unwrap();
        let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
            &receiver.dest.hash,
            &bound.x25519_pub,
            &ek,
            b"sealed to the rotated spk",
        )
        .unwrap();

        let outcome = rotate_own_prekeys(
            &mut own,
            &receiver_store,
            served_at + PREKEY_ROTATION_PERIOD_SECS,
        );
        assert_eq!(
            outcome.rotated_to,
            Some(3),
            "receiver rotated again before opening"
        );

        let (legacy_dk, _) =
            derive_static_mlkem_from_seed(&receiver.priv_id.mlkem_derivation_seed());
        let opened = own
            .open_offline_envelope(
                LegacyEpochZero {
                    me: &receiver.priv_id,
                    mlkem_dk: &legacy_dk,
                },
                &envelope,
            )
            .expect("an epoch in grace opens the envelope");
        assert_eq!(
            opened.epoch, 2,
            "opened by the served epoch, not by epoch 0"
        );
        assert_eq!(opened.body, b"sealed to the rotated spk");
    }

    /// DB file path for a store that really persists the sidecar.
    fn file_store_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "min-node-own-prekeys-{tag}-{}-{:?}.db",
            std::process::id(),
            std::thread::current().id()
        ))
    }

    /// T7: boot finds slots whose current epoch is overdue, rotates to epoch 2
    /// and persists it — re-reading the sidecar shows epoch 2, not epoch 1.
    #[test]
    fn boot_rotates_an_overdue_sidecar_and_persists_it() {
        let db = file_store_path("boot");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let store = min_store::Store::open(&db, None).unwrap();
        store
            .own_prekeys_save(&OfflinePrekeyStore::new(T0).to_bytes())
            .unwrap();

        let (own, unsaved) = boot_own_prekeys(&store, T0 + PREKEY_ROTATION_PERIOD_SECS + 1);
        assert!(!unsaved);
        assert_eq!(own.current().epoch, 2, "boot rotated the overdue epoch");

        let reread =
            OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
        assert_eq!(
            reread.current().epoch,
            2,
            "the rotation reached the sidecar"
        );
        assert_eq!(reread.current(), own.current());

        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// Step 4г (§3.0, arm (м″)): the owner's clock went back — the sidecar's
    /// current epoch was issued more than the skew ahead of `now`. Boot issues
    /// a fresh epoch at once and persists it, rather than waiting out the
    /// drift; the old slot stays, it opens until its own `accept_until`.
    #[test]
    fn boot_reissues_an_epoch_from_the_future_and_persists_it() {
        let db = file_store_path("clock-back");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let store = min_store::Store::open(&db, None).unwrap();
        let ahead = T0 + min_ratchet::pair_secret::PAIR_CLOCK_SKEW_SECS + 1;
        store
            .own_prekeys_save(&OfflinePrekeyStore::new(ahead).to_bytes())
            .unwrap();

        let (own, unsaved) = boot_own_prekeys(&store, T0);
        assert!(!unsaved);
        assert_eq!(
            own.live_epochs(),
            vec![1, 2],
            "a fresh epoch, the old one kept"
        );
        let reread =
            OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
        assert_eq!(
            reread.current(),
            own.current(),
            "the reissue reached the sidecar"
        );

        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// Step 4г (§7.3 "dead SPK"): a node booted locked issues a fresh epoch
    /// in memory and says so; on unlock the epoch is laid over the slots the
    /// sidecar already held and persisted, so the slots handed out before
    /// and the one handed out while locked all open after a restart.
    #[test]
    fn an_epoch_issued_while_locked_reaches_the_sidecar_on_unlock() {
        let db = file_store_path("locked-boot");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let dek = [0x5D; 32];
        let mut store = min_store::Store::open(&db, Some(dek)).unwrap();
        let before = OfflinePrekeyStore::new(T0);
        let before_key = before.current().mlkem_ek;
        store.own_prekeys_save(&before.to_bytes()).unwrap();
        store.lock();

        let (mut own, unsaved) = boot_own_prekeys(&store, T0 + 60);
        assert!(unsaved, "locked: the epoch lives in memory only");
        let locked_key = own.current().mlkem_ek;
        assert_ne!(locked_key, before_key, "a fresh epoch, not the disk one");
        assert!(
            !settle_own_prekeys(&mut own, &store, T0 + 60),
            "still locked: nothing to settle"
        );

        store.unlock(dek);
        assert!(settle_own_prekeys(&mut own, &store, T0 + 120));
        assert_eq!(own.live_epochs(), vec![1, 2]);
        assert_eq!(
            own.current().mlkem_ek,
            locked_key,
            "the handed-out epoch stays current"
        );
        let reread =
            OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
        assert_eq!(reread.live_epochs(), vec![1, 2]);
        assert_eq!(reread.current(), own.current(), "on disk");

        let (_, unsaved) = boot_own_prekeys(&store, T0 + 180);
        assert!(!unsaved, "an unlocked boot persists or reads the sidecar");
        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// TASK-221: a node locked past the life of its prekey still issues one
    /// that can carry a new pair — in memory, owed to the sidecar.
    #[test]
    fn a_locked_node_rotates_in_memory_past_the_life_of_its_prekey() {
        use min_ratchet::pair_secret::prekey_fits_pair;
        use min_ratchet::prekey_rotation::PREKEY_GRACE_SECS;
        let db = file_store_path("locked-rotate");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let dek = [0x5E; 32];
        let mut store = min_store::Store::open(&db, Some(dek)).unwrap();
        store
            .own_prekeys_save(&OfflinePrekeyStore::new(T0).to_bytes())
            .unwrap();
        let mut own = load_own_prekeys(&store, T0).unwrap();
        store.lock();

        let late = T0 + PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS;
        assert!(
            !prekey_fits_pair(own.current().valid_until, late),
            "scene: the loaded prekey carries no new pair"
        );
        let mut unsaved = false;
        rotate_own_prekeys_on_tick(&mut own, &store, late, &mut unsaved);
        assert!(
            prekey_fits_pair(own.current().valid_until, late),
            "a pair builds to the locked node"
        );
        assert!(unsaved, "the epoch is owed to the sidecar");

        store.unlock(dek);
        assert!(settle_own_prekeys(&mut own, &store, late));
        let reread =
            OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
        assert_eq!(reread.current(), own.current(), "on disk after unlock");
        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// TASK-221: slots loaded from the sidecar and rotated while locked are
    /// settled once each — the loaded ones are not laid over themselves.
    #[test]
    fn settling_an_in_memory_rotation_does_not_double_the_loaded_slots() {
        let db = file_store_path("locked-rotate-dup");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
        let dek = [0x5F; 32];
        let mut store = min_store::Store::open(&db, Some(dek)).unwrap();
        store
            .own_prekeys_save(&OfflinePrekeyStore::new(T0).to_bytes())
            .unwrap();
        let mut own = load_own_prekeys(&store, T0).unwrap();
        store.lock();

        // Due, with the first slot still in its grace.
        let due = T0 + PREKEY_ROTATION_PERIOD_SECS + 1;
        let mut unsaved = false;
        rotate_own_prekeys_on_tick(&mut own, &store, due, &mut unsaved);
        assert_eq!(own.live_epochs(), vec![1, 2]);

        store.unlock(dek);
        assert!(settle_own_prekeys(&mut own, &store, due));
        assert_eq!(own.live_epochs(), vec![1, 2], "each slot once");
        drop(store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    // -- PREKEY-ROTATION S3 --------------------------------------------------

    /// The race gap 4 closes: two independent `Store` handles on the same
    /// path (FFI's `intro_card_export` vs. the node loop's boot) both find no
    /// sidecar and both call `load_own_prekeys` — before the fix, the second
    /// writer's `own_prekeys_save` would silently clobber the first writer's
    /// already-handed-out epoch. Simulated by calling `load_own_prekeys`
    /// twice against two separate `Store::open` handles with nothing on disk
    /// yet: the second call must return the FIRST call's epoch, not its own
    /// fresh one, and what is on the sidecar afterwards must match it.
    #[test]
    fn a_second_loader_on_an_empty_sidecar_adopts_the_first_loaders_epoch() {
        let db = file_store_path("race");
        let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);

        let first_store = min_store::Store::open(&db, None).unwrap();
        let first = load_own_prekeys(&first_store, T0).unwrap();

        let second_store = min_store::Store::open(&db, None).unwrap();
        let second = load_own_prekeys(&second_store, T0 + 1).unwrap();

        assert_eq!(
            second.current(),
            first.current(),
            "the loser adopts the winner's epoch instead of handing out an unpersisted one"
        );

        let on_disk =
            OfflinePrekeyStore::from_bytes(&first_store.own_prekeys_load().unwrap().unwrap())
                .unwrap();
        assert_eq!(
            on_disk.current(),
            first.current(),
            "exactly one epoch reached the sidecar — the first writer's"
        );

        drop(first_store);
        drop(second_store);
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&sidecar);
    }

    // -- ONBOARD-1-NFC ------------------------------------------------------

    impl Peer {
        fn card(&self, name: &str) -> Vec<u8> {
            build_own_intro_card(&self.priv_id, &self.dest, &self.spk, name)
        }
    }

    /// A card introduces from ZERO: the peer is in neither the store nor the path-table, and after
    /// reception it is at once verifiable (part A) and offline-addressable (part B).
    /// Over the air this does not happen — there an announce with core keys is needed first.
    #[test]
    fn intro_card_binds_a_stranger_in_one_step() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());

        let bound = bind_verified_intro_card(&p.card("Аня"), &store, 9_000).unwrap();
        assert_eq!(bound.dest_hash, p.dest.hash);
        assert_eq!(bound.display_name, "Аня");

        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert!(row.is_pq_bound());
        assert_eq!(row.prekey, Some(stored(&p.spk)));
        assert_eq!(row.last_seen_ms, 9_000);
    }

    /// A card does not overwrite an already known route — it knows nothing about routes.
    #[test]
    fn intro_card_keeps_known_route() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let p = peer();
        seed_core_only(&store, &mut table, &p, 3);

        bind_verified_intro_card(&p.card(""), &store, 9_000).unwrap();

        let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
        assert_eq!(row.next_hop, Some([0x42; ADDRESS_LEN]));
        assert_eq!(row.hops, 3);
    }

    /// The only thing the card's self-verifiability rests on: replacing
    /// the core keys while keeping the address is impossible — the address is recomputed from them.
    #[test]
    fn intro_card_with_swapped_core_keys_is_rejected() {
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = peer();
        let attacker = peer();

        let mut forged = victim.card("Аня");
        let core_at = 2 + ADDRESS_LEN;
        forged[core_at..core_at + min_identity::CORE_PUBLIC_LEN]
            .copy_from_slice(&attacker.priv_id.public().to_bytes());

        assert!(matches!(
            bind_verified_intro_card(&forged, &store, 9_000),
            Err(IntroCardError::Verify(PqBundleError::AddressMismatch))
        ));
        assert!(store.known_dest_get(victim.dest.hash).unwrap().is_none());
    }

    /// Part B from ANOTHER peer does not pass: the signature commits to the address.
    #[test]
    fn intro_card_with_foreign_prekey_is_rejected() {
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = peer();
        let attacker = peer();

        let mut forged = victim.card("Аня");
        let b_at = 2 + ADDRESS_LEN + min_identity::CORE_PUBLIC_LEN + PQ_BUNDLE_PART_A_WIRE_LEN;
        forged[b_at..b_at + PQ_BUNDLE_PART_B_WIRE_LEN].copy_from_slice(&attacker.part_b_wire());

        assert!(matches!(
            bind_verified_intro_card(&forged, &store, 9_000),
            Err(IntroCardError::Verify(_))
        ));
        assert!(store.known_dest_get(victim.dest.hash).unwrap().is_none());
    }

    /// A break in the medium must not look like a valid card. We check
    /// EVERY prefix, not just "one byte shorter": with NFC it breaks exactly so —
    /// on an arbitrary chunk.
    #[test]
    fn every_truncation_of_a_card_is_rejected() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        let card = p.card("Аня");

        for cut in 0..card.len() {
            assert!(
                bind_verified_intro_card(&card[..cut], &store, 9_000).is_err(),
                "length prefix {cut} accepted as a whole card"
            );
        }
        assert!(bind_verified_intro_card(&card, &store, 9_000).is_ok());
    }

    /// An extra tail is a refusal too: the card's length is set by its own fields.
    #[test]
    fn trailing_garbage_is_rejected() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        let mut card = p.card("Аня");
        card.push(0xFF);

        assert!(matches!(
            bind_verified_intro_card(&card, &store, 9_000),
            Err(IntroCardError::Malformed(_))
        ));
    }

    /// The name is cut at a character boundary: a break inside UTF-8 would make the card
    /// unparseable on reception, not merely ugly.
    #[test]
    fn long_name_is_cut_on_a_char_boundary() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        // Cyrillic = 2 bytes per character ⇒ 40 characters = 80 B > the cap of 64.
        let long: String = "я".repeat(40);

        let card = p.card(&long);
        assert_eq!(card.len(), INTRO_CARD_FIXED_LEN + 64);

        let bound = bind_verified_intro_card(&card, &store, 9_000).unwrap();
        assert_eq!(bound.display_name, "я".repeat(32));
    }

    /// A foreign container is not accepted by magic/version — the card must not
    /// silently swallow, for example, a bare part A.
    #[test]
    fn foreign_container_is_rejected_by_magic_and_version() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();

        let mut wrong_magic = p.card("");
        wrong_magic[0] = PQ_BUNDLE_PART_A_PREFIX;
        assert!(matches!(
            bind_verified_intro_card(&wrong_magic, &store, 9_000),
            Err(IntroCardError::Malformed(_))
        ));

        let mut wrong_ver = p.card("");
        wrong_ver[1] = INTRO_CARD_VER + 1;
        assert!(matches!(
            bind_verified_intro_card(&wrong_ver, &store, 9_000),
            Err(IntroCardError::Malformed(_))
        ));
    }

    // -- ONBOARD-1: explicit degradation on an expired card ----------------------

    /// The moment after which the card's pre-key `peer()` (the epoch issued in
    /// `T0`) is certainly dead at the peer: `rotate_if_due` would erase this seed. It is also
    /// the moment from which the card must be rejected, not silently
    /// accepted with a key that no one can open the envelope with any more.
    fn dead_since() -> u64 {
        T0 + PREKEY_ROTATION_PERIOD_SECS + min_ratchet::prekey_rotation::PREKEY_GRACE_SECS
    }

    /// Red before the fix: the old implementation accepted a card with any
    /// `valid_until`, because before `PREKEY-ROTATION` S2 the pre-key never
    /// expired structurally. An explicit error instead of a silent write of a dead key —
    /// and that IS the degradation "expired ⇒ fetch a fresh one in the announce" from `ONBOARD-1`.
    #[test]
    fn intro_card_with_expired_prekey_is_rejected_and_writes_nothing() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        let card = p.card("Аня");

        let now_ms = (dead_since() as i64 + 1) * 1000;
        let err = bind_verified_intro_card(&card, &store, now_ms)
            .expect_err("a card with a dead pre-key must not be accepted");
        assert!(
            matches!(err, IntroCardError::Expired { valid_until, .. } if valid_until == p.spk.valid_until),
            "expected Expired with a valid valid_until field, got: {err}"
        );
        assert!(
            store.known_dest_get(p.dest.hash).unwrap().is_none(),
            "a card rejected for expiry must not reach the store"
        );
    }

    /// Boundary: `now == dead_since` the epoch is still alive (the guard must not reject
    /// a live key — a regression that was already rolled back once for
    /// `ONBOARD-1-NFC`, see `PREKEY-ROTATION`).
    #[test]
    fn intro_card_with_prekey_still_in_grace_is_accepted() {
        let store = min_store::Store::open_in_memory().unwrap();
        let p = peer();
        let card = p.card("Аня");

        let now_ms = dead_since() as i64 * 1000;
        let bound = bind_verified_intro_card(&card, &store, now_ms)
            .expect("at the grace-window boundary the pre-key is still alive");
        assert_eq!(bound.dest_hash, p.dest.hash);
        assert!(store.known_dest_get(p.dest.hash).unwrap().is_some());
    }
}
