// SPDX-License-Identifier: Apache-2.0
//! Handlers for incoming packets and helpers for building the self-announce.
//!
//! Extracted from `min-cli/src/main.rs` when `min-node` was split out (Stage 4).
//! These functions are called from `node_loop` for every `TransportEvent::Packet`.

use min_identity::ADDRESS_LEN;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_packet::link::{
    compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof, LinkRequest, RNS_MTU,
    SIGNALLING_MODE,
};
use min_packet::{AnnouncePacket, DataPacket};
use min_path::PathTable;
use min_ratchet::pair_registry::PairRegistry;
use min_transport::{Transport, TransportAddr};
use rand::Rng;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::events::{
    AnnounceOutcome, DataOutcome, LinkOutcome, LinkRole, LxmfOutcome, ProofOutcome,
};
use crate::link_state::{self, LinkRegistry};
use crate::node::ttl_deadline;
use crate::nonce_cache::NonceTracker;
use crate::pair_intake::PairCounter;

/// Nonce domain of a one-packet envelope under a pair (TASK-170 §5). The
/// Link path leaves bytes `[24..32]` zero, so a non-zero domain keeps the two
/// receivers' spaces apart; `0x01` was the retired classic envelope's.
const NONCE_DOMAIN_PAIR: u8 = 0x02;

/// What an inbound pair made of a single packet (TASK-170 §5).
enum PairOpen {
    /// Opened under a live pair of `sender` that expires at `expires_at`.
    Opened {
        sender: [u8; ADDRESS_LEN],
        expires_at: u64,
        plaintext: Vec<u8>,
    },
    /// Shaped as an envelope to us, but its hint names no live pair.
    Unknown,
    /// Not a pair envelope: too short, non-contributory, or failed AEAD.
    NotPair,
}

/// Open `token` as a one-packet envelope under a live inbound pair of
/// `registry`; a pair past `expires_at` (unix seconds) opens nothing.
fn open_under_pair(
    me: &PrivateIdentity,
    token: &[u8],
    registry: &mut PairRegistry,
    now: u64,
) -> PairOpen {
    let mut sender = None;
    let opened = min_crypto::pair_envelope::open(me, token, |id| {
        let held = registry.inbound(id).filter(|held| held.expires_at > now)?;
        sender = Some((held.sender, held.expires_at));
        Some(held.seed.clone())
    });
    match (opened, sender) {
        (Ok(opened), Some((sender, expires_at))) => {
            registry.inbound_seed(&opened.pair_id, now);
            PairOpen::Opened {
                sender,
                expires_at,
                plaintext: opened.plaintext,
            }
        }
        (Err(min_crypto::pair_envelope::PairEnvelopeError::UnknownPair { .. }), _) => {
            PairOpen::Unknown
        }
        _ => PairOpen::NotPair,
    }
}

/// Unix seconds on the axis announce emission stamps are written on: the
/// node's [`Clock`], the wall clock in production. A received stamp is
/// bounded on the same axis (TASK-205). TASK-230: under a virtual clock the
/// stamp moves with the scene, as a device's moves with the day; on the
/// host's wall clock it stood still for a whole run of `min-sim`, and an
/// announce was no sign of life.
fn emission_now_secs(clock: Clock) -> u64 {
    clock.unix_secs()
}

/// Test `random_hash` whose emission stamp lies in the past (TASK-205 refuses
/// stamps ahead of the clock): `tag` in the random half and in the low four
/// stamp bytes, so a larger tag still means a later stamp.
#[cfg(test)]
pub(crate) fn past_stamp(tag: u8) -> [u8; 10] {
    [tag, tag, tag, tag, tag, 0, tag, tag, tag, tag]
}

/// 5 random + 5 big-endian unix-seconds — the format of reference RNS `Identity.get_random_hash`.
pub fn generate_random_hash() -> [u8; 10] {
    random_hash_at(Clock::real())
}

/// [`generate_random_hash`] stamped on `clock` (TASK-230).
pub fn random_hash_at(clock: Clock) -> [u8; 10] {
    let mut out = [0u8; 10];
    rand::rng().fill_bytes(&mut out[..5]);
    let bytes = emission_now_secs(clock).to_be_bytes();
    out[5..].copy_from_slice(&bytes[3..8]);
    out
}

/// Build an AnnouncePacket with our LXMF destination and random_hash.
///
/// `app_data` — the already-encoded announce payload (MSGR-PROFILE:
/// `profile::encode(name, status)`); it is built once in `node_loop` as the
/// loop-local `announce_app_data`, so the **contents** of the profile card are the same at
/// all announce sites (tick, propagation, PathRequest reply, ResolveContact).
///
/// **There is no longer byte identity between them, and this is deliberate**
/// (`PATH-RESPONSE-CONTEXT`): the reply to a path request is built by
/// [`build_path_response_announce`] and carries context `0x0B`. The former invariant
/// "all announce sites are byte-identical" meant that on the wire a reply to a path request was
/// indistinguishable from the periodic profile card — that is, it lost exactly the
/// distinction for whose sake RNS introduced that context.
pub fn build_self_announce(
    me: &PrivateIdentity,
    app_data: &[u8],
    my_lxmf_dest: &Destination,
    clock: Clock,
) -> AnnouncePacket {
    AnnouncePacket::build(me, my_lxmf_dest, random_hash_at(clock), app_data)
}

/// `PATH-RESPONSE-CONTEXT`: our profile card **as a reply to a path-request** —
/// the same contents as the periodic one, plus context `0x0B`
/// ([`min_packet::announce::CONTEXT_PATH_RESPONSE`]). RNS does this through
/// `destination.announce(path_response=True)` (`Transport.py:2930`).
///
/// A separate function rather than a flag at the call site: the producer must be pinnable by a
/// test, otherwise "we set the context" would be checked only by a scene where the number of
/// path requests drifts from seed to seed.
///
/// The signature is not affected: `build_signed_data` covers
/// `destination_hash ‖ public_key ‖ name_hash ‖ random_hash ‖ app_data`, and the
/// context byte is not included in it — so the mark does not break `verify` on the
/// receiving side and does not move the golden vector of the profile card.
pub fn build_path_response_announce(
    me: &PrivateIdentity,
    app_data: &[u8],
    my_lxmf_dest: &Destination,
    clock: Clock,
) -> AnnouncePacket {
    let mut answer = build_self_announce(me, app_data, my_lxmf_dest, clock);
    answer.is_path_response = true;
    answer
}

/// `ANNOUNCE-SEND-NO-MTU-GATE`: build the wire form of the profile card, **recording** an overrun
/// of the relay budget.
///
/// Before this fix the announce path never called `mtu::ensure_relayable` — neither the
/// tick, nor the path-request reply, nor the propagation node's profile card. The guarantee
/// comes not from this check but from the profile budget (`profile::ANNOUNCE_APP_DATA_BUDGET`,
/// guarded by `worst_case_announce_fits_the_relay_budget`); here is a watchdog for the
/// case of a new field in `app_data`: then the log will hold the reason, rather than the node
/// silently becoming invisible behind the first relay.
///
/// Why a log record rather than a refusal: one's own profile card is the only way to be
/// found. Dropping its sending means switching the node off the network in order to stop it
/// sending an overlong packet. The same choice, for the same reason, as [`crate::sender`] makes
/// on the ordinary message path.
pub fn announce_wire_observed(packet: &AnnouncePacket, path: &'static str) -> Vec<u8> {
    let wire = packet.to_bytes();
    if let Err(e) = min_packet::mtu::ensure_relayable(&wire) {
        warn!(
            path,
            len = e.len,
            budget = e.max,
            "ANNOUNCE-SEND-NO-MTU-GATE: own card over the relay budget — it goes out over \
                TCP/BLE, but will not pass MTU 500 past the first relay"
        );
    }
    wire
}

/// Load the snapshot of known_destinations from disk and seed the in-RAM PathTable.
/// Records older than DEFAULT_PATH_TTL are skipped (a de facto startup GC).
///
/// `KNOWN-DEST-NEVER-PURGED`: skipping a row when reading it and deleting it are
/// different things, and until now only the first was done. Here the table is also
/// cleaned: expired rows and everything above the RAM ceiling leave the disk rather than
/// continuing to occupy it. This is startup cleanup, not periodic;
/// the periodic one must sit next to `path_table.gc` in the `node_loop` tick.
///
/// `PATH-WARMUP-UNORDERED-OVER-CAP`: the freshest
/// [`min_path::MAX_KNOWN_DESTINATIONS`] rows are loaded, and each row's `last_seen` is derived
/// from its own mark on disk. Previously everyone was given one and the same
/// `now`, so on overflow `min_by_key` chose among items EQUAL in the order of the
/// `HashMap` traversal — which paths survive the start was decided not by age.
pub fn warm_up_path_table(clock: Clock, store: &min_store::Store, table: &mut PathTable) {
    let now_ms = clock.unix_ms_i64();
    let ttl_ms = min_path::DEFAULT_PATH_TTL.as_millis() as i64;
    match store.known_dest_prune(min_path::MAX_KNOWN_DESTINATIONS, ttl_ms, now_ms) {
        Ok(0) => {}
        Ok(pruned) => info!(pruned, "known_destinations: startup cleanup"),
        Err(e) => warn!(error = %e, "known_dest_prune failed — table not cleaned"),
    }
    let mut loaded = match store.known_dest_load_recent(min_path::MAX_KNOWN_DESTINATIONS) {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %e, "known_dest_load_recent failed — warm-up skipped");
            return;
        }
    };
    // `PATH-WARMUP-UNORDERED-OVER-CAP`: rows come from disk FRESHEST FIRST
    // (`ORDER BY last_seen_ms DESC`) — that is how the very
    // `MAX_KNOWN_DESTINATIONS` worth raising are selected. But they cannot be seeded in this same
    // order: the RAM ceiling evicts the oldest of those already in place, so the one seeded last —
    // that is, the oldest — would evict a fresher one. The selection order and the seeding order
    // are opposite here, and it is exactly this reversal that separates them; changing it to `ASC`
    // in the SQL would be wrong: there
    // the sort decides WHICH rows are chosen, not the insert order.
    loaded.reverse();
    let mut warmed = 0usize;
    let mut stale = 0usize;
    let mut unbound = 0usize;
    let now_instant = clock.now();
    for kd in loaded {
        if now_ms.saturating_sub(kd.last_seen_ms) > ttl_ms {
            stale += 1;
            continue;
        }
        // `LINK-PQ-UPGRADE` §6.4 item 6: a peer identity kept after M3 without
        // any path. Seeding it would invent a direct neighbour; the identity is
        // still read from disk by `bound_identity`.
        if kd.hops == crate::pq_bundle_session::NO_PATH_HOPS {
            continue;
        }
        // ANNOUNCE-A2: identity_pub is persisted in two forms — hybrid (2016 B,
        // S8c bound: hash() = the address) and core-only (64 B, the PQ bundle not yet
        // received). The second form is raised too: the path to a peer must not depend
        // on whether we have already fetched its PQ key. The classical path
        // (X25519 encryption, Ed25519 verify) works on the core keys.
        let pub_id = match PublicIdentity::from_stored_bytes(&kd.identity_pub) {
            Ok(p) => p,
            Err(e) => {
                warn!(error = %e, "warm-up: bad identity_pub, skip");
                continue;
            }
        };
        if !pub_id.is_pq_bound() {
            unbound += 1;
        }
        let entry = min_path::PathEntry {
            public_identity: pub_id,
            hops: kd.hops,
            transport_id: kd.next_hop,
            app_data: Vec::new(),
            // `PATH-WARMUP-UNORDERED-OVER-CAP`: the record's age is carried over
            // the disk, rather than being zeroed. `checked_sub` — because `Instant` cannot
            // go earlier than the process start: where the mark is older than the
            // process itself, the start moment is taken (the record is still the
            // oldest possible).
            last_seen: now_instant
                .checked_sub(Duration::from_millis(
                    now_ms.saturating_sub(kd.last_seen_ms).max(0) as u64,
                ))
                .unwrap_or(now_instant),
            // PKT-F15: the on-disk snapshot does not keep the profile card ⇒ we cannot answer for
            // this path to a foreign path-request until we hear a fresh one.
            announce_wire: None,
        };
        table.seed(kd.dest_hash, entry);
        warmed += 1;
    }
    if warmed + stale > 0 {
        // `unbound` — how many paths were raised without a PQ key. This is not an error but
        // a volume of work for lazy fetching of the bundle (A4).
        info!(warmed, stale, unbound, "PathTable warm-up from disk");
    }
}

/// `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`: a core key ALREADY bound to
/// this address, regardless of whether it is closed by a PQ bundle.
///
/// It differs from [`crate::pq_bundle_session::bound_identity`] by the question, not the
/// source: that one answers "is the peer verified" and therefore discards a core-only
/// record, whereas here we need "which key occupied the slot". Both carriers by construction
/// hold the FIRST key seen — RAM via `kept_identity` in
/// `PathTable::record_at`, disk via `DO UPDATE SET` without `identity_pub` —
/// so this is one value, not two opinions. Both are asked because
/// `PathTable::gc` may remove the RAM record while the row on disk is alive.
///
/// Returns `Ok(None)` exactly when nothing is known about the address: the slot
/// is free, and we accept the profile card as a TOFU hint (the price of the A5
/// slim, recorded in `unknown_peer_announce_is_accepted_as_core_only_hint`).
///
/// `Err` when the slot's owner cannot be read (TASK-262): a failed read is not a
/// free slot, so the caller drops the card rather than let it bind the address.
fn pinned_core_key(
    dest: &[u8; ADDRESS_LEN],
    table: &PathTable,
    store: Option<&min_store::Store>,
) -> Result<Option<[u8; min_identity::CORE_PUBLIC_LEN]>, SlotUnreadable> {
    if let Some(entry) = table.get(dest) {
        return Ok(Some(entry.public_identity.to_bytes()));
    }
    match store {
        Some(s) => pinned_from_lookup(s.known_dest_get(*dest)),
        None => Ok(None),
    }
}

/// Why [`pinned_core_key`] could not name the slot's owner.
#[derive(Debug, thiserror::Error)]
enum SlotUnreadable {
    /// The store failed to read the row.
    #[error("store read failed: {0}")]
    Store(min_store::StoreError),
    /// The row is there, its key does not parse.
    #[error("the pinned key does not parse")]
    Key,
}

/// The store's half of [`pinned_core_key`]: the row's verdict on the slot.
fn pinned_from_lookup(
    lookup: min_store::Result<Option<min_store::known_dest::KnownDest>>,
) -> Result<Option<[u8; min_identity::CORE_PUBLIC_LEN]>, SlotUnreadable> {
    let Some(row) = lookup.map_err(SlotUnreadable::Store)? else {
        return Ok(None);
    };
    PublicIdentity::from_stored_bytes(&row.identity_pub)
        .map(|id| Some(id.to_bytes()))
        .map_err(|_| SlotUnreadable::Key)
}

/// `ANNOUNCE-A5-COREONLY-TOFU` + `GROUP-FABRICATED-IN-OWNERS-NAME`: remove the
/// **unverified** slot of the address from both carriers. Returns
/// `(record removed, path removed)`.
///
/// Called on proof that the record is erroneous: today this is
/// `PqBundleError::AddressMismatch` (the bundle arrived and did not match the address) and
/// a mismatch of the slot's key with the key read by a human from the QR screen
/// (design `GROUP-ROLE-CERTS-V2`).
///
/// # Why a function, and not two calls in a row
///
/// The verdict "the record is unverified" is issued by exactly one of the two carriers —
/// the store, where the condition `length(identity_pub) = CORE_PUBLIC_LEN` stands **in
/// the SQL itself** and never deletes a hybrid row, whichever code calls it.
/// [`PathTable::remove`] has no such condition at all: it is an unconditional
/// `HashMap::remove` and knows nothing about verification. Call them
/// independently — and an address closed by a PQ bundle would lose its path, so the
/// caveat "a verified record will not be shifted by the rule" would be true only
/// halfway.
///
/// Hence the order here is load-bearing, and the link is "and", not "both":
/// the store decides, the path executes.
pub fn drop_unverified_slot(
    store: &min_store::Store,
    table: &mut PathTable,
    dest_hash: [u8; ADDRESS_LEN],
) -> (bool, bool) {
    let forgotten = match store.known_dest_forget_unverified(dest_hash) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, destination = %hex::encode(dest_hash),
                  "known_dest_forget_unverified failed — slot not released");
            return (false, false);
        }
    };
    let path_removed = forgotten && table.remove(&dest_hash);
    (forgotten, path_removed)
}

/// Process an incoming announce: verify the signature, persist into known_destinations,
/// record into PathTable. Returns `Some(AnnounceOutcome)` if verify passed,
/// `None` if the announce was rejected.
///
/// ANNOUNCE-A5: before verify we raise the **already verified** identity of this
/// address, if we have it. The slim profile card does not carry the PQ key, so the address
/// in it is checked exactly when the key is known from the PQ bundle — and then a
/// forgery is rejected (`DestinationMismatch`), so the path of a known peer cannot be
/// intercepted. For an unknown address there is nothing to check against: the card gives
/// only "a path there exists", and the identity will be closed by the bundle (A4).
pub fn handle_incoming_announce(
    clock: Clock,
    announce: &AnnouncePacket,
    table: &mut PathTable,
    store: Option<&min_store::Store>,
) -> Option<AnnounceOutcome> {
    // `PATH-RECORD-HAS-NO-HOPS-CEILING`: RNS keeps the hop ceiling in the same
    // condition as path acceptance (`Transport.py:1737`: `packet.hops <
    // PATHFINDER_M+1`). We had the ceiling only on the relay
    // (`relay::MAX_HOPS`), while acceptance wrote a record at any `hops` up to 255 —
    // there was one defence, and its absence here meant that a path of a plainly
    // impossible distance still occupied a slot. The constant is the very same one,
    // not a copy of it: two numbers would drift apart silently.
    if announce.hops > crate::relay::MAX_HOPS {
        warn!(
            hops = announce.hops,
            max = crate::relay::MAX_HOPS,
            destination = %hex::encode(announce.destination_hash),
            "announce beyond the hop ceiling — path not written"
        );
        return None;
    }
    // `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`: the remainder of the closed
    // `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`. That one closed the KEYS on both
    // carriers, but left the ROUTE changeable, and this was deliberate: after the A5 slim
    // the profile card is always core-only, so for a peer whose PQ bundle has not yet
    // been fetched it is the only source of `next_hop`. Forbidding a core-only
    // card to touch the path is not possible: the node would stop refreshing the route for
    // almost everyone.
    //
    // But "the same card" and "any card" are different permissions. The address
    // commits to the core keys (`PublicIdentity::hash` hashes them together with
    // ML-DSA), so an HONEST card for an occupied address carries exactly the core key that
    // is already in the record; picking another would mean breaking SHA-256. So the check
    // against the key occupying the slot lets through a normal path update in full and
    // cuts off exactly an interception. Without it `verify` did not check the address at all
    // (the check sits under `if let Some(mldsa_public)`), and a card with foreign
    // core keys reached `known_dest_upsert` and `PathTable::record_at`.
    //
    // Convergence of the network is not broken by this: the TOFU of the first arrival still
    // replaces the documented path `ANNOUNCE-A5-COREONLY-TOFU` —
    // `known_dest_forget_unverified` + `PathTable::remove` on proof of
    // `PqBundleError::AddressMismatch` — and it clears BOTH carriers, that is, this
    // binding too.
    match pinned_core_key(&announce.destination_hash, table, store) {
        Ok(Some(pinned)) if pinned != announce.public_key => {
            warn!(
                destination = %hex::encode(announce.destination_hash),
                "card with a foreign core key for an occupied address — path left alone"
            );
            return None;
        }
        Ok(_) => {}
        Err(e) => {
            warn!(
                destination = %hex::encode(announce.destination_hash),
                error = %e,
                "slot owner unreadable — card dropped, the address stays unbound"
            );
            return None;
        }
    }
    let known = crate::pq_bundle_session::bound_identity(&announce.destination_hash, table, store);
    let known_mldsa = known.as_ref().and_then(|id| id.mldsa_public());
    match announce.verify(known_mldsa) {
        Ok(pub_id) => {
            // SEC-7: app_data carries the display name (PII) — we log only the length.
            tracing::info!(
                destination = %hex::encode(announce.destination_hash),
                address_verified = known_mldsa.is_some(),
                app_data_len = announce.app_data.len(),
                "announce received"
            );
            if let Some(s) = store {
                // ANNOUNCE-A2: we persist in the form in which we know the peer. After
                // A5 the profile card is always core-only (64 B) — not a loss: the hybrid
                // arrives in the bundle, while a core-only upsert by construction cannot
                // overwrite the PQ material already obtained (see `known_dest_upsert`).
                let identity_pub = pub_id.stored_bytes();
                let entry = min_store::known_dest::KnownDest {
                    dest_hash: announce.destination_hash,
                    identity_pub,
                    next_hop: announce.transport_id,
                    hops: announce.hops,
                    last_seen_ms: clock.unix_ms_i64(),
                    // ANNOUNCE-A5: the offline ML-KEM pre-key no longer travels in the
                    // announce (`prekey_len = 0`) — its only source is now the PQ
                    // bundle (A3b). Parsing it here would mean
                    // keeping a second, always-empty path to the same field.
                    prekey: None,
                };
                if let Err(e) = s.known_dest_upsert(&entry) {
                    warn!(error = %e, "known_dest_upsert failed");
                }
            }
            // The hash of the verified identity — only if we have one. For a core-only
            // record, `hash()` gives the hash of the core keys at the same width:
            // a value that looks like an address but is not one (class A1),
            // so we output `None` outwards, not a plausible garbage.
            let identity_hash = known.as_ref().map(|id| id.hash());
            // `SIM-PATHTABLE-REAL-CLOCK`: the mark is taken from [`Clock`], not from
            // `Instant::now()` inside `PathTable::record`. Under virtual clocks
            // (min-sim) the scales diverge: `last_seen` lived on the wall axis,
            // while `PathTable::gc` compares it with `clock.now()` — that is, with the
            // virtual one. The `Clock` invariant ("under Virtual ALL the node's mono values
            // come from `clock.now()`") was violated here.
            table.record_announce_at(announce, pub_id, clock.now(), emission_now_secs(clock));
            Some(AnnounceOutcome {
                destination_hash: announce.destination_hash,
                identity_hash,
                app_data: announce.app_data.clone(),
            })
        }
        Err(e) => {
            warn!(error = %e, destination = %hex::encode(announce.destination_hash), "rejected invalid announce");
            None
        }
    }
}

/// SEC flood guard: the maximum number of records in `inbound_spool`. Overflow = drop
/// as before the spool.
///
/// The former comment promised "each one — a sealed DM of at most a few KB ⇒ in total
/// ~a few MB". The promise outlived its premise: the constant was not touched, but
/// its INPUT changed. A follow-up added a second site — [`ingest_link_lxmf`] calls
/// [`spool_locked_inbound`] for Resource-over-Link large attachments, and an attachment
/// arrives there whole.
///
/// Measurement (`tests/spool_flood_guard_counts_bytes.rs`, the tree before the fix): 12
/// messages with an attachment ⇒ **524 457 bytes per row**, while the guard sees
/// "12 of 500" and stays silent. The ceiling was **250 MiB**, not "a few MB", i.e.
/// exhaustion of the phone's disk.
///
/// The attachment itself is bounded not by `MAX_EFFICIENT_SIZE` (1 MiB), as one might
/// decide from the Resource path, but by `min_lxmf` `MAX_BIN_OR_STR_BYTES` = 512
/// KiB: measured threshold 524_288 ⇒ `files=1`, 524_289 ⇒ `files=0`. Hence
/// "250", not "500".
const MAX_SPOOL_ROWS: i64 = 500;

/// SEC flood guard, second axis: the spool ceiling in BYTES.
///
/// One axis of rows alone is too little — a row count knows nothing about the size of a row, and
/// the difference between them on this path is three-thousandfold (153 B for a bare DM
/// against 524 457 B for a DM with an attachment; both numbers are taken by the instrument above).
///
/// The exact form — `SELECT SUM(length(sealed))` — would require a new method
/// in `min-store`; here the budget holds because **the allowed number of rows
/// depends on the size of the one about to be written**
/// ([`spool_row_allowance`]). For a stream of uniform records — and a flood is exactly
/// such — this is the same budget; for a mix of sizes it gives the same thing to within
/// one largest row, because the largest is refused
/// as soon as the rows gathered exceed its own quota.
const MAX_SPOOL_BYTES: usize = 32 * 1024 * 1024;

/// The overhead of `seal_to_self` over the payload of the record.
///
/// Measured on the measurement scene: an attachment of 524 288 B ⇒ a sealed row of 524 457 B
/// under the classical seal; the seal at epoch 0 (TASK-170 step 6) is longer by the
/// ML-KEM ciphertext and the offline-envelope header. The pin —
/// `spool_seal_overhead_tests`.
/// The budget is computed by the load, so the actual volume on disk is higher
/// by no more than `rows × SPOOL_SEAL_OVERHEAD`.
const SPOOL_SEAL_OVERHEAD: usize = 1763;

/// How many spool rows are allowed if the next one weighs `record_bytes`.
///
/// A bare DM (hundreds of bytes) gets the former [`MAX_SPOOL_ROWS`] — the behaviour of
/// small messages is not changed by this fix. A DM with a 512 KiB attachment gets
/// 62 rows, i.e. the same 32 MiB.
fn spool_row_allowance(record_bytes: usize) -> i64 {
    let weighed = MAX_SPOOL_BYTES / (record_bytes + SPOOL_SEAL_OVERHEAD).max(1);
    MAX_SPOOL_ROWS.min(weighed as i64).max(1)
}

/// FT-net4 bug-2/7 (sealed inbound spool): `inbox_insert` failed. If the cause is
/// `Locked` (the DEK collapsed in the background) and background delivery is on, we do not lose the
/// message: we pack the fields into [`crate::spool::SpoolRecord`], seal it to
/// our own epoch 0 (`seal_to_self` — the DEK is not needed, safe when locked), and
/// put it raw into the opaque `spool_append` (it writes when locked).
/// `drain_inbound_spool` on the foreground will decrypt it and move it
/// into the inbox + emit. Returns `true` if the record went into the spool. Any other
/// error (or toggle OFF) — the current warn+drop. Called from BOTH receive paths:
/// opportunistic direct LXMF (`handle_incoming_data`, inline images/files) AND
/// Resource-over-Link large attachments (`ingest_link_lxmf` — follow-up closed,
/// `me`/toggle threaded into the signature). `SpoolRecord` v2 carries the attachment ⇒ drain
/// restores it. See `crate::spool` (module doc).
/// A message the group handlers consume. A locked store must not spool it
/// as a 1-1 row: the row keeps none of these fields, and the MLS handshake
/// would be lost with them. One list for both spool sites — the copies had
/// drifted, and the fragments of a Welcome cut over the MTU were spooled
/// with the join they carried (TASK-252, scene (ж) in `min-sim`).
fn carries_group_meta(lxmf: &min_lxmf::LxmfMessage) -> bool {
    lxmf.kp_request
        || lxmf.kp_response.is_some()
        || lxmf.mls_welcome.is_some()
        || lxmf.mls_commit.is_some()
        || lxmf.group_msg.is_some()
        || lxmf.group_catchup.is_some()
        || lxmf.group_nack.is_some()
        || lxmf.group_ack.is_some()
        || lxmf.group_meta_frag.is_some()
        || lxmf.member_block.is_some()
        || lxmf.welcome_relay.is_some()
        || lxmf.mls_left.is_some()
        || lxmf.mls_kicked.is_some()
        || lxmf.qr_invite_token.is_some()
}

fn spool_locked_inbound(
    store: &min_store::Store,
    insert_err: &min_store::StoreError,
    me: &PrivateIdentity,
    background_delivery: bool,
    lxmf: &min_lxmf::LxmfMessage,
    received_at: i64,
    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: the hash travels into the spool together with the body.
    // Computing it on drain would have nothing to compute from — the signed wire is no longer
    // there, and it cannot be restored from the record's fields byte for byte.
    msg_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
) -> bool {
    if !matches!(insert_err, min_store::StoreError::Locked) {
        warn!(error = %insert_err, "inbox_insert failed");
        return false;
    }
    if !background_delivery {
        warn!("inbox_insert Locked + background delivery OFF — drop");
        return false;
    }
    // SEC: flood guard — without a cap a verified peer could flood messages
    // while the app is backgrounded and fill the disk (unbounded inbound_spool).
    // An Err from spool_count = fail-closed drop (the same degradation as before the spool).
    //
    // The load is computed BEFORE `seal_to_self`: a doomed record must not
    // buy itself a hybrid seal for half a megabyte.
    let record_bytes = lxmf.content.len()
        + lxmf.title.len()
        + lxmf.reply_quote.as_ref().map_or(0, |q| q.len())
        + lxmf.image.as_ref().map_or(0, |(t, d)| t.len() + d.len())
        + lxmf
            .files
            .first()
            .map_or(0, |(name, data)| name.len() + data.len());
    append_sealed_to_spool(store, record_bytes, received_at, || {
        crate::spool::seal_to_self(me, &spool_record(lxmf, received_at, msg_hash))
    })
}

/// The spool row of an LXMF [`spool_locked_inbound`] keeps.
fn spool_record(
    lxmf: &min_lxmf::LxmfMessage,
    received_at: i64,
    msg_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
) -> crate::spool::SpoolRecord {
    let title = if lxmf.title.is_empty() {
        None
    } else {
        Some(lxmf.title.clone())
    };
    let reply_quote = lxmf.reply_quote.as_ref().map(|q| q.as_bytes().to_vec());
    crate::spool::SpoolRecord {
        source_hash: lxmf.source_hash,
        title,
        content: lxmf.content.clone(),
        received_at,
        ttl_secs: lxmf.ttl_secs,
        reply_quote,
        lxmf_timestamp: lxmf.timestamp,
        // FT-net4 bug-2/7 follow-up: inline attachments survive a locked DEK.
        // The inbox persists only the first file ⇒ we spool the first one (drain parity).
        image: lxmf.image.clone(),
        file: lxmf.files.first().cloned(),
        msg_hash: Some(msg_hash),
    }
}

/// TASK-219: the group half of [`spool_locked_inbound`]. A group message is
/// decrypted before its row is written and MLS has spent its key, so a row
/// a locked store refused goes to the spool or is lost. The same toggle and
/// flood guard hold. Returns whether it went.
pub(crate) fn spool_locked_group_message(
    store: &min_store::Store,
    me: &PrivateIdentity,
    background_delivery: bool,
    rec: &crate::spool::GroupSpoolRecord,
) -> bool {
    if !background_delivery {
        warn!("group_inbox_insert Locked + background delivery OFF — drop");
        return false;
    }
    let record_bytes = rec.group_id.len() + rec.sender_key.len() + rec.body.len();
    append_sealed_to_spool(store, record_bytes, rec.recv_ts_ms, || {
        crate::spool::seal_group_to_self(me, rec)
    })
}

/// The flood guard, the seal and the append both spool kinds share. The
/// guard runs before `seal`: a doomed row buys no hybrid seal.
fn append_sealed_to_spool(
    store: &min_store::Store,
    record_bytes: usize,
    received_at: i64,
    seal: impl FnOnce() -> Result<Vec<u8>, crate::spool::SpoolError>,
) -> bool {
    let allowance = spool_row_allowance(record_bytes);
    match store.spool_count() {
        Ok(n) if n >= allowance => {
            warn!(
                rows = n,
                allowance, record_bytes, "inbound_spool full — drop (flood guard)"
            );
            return false;
        }
        Ok(_) => {}
        Err(e) => {
            warn!(error = %e, "spool_count failed — drop (fail-closed)");
            return false;
        }
    }
    let sealed = match seal() {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!(error = %e, "spool seal failed (Locked-inbound drop)");
            return false;
        }
    };
    match store.spool_append(&sealed, received_at) {
        Ok(_) => true,
        Err(e) => {
            warn!(error = %e, "spool_append failed (Locked-inbound drop)");
            false
        }
    }
}

/// Whether the LXMF carries the meta payload it was built for. Such a packet
/// is empty by `content`/`title` — the whole point lies in `fields[0xFD]` — and it
/// must not get into the 1-1 history: there it is visible to the user as an empty
/// line.
///
/// The enumeration is ONE for both receivers (`handle_incoming_data` —
/// the single packet, [`ingest_link_lxmf`] — the payload assembled by a Resource).
/// Previously the list was copied into both places and edited one field at a time:
/// the comments next to it keep two such passes — "an empty line on each chat-open/flip"
/// (added `noss`/`ss_taken`) and "on each role-change/block fan-out" (added `role_change`/
/// `member_block`). None of them added the group and roster fields,
/// so here the whole class is enumerated at once: 1-1, roster and MLS.
/// so the whole class is listed here at once: 1-1, roster and MLS.
///
/// `channel_id` is deliberately not here — a channel post carries non-empty content and
/// is cut off by the separate `is_channel_post` (it is roster history, not an empty
/// placeholder).
fn carries_meta_payload(lxmf: &min_lxmf::LxmfMessage) -> bool {
    // 1-1 meta.
    lxmf.read_to.is_some()
        || lxmf.delivery_ack.is_some()
        || lxmf.reaction.is_some()
        || lxmf.edit_ref.is_some()
        || lxmf.delete_target_ts.is_some()
        || lxmf.typing
        || lxmf.noss.is_some()
        || lxmf.nofwd.is_some()
        || lxmf.avatar.is_some()
        || lxmf.ss_taken
        // Roster: membership and moderation.
        || lxmf.member_block.is_some()
        || lxmf.roster_leave.is_some()
        || lxmf.roster_remove.is_some()
        || lxmf.roster_join_sig.is_some()
        || lxmf.roster_invite_blob.is_some()
        // Group (MLS): one list with the spool gate (TASK-255: this copy
        // missed `group_ack` and `group_meta_frag`, and each left an empty
        // letter in the 1-1 history).
        || carries_group_meta(lxmf)
}

/// Both delivery proofs — transport and LXMF — for `packet_hash`, in the
/// order the sender expects them.
fn push_delivery_proofs(
    out: &mut DataOutcome,
    packet_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
    me: &PrivateIdentity,
) {
    for kind in [min_packet::ProofKind::Packet, min_packet::ProofKind::Lxmf] {
        out.proofs
            .push(min_packet::ProofPacket::build(packet_hash, kind, me).to_bytes());
    }
}

/// Process an incoming DATA packet (single destination).
///
/// Returns the PROOF bytes + an optional `LxmfOutcome` (if the payload turned out to be
/// a correct LXMF message, not necessarily verified).
///
/// Holds no pairs, so a single packet to the delivery address opens nothing
/// here (TASK-170 §8); it still takes a pair ack and propagation traffic.
#[allow(clippy::too_many_arguments)]
pub fn handle_incoming_data(
    clock: Clock,
    data: &DataPacket,
    me: &PrivateIdentity,
    my_lxmf_dest_hash: &[u8; ADDRESS_LEN],
    my_propagation_dest_hash: Option<&[u8; ADDRESS_LEN]>,
    table: &PathTable,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    gate: &crate::propagation::PropagationGate,
    nonce_tracker: &mut NonceTracker,
) -> DataOutcome {
    handle_incoming_data_paired(
        clock,
        data,
        me,
        my_lxmf_dest_hash,
        my_propagation_dest_hash,
        table,
        store,
        background_delivery,
        gate,
        nonce_tracker,
        None,
    )
}

/// [`handle_incoming_data`] that also opens one-packet envelopes under the
/// inbound pairs of `pairs` (TASK-170 §5).
#[allow(clippy::too_many_arguments)]
pub fn handle_incoming_data_paired(
    clock: Clock,
    data: &DataPacket,
    me: &PrivateIdentity,
    my_lxmf_dest_hash: &[u8; ADDRESS_LEN],
    my_propagation_dest_hash: Option<&[u8; ADDRESS_LEN]>,
    table: &PathTable,
    store: Option<&min_store::Store>,
    background_delivery: bool,
    gate: &crate::propagation::PropagationGate,
    nonce_tracker: &mut NonceTracker,
    pairs: Option<&mut PairRegistry>,
) -> DataOutcome {
    let mut out = DataOutcome::default();
    // Link-addressed packets do not belong here — they are parsed by
    // `handle_incoming_link_data`.
    let Some(dest_hash) = data.target.as_single() else {
        return out;
    };
    let dest_is_delivery = dest_hash == my_lxmf_dest_hash;
    let dest_is_propagation = my_propagation_dest_hash.is_some_and(|h| dest_hash == h);
    if !dest_is_delivery && !dest_is_propagation {
        // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: the gate was completely silent.
        // The behaviour does not change — the packet is still dropped here and now,
        // only the mark that it was dropped HERE goes outwards.
        out.not_our_destination = true;
        return out;
    }

    let raw = data.to_bytes();
    let packet_hash = match min_packet::compute_packet_hash(&raw) {
        Some(h) => h,
        None => {
            warn!("compute_packet_hash: buffer too short");
            return out;
        }
    };

    // C-S2 SEC-3: a single packet to the propagation destination may carry
    // an envelope — the node queues it as opaque (it has nothing to decrypt it with, and
    // that is the invariant). We recognise it by parsing the outer header (prefix + version +
    // length), NOT by the first byte.
    //
    // The former one-byte hint was wrong on every 256-th classical
    // packet (the ephemeral X25519 is uniformly random and started with 0xC0), and for the sake of
    // this the branch "not opened as an envelope — try classical" was kept.
    // Together with `ver=2` (`PKT-F18`) it disappeared too: this path has
    // nothing left with which to open an envelope — a live `ver=3` opens the delivery
    // Resource by the static ML-KEM key (`node.rs`, P3-D), which is not here. That is why
    // destination.
    let looks_like_envelope = dest_is_propagation
        && min_crypto::propagation::parse_envelope_outer(&data.encrypted_token).is_ok();

    // TASK-197: the single-packet nonce, recorded once the packet opened and
    // marked proven once the proof went out.
    let single_nonce: [u8; 32];
    // TASK-170 §5 step 4: the sender of the pair the packet opened under.
    let pair_sender: [u8; ADDRESS_LEN];
    let plaintext = if looks_like_envelope {
        let Some(s) = store else {
            warn!("propagation envelope without store — drop");
            return out;
        };
        // There is no Link ⇒ `LINKIDENTIFY` could not have happened ⇒ the uploader is anonymous
        // and pays under the general rule.
        let outcome = crate::propagation::ingest_propagation_envelope(
            s,
            &data.encrypted_token,
            clock.unix_ms_i64(),
            gate.anonymous(),
            &mut gate.stamp_work(),
        );
        out.propagation_ingest = Some(outcome);
        // `PKT-F10b-UPLOAD-REJECT-SILENT`: the proof — AFTER the decision, not before it.
        // It used to stand as the first line of the branch, and the uploader received
        // a receipt for an envelope which the node immediately threw away:
        // that is not an absence of a signal but a wrong signal. Mirror of
        // `LXMRouter.py:2129-2136` — `packet.prove()` is called ONLY when
        // all the transfer's messages have passed the stamp check.
        //
        // Nothing here can name the cause: this is a structural boundary, not an
        // unfinished job: a single packet arrives without a Link, there is no return channel to the
        // uploader (the envelope is opaque to the node — not even the sender's address can be
        // taken out of it). The absence of a proof is read by the uploader as
        // "did not get through", and on this path it is the only truth the node
        // can tell.
        if outcome.accepted() {
            out.proofs.push(
                min_packet::ProofPacket::build(packet_hash, min_packet::ProofKind::Packet, me)
                    .to_bytes(),
            );
        } else {
            warn!(
                ?outcome,
                "propagation ingest (single packet) rejected — proof NOT sent"
            );
        }
        return out;
    } else {
        // DELIV-REPLAY-AFTER-ROW-DELETE: replay BEFORE decrypt — a mirror of the
        // Link path (`handle_incoming_link_data`). The only dedup here
        // was the UNIQUE index on `inbox.msg_hash` (migration 0022), but the key
        // lives INSIDE the row: delete the row (TTL of ephemerals, deleting a
        // conversation, the retention cap) — the key is lost — and the packet passes again.
        // The nonce lies in the envelope and does not depend on the row.
        //
        // msg_hash is unsuitable here on principle: it is computed AFTER decrypt,
        // while the point is to drop before it.
        //
        // TASK-170 §3.3: a pair ack travels open — it holds no secret: the
        // tag is a MAC under the seed. It carries no LXMF and is not proved:
        // the ack is itself the answer.
        if dest_is_delivery && data.context == min_packet::CONTEXT_PAIR_ACK {
            out.pair_ack = Some(data.encrypted_token.clone());
            return out;
        }
        // TASK-170 §5, §8: a single packet opens only as a one-packet
        // envelope under an inbound pair; the classic envelope is retired.
        // Its nonce sits behind the hint, so which bytes are the nonce is
        // known only once the format is, and the replay check follows the
        // open.
        let under_pair = match pairs {
            Some(registry) if dest_is_delivery => {
                open_under_pair(me, &data.encrypted_token, registry, clock.unix_secs())
            }
            _ => PairOpen::NotPair,
        };
        let (sender, pair_expires_at, pt) = match under_pair {
            PairOpen::Opened {
                sender,
                expires_at,
                plaintext,
            } => (sender, expires_at, plaintext),
            PairOpen::Unknown => {
                out.pair_envelope = Some(PairCounter::EnvelopeUnknownPair);
                warn!("single data under a pair we do not hold, drop");
                return out;
            }
            PairOpen::NotPair => {
                warn!("could not decrypt data for our destination");
                return out;
            }
        };
        let Some(nonce24) = min_crypto::pair_envelope::pair_nonce_of(&data.encrypted_token) else {
            warn!("single data too short for AEAD nonce, drop");
            return out;
        };
        // The domain byte separates the single space from the link space:
        // Link puts nonce24 into the same low 24 B and leaves the tail as zeros.
        // A live collision risk was absent — it would require a coincidence of 24
        // random bytes (2^-192). The byte's value lies elsewhere and it is greater: it
        // makes the spaces EXPLICITLY disjoint, so if one of the
        // paths ever changes the nonce_id output (say, Link takes
        // `[24..32]`), they will not begin to collide silently.
        let mut nonce_id = [0u8; 32];
        nonce_id[..24].copy_from_slice(&nonce24);
        nonce_id[24] = NONCE_DOMAIN_PAIR;
        if nonce_tracker.is_replay(&nonce_id, clock.unix_ms_i64()) {
            // TASK-197: a byte copy of a packet we proved is the sender's
            // resend after a lost proof — prove it again, or it resends in
            // vain. The proof signs `packet_hash` alone and needs no decrypt.
            if nonce_tracker.was_proven(&nonce_id) {
                tracing::debug!("replay of a proven single data packet, proof resent");
                push_delivery_proofs(&mut out, packet_hash, me);
            } else {
                warn!("replay detected on single data, drop");
            }
            return out;
        }
        // TASK-224: the cache above forgets after an hour or 10k nonces; the
        // pair's record of what it opened lives as long as the pair. A store
        // that refuses the write (locked) leaves the cache alone on guard.
        if let (Some(s), Some(eph)) = (
            store,
            min_crypto::pair_envelope::pair_ephemeral_of(&data.encrypted_token),
        ) {
            match s.pair_seen_insert(&eph, pair_expires_at) {
                Ok(true) => {}
                Ok(false) => {
                    warn!("replay of a single data packet its pair opened before, drop");
                    return out;
                }
                Err(e) => warn!(error = %e, "pair_seen not written, the nonce cache alone guards"),
            }
        }
        pair_sender = sender;
        // TASK-197: only an opened packet spends its nonce. Recorded before
        // the open, a garbage copy carrying the genuine nonce dropped the
        // genuine packet as a replay for the whole TTL.
        nonce_tracker.record(nonce_id, clock.unix_ms_i64());
        single_nonce = nonce_id;
        // `PROOF-SENT-BEFORE-SIGNATURE-CHECK`: the proof is REMOVED from here, it moved behind
        // the signature check (below, under `if verified`). Decryption by acquaintance
        // is not that: our core public key travels in every profile card, so anyone who has heard
        // can seal to us — and we answered that with a receipt. The receipt went out even when LXMF
        // did not parse at all (`min_lxmf::parse` below returns from the function), and
        // when the signature of a known sender did not match. In RNS the decision about the
        // proof is made by the addressee's `proof_strategy`, and its default there is
        // not to prove
        // `PROVE_NONE` (`Destination.py:160`).
        //
        // The legacy propagation batch (without an envelope) was removed under CC-1 clean break:
        // the pair is opened only to the delivery destination.
        pt
    };

    let lxmf = match min_lxmf::parse(&plaintext) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "could not parse LXMF");
            return out;
        }
    };
    // TASK-170 §5 step 4: a pair opens only its sender's messages. Its id is
    // public once acked, so the hint alone names nobody.
    if pair_sender != lxmf.source_hash {
        out.pair_envelope = Some(PairCounter::EnvelopeSourceMismatch);
        warn!(
            pair_sender = %hex::encode(pair_sender),
            source = %hex::encode(lxmf.source_hash),
            "pair envelope from a source other than the pair's sender, drop"
        );
        return out;
    }
    out.pair_envelope = Some(PairCounter::EnvelopeOpened);

    // source_hash is now the sender's LXMF delivery dest (not the identity hash),
    // and path_table is keyed by dest-hash → a direct lookup instead of a scan by identity.
    let source_pub: Option<PublicIdentity> = table
        .get(&lxmf.source_hash)
        .map(|entry| entry.public_identity.clone());

    // `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: a signature alone is too little — it
    // matches also for a core-only alias. `min_lxmf::verify` checks
    // `lxmf_source_hash(pub) == source_hash`, and `PublicIdentity::hash()` for a record without
    // ML-DSA is computed from the core keys alone, that is, the address does NOT
    // commit to a PQ key. So an attacker who takes this very hash as his address is
    // self-consistent: a slim profile card is accepted for him, and an LXMF with this
    // `source_hash` passes `verify`. `verified` would then bypass the hold gate below
    // entirely — together with all the sinks it guards.
    let verified = source_pub.as_ref().is_some_and(|pub_id| {
        pub_id.is_pq_bound() && min_lxmf::verify(&lxmf, pub_id, &plaintext).is_ok()
    });

    // ANNOUNCE-A5: we know the sender, but only from the slim profile card — there is
    // nothing to check its signature with. `min_lxmf::verify` checks `lxmf_source_hash`,
    // derived from the FULL identity, and for a core-only record it cannot be recomputed.
    //
    // This is exactly the rule A4 introduced for the handshake, at a third entry point:
    // **an unverified identity is a reason to fetch the bundle, not to accept the
    // message halfway.** Halfway would mean: the body is cut by SEC-5, the meta fields
    // (kp_req/welcome/reaction) are zeroed — and yet the proof has ALREADY gone to the
    // sender, so he counts as delivered what we threw away. Hence we exit before any side
    // effects: without a proof the sender will repeat, and by the repeat
    // the bundle will be fetched.
    //
    // `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: the condition also covers the third case —
    // a sender whom we do not know AT ALL. Previously it alone went further, and there
    // SEC-5 finished it off: `LxmfOutcome::from_parsed` with `verified = false` zeroes all
    // `verified = false` zeroes all fields, including `group_msg` — and a group fan-out has no
    // repeat, so the message vanished for good, and with an already sent proof at that.
    // The order "a packet from a neighbour arrived before the card of its author" is ordinary
    // in a mesh, not an edge case: a measurement on
    // `group_member_relay_offline_owner` gave 3 failures out of 20.
    //
    // A verified forgery (`source_pub` bound, the signature did not match) does NOT
    // get here — otherwise the held queue would fill with someone else's garbage.
    if !verified && !source_pub.as_ref().is_some_and(|p| p.is_pq_bound()) {
        // `out.proofs.clear()` is no longer needed here and so was removed: before the
        // signature check nothing is put into it
        // (`PROOF-SENT-BEFORE-SIGNATURE-CHECK`).
        out.needs_bundle = Some((lxmf.source_hash, plaintext.clone()));
        tracing::debug!(
            source = %hex::encode(lxmf.source_hash),
            known = source_pub.is_some(),
            "A5: sender unverifiable (unknown or core-only) — message held until binding"
        );
        return out;
    }

    let verify_status = if verified {
        "verified"
    } else if source_pub.is_none() {
        "UNKNOWN-SOURCE"
    } else {
        "VERIFY-FAIL"
    };

    // SEC-7: we do NOT log the plaintext content/source in release (filter ≥INFO).
    tracing::debug!(
        status = verify_status,
        timestamp = lxmf.timestamp,
        content_len = lxmf.content.len(),
        "lxmf message"
    );

    // FT-net4 bug-2/7: true ⇒ the message went into the sealed spool (the locked-DEK path).
    // Then the live outcome is suppressed (`out.lxmf = None` below): the only emit
    // will be on `drain_inbound_spool` after unlock — otherwise a double LxmfReceived
    // (live now + drain on the foreground).
    let mut spooled = false;
    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: the dedup key of incoming — the same
    // `truncated_hash` of the signed wire, which the sender marks the queue row with
    // and which the recipient returns in the delivery ACK.
    let msg_hash = min_identity::truncated_hash(&plaintext);
    let mut duplicate = false;
    // TASK-282: the store refused the row and the spool did not take it.
    let mut not_stored = false;
    if verified {
        // MSGR-READ/REACT: meta messages (empty content+title + either
        // min:read_to, or min:react_*) do NOT get into the inbox — node.rs
        // applies them to the outbox/inbox through its own dispatcher. The PROOF below
        // goes out all the same (let the sender know we got it).
        // MSGR-CHANNEL C-S2: a channel post (`min:channel` set) is also NOT
        // in the inbox (it is roster history, not a DM thread). Otherwise the subscriber
        // would get BOTH ChannelPostReceived AND LxmfReceived with the same
        // with the content — duplicate display. Persist channel-post = carry
        // (separate roster_posts table; the UI is still live-only).
        let is_meta_msg =
            lxmf.content.is_empty() && lxmf.title.is_empty() && carries_meta_payload(&lxmf);
        let is_channel_post = lxmf.channel_id.is_some();
        if !is_meta_msg && !is_channel_post {
            if let Some(s) = store {
                let title: Option<&[u8]> = if lxmf.title.is_empty() {
                    None
                } else {
                    Some(lxmf.title.as_slice())
                };
                // MSGR-EPHEMERAL E2: one received_at for both insert AND expiry
                // (from-received — the recipient's copy; mesh delay must not
                // expire before delivery, research advisor #4). sweep will delete
                // (E1b-node-1). ttl=None ⇒ does not disappear (as before).
                let received_at = clock.unix_ms_i64();
                // MSGR-ATTACH/FILE persist (v17, bug-2): picture/file survives a
                // restart. MSGR-REPLY: snapshot of the quote. MSGR-READ: sender-set
                // wire-timestamp (receipt cursor). PROD-STORE-TX: everything in one
                // atomic INSERT instead of insert + 4 setters (a crash between them
                // left a partial row).
                let img = lxmf.image.as_ref();
                let f0 = lxmf.files.first();
                match s.inbox_insert_full(min_store::inbox::InboxInsertFull {
                    from_hash: lxmf.source_hash,
                    title,
                    content: &lxmf.content,
                    received_at_ms: received_at,
                    expires_at_ms: ttl_deadline(received_at, lxmf.ttl_secs),
                    reply_quote: lxmf.reply_quote.as_deref().map(|q| q.as_bytes()),
                    lxmf_timestamp_f64: Some(lxmf.timestamp),
                    image_bytes: img.map(|(_, b)| b.as_slice()),
                    image_type: img.map(|(t, _)| t.as_str()),
                    file_name: f0.map(|(n, _)| n.as_bytes()),
                    file_bytes: f0.map(|(_, b)| b.as_slice()),
                    msg_hash: Some(&msg_hash),
                }) {
                    Ok(Some(_inbox_id)) => {}
                    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: a copy already sits in the
                    // inbox. PROOF below goes out — and that is correct:
                    // silence on a duplicate would mean loss for the sender.
                    Ok(None) => {
                        duplicate = true;
                        tracing::debug!(
                            msg_hash = %hex::encode(msg_hash),
                            "duplicate incoming 1-1 — rows not added",
                        );
                    }
                    // FT-net4 bug-2/7: Err(Locked) (background, DEK collapsed) + toggle ON
                    // ⇒ into the sealed spool instead of drop; otherwise warn+drop (in the helper).
                    // Spool both text DMs AND inline attachments — opportunistic image/files
                    // (single packet under the pair, `pair_send::seal_for_peer`) arrive here,
                    // and `SpoolRecord` v2 carries them ⇒ drain restores the photo/file.
                    // Exclude ONE class — group-meta (kp/welcome/
                    // commit/group_msg/...): empty-content also arrives here, but spool+
                    // suppress would break `handle_incoming_group_meta` (node.rs gates on
                    // `if let Some(lxmf)`), losing the MLS handshake in the background.
                    // Resource-over-Link (large attachments) now spools symmetrically —
                    // `ingest_link_lxmf` calls the same `spool_locked_inbound`.
                    Err(e) => {
                        if carries_group_meta(&lxmf) {
                            warn!(error = %e,
                                "inbox_insert Locked for group-meta — drop (spool+suppress would \
                                    break the MLS handshake in the background)");
                        } else {
                            spooled = spool_locked_inbound(
                                s,
                                &e,
                                me,
                                background_delivery,
                                &lxmf,
                                received_at,
                                msg_hash,
                            );
                            not_stored = !spooled;
                        }
                    }
                }
            }
        }
        // TASK-282: a DM nothing kept is neither proven nor shown. The proof
        // used to go out before the write, and a refused row reached the
        // sender as "delivered": no retry, and the message gone after a
        // restart.
        if not_stored {
            warn!("DM not stored — proof withheld, the sender will resend");
            return out;
        }
        // `PROOF-SENT-BEFORE-SIGNATURE-CHECK`: both proofs — the transport one and
        // the LXMF one — go out HERE, that is, after `parse`, after the
        // sender's signature has matched, and after the write. Their order in
        // `out.proofs` is unchanged.
        push_delivery_proofs(&mut out, packet_hash, me);
        nonce_tracker.mark_proven(&single_nonce);
    }

    // SEC-5: with verified=false the plaintext content does NOT go up
    // (see `LxmfOutcome::from_parsed` — the single construction point).
    let mut outcome = LxmfOutcome::from_parsed(lxmf, verified);
    // UX-D-3: the packet arrived via relays — the flag lives even with
    // verified=false (it is path metadata, not plaintext content; SEC-5
    // is NOT violated).
    outcome.via_relay = data.hops > 0;
    outcome.duplicate = duplicate;
    // FT-net4 bug-2/7: if it went into the spool (locked) — do NOT hand out
    // the live outcome, so node.rs does not emit LxmfReceived now (drain emits on unlock).
    // PROOFs (out.proofs) are already sent — the sender sees delivery, retransmit
    // will not fire; that is exactly why the spool is mandatory (single-shot opportunistic).
    if !spooled {
        out.lxmf = Some(outcome);
    } else {
        // FT-net4 bug-2/7 (M4): signal node.rs to emit a content-less
        // BackgroundMessageSpooled (the FGS notification is still collapsed). source_hash =
        // the sender's delivery-dest (for the name lookup on the notification side).
        // `outcome.source_hash` is metadata (not SEC-5-stripped), intact at
        // verified=false; `lxmf` has already been moved into `from_parsed`.
        out.spooled_sender = Some(outcome.source_hash);
    }
    out
}

/// R4b-integ: finalize a signed LXMF assembled over Resource-over-
/// Link. The body is already Link- and Resource-decrypted by `ResourceLinkContext`
/// — this is directly the wire signed LXMF (WITHOUT identity-encrypt, unlike the
/// opportunistic path). Parse → source lookup in PathTable → verify →
/// inbox_insert (+ttl). Mirror of the verified branch of [`handle_incoming_data`]
/// WITHOUT PROOF (the Resource carries its own proof). `None` — does not parse.
/// `resource_rhash_hex` — MSGR-ATTACH-progress receiver-bar. `Some(hex)` ⇒
/// caller is the Resource-completion path (node.rs ~1979); the rhash is kept in
/// outcome for UI mapping into `ResourceReceiveProgress`. `None` ⇒ secure-
/// session app path (RatchetAction::DecryptedApp), there is no Resource.
pub fn ingest_link_lxmf(
    clock: Clock,
    raw_signed_lxmf: &[u8],
    table: &PathTable,
    store: Option<&min_store::Store>,
    me: &PrivateIdentity,
    background_delivery: bool,
    resource_rhash_hex: Option<String>,
) -> Option<LxmfOutcome> {
    // `GROUP-SIZE-CEILING-IS-SILENT`: what arrives here is a payload assembled by
    // the carrier — a Resource over an established Link, or a held inbound
    // already glued together from fragments. Both paid for entry, so MLS
    // control fields are offered the carrier's ceilings, not a single
    // packet's (`handle_incoming_data` stays on the strict ones).
    let lxmf = match min_lxmf::parse_carried(raw_signed_lxmf) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "resource-lxmf parse failed");
            return None;
        }
    };
    // FT-net4 bug-2/7 (Resource-over-Link follow-up): true ⇒ a verified DM went
    // into the sealed spool due to a locked DEK (background). Suppresses live emit (drain
    // emits on unlock), node.rs sends `BackgroundMessageSpooled`. Mirror of
    // `handle_incoming_data` for Resource-over-Link large attachments.
    let mut spooled = false;
    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: see `handle_incoming_data` — the dedup key
    // is the same on both receive paths.
    let msg_hash = min_identity::truncated_hash(raw_signed_lxmf);
    let mut duplicate = false;
    // TASK-282: see `LxmfOutcome::not_stored`.
    let mut not_stored = false;

    // source_hash = the sender's delivery-dest → direct lookup in path_table.
    let source_pub: Option<PublicIdentity> = table
        .get(&lxmf.source_hash)
        .map(|entry| entry.public_identity.clone());
    // `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: mirror of
    // `handle_incoming_data` — a self-consistent core-only alias passes
    // `verify` without a single PQ byte, so the binding is required separately.
    let verified = source_pub.as_ref().is_some_and(|pub_id| {
        pub_id.is_pq_bound() && min_lxmf::verify(&lxmf, pub_id, raw_signed_lxmf).is_ok()
    });

    // `A5-OPPORTUNISTIC-HOLD-LIMITS`, adjacent half: the same rule as
    // of a single packet (`handle_incoming_data`), the third entry point.
    //
    // The Link is classic, and a Resource over it can come from someone whose signature
    // cannot be checked: a stranger, or a peer known only from a slim profile card.
    // Such a letter used to come up with its body STRIPPED by SEC-5, so the user
    // saw an empty bubble while the message was lost
    // forever. One rule for both receive paths: an unverifiable identity is a reason
    // to fetch the bundle, not to accept the message halfway.
    //
    // A verified forgery (bound sender, signature mismatch) does NOT land here, its outcome
    // stays as before (SEC-5 strip); otherwise the held queue would fill with others' junk.
    // would otherwise fill up with others' junk.
    if !verified && !source_pub.as_ref().is_some_and(|p| p.is_pq_bound()) {
        warn!(
            source = %hex::encode(lxmf.source_hash),
            known = source_pub.is_some(),
            "A5: Resource-over-Link from an unverifiable sender — held until binding"
        );
        let mut out = LxmfOutcome::from_parsed(lxmf, false);
        out.needs_bundle = true;
        out.resource_rhash_hex = resource_rhash_hex;
        return Some(out);
    }

    if verified {
        // MSGR-READ/REACT: meta messages do NOT go into the inbox (see
        // handle_incoming_data, the same skip criterion).
        // MSGR-CHANNEL C-S2: channel-post is NOT in the inbox either (roster history,
        // not a DM thread). Persist channel-post = carry.
        let is_meta_msg =
            lxmf.content.is_empty() && lxmf.title.is_empty() && carries_meta_payload(&lxmf);
        let is_channel_post = lxmf.channel_id.is_some();
        if !is_meta_msg && !is_channel_post {
            if let Some(s) = store {
                let title: Option<&[u8]> = if lxmf.title.is_empty() {
                    None
                } else {
                    Some(lxmf.title.as_slice())
                };
                let received_at = clock.unix_ms_i64();
                // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: the path moved from
                // `inbox_insert` + four setters to the same atomic `inbox_insert_full`
                // as the opportunistic branch. The reason is not aesthetics: dedup is
                // decided by the UNIQUE index ON INSERT, and with an ignored INSERT the
                // setters would have nowhere to write; they would silently land in
                // someone else's row via `last_insert_rowid()`. It also removes the class
                // 'crash between insert and setter left a partial row' (PROD-STORE-TX),
                // which was the only such case left in the project
                // in this branch.
                let img = lxmf.image.as_ref();
                let f0 = lxmf.files.first();
                match s.inbox_insert_full(min_store::inbox::InboxInsertFull {
                    from_hash: lxmf.source_hash,
                    title,
                    content: &lxmf.content,
                    received_at_ms: received_at,
                    expires_at_ms: ttl_deadline(received_at, lxmf.ttl_secs),
                    reply_quote: lxmf.reply_quote.as_deref().map(|q| q.as_bytes()),
                    lxmf_timestamp_f64: Some(lxmf.timestamp),
                    image_bytes: img.map(|(_, b)| b.as_slice()),
                    image_type: img.map(|(t, _)| t.as_str()),
                    file_name: f0.map(|(n, _)| n.as_bytes()),
                    file_bytes: f0.map(|(_, b)| b.as_slice()),
                    msg_hash: Some(&msg_hash),
                }) {
                    Ok(Some(_inbox_id)) => {}
                    // A copy is already in the inbox (direct delivery + an offline envelope from
                    // the node on top of it). The delivery receipt still goes out
                    // further up the stack, see `ingest_secure_app_body`.
                    Ok(None) => {
                        duplicate = true;
                        tracing::debug!(
                            msg_hash = %hex::encode(msg_hash),
                            "duplicate incoming 1-1 (link/resource) — rows not added",
                        );
                    }
                    // FT-net4 bug-2/7 (Resource-over-Link follow-up): Err(Locked)
                    // (background, DEK collapsed) + toggle ON ⇒ into the sealed spool instead of
                    // drop. `SpoolRecord` v2 carries the large attachment (image/file)
                    // ⇒ drain restores it on unlock. Mirror of `handle_incoming_
                    // data`: group-meta (kp/welcome/commit/...) is NOT spooled;
                    // `handle_incoming_group_meta` (node.rs) handles the MLS-
                    // handshake on the returned `lxmf` independently of the inbox, and an
                    // empty-content spool would produce a phantom notification and an empty row.
                    Err(e) => {
                        if carries_group_meta(&lxmf) {
                            warn!(error = %e,
                                "resource-lxmf inbox_insert Locked for group-meta — drop \
                                    (group-meta handler processes it separately)");
                        } else {
                            spooled = spool_locked_inbound(
                                s,
                                &e,
                                me,
                                background_delivery,
                                &lxmf,
                                received_at,
                                msg_hash,
                            );
                            not_stored = !spooled;
                        }
                    }
                }
            }
        }
    }

    // SEC-5: with verified=false the plaintext content does NOT go up.
    let mut outcome = LxmfOutcome::from_parsed(lxmf, verified);
    // `resource_rhash_hex` is a wire path label, not plaintext content, so
    // it is NOT zeroed for verified=false (the unverified UI needs it too, to
    // remove the progress-bar placeholder).
    outcome.resource_rhash_hex = resource_rhash_hex;
    outcome.duplicate = duplicate;
    outcome.not_stored = not_stored;
    // `UX-D-3-resource-via-relay`: for a single packet the flag comes from
    // `data.hops`, the number of hops THIS packet went through. A payload
    // assembled by a Resource has no such number at all: the hops sit on the
    // Link's packets, and the assembled body does not inherit them. So a large attachment
    // that arrived by exactly the same route as the text did not get the 'via relay'
    // icon, not because the route was different, but because there was nothing
    // to measure it with.
    //
    // The same question (did it pass through others' nodes) is answered here by the
    // distance to the sender from the path table, recorded from the `hops` of its announce.
    // This is an ESTIMATE of the route length, not the route itself: the entry lives
    // its own life and may be updated after the Link is already up. An update to a shorter
    // path on a relayed Link gives a false negative, which is safe (no icon where it would
    // have been appropriate); an update to a longer one on a direct Link gives a false
    // positive and contradicts the rule below. Only remembering `hops` at establish time
    // fixes this; it is not filed as a separate item, because the case is rare and the
    // cost is state on the Link.
    //
    // If the path is unknown (`None`), leave `false`: the icon must mean
    // 'certainly via relay', not 'possibly'.
    outcome.via_relay = crate::link_budget::hops_to(&outcome.source_hash, Some(table), store)
        .is_some_and(|h| h > 0);
    // FT-net4 bug-2/7: went into the spool (locked, background) ⇒ signal node.rs NOT to emit
    // LxmfReceived now (drain emits on unlock), but to send a content-less
    // `BackgroundMessageSpooled`. The spool is only possible in the verified branch ⇒
    // `source_hash` is reliable.
    if spooled {
        outcome.spooled_sender = Some(outcome.source_hash);
    }
    Some(outcome)
}

/// G7: outcome of processing an incoming DataPacket-over-Link. Right now the only
/// reason surfaced upward is a successful LINK_IDENTIFY (the caller emits
/// `NodeEvent::LinkIdentified`). The other context arms are silent (they only change
/// registry state via `note_inbound`/`close`).
// `Eq` was dropped together with the appearance of `request`: a REQUEST has a `time` (f64
// of the sender, `Link.py:490`), and `f64` is not `Eq`. Outcomes can still be compared,
// but only via `PartialEq`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkDataOutcome {
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: the packet was dropped because there is no live
    /// session with such a `link_id` (a foreign or expired Link). The log line
    /// on this branch existed; the number did not.
    ///
    /// A flag, not a count, in place: see [`crate::events::DataOutcome::
    /// not_our_destination`], the same reason (handler signature).
    pub no_live_link: bool,
    /// `PKT-F13-channel-unwired`: a packet on a live Link whose context no arm
    /// decodes; the byte is given.
    ///
    /// The log record says 'the packet would fall into the catch-all', and that was a
    /// PREDICTION: the branch had only a `tracing::debug!` and nothing else, so no run
    /// could confirm or refute it. The flag makes the prediction measurable
    /// without changing routing: connecting `min-channel` is separate work,
    /// and faking it here is pointless.
    /// neither possible nor needed.
    ///
    /// The same technique as [`Self::no_live_link`] and `RELAY-DOES-NOT-CHECK-MTU`:
    /// first make it observable, then decide what to do about it.
    /// decide what to do about it.
    pub unknown_context: Option<u8>,
    /// G7: the initiator identified successfully by its LINK_IDENTIFY proof
    /// (signature over `link_id ‖ pubkey64` is valid). pubkey64 = X25519_pub(32)
    /// ‖ Ed25519_pub(32) — mirror RNS `Identity.get_public_key()`.
    pub identified: Option<([u8; 16], [u8; 64])>,
    /// Rule E of `LINK-PQ-UPGRADE` (§5.4): an upload on this Link was denied
    /// the `allow_unstamped` exception because its classically bound core is a
    /// configured peer's. Counted as `link_identify_peer_core_classic`.
    pub peer_core_classic_withheld: bool,
    /// RNS-2: the responder received a keepalive probe (`0xFF`); the caller must
    /// send an echo reply (`build_keepalive_reply_packet`) back to the
    /// initiator. Mirror of `Link.py:1149-1153`.
    pub keepalive_reply: Option<[u8; 16]>,
    /// A-S4c2-link-reuse: the peer closed the Link (LINKCLOSE, proof matched);
    /// the session is already evicted from LinkRegistry. The caller synchronizes
    /// dependent states (`RatchetRegistry::on_link_closed`).
    pub closed_link_id: Option<[u8; 16]>,
    /// ANNOUNCE-A3b + `SIM-FIND-13-S4`: the peer asks for a part of the PQ bundle:
    /// `(link_id, request: address, which part, call)`. The address is deliberately NOT
    /// checked for being 'ours': the node holds several destinations, and deciding whose
    /// bundle it may hand out must be done by the layer that knows those destinations (node_loop),
    /// not by the packet decoder.
    pub pq_bundle_request: Option<([u8; 16], min_ratchet::pq_bundle::PqBundleRequest)>,
    /// TASK-170 §3.0: the asked node is past this node's share —
    /// `(link_id, seconds to the end of its window)`. Whether the Link is one
    /// of this node's pulls or questions is the node loop's to decide.
    pub pq_bundle_busy: Option<([u8; 16], u16)>,
    /// `PKT-F10d` **G1**: a REQUEST arrived over an established Link:
    /// `(link_id, request_id, request)`. There is no `path_hash → handler` registry:
    /// the caller is exactly one, the propagation sync.
    ///
    /// `request_id` is computed HERE, from the decrypted bytes
    /// (`truncated_hash(plain)`), exactly as the sender computed it over the same bytes
    /// (`Link.py:492-497`). Computing it in the caller would expose plaintext for a hash.
    /// would mean exposing the plaintext just for a hash.
    ///
    /// The path (`path_hash`) is deliberately NOT checked: which paths the node serves is known
    /// to `node_loop` (it has the destinations and the config), not to the packet decoder,
    /// the same boundary as [`Self::pq_bundle_request`].
    pub request: Option<(
        [u8; 16],
        [u8; min_packet::request::TRUNCATED_HASH_LEN],
        min_packet::request::Request,
    )>,
    /// `PKT-F10d` **G1**: a RESPONSE arrived: `(link_id, response)`. Checking the
    /// `request_id` against the expected one is the job of `node_loop`: the registry of
    /// unfinished requests (together with their timeout) lives there.
    pub response: Option<([u8; 16], min_packet::request::Response)>,
    /// `PKT-F10b` + `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF` (**node**):
    /// the outcome of an upload over this Link, which must be named to the uploader. The packet
    /// is built and sent by `node_loop`.
    /// (`crate::propagation::build_upload_verdict_packet`).
    pub upload_verdict_out: Option<([u8; 16], crate::propagation::UploadVerdict)>,
    /// The same, but (**client**): the node issued a verdict on OUR upload over this
    /// Link. A separate field from [`Self::upload_verdict_out`]: one means 'we replied',
    /// the other 'they replied to us', and on one Link both sides are in principle possible.
    /// possible in principle.
    ///
    /// Both fields used to carry only a refusal, because success was silent.
    pub upload_verdict_in: Option<([u8; 16], crate::propagation::UploadVerdict)>,
    /// `PROP-PEER-SYNC-INSTRUMENT` (**node**): the link packet carried an envelope, and
    /// the node parsed it: the receive outcome for the counters. Separate from
    /// [`Self::upload_verdict_out`]: the verdict merges `Stored` and `Duplicate` into
    /// one `Accepted`, while the instrument needs both.
    pub propagation_ingest: Option<crate::propagation::IngestOutcome>,
    /// TASK-170 §3.3: a pair ack arrived on this Link; see
    /// [`crate::events::DataOutcome::pair_ack`].
    pub pair_ack: Option<Vec<u8>>,
    /// TASK-170 §7.3: the Link a frame opened on — its peer was heard live.
    pub opened: Option<[u8; 16]>,
}

/// Decrypt an incoming DataPacket-over-Link and dispatch it by context.
pub fn handle_incoming_link_data(
    clock: Clock,
    data: &DataPacket,
    registry: &mut LinkRegistry,
    store: Option<&min_store::Store>,
    nonce_tracker: &mut NonceTracker,
    now_ms: i64,
    gate: &crate::propagation::PropagationGate,
) -> LinkDataOutcome {
    let Some(link_id) = data.target.as_link().copied() else {
        tracing::debug!(
            "DataPacket-over-Link: packet addressed to the destination, not the link — ignored"
        );
        return LinkDataOutcome::default();
    };
    let Some(key) = registry.derived_key(&link_id) else {
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "DataPacket-over-Link: no live link (foreign or expired) — ignored"
        );
        return LinkDataOutcome {
            no_live_link: true,
            ..Default::default()
        };
    };
    // S4 (WIRE-CRYPTO-2): non-Resource Link data is decrypted via
    // `open_link` (XChaCha20-Poly1305). `expected_dir` = our rx_dir
    // (anti-reflection): our own packet reflected back carries our tx_dir,
    // so the AEAD tag will not match. key = 64B base from the registry (HKDF inside open_link).
    let Some(expected_dir) = registry.get(&link_id).map(|s| s.role.rx_dir()) else {
        return LinkDataOutcome::default();
    };
    // S4 replay BEFORE decrypt: nonce_id comes from the 24B AEAD nonce
    // (replacing the trailing HMAC; the tag is now 16B). A captured replay gives the same nonce.
    let Some(nonce24) = min_crypto::link_nonce_of(&data.encrypted_token) else {
        warn!("link data too short for AEAD nonce, drop");
        return LinkDataOutcome::default();
    };
    let mut nonce_id = [0u8; 32];
    nonce_id[..24].copy_from_slice(&nonce24);
    if nonce_tracker.is_replay(&nonce_id, now_ms) {
        warn!(link_id = %hex::encode(link_id), "replay detected on link-data, drop");
        return LinkDataOutcome::default();
    }
    let (_flags, plain) =
        match min_crypto::open_link(&key, &link_id, expected_dir, &data.encrypted_token) {
            Ok(v) => v,
            Err(e) => {
                warn!(error = ?e, "open link data failed");
                return LinkDataOutcome::default();
            }
        };
    // TASK-197: the nonce is spent only by a packet that opened.
    nonce_tracker.record(nonce_id, now_ms);

    let now = clock.now();
    let mut outcome = LinkDataOutcome {
        opened: Some(link_id),
        ..LinkDataOutcome::default()
    };

    // `LINK-PQ-UPGRADE` §3.2 item 2: anything but Link control and the
    // upgrade's own context is payload, and an `ANNOUNCE` is not admitted
    // after it.
    if !matches!(
        data.context,
        min_packet::CONTEXT_KEEPALIVE
            | min_packet::CONTEXT_LINKCLOSE
            | min_packet::LRRTT_CONTEXT
            | min_ratchet::link_upgrade::CONTEXT_LINK_PQ_UPGRADE
    ) {
        registry.note_payload(&link_id);
    }

    match data.context {
        min_packet::CONTEXT_KEEPALIVE => {
            // RNS-2, mirror Link.py:974 + 1149-1153:
            // - responder + probe 0xFF → refresh + echo-reply 0xFE;
            // - reply 0xFE (any role) → refresh, no echo;
            // - initiator + probe 0xFF → ignore WITHOUT refresh (exception
            //   in Link.py::receive: a foreign probe is not a sign of the peer being alive).
            let role = registry.get(&link_id).map(|s| s.role);
            match (role, plain.as_slice()) {
                (Some(link_state::LinkRole::Responder), [link_state::KEEPALIVE_PROBE]) => {
                    registry.note_inbound(&link_id, now);
                    outcome.keepalive_reply = Some(link_id);
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        "KEEPALIVE probe received — echo reply"
                    );
                }
                (Some(_), [link_state::KEEPALIVE_REPLY]) => {
                    registry.note_inbound(&link_id, now);
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        "KEEPALIVE reply received"
                    );
                }
                (Some(link_state::LinkRole::Initiator), [link_state::KEEPALIVE_PROBE]) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        "KEEPALIVE probe on the initiator side — ignored"
                    );
                }
                _ => {
                    tracing::warn!(
                        link_id = %hex::encode(link_id),
                        "KEEPALIVE with invalid payload (expected 0xFF/0xFE) — ignored"
                    );
                }
            }
        }
        min_packet::CONTEXT_LINKCLOSE => {
            if plain.as_slice() != link_id.as_slice() {
                tracing::warn!(
                    link_id = %hex::encode(link_id),
                    "LINKCLOSE with invalid payload (proof did not match link_id) — ignored"
                );
                return outcome;
            }
            registry.close(&link_id);
            outcome.closed_link_id = Some(link_id);
            info!(link_id = %hex::encode(link_id), "Link torn down by peer (LINKCLOSE)");
        }
        min_packet::request::REQUEST_CONTEXT => {
            // `PKT-F10d` G1: the caller is the propagation sync. No path registry is created:
            // the served path is exactly one, and `node_loop` decides about it,
            // which knows the node's destinations and config.
            registry.note_inbound(&link_id, now);
            match min_packet::request::Request::unpack(&plain) {
                Ok(req) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        path_hash = %hex::encode(req.path_hash),
                        data_len = req.data.as_ref().map_or(0, |d| d.len()),
                        time_s = req.time_s,
                        "REQUEST received → node_loop"
                    );
                    outcome.request =
                        Some((link_id, min_packet::request::truncated_hash(&plain), req));
                }
                Err(e) => {
                    warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "REQUEST payload malformed, drop"
                    );
                }
            }
        }
        min_packet::request::RESPONSE_CONTEXT => {
            // `PKT-F10d` G1: the registry of unfinished requests is held by `node_loop`
            // (one per sync Link); here there is only parsing.
            registry.note_inbound(&link_id, now);
            match min_packet::request::Response::unpack(&plain) {
                Ok(resp) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        request_id = %hex::encode(resp.request_id),
                        response_len = resp.response.as_ref().map_or(0, |r| r.len()),
                        "RESPONSE received → node_loop"
                    );
                    outcome.response = Some((link_id, resp));
                }
                Err(e) => {
                    warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "RESPONSE payload malformed, drop"
                    );
                }
            }
        }
        min_packet::CONTEXT_PAIR_ACK => {
            // TASK-170 §3.3: matched against the outbound pairs by the node
            // loop, whoever sent it.
            registry.note_inbound(&link_id, now);
            outcome.pair_ack = Some(plain.to_vec());
        }
        min_packet::CONTEXT_PQ_BUNDLE_REQ => {
            // ANNOUNCE-A3b: 'give the PQ bundle of this address'. The response is built
            // by node_loop (it needs the node's identity + destinations + a Resource over
            // this same Link), here there is only parsing.
            registry.note_inbound(&link_id, now);
            // TASK-170 §3.0: the context also carries the "busy" answer,
            // told from a request by its first byte.
            if plain.first() == Some(&min_ratchet::pq_bundle::PQ_BUNDLE_BUSY_PREFIX) {
                match min_ratchet::pq_bundle::decode_bundle_busy(&plain) {
                    Ok(retry_after) => outcome.pq_bundle_busy = Some((link_id, retry_after)),
                    Err(e) => warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "TASK-170: bundle busy answer malformed, drop"
                    ),
                }
            } else {
                match min_ratchet::pq_bundle::decode_split_bundle_request(&plain) {
                    Ok(request) => {
                        tracing::debug!(
                            link_id = %hex::encode(link_id),
                            wanted = %hex::encode(request.wanted),
                            part = ?request.want,
                            "A3b: PQ-bundle request received"
                        );
                        outcome.pq_bundle_request = Some((link_id, request));
                    }
                    Err(e) => {
                        warn!(
                            link_id = %hex::encode(link_id),
                            error = %e,
                            "A3b: PQ-bundle request malformed, drop"
                        );
                    }
                }
            }
        }
        min_packet::identify::LINKIDENTIFY_CONTEXT => {
            // G7: the initiator signed `link_id ‖ pubkey64` with its Ed25519,
            // we validate and (on success) record pubkey64 in the session.
            // Mirror of the `validate_request_proof`-like step in `Link.py:1015-1024`.
            registry.note_inbound(&link_id, now);
            match min_packet::identify::IdentifyProof::unpack(&plain) {
                Ok(proof) => match proof.verify(&link_id) {
                    // `LINK-PQ-UPGRADE` §5.4: the event follows the binding,
                    // and an upgrading or upgraded Link refuses it.
                    Ok(()) if registry.note_identified(&link_id, proof.pubkey64) => {
                        info!(
                            link_id = %hex::encode(link_id),
                            "Link IDENTIFY accepted (peer pubkey64 bound to session)"
                        );
                        outcome.identified = Some((link_id, proof.pubkey64));
                    }
                    Ok(()) => {
                        tracing::debug!(
                            link_id = %hex::encode(link_id),
                            "Link IDENTIFY not bound: the Link is upgrading or upgraded"
                        );
                    }
                    Err(e) => {
                        warn!(
                            link_id = %hex::encode(link_id),
                            error = %e,
                            "LINK_IDENTIFY verify failed, drop"
                        );
                    }
                },
                Err(e) => {
                    warn!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "LINK_IDENTIFY payload malformed, drop"
                    );
                }
            }
        }
        min_packet::CONTEXT_NONE => {
            registry.note_inbound(&link_id, now);
            let kind = registry.get(&link_id).map(|s| s.target_kind);
            match kind {
                Some(link_state::LinkTargetKind::Propagation) => {
                    // Who is uploading is known only to the session registry: `LINKIDENTIFY`
                    // on this same Link could name the uploader's key.
                    let (policy, withheld) = gate.for_link_uploader(
                        registry.verified_identity(&link_id),
                        registry.classic_peer_core(&link_id),
                    );
                    outcome.peer_core_classic_withheld = withheld;
                    let (ingest, verdict) = handle_propagation_data(
                        &plain,
                        store,
                        now_ms,
                        policy,
                        &mut gate.stamp_work(),
                    );
                    outcome.propagation_ingest = ingest;
                    outcome.upload_verdict_out = verdict.map(|verdict| (link_id, verdict));
                }
                _ => {
                    // SEC-7: plaintext payload is not written to release logs (≥INFO).
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        text_len = plain.len(),
                        "data over link"
                    );
                }
            }
        }
        crate::propagation::PROPAGATION_VERDICT_CONTEXT => {
            // `PKT-F10b-UPLOAD-REJECT-SILENT` + `PROP-UPLOAD-DELIVERED-ON-
            // TRANSPORT-PROOF` (client half): the node named the outcome of our
            // upload. Mirror of `LXMRouter.propagation_transfer_signalling_packet`
            // (`LXMRouter.py:2498-2511`). The decision on the queue entry is made by
            // `node_loop`; here there is only parsing.
            registry.note_inbound(&link_id, now);
            match crate::propagation::decode_upload_verdict(&plain) {
                Some(verdict) => {
                    match verdict {
                        crate::propagation::UploadVerdict::Accepted => info!(
                            link_id = %hex::encode(link_id),
                            "propagation node accepted our upload for storage"
                        ),
                        crate::propagation::UploadVerdict::Rejected(reject) => warn!(
                            link_id = %hex::encode(link_id),
                            code = format!("0x{:02X}", reject.to_byte()),
                            "propagation node rejected our upload"
                        ),
                    }
                    outcome.upload_verdict_in = Some((link_id, verdict));
                }
                None => warn!(
                    link_id = %hex::encode(link_id),
                    len = plain.len(),
                    "upload-verdict with an unparsed body — ignored"
                ),
            }
        }
        min_packet::LRRTT_CONTEXT => {
            // RNS-C2-S3b: the peer (initiator) sent a measured handshake RTT
            // (`Link.py:440`). Decode, then store in the session (feeds the Resource
            // retransmission). bad decode = ignore and keep the link: the packet was decrypted
            // (AEAD-authentic), but the payload is malformed, so only the value is dropped;
            // the link stays alive (note_inbound has already refreshed the keepalive).
            registry.note_inbound(&link_id, now);
            match min_packet::decode_rtt(&plain) {
                Ok(rtt) if rtt.is_finite() && rtt >= 0.0 => {
                    registry.note_rtt(&link_id, rtt);
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        rtt_s = rtt,
                        "LRRTT received — link RTT recorded"
                    );
                }
                Ok(bad) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        rtt_s = bad,
                        "LRRTT with invalid RTT (neg/nan/inf), ignore + keep-link"
                    );
                }
                Err(e) => {
                    tracing::debug!(
                        link_id = %hex::encode(link_id),
                        error = %e,
                        "LRRTT decode failed, ignore + keep-link"
                    );
                }
            }
        }
        other => {
            registry.note_inbound(&link_id, now);
            outcome.unknown_context = Some(other);
            tracing::debug!(
                link_id = %hex::encode(link_id),
                context = format!("0x{:02x}", other),
                "DataPacket-over-Link with unknown context, refresh keepalive and ignore"
            );
        }
    }
    outcome
}

/// Link propagation push after the link-layer decrypt. **C-S2 SEC-3:**
/// the plaintext is parsed as the outer envelope header:
/// - parsed (`0xC0 || ver=3|4`) → ingest opaque WITHOUT parsing the LXMF
///   (the node must not see content even via the Link path);
/// - `0xC0` but not an envelope → legacy plain batch or a burned version, drop;
/// - otherwise → unknown dispatch, drop.
///
/// **Payment (`PKT-F10b`) is checked inside `ingest_propagation_envelope`**
/// on the envelope bytes, without decryption. `policy` brings in the decision
/// 'this uploader is already admitted by the operator', because only the caller
/// knows it: the name is proven by `LINKIDENTIFY` on the same Link.
///
/// Returns `(receive outcome, what to name to the uploader)`. The packet is built by
/// `node_loop`: it has the transport and the session role, and this function has neither.
/// The verdict `None` = nothing to reply (not our upload, or a storage failure which
/// the client must read as 'retry', not as an outcome).
/// Outcome `None` = the case never reached `ingest_propagation_envelope`
/// (`PROP-PEER-SYNC-INSTRUMENT`: only parsed envelopes are counted).
fn handle_propagation_data(
    plain: &[u8],
    store: Option<&min_store::Store>,
    now_ms: i64,
    policy: crate::propagation::IngestPolicy,
    work: &mut crate::propagation::StampWorkBudget,
) -> (
    Option<crate::propagation::IngestOutcome>,
    Option<crate::propagation::UploadVerdict>,
) {
    let Some(store) = store else {
        warn!("propagation link-data without store — drop");
        return (None, None);
    };
    let prefix_match = matches!(
        plain.first(),
        Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
    );
    if min_crypto::propagation::parse_envelope_outer(plain).is_ok() {
        let outcome =
            crate::propagation::ingest_propagation_envelope(store, plain, now_ms, policy, work);
        tracing::debug!(?outcome, "Link-propagation envelope ingested (opaque)");
        (Some(outcome), outcome.verdict())
    } else if prefix_match {
        warn!(
            "Link-propagation: 0xC0 did not parse as an envelope (legacy batch / burnt ver) — drop"
        );
        // The bytes came over the Link, so there IS somewhere to reply: this is an upload,
        // just an unusable one. Silence here would be the same defect as on an
        // unpaid envelope.
        (
            None,
            Some(crate::propagation::UploadVerdict::Rejected(
                crate::propagation::UploadReject::InvalidData,
            )),
        )
    } else {
        warn!("Link-propagation: unknown dispatch prefix, drop");
        // This is not an upload at all — replying 'your envelope is unusable' to
        // someone else protocol would mean asserting what we do not know about those bytes.
        (None, None)
    }
}

/// Responder-side LR handler: check the addressing, derive the session key, sign LP,
/// register the session, and send LP to the initiator directly (`transport.send_to`).
///
/// `Some(LinkOutcome)` — the link is registered (even if the LP send_to failed:
/// local state treats the link as active, and the watchdog will catch the mismatch).
/// `None` — LR is not addressed to our destination, skipped.
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_link_request<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    handle_incoming_link_request_for(
        clock,
        lr,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        None,
        transport,
        from,
        link_registry,
    )
    .await
}

/// [`handle_incoming_link_request`] that may also answer for a hosted channel:
/// `channel_key` is the key of the `min.channel` address `lr` names, when this
/// node hosts it (`CHANNEL-S1`).
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_link_request_for<T: Transport>(
    clock: Clock,
    lr: &LinkRequest,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    my_propagation_dest: Option<&Destination>,
    channel_key: Option<&PrivateIdentity>,
    transport: &T,
    from: TransportAddr,
    link_registry: &mut LinkRegistry,
) -> Option<LinkOutcome> {
    // Step 4.5 Phase 2b: LR may be addressed to a delivery or propagation destination
    // (one identity keypair, different name_hash). Tag the session for dispatch of
    // link data. The same `me` for DH/LP signature — RNS allows several
    // destinations for one identity.
    // `CHANNEL-S1`: a hosted channel answers with its own key; the caller
    // passes it only for a channel address of this node.
    let (target_kind, me) = if lr.destination_hash == my_lxmf_dest.hash {
        (link_state::LinkTargetKind::Delivery, me)
    } else if my_propagation_dest.is_some_and(|d| d.hash == lr.destination_hash) {
        (link_state::LinkTargetKind::Propagation, me)
    } else if let Some(channel_key) = channel_key {
        (
            link_state::LinkTargetKind::Channel {
                dest: lr.destination_hash,
            },
            channel_key,
        )
    } else {
        tracing::debug!(
            target_hash = %hex::encode(lr.destination_hash),
            my_hash = %hex::encode(my_lxmf_dest.hash),
            "LR not to our destination — ignored"
        );
        return None;
    };

    let link_id = compute_link_id(lr);

    // SIM-FIND-4: a duplicate LR (flooding in a loop topology yields ≥2 copies) must NOT
    // re-key the session: the initiator has already committed to the key from the first
    // LP, and a fresh ephemeral = permanent key divergence. Idempotence: re-send the stored
    // byte-identical LP (which also heals a lost LP).
    if let Some(existing) = link_registry.get(&link_id) {
        if let Some(lp_wire) = existing.responder_lp_wire.clone() {
            tracing::debug!(
                link_id = %hex::encode(link_id),
                peer = ?from,
                "duplicate LR — re-sending stored LP (idempotent)"
            );
            if let Err(e) = transport.send_to(from, lp_wire).await {
                warn!(error = %e, peer = ?from, "duplicate-LR LP re-send failed");
            }
        } else {
            // A session with this link_id exists, but we are the initiator (the LP was not stored):
            // a collision is impossible by construction (link_id = hash of the fields of the LR
            // from the initiator); the duplicate is simply dropped.
            tracing::debug!(
                link_id = %hex::encode(link_id),
                peer = ?from,
                "duplicate LR for non-responder session — drop"
            );
        }
        return None;
    }

    let my_ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = my_ephemeral.public().encryption_pub_bytes();
    let my_long_term_ed25519_pub = me.public().sign_pub_bytes();

    let shared = my_ephemeral.diffie_hellman(&lr.initiator_x25519_pub);
    // SEC-4: key material is wrapped at the point of computation — zeroized on any
    // exit from the function (including the early return below).
    let derived_key: Zeroizing<[u8; 64]> =
        Zeroizing::new(min_crypto::derive_session_key(&shared, &link_id));

    let signalling = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
    let signed = signed_data_for_proof(
        &link_id,
        &my_x25519_pub,
        &my_long_term_ed25519_pub,
        Some(&signalling),
    );
    let signature = me.sign(&signed);

    let lp = LinkProof {
        link_id,
        hops: 0,
        signature,
        responder_x25519_pub: my_x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: None,  // S6-A4b: PQ-leg wiring in the Link SM
        responder_mldsa_sig: None, // S8c-6: ML-DSA proof only on a PQ Link (pq_link.rs)
    };

    let now = clock.now();
    let lp_wire = lp.to_bytes();
    let evicted = link_registry.insert(link_state::LinkSession {
        link_id,
        derived_key,
        role: link_state::LinkRole::Responder,
        target_kind,
        state: link_state::LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: Some(lp_wire.clone()),
        source: Some(from),
        // `LINK-PQ-UPGRADE` §3.3: what an upgrade of this Link binds.
        pq: link_state::LinkPq {
            tb: Some(min_ratchet::link_upgrade::Tb::new(
                &link_id,
                &lr.destination_hash,
                &lr.initiator_x25519_pub,
                &lr.initiator_ed25519_pub,
                &my_x25519_pub,
            )),
            ..Default::default()
        },
    });

    // `LINK-COUNT-UNCAPPED`: triggering the cap gives ONE line for EACH
    // foreign LR, so under a flood it is ~96 lines/s, two hex values in each.
    // Hence `debug`, not `warn`: otherwise an attack bounded in memory would
    // become unbounded in logs and on disk. Observability is provided by the
    // `responder_links_evicted` counter (which also goes into the min-sim campaign),
    // an instrument rather than a stderr line that nobody reads anyway.
    //
    // We deliberately do NOT send LINKCLOSE to an evicted peer: the teardown goes out via
    // `broadcast` (see the STALE arm of `node_loop`), so one foreign LR would
    // produce a frame to ALL neighbours — a ready-made amplifier. The peer learns of the
    // Link's death from its own watchdog, which is exactly what it is for.
    if let Some(ref v) = evicted {
        tracing::debug!(
            evicted_link_id = %hex::encode(v.link_id),
            new_link_id = %hex::encode(link_id),
            responder_links = link_registry.responder_len(),
            cap = link_state::MAX_RESPONDER_LINKS,
            "LINK-COUNT-UNCAPPED: unsolicited Link session ceiling — unconfirmed session evicted"
        );
    }

    // SEC-7: we do NOT log the session key material (not even a preview).
    info!(
        link_id = %hex::encode(link_id),
        live_links = link_registry.len(),
        peer = ?from,
        "Link established (responder side) — sending LRPROOF to initiator"
    );

    if let Err(e) = transport.send_to(from, lp_wire).await {
        warn!(error = %e, peer = ?from, "LP send failed");
    }

    Some(LinkOutcome {
        link_id,
        role: LinkRole::Responder,
        evicted_link_id: evicted.map(|v| v.link_id),
    })
}

/// PROOF receipt: lookup in proof_index, verify, mark_delivered. Returns
/// `Some(ProofOutcome)` if the PROOF was verified and the outbox row was
/// marked delivered; `None` — the PROOF was ignored (unknown
/// packet_hash, verify failure, no identity in the path table, etc.).
pub fn handle_incoming_proof(
    proof: &min_packet::ProofPacket,
    store: &min_store::Store,
    path_table: &PathTable,
) -> Option<ProofOutcome> {
    let outbox_id = match store.proof_lookup(proof.packet_hash) {
        Ok(Some(id)) => id,
        Ok(None) => {
            tracing::trace!(
                packet_hash = %hex::encode(proof.packet_hash),
                "PROOF for unknown packet_hash — ignored"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "proof_lookup failed");
            return None;
        }
    };

    let outbox = match store.outbox_get(outbox_id) {
        Ok(Some(o)) => o,
        Ok(None) => {
            tracing::warn!(outbox_id, "proof_index points at a missing outbox row");
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "outbox_get failed");
            return None;
        }
    };

    let entry = match path_table.get(&outbox.dest_hash) {
        Some(e) => e,
        None => {
            tracing::debug!(
                dest = %hex::encode(outbox.dest_hash),
                outbox_id,
                "no identity in path table for verify PROOF — ignored"
            );
            return None;
        }
    };

    if !proof.verify(&entry.public_identity) {
        tracing::warn!(
            dest = %hex::encode(outbox.dest_hash),
            outbox_id,
            kind = ?proof.kind,
            "PROOF signature invalid"
        );
        return None;
    }

    let store_kind = match proof.kind {
        min_packet::ProofKind::Packet => min_store::outbox::ProofKind::Packet,
        min_packet::ProofKind::Lxmf => min_store::outbox::ProofKind::Lxmf,
    };
    match store.outbox_mark_delivered(outbox_id, store_kind) {
        Ok(()) => {
            tracing::info!(
                outbox_id,
                kind = ?proof.kind,
                dest = %hex::encode(outbox.dest_hash),
                "PROOF verified → outbox marked delivered"
            );
            Some(ProofOutcome {
                send_id: outbox.send_id,
                kind: proof.kind,
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, outbox_id, "outbox_mark_delivered failed");
            None
        }
    }
}

/// A gate for tests that are about dispatch, not about payment for entry:
/// a node WITHOUT anti-spam (`enforce_stamps = false`) is a valid production configuration,
/// not a test loophole. `PKT-F10b` itself is checked separately
/// (`crate::propagation::ingest_policy_tests`, `tests/propagation_stamp.rs`).
#[cfg(test)]
pub(crate) fn no_stamp_gate() -> crate::propagation::PropagationGate {
    crate::propagation::PropagationGate::from_config(&crate::config::PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

/// Test helper (TASK-170 §8): a single packet opens only under an inbound
/// pair, so a test that feeds `plaintext` from `sender` gets it sealed under
/// a pair `recipient` holds from `sender`, together with that registry.
/// Random bytes in the layout of the retired classic envelope around a
/// `body_len`-byte body: `eph(32) || suite(1) || nonce(24) || ct || tag(16)`.
#[cfg(test)]
pub(crate) fn classic_shaped(body_len: usize) -> Vec<u8> {
    let mut token = vec![0u8; 32 + 1 + 24 + body_len + 16];
    use rand::Rng;
    rand::rng().fill_bytes(&mut token);
    token[32] = min_crypto::suite::CryptoSuite::XChaChaPqHybrid.tag();
    token
}

#[cfg(test)]
pub(crate) fn under_test_pair(
    recipient: &PrivateIdentity,
    recipient_lxmf: [u8; ADDRESS_LEN],
    sender: [u8; ADDRESS_LEN],
    plaintext: &[u8],
) -> (DataPacket, PairRegistry) {
    use min_ratchet::pair_registry::{InboundPair, SenderTrust};
    let seed = [0x7Eu8; min_crypto::pair_envelope::PAIR_SEED_LEN];
    let mut registry = PairRegistry::default();
    registry.accept_inbound(
        InboundPair {
            sender,
            seed: Zeroizing::new(seed),
            established_at: 0,
            expires_at: u64::MAX,
            trust: SenderTrust::Contact,
            last_used: 0,
        },
        0,
    );
    let token = min_crypto::pair_envelope::seal(&recipient.public(), &seed, plaintext);
    (
        DataPacket::new(recipient_lxmf, token, min_packet::CONTEXT_NONE),
        registry,
    )
}

#[cfg(test)]
// Printing here is evidence of EXECUTION (both readings on both
// carriers, BEFORE and AFTER), not a debug trace inside the library.
// The workspace lint `print_stdout` is lifted for this module specifically — the same
// technique as in `config.rs` and `stamp.rs`.
#[allow(clippy::print_stdout)]
mod drop_unverified_slot_tests {
    //! `GROUP-FABRICATED-IN-OWNERS-NAME` §5.6, the third-round correction by the
    //! refuter.
    //!
    //! The document justifies the safety of removing a slot with the phrase 'a verified
    //! (hybrid) row is never removed by the method — the condition sits in the SQL itself'.
    //! That is true of `known_dest_forget_unverified`; it is not true of `PathTable::remove`,
    //! which is an unconditional `HashMap::remove`. For the refuter this was a reading of
    //! two functions, not a run; here it becomes a run.
    //!
    //! **Pre-registration of both outcomes.** Both readings are printed, not a
    //! verdict:
    //!
    //! | seeded | row after | path after |
    //! |---|---|---|
    //! | hybrid (`HYBRID_PUBLIC_LEN` = 2016 B) | stays | stays |
    //! | core-only (`CORE_PUBLIC_LEN` = 64 B) | removed | removed |
    //!
    //! **Evidence of execution.** Both arms read the state BEFORE and AFTER, on
    //! both carriers: 2 carriers × 2 moments × 2 arms = 8 readings, none of them 'did not fail'.
    //! The core-only arm is not 'for completeness': without it the fix 'never remove anything'
    //! would pass the hybrid arm entirely.

    use super::*;
    use min_identity::{CORE_PUBLIC_LEN, HYBRID_PUBLIC_LEN};
    use min_store::known_dest::KnownDest;

    /// Scene: a `known_destinations` row plus a `PathTable` entry for the same
    /// address. `verified` selects the width of `identity_pub`.
    fn scene(verified: bool) -> (min_store::Store, PathTable, [u8; ADDRESS_LEN]) {
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .expect("lxmf dest")
            .hash;
        let identity_pub = if verified {
            peer.public().stored_bytes()
        } else {
            peer.public().to_bytes().to_vec()
        };
        assert_eq!(
            identity_pub.len(),
            if verified {
                HYBRID_PUBLIC_LEN
            } else {
                CORE_PUBLIC_LEN
            },
            "scene not built: seeded record has the wrong verification level",
        );

        let store = min_store::Store::open_in_memory().expect("store");
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest,
                identity_pub: identity_pub.clone(),
                next_hop: Some([0x11; ADDRESS_LEN]),
                hops: 1,
                last_seen_ms: 1_000,
                prekey: None,
            })
            .expect("known_dest_upsert");

        let mut table = PathTable::new();
        table.seed(
            dest,
            min_path::PathEntry {
                public_identity: PublicIdentity::from_stored_bytes(&identity_pub)
                    .expect("stored bytes round-trip"),
                hops: 1,
                transport_id: Some([0x11; ADDRESS_LEN]),
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        (store, table, dest)
    }

    fn row_len(store: &min_store::Store, dest: [u8; ADDRESS_LEN]) -> Option<usize> {
        store
            .known_dest_get(dest)
            .expect("known_dest_get")
            .map(|kd| kd.identity_pub.len())
    }

    #[test]
    fn an_unverified_slot_is_dropped_from_both_carriers() {
        let (store, mut table, dest) = scene(false);
        let before = (row_len(&store, dest), table.get(&dest).is_some());
        let verdict = drop_unverified_slot(&store, &mut table, dest);
        let after = (row_len(&store, dest), table.get(&dest).is_some());
        println!("core-only: before={before:?} verdict={verdict:?} after={after:?}");

        assert_eq!(
            before,
            (Some(CORE_PUBLIC_LEN), true),
            "scene not built: no unverified record on one of the carriers",
        );
        assert_eq!(verdict, (true, true));
        assert_eq!(after, (None, false), "unverified slot survived removal");
    }

    #[test]
    fn a_verified_slot_keeps_both_its_row_and_its_path() {
        let (store, mut table, dest) = scene(true);
        let before = (row_len(&store, dest), table.get(&dest).is_some());
        let verdict = drop_unverified_slot(&store, &mut table, dest);
        let after = (row_len(&store, dest), table.get(&dest).is_some());
        println!("hybrid: before={before:?} verdict={verdict:?} after={after:?}");

        assert_eq!(
            before,
            (Some(HYBRID_PUBLIC_LEN), true),
            "scene not built: no verified record on one of the carriers",
        );
        assert_eq!(verdict, (false, false));
        assert_eq!(
            after,
            (Some(HYBRID_PUBLIC_LEN), true),
            "an address bound by a PQ bundle had its carrier removed — exactly what the rule \
                promises not to do",
        );
    }
}

#[cfg(test)]
mod path_response_context_tests {
    //! `PATH-RESPONSE-CONTEXT`: the producer of context `0x0B`.
    //!
    //! Before this fix there was no producer at all: the reply to a path request was built by
    //! the same `build_self_announce`, so `path_response (0x0B)` = 0 transmissions in all 27
    //! scenes of the simulator with a live `path_request`, and the `is_path_response` field
    //! existed only on receive.

    use super::*;
    use min_identity::ADDRESS_LEN;
    use min_packet::announce::{CONTEXT_NONE, CONTEXT_PATH_RESPONSE};

    /// Offset of the context byte in a HEADER_1 announce: flags(1) + hops(1) + address.
    const CONTEXT_AT: usize = 1 + 1 + ADDRESS_LEN;

    fn me_and_dest() -> (PrivateIdentity, Destination) {
        let me = PrivateIdentity::generate();
        let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        (me, dest)
    }

    #[test]
    fn path_request_reply_carries_path_response_context() {
        let (me, dest) = me_and_dest();
        let answer = build_path_response_announce(&me, b"name", &dest, Clock::real());
        assert!(answer.is_path_response);
        assert_eq!(answer.to_bytes()[CONTEXT_AT], CONTEXT_PATH_RESPONSE);
    }

    /// Control arm: the tick card MUST stay `CONTEXT_NONE`.
    /// Without it, 'the context is set' would be indistinguishable from 'the context is
    /// always set', and that would mark all the node's announce traffic as replies.
    #[test]
    fn the_periodic_card_stays_context_none() {
        let (me, dest) = me_and_dest();
        let tick = build_self_announce(&me, b"name", &dest, Clock::real());
        assert!(!tick.is_path_response);
        assert_eq!(tick.to_bytes()[CONTEXT_AT], CONTEXT_NONE);
    }

    /// Marking does not touch the signature: `build_signed_data` does not cover the context
    /// byte. If that ever stops being true, the reply to a path request would stop verifying
    /// at the receiver — that is, exactly the thing it is sent for would break.
    /// it breaks exactly what it is sent for.
    #[test]
    fn marking_does_not_break_verification() {
        let (me, dest) = me_and_dest();
        let answer = build_path_response_announce(&me, b"name", &dest, Clock::real());
        answer.verify(None).expect("a marked response must verify");

        // And the bytes other than the context match an unmarked card from the same
        // build — that is, the marking changes EXACTLY one byte.
        let mut plain = answer.clone();
        plain.is_path_response = false;
        let (a, b) = (answer.to_bytes(), plain.to_bytes());
        assert_eq!(a.len(), b.len());
        let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        assert_eq!(diff, vec![CONTEXT_AT], "the mark must change one byte");
    }
}

#[cfg(test)]
mod envelope_prefix_collision_tests {
    //! The envelope marker (`0xC0`) is a hint, not a discriminator.
    //!
    //! In a classic packet, `encrypted_token` starts with an ephemeral
    //! X25519 key whose first byte is uniformly random. Previously every
    //! 256-th such packet went into SEC-3 envelope parsing, did not open,
    //! and was SILENTLY LOST, and the proof had already been sent to the sender, so the
    //! loss looked like delivery. It surfaced only as an 'intermittent' failing test
    //! (`sec5_unverified_strip`, 1 run out of 4 on a full `--workspace`).
    //! on a full `--workspace` run).
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    /// Build a single packet under the pair whose first envelope byte
    /// matches the SEC-3 marker. Brute force is the only way: the byte comes from the
    /// ephemeral key, which cannot be set.
    fn paired_packet_with_envelope_prefix(
        recipient: &PrivateIdentity,
        dest_hash: [u8; ADDRESS_LEN],
        sender: [u8; ADDRESS_LEN],
        plaintext: &[u8],
    ) -> (min_packet::DataPacket, PairRegistry) {
        for _ in 0..100_000 {
            let (data, pairs) = under_test_pair(recipient, dest_hash, sender, plaintext);
            if data.encrypted_token.first()
                == Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX)
            {
                return (data, pairs);
            }
        }
        panic!("in 100k attempts the first byte 0xC0 did not come up — this is not 1/256");
    }

    #[test]
    fn paired_packet_starting_with_envelope_prefix_is_not_lost() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();

        let body = "не потеряйся".as_bytes();
        let wire = min_lxmf::build_with_ttl(&alice, bob_lxmf.hash, 1700.0, body, None);
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let (data, mut pairs) =
            paired_packet_with_envelope_prefix(&bob, bob_lxmf.hash, alice_lxmf.hash, &wire);
        assert_eq!(
            data.encrypted_token.first(),
            Some(&min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX),
            "test fixture: the packet must look like an envelope"
        );

        // `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: Alice's card is put into the table
        // EXPLICITLY. Previously an empty `PathTable` stood here, and the test passed only
        // because a message from an unknown sender went on further (with the
        // SEC-5 body zeroed). The subject of the test is the first-byte collision, not
        // receiving from a stranger, so the scene is built the way the node
        // actually sees it: the author is known and verifiable.
        let mut table = PathTable::new();
        table.record(
            &min_packet::AnnouncePacket::build(
                &alice,
                &alice_lxmf,
                crate::handlers::past_stamp(0x11),
                b"",
            ),
            alice.public(),
        );

        let out = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );

        let lxmf = out
            .lxmf
            .expect("a packet under the pair must not be lost due to a first-byte match");
        assert_eq!(
            lxmf.source_hash,
            Destination::single_input(&alice.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash
        );
        assert_eq!(lxmf.timestamp, 1700.0);
    }
}

#[cfg(test)]
mod unknown_source_tests {
    //! `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: a sender we do NOT know at all (there is
    //! no entry in `path_table`) is the third receive case, and until this fix the only
    //! one with neither holding nor retry.
    //!
    //! The two neighbouring cases are covered: known and verified ⇒ accept; known
    //! only from a slim card ⇒ [`DataOutcome::needs_bundle`], the message waits for
    //! binding and is parsed again. But 'not known at all' fell into
    //! `verified = false`, where `LxmfOutcome::from_parsed` zeroes ALL fields,
    //! including `group_msg`. A group message disappeared silently, the opportunistic
    //! fan-out has no retry, and the sender had already been sent the
    //! proof, so the loss looked like delivery.
    //!
    //! The event order in the mesh makes this ordinary, not an edge case: the packet
    //! arrives over TCP/BLE from a neighbour immediately, while the sender's card comes
    //! with its own tick (up to a second later). Measured on `group_member_relay_offline_owner`:
    //! 3 failures out of 20 runs before the fix.
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    #[test]
    fn group_app_msg_from_unknown_source_is_held_not_destroyed() {
        let sender = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();

        let group_id = [0x5au8; 16];
        let ciphertext = vec![0xC1u8; 64];
        let wire =
            min_lxmf::build_mls_app_msg(&sender, my_lxmf.hash, 1700.0, &group_id, &ciphertext);
        let sender_lxmf =
            Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
        let (data, mut pairs) = under_test_pair(&me, my_lxmf.hash, sender_lxmf.hash, &wire);

        // The key condition of the scene: the path table is EMPTY, the sender's card
        // has not arrived yet.
        let out = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &me,
            &my_lxmf.hash,
            None,
            &PathTable::new(),
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );

        assert!(
            out.needs_bundle.is_some(),
            "a message from an unknown sender must be held until binding, not half-parsed"
        );
        assert!(
            out.proofs.is_empty(),
            "acknowledging receipt of what we did not accept means showing the sender a delivery \
                instead of a loss"
        );
        assert!(
            out.lxmf.is_none(),
            "no empty stub goes up: all fields would be zeroed by SEC-5 anyway, and group_msg is \
                lost"
        );
    }

    /// `GROUP-SIZE-CEILING-IS-SILENT` step 2: a payload assembled by a Resource is
    /// checked against the CARRIER's ceilings.
    ///
    /// The arm takes a Welcome between two ceilings and asserts both halves at once:
    /// a single packet drops it (DoS resistance intact), while this entry point
    /// passes it byte for byte. Without the second half the first would read as
    /// 'ceiling raised everywhere'; without the first, the green result would tell nothing apart.
    #[test]
    fn resource_over_link_reads_a_welcome_past_the_single_packet_cap() {
        let sender = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let sender_lxmf =
            Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();

        let welcome: Vec<u8> = (0..12_000u32).map(|i| (i ^ 0x5A) as u8).collect();
        assert!(
            (welcome.len() as u64) > min_lxmf::MAX_WELCOME_BYTES
                && (welcome.len() as u64) <= min_lxmf::MAX_WELCOME_CARRIED_BYTES,
            "scene precondition: the Welcome must lie BETWEEN the two caps"
        );
        let raw = min_lxmf::build_mls_welcome(&sender, my_lxmf.hash, 1700.0, &welcome)
            .expect("under the carried cap");
        assert!(
            min_lxmf::parse(&raw).expect("parse").mls_welcome.is_none(),
            "control: a single packet must stay at its own ceiling"
        );

        let mut table = PathTable::new();
        table.seed(
            sender_lxmf.hash,
            min_path::PathEntry {
                public_identity: sender.public(),
                hops: 1,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &me, true, None)
            .expect("the outcome must be");
        assert!(
            out.verified,
            "execution proof: without verify, SEC-5 would cut the field for another reason"
        );
        assert_eq!(
            out.mls_welcome.as_deref(),
            Some(welcome.as_slice()),
            "the carrier payload must deliver Welcome byte-for-byte"
        );
    }

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`, the adjacent half of the same rule.
    ///
    /// The Link is classic ⇒ a Resource can also deliver one from someone whose signature
    /// cannot be checked. Such a letter used to come up as an ordinary outcome, but with a
    /// body stripped by SEC-5: the user saw an EMPTY BUBBLE, and the message itself
    /// disappeared — the Resource arm has no retries.
    #[test]
    fn resource_over_link_from_an_unknown_sender_is_held_not_shown_empty() {
        let sender = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let raw = min_lxmf::build(&sender, my_lxmf.hash, 1700.0, b"the body you must not show");

        // The path table is empty — we do not know the sender at all.
        let out = ingest_link_lxmf(
            Clock::real(),
            &raw,
            &PathTable::new(),
            Some(&store),
            &me,
            true,
            None,
        )
        .expect("the outcome must be — a silent drop would hide the cause");

        assert!(
            out.needs_bundle,
            "a Resource from an unverifiable sender must be marked for holding, not handed up"
        );
        assert!(!out.verified);
        assert!(
            out.content.is_empty(),
            "the body of an unverified sender is cut by SEC-5 — precisely why such an outcome must not be shown to the user"
        );
        assert_eq!(
            store.inbox_list(10).unwrap().len(),
            0,
            "an unaccepted message must not leave rows in history"
        );
    }
}

#[cfg(test)]
mod proof_after_verify_tests {
    //! `PROOF-SENT-BEFORE-SIGNATURE-CHECK`. The transport proof was sent right
    //! after `min_crypto::decrypt`, that is, before `min_lxmf::parse` and before
    //! the signature check. Decryption by acquaintance is not that: our
    //! core public key travels in every profile card, so anyone who has heard one
    //! can seal to us and get a delivery receipt back.
    //! In RNS the proof decision belongs to the addressee's `proof_strategy`; the default
    //! `PROVE_NONE` (`Destination.py:160`).
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    struct Scene {
        me: PrivateIdentity,
        my_lxmf: Destination,
        sender: PrivateIdentity,
        table: PathTable,
        store: min_store::Store,
    }

    fn scene() -> Scene {
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let sender = PrivateIdentity::generate();
        let sender_dest =
            Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
        let announce = min_packet::AnnouncePacket::build(
            &sender,
            &sender_dest,
            crate::handlers::past_stamp(0x51),
            b"s",
        );
        let mut table = PathTable::new();
        // The sender is known and PQ-bound — the A5 hold gate does not apply to them,
        // so the signature alone decides the question.
        assert!(table.record(&announce, sender.public()));
        assert!(table.get(&sender_dest.hash).unwrap().is_pq_bound());
        Scene {
            me,
            my_lxmf,
            sender,
            table,
            store: min_store::Store::open_in_memory().unwrap(),
        }
    }

    fn feed(scene: &Scene, plaintext: &[u8]) -> DataOutcome {
        let sender_lxmf =
            Destination::single_input(&scene.sender.public(), "lxmf", &["delivery"]).unwrap();
        let (data, mut pairs) =
            under_test_pair(&scene.me, scene.my_lxmf.hash, sender_lxmf.hash, plaintext);
        handle_incoming_data_paired(
            Clock::real(),
            &data,
            &scene.me,
            &scene.my_lxmf.hash,
            None,
            &scene.table,
            Some(&scene.store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        )
    }

    /// Positive control of the scene: a genuine message does get a proof.
    /// Without it, 'no proof' below would read as receive being broken altogether.
    #[test]
    fn verified_message_still_gets_its_proofs() {
        let s = scene();
        let wire = min_lxmf::build(&s.sender, s.my_lxmf.hash, 1700.0, b"real body");
        let out = feed(&s, &wire);
        assert!(
            out.lxmf.as_ref().is_some_and(|m| m.verified),
            "precondition: the scene brings the message to verified"
        );
        assert!(
            !out.proofs.is_empty(),
            "a proof is sent for the accepted message"
        );
    }

    /// Anyone who has heard our card can seal junk to us.
    /// It cannot be parsed as LXMF — and a receipt cannot be sent for it either.
    #[test]
    fn undecodable_payload_gets_no_proof() {
        let s = scene();
        let out = feed(&s, b"this is not an LXMF message at all");
        assert!(out.lxmf.is_none());
        assert!(
            out.proofs.is_empty(),
            "a proof for an unparsed payload — an acknowledgement of receipt to someone who delivered nothing"
        );
    }

    /// The sharpest arm: the sender is KNOWN and bound, so the A5 hold gate lets it through,
    /// and the signature does not match. Before the fix such a packet got a transport
    /// proof.
    #[test]
    fn known_sender_with_broken_signature_gets_no_proof() {
        let s = scene();
        let mut wire = min_lxmf::build(&s.sender, s.my_lxmf.hash, 1700.0, b"forged body");
        wire[min_lxmf::DESTINATION_LEN * 2] ^= 0xFF;
        let out = feed(&s, &wire);
        assert!(
            out.needs_bundle.is_none(),
            "precondition of the arm: the bound sender under the A5 hold does not land — otherwise the test would measure a different gate"
        );
        assert!(
            out.lxmf.as_ref().is_some_and(|m| !m.verified),
            "precondition of the arm: the path ran to the end, the signature did not match"
        );
        assert!(
            out.proofs.is_empty(),
            "acknowledging a message with a mismatched signature is not allowed"
        );
    }

    /// TASK-255: a group ack and a group-meta fragment are meta, not empty
    /// letters: neither leaves a row in the 1-1 history.
    #[test]
    fn a_group_ack_and_a_fragment_leave_no_empty_letter() {
        let s = scene();
        let ack = min_lxmf::build_group_ack(&s.sender, s.my_lxmf.hash, 1700.0, &[0xA1; 32], 3);
        let frag = min_lxmf::build_group_meta_frag(
            &s.sender,
            s.my_lxmf.hash,
            1701.0,
            &[0xF7; min_lxmf::GROUP_META_FRAG_ID_LEN],
            0,
            2,
            b"chunk",
        );
        for wire in [ack, frag] {
            let out = feed(&s, &wire);
            assert!(
                out.lxmf.as_ref().is_some_and(|m| m.verified),
                "precondition: the message was taken, signature and all"
            );
        }
        assert_eq!(
            s.store.inbox_list(10).unwrap().len(),
            0,
            "group meta is not a letter"
        );
    }
}

#[cfg(test)]
mod group_catchup_meta_tests {
    //! TASK-170 §5: a catch-up is meta, not an empty letter.
    use super::*;
    use min_identity::PrivateIdentity;
    use min_lxmf::{CatchupMessage, GroupCatchup};

    #[test]
    fn a_catchup_carries_meta() {
        let catchup = GroupCatchup {
            group_id: vec![0xE1; 32],
            messages: vec![CatchupMessage {
                msg_ts_ms: 1,
                body: b"late".to_vec(),
            }],
        };
        let me = PrivateIdentity::generate();
        let wire =
            min_lxmf::build_group_catchup(&me, [0xD0; ADDRESS_LEN], 1.0, &catchup).expect("build");
        let parsed = min_lxmf::parse(&wire).expect("parse");
        assert!(carries_meta_payload(&parsed));
    }
}

#[cfg(test)]
mod channel_post_tests {
    //! MSGR-CHANNEL C-S2 regression: a channel-post must NOT land in the subscriber's
    //! inbox (it is roster history, not a DM). Before the fix the `is_meta_msg` check in
    //! handlers.rs was duplicated: ChannelPostReceived was emitted and
    //! inbox_insert also fired ⇒ the subscriber saw the post BOTH in the roster view
    //! AND in the DM thread with the owner.
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_packet::AnnouncePacket;
    use min_store::roster::RosterPolicy;

    fn make_announce(me: &PrivateIdentity) -> AnnouncePacket {
        let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        AnnouncePacket {
            destination_hash: dest.hash,
            public_key: me.public().to_bytes(),
            name_hash: [0u8; 10],
            random_hash: [0u8; 10],
            signature: [0u8; 64],
            app_data: Vec::new(),
            hops: 0,
            transport_id: None,
            is_path_response: false,
        }
    }

    #[test]
    fn channel_post_does_not_get_inserted_into_inbox() {
        let alice = PrivateIdentity::generate(); // owner
        let bob = PrivateIdentity::generate(); // subscriber
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        // Bob's store: roster owned by Alice (subscribed).
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&alice.public_hybrid_bytes(), "ch", RosterPolicy::Group, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);

        // Bob's PathTable knows Alice (needed for the verify branch).
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // Alice encodes a channel-post → Bob (DataPacket).
        let raw =
            min_lxmf::build_channel_post(&alice, bob_lxmf.hash, 1.0, b"hello channel", &rid_hex);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store not locked in the test)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );

        // outcome.lxmf.channel_id == Some — this is a channel-post.
        let lxmf = outcome.lxmf.expect("lxmf parsed");
        assert_eq!(
            lxmf.channel_id.as_deref(),
            Some(rid_hex.as_str()),
            "channel_id must be kept (sender-verify applies on emit)"
        );
        assert!(lxmf.verified, "Alice known via PathTable → verified");

        // Main invariant: the inbox is empty (the channel-post is NOT stored as a DM).
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "channel-post must NOT reach the inbox; got {} rows",
            inbox.len()
        );
    }

    #[test]
    fn regular_dm_still_inserted_after_fix() {
        // Regression on the other side: the is_channel_post fix must NOT break the
        // ordinary path — a DM without channel_id is still written to the inbox.
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw = min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"normal dm", None, None);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );
        handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store not locked in the test)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let inbox = store.inbox_list(10).unwrap();
        assert_eq!(inbox.len(), 1, "a regular DM reaches the inbox");
        assert_eq!(inbox[0].content, b"normal dm");
    }

    /// SCRSEC-2 FT-net3 bug-3: screen policy (`min:noss`) — an empty meta LXMF.
    /// It must pass as an outcome (node.rs emits ScreenPolicyReceived), but NOT
    /// land in the inbox — otherwise an empty line on every chat open or flip.
    #[test]
    fn screen_policy_not_inserted_into_inbox() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // FWD-POLICY (unit 15): the chat policy travels in ONE packet with both
        // flags — we check exactly that form, not the old single-flag one.
        let raw = min_lxmf::build_screen_policy(&alice, bob_lxmf.hash, 1.0, true, true);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store not locked in the test)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let lxmf = outcome.lxmf.expect("lxmf parsed");
        assert!(lxmf.verified, "Alice known via PathTable → verified");
        assert_eq!(lxmf.noss, Some(true), "policy saved for emit");
        assert_eq!(
            lxmf.nofwd,
            Some(true),
            "the no-export restriction arrived in the same packet"
        );
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "screen-policy must NOT reach the inbox; got {} rows",
            inbox.len()
        );
    }

    /// SCRSEC-2 FT-net3 bug-3: screenshot notify (`min:ss_taken`) — the same
    /// invariant (an empty meta LXMF does not clutter the inbox).
    #[test]
    fn screenshot_taken_not_inserted_into_inbox() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw = min_lxmf::build_screenshot_taken(&alice, bob_lxmf.hash, 1.0);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store not locked in the test)
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let lxmf = outcome.lxmf.expect("lxmf parsed");
        assert!(lxmf.verified && lxmf.ss_taken, "verified + ss_taken flag");
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "screenshot-notify must NOT reach the inbox; got {} rows",
            inbox.len()
        );
    }

    /// GROUP-ROLES FT-net regression (v11): signed `min:member_block`
    /// (admin-block fan-out, an empty meta LXMF) does not land in the inbox.
    #[test]
    fn member_block_not_inserted_into_inbox() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let group_id = [0x42u8; 16];
        let target = [0x07u8; ADDRESS_LEN];
        let raw =
            min_lxmf::build_member_block(&alice, bob_lxmf.hash, 1.0, &group_id, &target, true);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        let lxmf = outcome.lxmf.expect("lxmf parsed");
        assert!(lxmf.verified, "Alice known via PathTable → verified");
        assert!(
            lxmf.member_block.is_some(),
            "member_block saved for consume"
        );
        let inbox = store.inbox_list(10).unwrap();
        assert!(
            inbox.is_empty(),
            "member_block must NOT reach the inbox; got {} rows",
            inbox.len()
        );
    }

    /// FT-net4 bug-2/7: a verified DM with a locked Store (DEK collapsed, background) +
    /// background delivery ON ⇒ `inbox_insert` gives `Err(Locked)`, the message
    /// goes into the sealed spool (NOT dropped), and the inbox stays empty until unlock.
    #[test]
    fn locked_inbound_spooled_when_background_on() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw =
            min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"locked-while-bg", None, None);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock(); // background: DEK zeroed → inbox_insert returns Locked
        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // background_delivery ON
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert!(
            outcome.lxmf.is_none(),
            "spooled ⇒ live outcome suppressed (LxmfReceived only on drain, no duplicate)"
        );
        assert_eq!(
            store.spool_count().unwrap(),
            1,
            "Locked + bg ON ⇒ message in spool"
        );
        // M4: spooled_sender = the sender's delivery-dest ⇒ node.rs emits a
        // content-less BackgroundMessageSpooled (the FGS notification is still collapsed).
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        assert_eq!(
            outcome.spooled_sender,
            Some(alice_lxmf.hash),
            "spooled ⇒ spooled_sender = source_hash for the notification"
        );
    }

    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: the same message arriving
    /// twice (direct delivery + an offline envelope from a propagation node on top
    /// of it) gives EXACTLY ONE row in the inbox — and the second time honestly
    /// reports this with the `duplicate` flag.
    ///
    /// **The second half matters more than the first:** the duplicate is still returned
    /// as `Some(outcome)` with `verified = true`. That is exactly what the receipt rests on
    /// (`ingest_secure_app_body` queues `pending_acks` by `is_body && verified`), and without
    /// an ACK the sender could not tell a duplicate from a loss and would keep resending
    /// until the queue's TTL: 'dedup' would turn into
    /// an eternal storm.
    #[test]
    fn duplicate_inbound_inserts_once_but_still_acks() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // A byte-identical copy is exactly what the delivery-tick repeat and
        // the offline envelope do: the same builder, the same fixed wire-ts,
        // Ed25519 is deterministic.
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1750000000.5,
            b"one and only",
            None,
            None,
            None,
            &[],
        );

        let first = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("first copy parsed");
        assert!(!first.duplicate, "first delivery — not a duplicate");
        assert_eq!(store.inbox_list(10).unwrap().len(), 1);

        let second = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("the duplicate is parsed too — else there is nothing to acknowledge with");
        assert!(second.duplicate, "second copy marked as a duplicate");
        assert!(
            second.verified,
            "the duplicate stays verified ⇒ ACK goes out and the sender's retries stop"
        );
        assert_eq!(
            store.inbox_list(10).unwrap().len(),
            1,
            "no second row appeared in the chat"
        );
    }

    /// Counter-check to the test above: DIFFERENT messages from the same peer are not
    /// touched by dedup. Without it, 'dedup' could collapse the whole correspondence,
    /// and the first test would not notice.
    #[test]
    fn distinct_messages_from_same_peer_both_land() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        for (ts, body) in [
            (1750000000.5f64, &b"first"[..]),
            (1750000001.5, &b"second"[..]),
        ] {
            let raw = min_lxmf::build_with_attachments(
                &alice,
                bob_lxmf.hash,
                ts,
                body,
                None,
                None,
                None,
                &[],
            );
            let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
                .expect("parsed");
            assert!(!out.duplicate);
        }
        assert_eq!(store.inbox_list(10).unwrap().len(), 2);
    }

    /// `UX-D-3-resource-via-relay`: a large attachment that came by Resource from a peer
    /// behind relays is marked `via_relay`, just like the text from the same peer. Previously
    /// only a single packet set the flag, so the same correspondence looked 'via relay' right
    /// up to the first attachment.
    ///
    /// The distance is taken from the path table (the `hops` of the sender's announce),
    /// since a payload assembled by a Resource has no hop counter of its own.
    #[test]
    fn resource_lxmf_from_relayed_peer_is_marked_via_relay() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let mut relayed = make_announce(&alice);
        relayed.hops = 2;
        table.record(&relayed, alice.public());

        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1750000000.5,
            b"big attachment body",
            None,
            None,
            None,
            &[],
        );
        let out = ingest_link_lxmf(
            Clock::real(),
            &raw,
            &table,
            Some(&store),
            &bob,
            true,
            Some("deadbeef".to_owned()),
        )
        .expect("parsed");

        assert!(out.verified, "test precondition: the sender is verifiable");
        assert!(
            out.via_relay,
            "an attachment from a peer two hops away must carry the same path label as the text \
                from that same peer"
        );
    }

    /// A control arm for the test above. Without it, 'always set `true`' would pass
    /// the check: a neighbour one hop away is not a relay, and the icon would mean
    /// nothing at all for it.
    #[test]
    fn resource_lxmf_from_direct_neighbour_is_not_via_relay() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        // `make_announce` gives `hops = 0` — the peer was heard directly.
        table.record(&make_announce(&alice), alice.public());

        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1750000000.5,
            b"big attachment body",
            None,
            None,
            None,
            &[],
        );
        let out = ingest_link_lxmf(
            Clock::real(),
            &raw,
            &table,
            Some(&store),
            &bob,
            true,
            Some("deadbeef".to_owned()),
        )
        .expect("parsed");

        assert!(out.verified, "test precondition: the sender is verifiable");
        assert!(!out.via_relay, "direct neighbour — not via a relay");
    }

    /// FT-net4 bug-2/7 (Resource-over-Link follow-up): a large attachment that arrived
    /// over Resource-over-Link (`ingest_link_lxmf`) with a locked DEK (background) +
    /// toggle ON goes into the sealed spool (NOT dropped) and signals
    /// `spooled_sender` ⇒ node.rs sends `BackgroundMessageSpooled`. Closes the
    /// last residual of the attachment-spool track (this path used to drop).
    #[test]
    fn resource_lxmf_attachment_spooled_when_locked_bg_on() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // raw signed LXMF with a picture — the body of Resource-over-Link (already
        // Link/Resource-decrypted, WITHOUT identity-encrypt, as in production).
        let img = vec![0x89u8; 4096];
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1.0,
            b"big photo",
            None,
            None,
            Some(("png", &img)),
            &[],
        );

        store.lock(); // background: DEK zeroed → inbox_insert returns Locked
        let outcome = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("signed-LXMF parsed");
        assert_eq!(
            outcome.spooled_sender,
            Some(alice_lxmf.hash),
            "Resource-over-Link locked+bg ON ⇒ spooled_sender for the notification"
        );
        assert_eq!(
            store.spool_count().unwrap(),
            1,
            "the large attachment went to the spool (not dropped)"
        );
        assert!(
            store.inbox_list(10).unwrap().is_empty(),
            "inbox empty until unlock (no live insert, drain will restore)"
        );
    }

    /// FT-net4 bug-2/7: the same scenario, but background delivery OFF ⇒ the current
    /// hard drop (the spool stays empty). Red line of maximum paranoia: zero in-flight
    /// buffer on disk at the cost of losing background messages.
    #[test]
    fn locked_inbound_dropped_when_background_off() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        let raw =
            min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"locked-no-bg", None, None);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock();
        let _ = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            false, // background_delivery OFF
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(
            store.spool_count().unwrap(),
            0,
            "Locked + bg OFF ⇒ drop, spool empty"
        );
    }

    /// A file store opened again after its file was made read-only: every
    /// write fails with an SQLite error, which is not `Locked`. The guard
    /// write proves the scene before a test leans on it.
    pub(crate) fn read_only_store(tag: &str) -> (min_store::Store, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "min-ro-{tag}-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        drop(min_store::Store::open(&path, None).expect("a store of its own file"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let store = min_store::Store::open(&path, None).expect("the same file, read-only");
        assert!(
            matches!(
                store.pair_seen_insert(&[0u8; 32], 0),
                Err(min_store::StoreError::Sqlite(_))
            ),
            "the scene did not assemble: a write did not fail with an SQLite error"
        );
        (store, path)
    }

    /// TASK-282: a DM the store refused (an error other than `Locked`) is
    /// neither proven nor handed up. The proof told the sender it was
    /// delivered while nothing kept it; without one the sender resends. The
    /// control arm proves the same packet on a store that writes.
    #[test]
    fn a_dm_the_store_refused_is_not_proven() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let raw = min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"refused", None, None);
        let run = |store: &min_store::Store| {
            let (data, mut pairs) = under_test_pair(
                &bob,
                bob_lxmf.hash,
                make_announce(&alice).destination_hash,
                &raw,
            );
            handle_incoming_data_paired(
                Clock::real(),
                &data,
                &bob,
                &bob_lxmf.hash,
                None,
                &table,
                Some(store),
                true,
                &no_stamp_gate(),
                &mut NonceTracker::new(),
                Some(&mut pairs),
            )
        };

        let control = run(&min_store::Store::open_in_memory().unwrap());
        assert!(!control.proofs.is_empty(), "control: a stored DM is proven");
        assert!(control.lxmf.is_some(), "control: a stored DM goes up");

        let (store, path) = read_only_store("refused-dm");
        let refused = run(&store);
        let _ = std::fs::remove_file(&path);
        assert!(refused.proofs.is_empty(), "a DM nothing kept was proven");
        assert!(refused.lxmf.is_none(), "a DM nothing kept went up live");
        assert_eq!(store.spool_count().unwrap(), 0, "not Locked: no spool");
    }

    /// TASK-282, the Resource half: `ingest_link_lxmf` names a DM the store
    /// refused, so the caller can withhold the Resource proof.
    #[test]
    fn a_resource_dm_the_store_refused_is_named() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let raw = min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"refused", None, None);

        let store = min_store::Store::open_in_memory().unwrap();
        let control = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(!control.not_stored, "control: the inbox took it");

        let (store, path) = read_only_store("refused-resource");
        let refused = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        let _ = std::fs::remove_file(&path);
        assert!(refused.verified, "the scene: a verified DM");
        assert!(refused.not_stored, "a DM the store refused is not named");
    }

    /// FT-net4 bug-2/7 regression: group-meta (kp_req, empty content) with a
    /// locked Store + bg ON must NOT go into the spool (SpoolRecord does not carry
    /// group fields) AND must NOT suppress out.lxmf — otherwise node.rs would skip
    /// `handle_incoming_group_meta` (the `if let Some(lxmf)` gate), breaking the
    /// MLS handshake in the background, and an empty LxmfReceived would pop up on drain.
    #[test]
    fn locked_group_meta_not_spooled_outcome_preserved() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // kp_req: empty content/title, kp_request=true (group-meta).
        let raw = min_lxmf::build_kp_request(&alice, bob_lxmf.hash, 1.0);
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock();
        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // bg ON — but group-meta is still not spooled
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(
            store.spool_count().unwrap(),
            0,
            "group-meta is NOT spooled (no group fields in SpoolRecord)"
        );
        assert!(
            outcome.lxmf.is_some(),
            "out.lxmf saved ⇒ node.rs will call handle_incoming_group_meta"
        );
        assert!(
            outcome.lxmf.unwrap().kp_request,
            "kp_request reached the group-meta dispatcher"
        );
    }

    /// FT-net4 bug-2/7 follow-up: an opportunistic DM with an inline attachment under
    /// a locked Store + bg ON NOW spools (`SpoolRecord` v2 carries image/files)
    /// ⇒ drain restores the photo. out.lxmf is suppressed (as for a text DM);
    /// `BackgroundMessageSpooled` is emitted by drain on unlock.
    #[test]
    fn locked_inline_attachment_spooled() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());

        // A small attachment ⇒ opportunistic plain DataPacket (it arrives here).
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1.0,
            b"with pic",
            None,
            None,
            Some(("img.png", &[0x89, 0x50, 0x4E, 0x47])),
            &[],
        );
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            &raw,
        );

        store.lock();
        let outcome = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true, // bg ON ⇒ the attachment is spooled
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(
            store.spool_count().unwrap(),
            1,
            "attachment DM is spooled (SpoolRecord v2 carries the image)"
        );
        assert!(
            outcome.lxmf.is_none(),
            "spooled ⇒ live outcome suppressed (drain emits on unlock)"
        );
        assert!(
            outcome.spooled_sender.is_some(),
            "signal to node.rs for the BackgroundMessageSpooled notification"
        );
    }

    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner's invite arrives over
    /// the secure session as an empty-body meta message. It must not land in
    /// the 1-1 history as an empty bubble. Proof of execution: the outcome
    /// still carries the blob, so the branch ran and only the inbox was
    /// skipped.
    #[test]
    fn roster_invite_meta_does_not_land_in_inbox() {
        let alice = PrivateIdentity::generate(); // owner
        let bob = PrivateIdentity::generate(); // invitee
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let blob =
            min_store::roster_invite::sign_invite(&alice, "ch", RosterPolicy::Group, 1).unwrap();
        let raw = min_lxmf::build_roster_invite(&alice, bob_lxmf.hash, 1_750_000_000.5, &blob);

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(out.verified, "scene: the owner is verified");
        assert_eq!(out.roster_invite_blob.as_deref(), Some(&blob[..]));
        assert_eq!(
            store.inbox_list(10).unwrap().len(),
            0,
            "an invite meta message must not create an inbox row",
        );
    }

    /// SEC-5: an invite field from a sender whose signature does not verify is
    /// stripped before it can reach the dispatcher. The control arm is the
    /// test above: the same wire from a correctly-bound sender keeps the blob.
    /// Here the path table binds the sender's address to a different
    /// (PQ-bound) key, so verification fails without taking the A5 hold branch.
    #[test]
    fn roster_invite_blob_is_stripped_for_unverified_sender() {
        let alice = PrivateIdentity::generate();
        let impostor = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), impostor.public());
        let blob =
            min_store::roster_invite::sign_invite(&alice, "ch", RosterPolicy::Group, 1).unwrap();
        let raw = min_lxmf::build_roster_invite(&alice, bob_lxmf.hash, 1_750_000_000.5, &blob);

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(!out.verified, "scene: signature must not verify");
        assert!(!out.needs_bundle, "scene: must not take the A5 hold branch");
        assert!(
            out.roster_invite_blob.is_none(),
            "SEC-5: unverified sender's invite field must be stripped",
        );
    }

    /// Wire cap guard: `min_lxmf::MAX_ROSTER_INVITE_BYTES` lives in min-lxmf,
    /// which cannot see the invite format in min-store. The largest legal
    /// invite (a name of `MAX_NAME_LEN` bytes) must survive build and ingest;
    /// the encoder silently drops an over-cap blob, so a format that outgrew
    /// the cap would otherwise ship invites that never arrive.
    #[test]
    fn roster_invite_with_longest_name_fits_the_wire_cap() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        table.record(&make_announce(&alice), alice.public());
        let name = "n".repeat(min_store::roster_invite::MAX_NAME_LEN);
        let blob =
            min_store::roster_invite::sign_invite(&alice, &name, RosterPolicy::Group, 1).unwrap();
        let raw = min_lxmf::build_roster_invite(&alice, bob_lxmf.hash, 1_750_000_000.5, &blob);

        let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &bob, true, None)
            .expect("parsed");
        assert!(out.verified, "scene: the owner is verified");
        assert!(
            out.roster_invite_blob.as_deref() == Some(&blob[..]),
            "a {}-byte invite must fit MAX_ROSTER_INVITE_BYTES ({})",
            blob.len(),
            min_lxmf::MAX_ROSTER_INVITE_BYTES,
        );
    }
}

#[cfg(test)]
mod link_context_tests {
    //! G7 LINK_IDENTIFY + G8 REQUEST/RESPONSE receiver-side arms:
    //! build a packet with the right context, feed it to
    //! `handle_incoming_link_data` over a LinkRegistry with a known
    //! session key — check the behaviour of the arm (G7 = slot + outcome;
    //! G8 v1 = scope-cut log-and-drop, without mutation).
    use super::*;
    use min_identity::PrivateIdentity;
    use std::time::Instant;
    use zeroize::Zeroizing;

    fn fresh_session(link_id: [u8; 16], key: [u8; 64]) -> link_state::LinkSession {
        session_with_role(link_id, key, link_state::LinkRole::Responder)
    }

    fn session_with_role(
        link_id: [u8; 16],
        key: [u8; 64],
        role: link_state::LinkRole,
    ) -> link_state::LinkSession {
        // last_inbound in the past — so the tests can tell a refresh from a no-op.
        let then = Instant::now() - std::time::Duration::from_secs(100);
        link_state::LinkSession {
            link_id,
            derived_key: Zeroizing::new(key),
            role,
            target_kind: link_state::LinkTargetKind::Delivery,
            state: link_state::LinkState::Active,
            activated_at: then,
            last_inbound: then,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
        }
    }

    #[test]
    fn good_identify_sets_verified_identity_and_outcome() {
        let initiator = PrivateIdentity::generate();
        let link_id = [0x11u8; 16];
        let key = [0x22u8; 64];

        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        let pkt = link_state::build_identify_packet(link_id, &key, &initiator)
            .expect("build_identify_packet");
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        let expected_pub = initiator.public_bytes();
        assert_eq!(outcome.identified, Some((link_id, expected_pub)));
        assert_eq!(registry.verified_identity(&link_id), Some(expected_pub));
    }

    #[test]
    fn tampered_signature_rejected_no_outcome() {
        let initiator = PrivateIdentity::generate();
        let link_id = [0x33u8; 16];
        let key = [0x44u8; 64];

        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        // Build the proof by hand, spoil the signature, and seal it under the
        // real link AEAD so the packet reaches the signature check.
        let pubkey64 = initiator.public_bytes();
        let mut signed = [0u8; 16 + 64];
        signed[..16].copy_from_slice(&link_id);
        signed[16..].copy_from_slice(&pubkey64);
        let mut signature = initiator.sign(&signed);
        signature[0] ^= 0x01; // tamper

        let proof = min_packet::identify::IdentifyProof {
            pubkey64,
            signature,
        };
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &proof.pack(),
            min_packet::identify::LINKIDENTIFY_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome.identified, None, "tampered sig — no identified");
        assert_eq!(
            registry.verified_identity(&link_id),
            None,
            "verified_identity stayed None after a failed verify"
        );
    }

    #[test]
    fn malformed_payload_rejected_no_panic() {
        let link_id = [0x55u8; 16];
        let key = [0x66u8; 64];

        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        // 100 bytes of junk (PROOF_DATA_LEN=128, the length will not match).
        let garbage = vec![0xCDu8; 100];
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &garbage,
            min_packet::identify::LINKIDENTIFY_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome.identified, None);
        assert_eq!(registry.verified_identity(&link_id), None);
    }

    /// WIRE-CRYPTO-2 S4: builds an incoming Link `DataPacket` via `seal_link`
    /// (XChaCha20-Poly1305). `session_role` is the SESSION role in the registry (= 'us');
    /// `handle_incoming_link_data` expects `expected_dir = session_role.rx_dir()`,
    /// so the packet, as if arriving from the PEER, is stamped with the same dir.
    fn encrypt_link_packet(
        link_id: [u8; 16],
        key: &[u8; 64],
        plain: &[u8],
        context: u8,
        session_role: link_state::LinkRole,
    ) -> min_packet::DataPacket {
        let cipher = min_crypto::seal_link(key, &link_id, session_role.rx_dir(), 0, plain);
        min_packet::DataPacket::new_for_link(link_id, cipher, context)
    }

    /// TASK-170 §3.3: a pair ack over a Link reaches the node loop as bytes;
    /// matching it against the outbound pairs is the loop's.
    #[test]
    fn pair_ack_arm_surfaces_the_ack() {
        let link_id = [0xB3u8; 16];
        let key = [0xB4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));
        let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &ack,
            min_packet::CONTEXT_PAIR_ACK,
            link_state::LinkRole::Responder,
        );
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut NonceTracker::new(),
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome.pair_ack.as_deref(), Some(&ack[..]));
        assert_eq!(outcome.unknown_context, None);
    }

    /// ANNOUNCE-A3b: the bundle request reaches node_loop together with the address
    /// being asked for — the decision 'is this our address' is made above.
    #[test]
    fn pq_bundle_request_arm_surfaces_wanted_address() {
        let link_id = [0xB1u8; 16];
        let key = [0xB2u8; 64];
        let wanted = [0x77u8; ADDRESS_LEN];
        let challenge = [0x5Cu8; min_ratchet::pq_bundle::FRESHNESS_LEN];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &min_ratchet::pq_bundle::encode_split_bundle_request(
                &wanted,
                min_ratchet::pq_bundle::PqBundleWant::Verify,
                &challenge,
            ),
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );
        assert_eq!(
            outcome.pq_bundle_request,
            Some((
                link_id,
                min_ratchet::pq_bundle::PqBundleRequest {
                    wanted,
                    want: min_ratchet::pq_bundle::PqBundleWant::Verify,
                    challenge,
                }
            ))
        );

        // A corrupted payload of the same context — a silent drop, the Link stays alive.
        let bad = encrypt_link_packet(
            link_id,
            &key,
            b"not-a-request",
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            link_state::LinkRole::Responder,
        );
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &bad,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome.pq_bundle_request, None);
        assert!(registry.get(&link_id).is_some());
    }

    /// TASK-170 §3.0: "busy" shares the request's context and is told from
    /// it by its first byte, so it is not dropped as a malformed request.
    #[test]
    fn pq_bundle_busy_arm_surfaces_retry_after() {
        let link_id = [0xB3u8; 16];
        let key = [0xB4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Initiator,
        ));
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &min_ratchet::pq_bundle::encode_bundle_busy(321),
            min_packet::CONTEXT_PQ_BUNDLE_REQ,
            link_state::LinkRole::Initiator,
        );
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut NonceTracker::new(),
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome.pq_bundle_busy, Some((link_id, 321)));
        assert_eq!(outcome.pq_bundle_request, None);
    }

    #[test]
    fn keepalive_probe_on_responder_echoes_reply_and_refreshes() {
        // RNS-2: responder on probe 0xFF — note_inbound + keepalive_reply.
        let link_id = [0xD1u8; 16];
        let key = [0xD2u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[link_state::KEEPALIVE_PROBE],
            min_packet::CONTEXT_KEEPALIVE,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(
            outcome.keepalive_reply,
            Some(link_id),
            "echo-reply requested"
        );
        assert!(
            registry.get(&link_id).unwrap().last_inbound > inserted_inbound,
            "last_inbound refreshed by the probe"
        );
    }

    #[test]
    fn lrrtt_records_link_rtt() {
        // RNS-C2-S3b: a valid LRRTT packet → registry.rtt is filled, the link is alive.
        let link_id = [0xE1u8; 16];
        let key = [0xE2u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &min_packet::encode_rtt(0.0428),
            min_packet::LRRTT_CONTEXT,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(
            registry.rtt(&link_id).map(f64::to_bits),
            Some(0.0428f64.to_bits()),
            "RTT recorded bit-exact"
        );
        assert!(
            registry.get(&link_id).unwrap().last_inbound > inserted_inbound,
            "last_inbound refreshed by the LRRTT packet"
        );
    }

    #[test]
    fn lrrtt_bad_decode_keeps_link() {
        // RNS-C2-S3b: a malformed LRRTT payload (not msgpack f64) → rtt stays
        // None, but the link is ALIVE (ignore + keep-link, not teardown).
        let link_id = [0xE3u8; 16];
        let key = [0xE4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Responder,
        ));

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[0xCA, 0x3F, 0x00, 0x00], // msgpack float32 — decode_rtt rejects it
            min_packet::LRRTT_CONTEXT,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(registry.rtt(&link_id), None, "a bogus RTT was not recorded");
        assert!(
            registry.get(&link_id).is_some(),
            "link alive after bad-LRRTT (ignore + keep-link)"
        );
    }

    #[test]
    fn keepalive_reply_on_initiator_refreshes_no_echo() {
        // RNS-2: initiator on reply 0xFE — note_inbound, WITHOUT a new echo
        // (otherwise an endless ping-pong).
        let link_id = [0xD3u8; 16];
        let key = [0xD4u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Initiator,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[link_state::KEEPALIVE_REPLY],
            min_packet::CONTEXT_KEEPALIVE,
            link_state::LinkRole::Initiator,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome, opened_only(link_id), "no echo on reply");
        assert!(
            registry.get(&link_id).unwrap().last_inbound > inserted_inbound,
            "last_inbound refreshed by the reply"
        );
    }

    /// The outcome of a frame that opened and asked for nothing.
    fn opened_only(link_id: [u8; 16]) -> LinkDataOutcome {
        LinkDataOutcome {
            opened: Some(link_id),
            ..LinkDataOutcome::default()
        }
    }

    #[test]
    fn keepalive_probe_on_initiator_ignored_no_refresh() {
        // Mirror Link.py:974: the initiator does NOT count a foreign probe as a sign
        // of life and does not reply.
        let link_id = [0xD5u8; 16];
        let key = [0xD6u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(session_with_role(
            link_id,
            key,
            link_state::LinkRole::Initiator,
        ));
        let inserted_inbound = registry.get(&link_id).unwrap().last_inbound;

        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[link_state::KEEPALIVE_PROBE],
            min_packet::CONTEXT_KEEPALIVE,
            link_state::LinkRole::Initiator,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        assert_eq!(outcome, opened_only(link_id));
        assert_eq!(
            registry.get(&link_id).unwrap().last_inbound,
            inserted_inbound,
            "a probe on the initiator side does not refresh last_inbound"
        );
    }

    #[test]
    fn g8_request_decoded_logged_no_state_mutation() {
        // G8 v1 scope-cut: REQUEST arm decode + trace + drop, without mutation.
        // The test catches regressions 'crash on REQUEST' and 'outcome populated'.
        let link_id = [0x77u8; 16];
        let key = [0x88u8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        let req = min_packet::request::Request {
            time_s: 1700.0,
            path_hash: [0xAA; 16],
            data: Some(b"ping".to_vec()),
        };
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &req.pack(),
            min_packet::request::REQUEST_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        // `PKT-F10d` G1: previously this held `outcome == default` ('G8 v1 does not
        // mutate the outcome, there is no consumer'). A consumer appeared —
        // the propagation sync — and the REQUEST must reach `node_loop`.
        let (out_link, request_id, out_req) =
            outcome.request.expect("REQUEST must reach node_loop");
        assert_eq!(out_link, link_id);
        assert_eq!(out_req, req);
        assert_eq!(
            request_id,
            min_packet::request::truncated_hash(&req.pack()),
            "request_id is computed over the same bytes as the sender's"
        );
        assert_eq!(
            registry.verified_identity(&link_id),
            None,
            "REQUEST must not touch the identity slot"
        );
    }

    #[test]
    fn g8_response_decoded_logged_no_state_mutation() {
        let link_id = [0x99u8; 16];
        let key = [0xAAu8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        let resp = min_packet::request::Response {
            request_id: [0xBB; 16],
            response: Some(b"pong".to_vec()),
        };
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &resp.pack(),
            min_packet::request::RESPONSE_CONTEXT,
            link_state::LinkRole::Responder,
        );

        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );

        let (out_link, out_resp) = outcome.response.expect("RESPONSE reaches node_loop");
        assert_eq!(out_link, link_id);
        assert_eq!(out_resp, resp);
        assert_eq!(registry.verified_identity(&link_id), None);
    }

    #[test]
    fn g8_malformed_request_dropped_no_panic() {
        let link_id = [0xBBu8; 16];
        let key = [0xCCu8; 64];
        let mut registry = link_state::LinkRegistry::new();
        let _ = registry.insert(fresh_session(link_id, key));

        // 5 bytes of junk — not a msgpack array-3.
        let pkt = encrypt_link_packet(
            link_id,
            &key,
            &[0x00, 0x01, 0x02, 0x03, 0x04],
            min_packet::request::REQUEST_CONTEXT,
            link_state::LinkRole::Responder,
        );
        let mut nonce = NonceTracker::new();
        let outcome = handle_incoming_link_data(
            Clock::real(),
            &pkt,
            &mut registry,
            None,
            &mut nonce,
            0,
            &no_stamp_gate(),
        );
        assert_eq!(outcome, opened_only(link_id));
    }
}

#[cfg(test)]
mod warm_up_tests {
    //! ANNOUNCE-A2: the path to a peer must survive a restart regardless of whether
    //! its PQ bundle has already been received. Before A2, warm-up could only read hybrid
    //! (2016 B) and silently lost the path on core-only entries.
    use super::*;
    use min_identity::Destination;
    use min_store::known_dest::KnownDest;

    /// Write to `known_destinations` a row about a peer for which only
    /// the core keys are known (the PQ bundle has not been requested yet).
    fn seed_core_only(
        store: &min_store::Store,
        clock: Clock,
        peer: &PrivateIdentity,
    ) -> Destination {
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
        assert!(!core_only.is_pq_bound());
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: core_only.stored_bytes(),
                next_hop: Some([0x42; ADDRESS_LEN]),
                hops: 3,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: None,
            })
            .unwrap();
        dest
    }

    /// A2 gate: a restart with a core-only entry does NOT lose the path.
    #[test]
    fn warm_up_restores_path_from_core_only_record() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = seed_core_only(&store, clock, &peer);

        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let entry = table
            .get(&dest.hash)
            .expect("path raised from a core-only record");
        assert_eq!(entry.hops, 3);
        assert_eq!(entry.transport_id, Some([0x42; ADDRESS_LEN]));
        // The keys match ⇒ the classic path (encryption to the peer, signature check) is ready.
        assert_eq!(entry.public_identity.to_bytes(), peer.public().to_bytes());
        // There is no PQ key, and the table says so honestly — this is the input for A4.
        assert!(!entry.is_pq_bound());
        // The address cannot be recovered from such an identity: it commits to an ML-DSA
        // pub key that we do not have. The table key is the address from the announce, not hash().
        assert_eq!(entry.identity_hash(), None);
        assert_ne!(entry.public_identity.hash(), dest.identity_hash);
    }

    /// Regression: a bound entry is still brought up as bound, and its address
    /// is recomputed from the identity (S8c).
    #[test]
    fn warm_up_restores_bound_record_as_bound() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: None,
            })
            .unwrap();

        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let entry = table.get(&dest.hash).expect("path raised");
        assert!(entry.is_pq_bound());
        assert_eq!(entry.identity_hash(), Some(dest.identity_hash));
    }
}

#[cfg(test)]
mod path_admission_tests {
    //! Path-acceptance rules we did not have, while RNS has them in one
    //! condition with the table write (`Transport.py:1731-1740`).
    use super::*;
    use min_identity::Destination;
    use min_packet::AnnouncePacket;
    use min_store::known_dest::KnownDest;

    fn announce_with_hops(id: &PrivateIdentity, hops: u8) -> (AnnouncePacket, Destination) {
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let mut a = AnnouncePacket::build(id, &dest, crate::handlers::past_stamp(0x31), b"x");
        a.hops = hops;
        (a, dest)
    }

    /// `PATH-RECORD-HAS-NO-HOPS-CEILING`: the relay dropped at `MAX_HOPS`, while path
    /// acceptance wrote the entry for any `hops` up to 255 — there was only one defence.
    ///
    /// A counter-check on the same scene (`hops` exactly at the ceiling) passes, so the red
    /// is about the ceiling, not about broken acceptance.
    #[test]
    fn announce_beyond_the_hop_ceiling_is_not_recorded() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();

        let (over, over_dest) = announce_with_hops(&peer, u8::MAX);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &over, &mut table, Some(&store)).is_none(),
            "hops = 255 beyond the ceiling — the path must not be written"
        );
        assert!(table.get(&over_dest.hash).is_none());
        assert_eq!(
            store.known_dest_load_all().unwrap().len(),
            0,
            "such a record does not go to disk either"
        );

        let other = PrivateIdentity::generate();
        let (at_limit, at_dest) = announce_with_hops(&other, crate::relay::MAX_HOPS);
        assert!(
            handle_incoming_announce(clock, &at_limit, &mut table, Some(&store)).is_some(),
            "exactly at the ceiling — accepted"
        );
        assert!(table.get(&at_dest.hash).is_some());
    }

    /// `PATH-WARMUP-UNORDERED-OVER-CAP`: when there are more rows on disk than the RAM
    /// ceiling, startup must keep the MOST RECENT ones, not arbitrary ones.
    /// Before the fix every entry got the same `last_seen`, and
    /// `min_by_key` picked among equals by the `HashMap` iteration order.
    #[test]
    fn warm_up_over_cap_keeps_the_freshest_paths() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let now_ms = clock.unix_ms_i64();
        // 6 entries, ages differ by minutes; the RAM ceiling is 4.
        let mut dests = Vec::new();
        for i in 0..6u8 {
            let peer = PrivateIdentity::generate();
            let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
            let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
            store
                .known_dest_upsert(&KnownDest {
                    dest_hash: dest.hash,
                    identity_pub: core_only.stored_bytes(),
                    next_hop: None,
                    hops: i,
                    // i = 0 is the oldest, i = 5 is the freshest.
                    last_seen_ms: now_ms - (6 - i as i64) * 60_000,
                    prekey: None,
                })
                .unwrap();
            dests.push(dest);
        }
        assert_eq!(
            store.known_dest_load_all().unwrap().len(),
            6,
            "execution proof: there really are six rows on disk"
        );

        let mut table = PathTable::with_cap(4);
        warm_up_path_table(clock, &store, &mut table);

        assert_eq!(table.len(), 4, "the ceiling is respected");
        for (i, dest) in dests.iter().enumerate() {
            let kept = table.get(&dest.hash).is_some();
            assert_eq!(
                kept,
                i >= 2,
                "record #{i} (age {} min) — kept = {kept}, but should be {}",
                6 - i,
                i >= 2
            );
        }
    }

    /// `KNOWN-DEST-NEVER-PURGED`: an expired row is now not only
    /// skipped on read, but also removed from disk.
    #[test]
    fn warm_up_prunes_expired_rows_from_disk() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let now_ms = clock.unix_ms_i64();
        let ttl_ms = min_path::DEFAULT_PATH_TTL.as_millis() as i64;
        let stale_peer = PrivateIdentity::generate();
        let live_peer = PrivateIdentity::generate();
        for (peer, last_seen_ms) in [
            (&stale_peer, now_ms - ttl_ms - 60_000),
            (&live_peer, now_ms),
        ] {
            let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
            let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
            store
                .known_dest_upsert(&KnownDest {
                    dest_hash: dest.hash,
                    identity_pub: core_only.stored_bytes(),
                    next_hop: None,
                    hops: 1,
                    last_seen_ms,
                    prekey: None,
                })
                .unwrap();
        }
        assert_eq!(store.known_dest_load_all().unwrap().len(), 2);

        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let left = store.known_dest_load_all().unwrap();
        assert_eq!(left.len(), 1, "expired row deleted, not skipped");
        let live_dest =
            Destination::single_input(&live_peer.public(), "lxmf", &["delivery"]).unwrap();
        assert_eq!(left[0].dest_hash, live_dest.hash);
    }
}

#[cfg(test)]
mod slim_announce_tests {
    //! ANNOUNCE-A5: receiving slim profile cards. The codec is not checked (it lives in
    //! min-packet), but the **node's decision**: how it checks the address and what it does when
    //! there is nothing to check it with.
    use super::*;
    use min_identity::Destination;
    use min_packet::AnnouncePacket;
    use min_store::known_dest::KnownDest;

    /// TASK-262 (HND-4): a store that cannot read the slot does not free it.
    /// Read as "free", the failure would let any card bind an occupied address.
    #[test]
    fn a_failed_slot_read_is_not_a_free_slot() {
        assert!(pinned_from_lookup(Err(min_store::StoreError::Locked)).is_err());
    }

    /// TASK-262: a row whose key does not parse still occupies the slot.
    #[test]
    fn an_unparsable_pinned_key_is_not_a_free_slot() {
        let row = KnownDest {
            dest_hash: [0x5A; ADDRESS_LEN],
            identity_pub: vec![0xFF; 3],
            next_hop: None,
            hops: 0,
            last_seen_ms: 0,
            prekey: None,
        };
        assert!(pinned_from_lookup(Ok(Some(row))).is_err());
    }

    /// The control: no row is the free slot TOFU relies on.
    #[test]
    fn no_row_is_a_free_slot() {
        assert_eq!(pinned_from_lookup(Ok(None)).unwrap(), None);
    }

    /// Build a card naming a FOREIGN address and honestly sign it with our own
    /// key. Exactly what anyone can do after slimming: the address in the card is no longer
    /// recomputed from its own contents.
    fn forge_announce_for(attacker: &PrivateIdentity, victim_dest: &Destination) -> AnnouncePacket {
        let attacker_dest =
            Destination::single_input(&attacker.public(), "lxmf", &["delivery"]).unwrap();
        let mut forged = AnnouncePacket::build(
            attacker,
            &attacker_dest,
            crate::handlers::past_stamp(0x11),
            b"",
        );
        forged.destination_hash = victim_dest.hash;
        forged.name_hash = victim_dest.name_hash;
        forged.hops = 1;
        forged.transport_id = Some([0xEE; ADDRESS_LEN]);
        // Re-sign — otherwise the test would catch a broken signature, not the address.
        let rebuilt = AnnouncePacket::build(attacker, victim_dest, forged.random_hash, b"");
        forged.signature = rebuilt.signature;
        forged
    }

    /// **The A5 gate.** The path of a peer whose PQ bundle has already been fetched cannot be
    /// intercepted: the address is recomputed from the card's core keys and the KNOWN ML-DSA key,
    /// and does not match with foreign core keys.
    ///
    /// If this test starts failing, the slim announce has stopped protecting
    /// known paths, which means any neighbour could silently divert traffic to itself
    /// toward a verified contact.
    #[test]
    fn known_peer_path_survives_forged_announce() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let victim_dest =
            Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

        // The victim's bundle has already been fetched (A3b/A4) — a bound entry is on disk.
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: victim_dest.hash,
                identity_pub: victim.public().stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: None,
            })
            .unwrap();
        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let forged = forge_announce_for(&attacker, &victim_dest);
        // Sanity: the forgery's signature is flawless — only the address binding
        // can reject it.
        assert!(forged.verify(None).is_ok());

        assert!(
            handle_incoming_announce(clock, &forged, &mut table, Some(&store)).is_none(),
            "a card with foreign core keys for a known peer's address must be rejected"
        );
        let entry = table
            .get(&victim_dest.hash)
            .expect("the victim's path is in place");
        assert!(entry.is_pq_bound(), "the victim's PQ key was not lost");
        assert_eq!(entry.public_identity.to_bytes(), victim.public().to_bytes());
        assert_eq!(
            entry.transport_id, None,
            "next_hop not diverted to the attacker"
        );
    }

    /// The other side of the same coin, and the **accepted cost of slimming**: for an
    /// unknown address there is nothing to check, the card is accepted as a hint about the
    /// path. Identity will close with the PQ bundle (A4); until then the entry is core-only
    /// and `identity_hash` is not handed out.
    #[test]
    fn unknown_peer_announce_is_accepted_as_core_only_hint() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        let announce = AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x22), b"");

        let mut table = PathTable::new();
        let outcome = handle_incoming_announce(clock, &announce, &mut table, Some(&store))
            .expect("a stranger's card is a valid path");
        assert_eq!(outcome.destination_hash, dest.hash);
        assert_eq!(
            outcome.identity_hash, None,
            "there is no verified identity yet — we do not expose a plausible non-address outward"
        );

        let entry = table.get(&dest.hash).expect("path written");
        assert!(!entry.is_pq_bound());
        let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
        assert!(!row.is_pq_bound());
    }

    /// Regression A2/A4 on the live receive path: a verified peer's card
    /// refreshes the path and does **not downgrade** its identity — otherwise the node would
    /// fetch the 6.9 KB bundle after every announce.
    #[test]
    fn known_peer_announce_refreshes_path_without_losing_pq_key() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 0,
                last_seen_ms: clock.unix_ms_i64(),
                prekey: Some(min_store::known_dest::PeerPrekey {
                    x25519_pub: [7u8; 32],
                    mlkem_ek: vec![7u8; 1568],
                    valid_until: 1_800_000_000,
                }),
            })
            .unwrap();
        let mut table = PathTable::new();
        warm_up_path_table(clock, &store, &mut table);

        let mut announce =
            AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x33), b"");
        announce.hops = 2;
        let outcome = handle_incoming_announce(clock, &announce, &mut table, Some(&store))
            .expect("a genuine card from a known peer is accepted");
        assert_eq!(
            outcome.identity_hash,
            Some(dest.identity_hash),
            "a verified peer has an identity_hash and it is an address hash"
        );

        let entry = table.get(&dest.hash).expect("path");
        assert_eq!(entry.hops, 2, "path fields refreshed");
        assert!(entry.is_pq_bound(), "the PQ key survived the card");
        let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
        assert!(row.is_pq_bound());
        assert_eq!(
            row.prekey.map(|p| p.mlkem_ek),
            Some(vec![7u8; 1568]),
            "the offline pre-key from the bundle was not erased by a card with prekey_len = 0"
        );
    }

    /// `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`. The remainder of the closed
    /// `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`: that one closed the KEYS on both
    /// carriers, but the ROUTE stayed replaceable. For a peer known only by its
    /// core key, `bound_identity` gives `None` ⇒ the address check in
    /// `AnnouncePacket::verify` is not run at all, and a card with foreign
    /// core keys for the same address reached `known_dest_upsert` and
    /// `PathTable::record_at`, moving `next_hop` onto the attacker.
    ///
    /// The cost is exactly that and no more: the keys are not substituted (test
    /// `core_only_announce_never_rebinds_a_known_identity` in `min-path`),
    /// so this is a route-DoS, not an identity substitution.
    #[test]
    fn core_only_peer_route_is_not_rebound_by_foreign_core_key() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let victim_dest =
            Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

        // Scene: the peer is known ONLY by its core key — the PQ bundle has not been fetched yet.
        // This is the normal state after A5 slimming, not a rare corner.
        let mut honest = AnnouncePacket::build(
            &victim,
            &victim_dest,
            crate::handlers::past_stamp(0x01),
            b"honest",
        );
        honest.hops = 1;
        honest.transport_id = Some([0xAA; ADDRESS_LEN]);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_some(),
            "precondition: honest card accepted, path created"
        );
        let seeded = table.get(&victim_dest.hash).expect("path created");
        assert!(
            !seeded.is_pq_bound(),
            "scene precondition: record core-only — otherwise the test measures the already \
                closed A5 gate"
        );
        assert_eq!(
            seeded.transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "precondition: the route goes through an honest relay"
        );

        // Forgery: foreign core keys for the same address, an honest self-signature,
        // an emission stamp ABOVE the honest one — the replay rule will not filter it out,
        // so only the key-to-address binding can reject it.
        let forged = forge_announce_for(&attacker, &victim_dest);
        assert!(
            forged.verify(None).is_ok(),
            "the forgery's signature is flawless"
        );
        assert_eq!(
            forged.transport_id,
            Some([0xEE; ADDRESS_LEN]),
            "fixture: the forgery names ITS OWN next_hop"
        );

        assert!(
            handle_incoming_announce(clock, &forged, &mut table, Some(&store)).is_none(),
            "a card with a foreign core key for an occupied address must be rejected"
        );
        let entry = table
            .get(&victim_dest.hash)
            .expect("the victim's path is in place");
        assert_eq!(
            entry.transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "route in RAM diverted to the attacker"
        );
        assert_eq!(
            entry.public_identity.to_bytes(),
            victim.public().to_bytes(),
            "victim's key in place (closed earlier — scene control)"
        );
        let row = store
            .known_dest_get(victim_dest.hash)
            .unwrap()
            .expect("persist");
        assert_eq!(
            row.next_hop,
            Some([0xAA; ADDRESS_LEN]),
            "route on disk diverted to the attacker"
        );
    }

    /// **Control arm** for the test above. The routine scenario for which a core-only card
    /// is allowed to touch the path at all (`min-path/src/lib.rs`, comment
    /// `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`): after A5 slimming a card is ALWAYS
    /// core-only, so for a peer whose bundle has not been fetched it is the only source of
    /// the route. The peer moved / changed relay ⇒ `next_hop` must follow it.
    /// Without this arm, the green test above cannot tell 'the substitution was closed'
    /// from 'route updating was switched off entirely'.
    /// This arm tells the two apart.
    ///
    #[test]
    fn core_only_peer_route_still_follows_its_own_next_announce() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();

        let mut first =
            AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x01), b"peer");
        first.hops = 1;
        first.transport_id = Some([0xAA; ADDRESS_LEN]);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &first, &mut table, Some(&store)).is_some(),
            "precondition: first card accepted"
        );
        assert!(
            !table.get(&dest.hash).unwrap().is_pq_bound(),
            "scene precondition: record core-only"
        );

        // The same peer, the same core key, an emission stamp above, a DIFFERENT relay.
        let mut moved =
            AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x21), b"peer");
        moved.hops = 3;
        moved.transport_id = Some([0xBB; ADDRESS_LEN]);
        assert!(
            handle_incoming_announce(clock, &moved, &mut table, Some(&store)).is_some(),
            "the normal path update is broken: a peer cannot push even its own card through"
        );

        let entry = table.get(&dest.hash).expect("path");
        assert_eq!(
            entry.transport_id,
            Some([0xBB; ADDRESS_LEN]),
            "RAM: the route must follow the peer"
        );
        assert_eq!(entry.hops, 3, "RAM: hops refreshed");
        let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
        assert_eq!(
            row.next_hop,
            Some([0xBB; ADDRESS_LEN]),
            "disk: the route must follow the peer"
        );
        assert_eq!(row.hops, 3, "disk: hops refreshed");
    }

    /// **Second control arm, aimed at the cure itself.** Binding a key to a slot
    /// makes an unverified entry non-replaceable, and this was already noticed:
    /// the documented way out is `ANNOUNCE-A5-COREONLY-TOFU`
    /// (`Store::known_dest_forget_unverified` + `PathTable::remove` on the evidence of
    /// `PqBundleError::AddressMismatch`, `node.rs`). While it clears BOTH carriers,
    /// the slot opens for the next card and the network
    /// converges.
    ///
    /// If this arm turns red, the cure above has locked the peer out until the TTL expires —
    /// that is, it has replaced route-DoS with address-DoS.
    #[test]
    fn route_pin_is_released_by_the_documented_tofu_forget() {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let victim = PrivateIdentity::generate();
        let squatter = PrivateIdentity::generate();
        let victim_dest =
            Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

        // The slot was taken by NOT the address's owner (the TOFU pioneer).
        let squat = forge_announce_for(&squatter, &victim_dest);
        let mut table = PathTable::new();
        assert!(
            handle_incoming_announce(clock, &squat, &mut table, Some(&store)).is_some(),
            "precondition: nothing to check for a free address, card accepted"
        );
        assert_eq!(
            table.get(&victim_dest.hash).unwrap().transport_id,
            Some([0xEE; ADDRESS_LEN]),
            "precondition: slot occupied by the squatter"
        );

        // The real owner cannot get through at this moment — that is by design,
        // otherwise there would be no binding.
        let mut honest = AnnouncePacket::build(
            &victim,
            &victim_dest,
            crate::handlers::past_stamp(0x21),
            b"honest",
        );
        honest.transport_id = Some([0xAA; ADDRESS_LEN]);
        assert!(
            handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_none(),
            "precondition: while the slot is occupied, a foreign core key does not replace it"
        );

        // The bundle arrived and did not match the address — proof of error.
        // Exactly what `node.rs` does on `PqBundleError::AddressMismatch`.
        assert!(
            store
                .known_dest_forget_unverified(victim_dest.hash)
                .unwrap(),
            "an unverified row must be deleted — otherwise there is no convergence"
        );
        assert!(table.remove(&victim_dest.hash), "RAM mirror also cleared");

        // The slot is open: the next card registers the address anew.
        assert!(
            handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_some(),
            "after documented forgetting the slot must open"
        );
        assert_eq!(
            table.get(&victim_dest.hash).unwrap().transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "the network converged on the real owner"
        );
        let row = store
            .known_dest_get(victim_dest.hash)
            .unwrap()
            .expect("persist");
        assert_eq!(row.next_hop, Some([0xAA; ADDRESS_LEN]));
        assert_eq!(
            row.identity_pub,
            victim.public().to_bytes().to_vec(),
            "and the key in the row now belongs to the address owner"
        );
    }
}

#[cfg(test)]
mod pq_binding_gate_tests {
    //! `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: `verified` bypassed
    //! the hold gate entirely, and it could be bought without a single PQ byte.
    //!
    //! `min_lxmf::verify` checks `lxmf_source_hash(pub) == source_hash`, and
    //! `PublicIdentity::hash()` for an entry without ML-DSA is computed from the
    //! core keys alone. So an address DERIVED from the core-only form of one's own
    //! keys is self-consistent: a slim card for it is accepted (the address of a card is
    //! not checked against its own keys — `slim_announce_tests`), and an LXMF with this
    //! `source_hash` passes `verify`. Then all the verified-gated sinks opened — inbox,
    //! sealed spool, the group-meta dispatcher — and we could never reply to such an
    //! alias (the binding would fail: `AddressMismatch`).
    //! a one-way 'verified' channel inward.
    use super::*;
    use min_identity::{Destination, PrivateIdentity, PublicIdentity};

    /// The LXMF wire header: `dest ‖ src ‖ signature`. In `min-lxmf` it is
    /// `pub(crate)`, so it is assembled here from two public constants
    /// rather than written as a number.
    const LXMF_HEADER_LEN: usize = min_lxmf::DESTINATION_LEN * 2 + min_lxmf::SIGNATURE_LEN;

    /// Alias: the address = `lxmf.delivery` of the core-only form of the `att` keys.
    /// There is exactly one private key here — the same one — so the signature under such
    /// an address verifies, and the address has no PQ half by construction.
    fn core_only_alias(att: &PrivateIdentity) -> (PublicIdentity, Destination) {
        let core = att.public().to_bytes();
        let core_only = PublicIdentity::from_bytes(&core[..]).expect("core-only 64B");
        assert!(
            !core_only.is_pq_bound(),
            "scene precondition: the alias must NOT be bound"
        );
        let dest = Destination::single_input(&core_only, "lxmf", &["delivery"]).unwrap();
        (core_only, dest)
    }

    /// A signed wire whose `source_hash` is replaced with `claimed_source`, and whose
    /// signature is **honestly recomputed** with the `att` key — the same technique as
    /// `forge_announce_for`: the test must catch the address binding, not a
    /// broken signature.
    fn wire_claiming_source(
        att: &PrivateIdentity,
        dest: [u8; ADDRESS_LEN],
        claimed_source: [u8; ADDRESS_LEN],
        ts: f64,
        body: &[u8],
    ) -> Vec<u8> {
        let mut wire = min_lxmf::build(att, dest, ts, body);
        let src_at = min_lxmf::DESTINATION_LEN;
        let sig_at = min_lxmf::DESTINATION_LEN * 2;
        wire[src_at..sig_at].copy_from_slice(&claimed_source);
        let payload = min_lxmf::signed_payload(&wire[LXMF_HEADER_LEN..])
            .expect("payload parses")
            .into_owned();
        let mut hashed_part = Vec::with_capacity(sig_at + payload.len());
        hashed_part.extend_from_slice(&wire[..sig_at]);
        hashed_part.extend_from_slice(&payload);
        let message_hash = min_identity::full_hash(&hashed_part);
        let mut signed_part = hashed_part;
        signed_part.extend_from_slice(&message_hash);
        wire[sig_at..LXMF_HEADER_LEN].copy_from_slice(&att.sign(&signed_part));
        wire
    }

    /// The whole scene: the alias's card is accepted by the node, and the letter from it
    /// is self-consistent. Whether it passes is the subject of the test.
    fn feed_alias_message(hold_gate_scene: bool) -> (DataOutcome, PathTable) {
        let clock = Clock::real();
        let store = min_store::Store::open_in_memory().unwrap();
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();

        let att = PrivateIdentity::generate();
        let (core_only, alias_dest) = core_only_alias(&att);
        // Bound control: the same sender, but at ITS OWN (bound) address,
        // with a full card in the table.
        let bound_dest = Destination::single_input(&att.public(), "lxmf", &["delivery"]).unwrap();

        let mut table = PathTable::new();
        let (source_dest, source_pub) = if hold_gate_scene {
            let announce = min_packet::AnnouncePacket::build(
                &att,
                &alias_dest,
                crate::handlers::past_stamp(0x44),
                b"",
            );
            assert!(
                handle_incoming_announce(clock, &announce, &mut table, Some(&store)).is_some(),
                "a self-consistent slim card is accepted as a path hint"
            );
            (alias_dest.hash, core_only)
        } else {
            let announce = min_packet::AnnouncePacket::build(
                &att,
                &bound_dest,
                crate::handlers::past_stamp(0x45),
                b"",
            );
            table.record(&announce, att.public());
            (bound_dest.hash, att.public())
        };

        let entry = table.get(&source_dest).expect("sender's path raised");
        assert_eq!(
            entry.public_identity.is_pq_bound(),
            !hold_gate_scene,
            "scene precondition: the record's binding is exactly the one the scene promises"
        );

        let wire = wire_claiming_source(&att, my_lxmf.hash, source_dest, 1700.0, b"alias body");
        // **Instrument of the send**: the letter is self-consistent — the signature and the address
        // match in a separate call. Without this the test could turn green on a
        // broken signature and say nothing about the binding.
        let parsed = min_lxmf::parse(&wire).expect("wire parses");
        min_lxmf::verify(&parsed, &source_pub, &wire)
            .expect("scene precondition: min_lxmf::verify converges on this sender");

        let (data, mut pairs) = under_test_pair(&me, my_lxmf.hash, source_dest, &wire);
        let out = handle_incoming_data_paired(
            clock,
            &data,
            &me,
            &my_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        );
        (out, table)
    }

    #[test]
    fn self_consistent_core_only_alias_does_not_buy_verified() {
        let (out, _) = feed_alias_message(true);
        assert!(
            out.needs_bundle.is_some(),
            "a core-only alias must be held until binding: the signature converges, but the \
                address does not commit to the PQ key"
        );
        assert!(out.lxmf.is_none(), "an unverified alias is not handed up");
        assert!(
            out.proofs.is_empty(),
            "there can be no proof: the message was not accepted"
        );
    }

    /// A positive control on the same scene: the gate was not closed for everyone.
    /// A bound sender with the same signature passes, so the red in the
    /// test above is about the PQ binding, not about receive being broken altogether.
    #[test]
    fn pq_bound_sender_is_still_verified() {
        let (out, _) = feed_alias_message(false);
        let lxmf = out.lxmf.expect("the bound sender is accepted");
        assert!(lxmf.verified, "the bound sender's signature was verified");
        assert_eq!(lxmf.content, b"alias body");
        assert!(
            out.needs_bundle.is_none(),
            "no reason to fetch the bundle — it is already bound"
        );
        // There are TWO of them, and this is not a typo: the transport one (`ProofKind::Packet`)
        // and the LXMF one (`ProofKind::Lxmf`) go out as a pair — exactly as the
        // `PROOF-SENT-BEFORE-SIGNATURE-CHECK` fix left them, having moved both
        // behind the signature check without touching their count.
        assert_eq!(
            out.proofs.len(),
            2,
            "an accepted message gets a pair of proofs: transport and LXMF"
        );
    }
}

#[cfg(test)]
mod pair_ack_tests {
    //! TASK-170 §3.3: a single pair ack travels open — it holds no secret —
    //! and is surfaced and proved by nothing: the ack is the answer, and no
    //! sender waits for its delivery.
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    #[test]
    fn a_single_pair_ack_is_surfaced_without_a_proof() {
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
        let take = |token: Vec<u8>, context: u8| {
            let data = min_packet::DataPacket::new(my_lxmf.hash, token, context);
            handle_incoming_data(
                Clock::real(),
                &data,
                &me,
                &my_lxmf.hash,
                None,
                &PathTable::new(),
                None,
                true,
                &no_stamp_gate(),
                &mut NonceTracker::new(),
            )
        };
        let out = take(ack.to_vec(), min_packet::CONTEXT_PAIR_ACK);
        assert_eq!(out.pair_ack.as_deref(), Some(&ack[..]));
        assert!(out.proofs.is_empty(), "an ack is not proved");
        assert!(out.lxmf.is_none());
        // Live control: the same bytes under another context are no ack.
        assert_eq!(take(ack.to_vec(), min_packet::CONTEXT_NONE).pair_ack, None);
        // §8: an ack inside a classic-shaped envelope is not taken.
        let sealed = classic_shaped(ack.len());
        assert_ne!(
            take(sealed, min_packet::CONTEXT_PAIR_ACK)
                .pair_ack
                .as_deref(),
            Some(&ack[..])
        );
    }
}

#[cfg(test)]
mod pair_envelope_receive_tests {
    //! TASK-170 §5: a one-packet envelope under an inbound pair — opened
    //! only under a live pair, only for its sender, spent once like any
    //! single packet. A classic envelope opens nothing (§8).
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_ratchet::pair_registry::{InboundPair, SenderTrust};

    const NOW_S: u64 = 1_800_000_000;
    const SEED: [u8; 32] = [0x5A; 32];

    struct Scene {
        alice: PrivateIdentity,
        alice_lxmf: Destination,
        bob: PrivateIdentity,
        bob_lxmf: Destination,
        table: PathTable,
        store: min_store::Store,
        registry: PairRegistry,
        nonces: NonceTracker,
    }

    impl Scene {
        fn new() -> Self {
            let alice = PrivateIdentity::generate();
            let alice_lxmf =
                Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
            let bob = PrivateIdentity::generate();
            let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
            let mut table = PathTable::new();
            table.record(
                &AnnouncePacket::build(&alice, &alice_lxmf, past_stamp(0x11), b""),
                alice.public(),
            );
            Self {
                alice,
                alice_lxmf,
                bob,
                bob_lxmf,
                table,
                store: min_store::Store::open_in_memory().unwrap(),
                registry: PairRegistry::default(),
                nonces: NonceTracker::new(),
            }
        }

        fn hold_pair(&mut self, seed: [u8; 32], sender: [u8; ADDRESS_LEN], expires_at: u64) {
            self.registry.accept_inbound(
                InboundPair {
                    sender,
                    seed: Zeroizing::new(seed),
                    established_at: NOW_S - 60,
                    expires_at,
                    trust: SenderTrust::Contact,
                    last_used: NOW_S - 60,
                },
                NOW_S - 60,
            );
        }

        fn message(&self, body: &str) -> Vec<u8> {
            min_lxmf::build_with_ttl(
                &self.alice,
                self.bob_lxmf.hash,
                NOW_S as f64,
                body.as_bytes(),
                None,
            )
        }

        fn under_pair(&self, seed: [u8; 32], body: &str) -> DataPacket {
            let token =
                min_crypto::pair_envelope::seal(&self.bob.public(), &seed, &self.message(body));
            DataPacket::new(self.bob_lxmf.hash, token, min_packet::CONTEXT_NONE)
        }

        /// A token in the retired classic layout (§8): an ephemeral key, the
        /// suite tag, a nonce, the body and a tag, sealed under no pair. The
        /// classic sealer is gone, so random bytes of that shape stand in.
        fn classic(&self, body: &str) -> DataPacket {
            DataPacket::new(
                self.bob_lxmf.hash,
                classic_shaped(self.message(body).len()),
                min_packet::CONTEXT_NONE,
            )
        }

        fn take(&mut self, data: &DataPacket) -> DataOutcome {
            handle_incoming_data_paired(
                Clock::virtual_paused(NOW_S * 1000),
                data,
                &self.bob,
                &self.bob_lxmf.hash,
                None,
                &self.table,
                Some(&self.store),
                true,
                &no_stamp_gate(),
                &mut self.nonces,
                Some(&mut self.registry),
            )
        }
    }

    #[test]
    fn an_envelope_under_a_live_pair_delivers_its_senders_message() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        let out = scene.take(&scene.under_pair(SEED, "под парой"));
        let lxmf = out.lxmf.expect("delivered");
        assert_eq!(lxmf.content, "под парой".as_bytes());
        assert!(lxmf.verified);
        assert!(!out.proofs.is_empty(), "a verified message is proved");
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeOpened));
        let id = min_crypto::pair_envelope::pair_id(&SEED);
        assert_eq!(scene.registry.inbound(&id).unwrap().last_used, NOW_S);
    }

    #[test]
    fn an_envelope_from_a_source_other_than_the_pairs_sender_is_dropped() {
        let mut scene = Scene::new();
        scene.hold_pair(SEED, [0xCC; ADDRESS_LEN], NOW_S + 3600);
        let out = scene.take(&scene.under_pair(SEED, "чужой пары"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeSourceMismatch));
    }

    #[test]
    fn an_envelope_under_an_expired_or_unknown_pair_is_dropped_and_counted() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S);
        let expired = scene.take(&scene.under_pair(SEED, "истекла"));
        assert!(expired.lxmf.is_none());
        assert!(expired.proofs.is_empty());
        assert_eq!(
            expired.pair_envelope,
            Some(PairCounter::EnvelopeUnknownPair)
        );

        let unknown = scene.take(&scene.under_pair([0x77; 32], "не держим"));
        assert!(unknown.lxmf.is_none());
        assert_eq!(
            unknown.pair_envelope,
            Some(PairCounter::EnvelopeUnknownPair)
        );
    }

    /// TASK-231: a receiver that holds no pair at all — it restarted and
    /// lost them — still names an envelope under a pair it lost; before,
    /// such an envelope fell through as "not a pair" and the counter of
    /// lost pairs stayed at zero on exactly the node that lost them.
    #[test]
    fn an_envelope_with_no_pair_held_at_all_is_counted_as_unknown() {
        let mut scene = Scene::new();
        assert_eq!(scene.registry.inbound_len(), 0);
        let out = scene.take(&scene.under_pair(SEED, "пары нет"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeUnknownPair));
    }

    #[test]
    fn a_replayed_envelope_is_not_delivered_again_and_its_proof_is_resent() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        let data = scene.under_pair(SEED, "один раз");
        assert!(scene.take(&data).lxmf.is_some());
        let again = scene.take(&data);
        assert!(again.lxmf.is_none(), "a replay delivers nothing");
        assert!(
            !again.proofs.is_empty(),
            "the proof of a proven packet is resent"
        );
    }

    /// §8: the classic envelope is retired; a packet sealed with it is
    /// dropped unproved even while the sender holds a live pair.
    #[test]
    fn a_classic_packet_is_dropped_while_pairs_are_held() {
        let mut scene = Scene::new();
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        let out = scene.take(&scene.classic("классика"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        // Live control: the same message under the pair is delivered.
        assert!(scene
            .take(&scene.under_pair(SEED, "классика"))
            .lxmf
            .is_some());
    }

    /// §8, the other half: a node holding no pair at all drops a classic
    /// packet too. TASK-231: it reaches the pair open like any other node,
    /// so the packet counts as under a pair it does not hold.
    #[test]
    fn a_classic_packet_is_dropped_by_a_node_holding_no_pairs() {
        let mut scene = Scene::new();
        assert_eq!(scene.registry.inbound_len(), 0, "scene: no pair held");
        let out = scene.take(&scene.classic("классика"));
        assert!(out.lxmf.is_none());
        assert!(out.proofs.is_empty());
        assert_eq!(out.pair_envelope, Some(PairCounter::EnvelopeUnknownPair));
        // Live control: the scene delivers once the pair is held.
        let sender = scene.alice_lxmf.hash;
        scene.hold_pair(SEED, sender, NOW_S + 3600);
        assert!(scene
            .take(&scene.under_pair(SEED, "классика"))
            .lxmf
            .is_some());
    }
}

#[cfg(test)]
mod spool_seal_overhead_tests {
    use super::SPOOL_SEAL_OVERHEAD;
    use min_identity::{PrivateIdentity, ADDRESS_LEN};

    /// The flood guard weighs a row by its payload plus
    /// [`SPOOL_SEAL_OVERHEAD`]: the constant is what sealing a typical row
    /// actually adds — a DM with one attachment, the shape the measurement
    /// was taken on — so the byte budget holds on disk.
    #[test]
    fn the_seal_overhead_is_what_a_sealed_row_costs() {
        let me = PrivateIdentity::generate();
        let name = "big0.bin".to_string();
        let data = vec![0x42; 512 * 1024];
        let content = b"vlozhenie".to_vec();
        let attachment = data.len();
        let rec = crate::spool::SpoolRecord {
            source_hash: [0x5A; ADDRESS_LEN],
            title: None,
            content,
            received_at: 1_700_000_000_000,
            ttl_secs: None,
            reply_quote: None,
            lxmf_timestamp: 1_700_000_000.0,
            image: None,
            file: Some((name, data)),
            msg_hash: Some([0x77; min_identity::TRUNCATED_HASH_LEN]),
        };
        let sealed = crate::spool::seal_to_self(&me, &rec).unwrap();
        // The frame of the doc comment: the sealed row less the attachment
        // alone (the rest of the payload is counted in by the guard too, so
        // the constant errs on the safe side by those few bytes).
        assert_eq!(sealed.len() - attachment, SPOOL_SEAL_OVERHEAD);
    }
}
