// SPDX-License-Identifier: Apache-2.0
//! Announces: building the self-announce and path responses, warming the path table from the store, and receiving an announce.
//!
//! Moved out of `handlers.rs` verbatim (TASK-167 row N); only visibility changed.

use super::*;

/// Unix seconds on the axis announce emission stamps are written on: the
/// node's [`Clock`], the wall clock in production. A received stamp is
/// bounded on the same axis (TASK-205). TASK-230: under a virtual clock the
/// stamp moves with the scene, as a device's moves with the day; on the
/// host's wall clock it stood still for a whole run of `min-sim`, and an
/// announce was no sign of life.
pub(super) fn emission_now_secs(clock: Clock) -> u64 {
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
    random_hash_stamped(emission_now_secs(clock))
}

/// [`generate_random_hash`] with the emission stamp `secs`.
fn random_hash_stamped(secs: u64) -> [u8; 10] {
    let mut out = [0u8; 10];
    rand::rng().fill_bytes(&mut out[..5]);
    let bytes = secs.to_be_bytes();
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

/// TASK-598: the answer to a path request for the rendezvous address `addr`,
/// signed by the `key` of that address. No profile: the answer says "the
/// one you look for is here" to the one contact who can derive `key`, and to
/// everyone else it is a fresh key on a fresh address. `name_hash` is the
/// one every `lxmf.delivery` address shares.
///
/// TASK-871: `stamp` is not the hour but [`Rendezvous::answer_stamp`]: a
/// relay refuses a stamp ahead of its own clock, and an owner whose clock is
/// fast would have no path.
///
/// [`Rendezvous::answer_stamp`]: crate::rendezvous::Rendezvous::answer_stamp
pub fn build_rendezvous_path_response(
    key: &PrivateIdentity,
    addr: [u8; ADDRESS_LEN],
    name_hash: [u8; min_identity::NAME_HASH_LEN],
    stamp: u64,
) -> AnnouncePacket {
    let mut answer =
        AnnouncePacket::build_for(key, addr, name_hash, random_hash_stamped(stamp), &[]);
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
pub(super) fn pinned_core_key(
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
pub(super) enum SlotUnreadable {
    /// The store failed to read the row.
    #[error("store read failed: {0}")]
    Store(min_store::StoreError),
    /// The row is there, its key does not parse.
    #[error("the pinned key does not parse")]
    Key,
}

/// The store's half of [`pinned_core_key`]: the row's verdict on the slot.
pub(super) fn pinned_from_lookup(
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
    // TASK-600: a rendezvous address is the hash of the key it answers
    // with, so an answer that hashes to its address is the address's own,
    // and nobody else can make one.
    let rendezvous =
        crate::rendezvous::answers_for(&announce.destination_hash, &announce.public_key);
    match pinned_core_key(&announce.destination_hash, table, store) {
        Ok(Some(pinned)) if pinned != announce.public_key && rendezvous => {
            // The key that holds the slot is not the address's: whoever saw
            // the path request answered first. The slot goes to the owner.
            warn!(
                destination = %hex::encode(announce.destination_hash),
                "rendezvous address held by a key not its own — slot released"
            );
            table.remove(&announce.destination_hash);
            if let Some(s) = store {
                if let Err(e) = s.known_dest_forget_unverified(announce.destination_hash) {
                    warn!(error = %e, "known_dest_forget_unverified failed");
                }
            }
        }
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
            // TASK-343: the same card arrives over each interface that hears it (UDP
            // and TCP, milliseconds apart). The copy passed verify above, so it may
            // still answer a path request (the caller's PKT-F15), but it is not
            // news: it neither touches the store nor the path.
            let repeat = table.already_heard(announce);
            // TASK-367: the journal keeps `info` for a week, and a peer re-announces
            // every few minutes, so in a room of ten this line alone outgrew the
            // budget. Only an announce that changes what we know of the peer goes
            // to `info`; a copy or a periodic re-announce goes to `debug`.
            let news = !repeat
                && table.get(&announce.destination_hash).is_none_or(|path| {
                    path.hops != announce.hops || path.app_data != announce.app_data
                });
            // SEC-7: app_data carries the display name (PII) — we log only the length.
            if news {
                tracing::info!(
                    destination = %hex::encode(announce.destination_hash),
                    address_verified = known_mldsa.is_some(),
                    app_data_len = announce.app_data.len(),
                    "announce received"
                );
            } else {
                tracing::debug!(
                    destination = %hex::encode(announce.destination_hash),
                    address_verified = known_mldsa.is_some(),
                    app_data_len = announce.app_data.len(),
                    "announce received"
                );
            }
            // TASK-600: a rendezvous answer stays in memory for its period;
            // the disk would keep the addresses this node carried for days.
            if let (Some(s), false, false) = (store, repeat, rendezvous) {
                // ANNOUNCE-A2: we persist in the form in which we know the peer. After
                // A5 the profile card is always core-only (64 B) — not a loss: the hybrid
                // arrives in the bundle, while a core-only upsert by construction cannot
                // overwrite the PQ material already obtained (see `known_dest_upsert`).
                let identity_pub = pub_id.stored_bytes();
                let entry = min_store::known_dest::KnownDest {
                    dest_hash: announce.destination_hash,
                    identity_pub,
                    // TASK-625: no frame names the next hop any more.
                    next_hop: None,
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
            let silent_for = table
                .get(&announce.destination_hash)
                .map(|path| clock.now().saturating_duration_since(path.last_seen));
            let path_written = !repeat
                && table.record_announce_at(
                    announce,
                    pub_id,
                    clock.now(),
                    emission_now_secs(clock),
                );
            Some(AnnounceOutcome {
                destination_hash: announce.destination_hash,
                identity_hash,
                app_data: announce.app_data.clone(),
                repeat,
                silent_for,
                path_written,
            })
        }
        Err(e) => {
            warn!(error = %e, destination = %hex::encode(announce.destination_hash), "rejected invalid announce");
            None
        }
    }
}
