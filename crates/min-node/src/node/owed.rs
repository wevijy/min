// SPDX-License-Identifier: Apache-2.0
//! TASK-836: the service messages owed to a peer of a one-to-one chat.
//!
//! A read cursor, a "heard" mark, a reaction, a screenshot notice, a screen
//! policy, an avatar, a "downloaded" mark or a bug-report request is one
//! opportunistic packet with no outbox row. It was dropped silently when
//! this node had no path to the peer, or went into nothing when the path
//! was stale; the read cursor, the "heard" marks and the bug-report request
//! were kept in memory until the peer's announce and lost on a restart.
//!
//! Now each is a row of `owed_service` (migration 0080) until the proof of
//! its own packet comes back. The receiver proves every verified one-packet
//! DM, service messages too, so this costs no new bytes on the air.
//!
//! - **Slots.** A state kind (cursor, policy, avatar, bug-report request)
//!   has one row a peer: the latest replaces the rest. A kind that grows
//!   (reactions by target, screenshots, "heard" marks, "downloaded" marks)
//!   has a row a slot and a ceiling of its own; the oldest of the kind gives
//!   way, never a state row.
//! - **Attempts.** A row that never left on the wire goes as soon as a path
//!   is there. One that did follows its ladder ([`delay_after`]), kept in
//!   the row so a restart honours it. Past the ladder's top step a row goes
//!   only on news of the peer (its announce, a rendezvous answer), and no
//!   path is asked for it.
//! - **Proofs.** The packets of an attempt are kept here, not in the
//!   pair's `ProofWait`: that registry holds sixteen messages a peer and
//!   judges the pair alive by them, and a burst of service packets must not
//!   push a message out of it.
//! - **At rest.** The body is sealed to this node (`seal_to_self`), so a
//!   row is written and read while the store is locked; its slot and group
//!   are keyed hashes, so the kind is not in the clear.
//! - **Receiver.** A screenshot notice and a bug-report request would apply
//!   twice; their stamps are kept as seen (`service_seen`) and a repeat is
//!   dropped. The others apply once by themselves.

use std::collections::{BTreeSet, VecDeque};

use super::*;
use crate::spool::{seal_owed_service_to_self, unseal_owed_service};
use min_store::owed_service::{Counted, OwedLadder, OwedPut, OwedPutArgs};

type Address = [u8; ADDRESS_LEN];
type PacketHash = [u8; min_identity::TRUNCATED_HASH_LEN];
type LinkId = [u8; min_packet::LINK_ID_LEN];

/// The first step of a row's ladder: the wait after its first attempt.
pub(super) const LADDER_BASE: Duration = Duration::from_secs(30);
/// The ladder's top step. A row there goes only on news of the peer.
pub(super) const LADDER_TOP: Duration = Duration::from_secs(60 * 60);
/// How long a row of a kind that grows waits before it is given up: the
/// outbox's default lifetime of a message.
pub(super) const COUNTED_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How long a state row waits before it is given up: long, so a contact
/// that comes back after weeks still gets the cursor and the policy, and
/// finite, so the rows of contacts that never come back do not pile up.
pub(super) const STATE_TTL: Duration = Duration::from_secs(90 * 24 * 60 * 60);
/// Rows of the kinds that grow, all peers together.
pub(super) const COUNTED_TOTAL: usize = 4096;
/// Packets one tick sends, all peers together: a restart, or many peers
/// coming in reach at once, does not put every row on the air in one go.
pub(super) const SENDS_PER_TICK: usize = 16;
/// Stamps a receiver keeps as seen, a peer and kind.
pub(super) const SEEN_KEEP: usize = 64;
/// Service packets waiting for their proof, all peers together; the oldest
/// gives way and its rows go again on their ladder.
const IN_FLIGHT_MAX: usize = 4096;
/// TASK-836: a reaction to this node's own message that went to a storage
/// node waits for the peer to fetch it at most this long; past it the
/// reaction goes, and the peer that has the message applies it.
pub(super) const REACTION_TARGET_WAIT: Duration = Duration::from_secs(60 * 60);
/// CB-9: a row unproved this long after it was owed goes to the storage
/// node as well; the rung a message takes (`offline_handoff_after_attempts`
/// of 1, about a minute). Quick repeats of a state (a read cursor in an
/// open chat) fold into one row, and one envelope, within it.
pub(super) const NODE_AFTER: Duration = Duration::from_secs(60);
/// TASK-839: how long an owed envelope carried over a held Link waits for
/// the Resource's proof before that Link is taken for one the peer forgot:
/// the first step of the ladder. A Resource of one envelope proves in a few
/// round trips; a Link that took it and said nothing past this is dead.
pub(super) const CARRY_PROOF_WAIT: Duration = LADDER_BASE;
/// CB-9: owed rows on their way to the storage node at once, all peers
/// together: each upload is a Link and, on a paying node, a stamp.
pub(super) const NODE_UPLOADS_IN_FLIGHT: usize = 4;

const TAG_KEY_INFO: &[u8] = b"min-owed-service-tag-key-v1";
const BODY_VER: u8 = 1;

/// A service kind. The numbers are the stored ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Kind {
    Read = 1,
    Heard = 2,
    Reaction = 3,
    Screenshot = 4,
    ScreenPolicy = 5,
    Avatar = 6,
    Downloaded = 7,
    DiagPair = 8,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Read,
            2 => Self::Heard,
            3 => Self::Reaction,
            4 => Self::Screenshot,
            5 => Self::ScreenPolicy,
            6 => Self::Avatar,
            7 => Self::Downloaded,
            8 => Self::DiagPair,
            _ => return None,
        })
    }

    /// The ceiling of a kind that grows, a peer; `None` for a state kind.
    fn per_peer(self) -> Option<usize> {
        match self {
            Self::Read | Self::ScreenPolicy | Self::Avatar | Self::DiagPair => None,
            Self::Reaction => Some(16),
            Self::Screenshot => Some(8),
            // One packet carries them all.
            Self::Heard => Some(min_lxmf::MAX_HEARD_PER_RECEIPT),
            Self::Downloaded => Some(8),
        }
    }
}

/// A service message and its parameters.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Service {
    Read {
        read_to: f64,
    },
    Heard {
        voice_ts: f64,
    },
    Reaction {
        target_ts: f64,
        emoji: String,
    },
    Screenshot,
    ScreenPolicy {
        no_screenshot: bool,
        no_forward: bool,
    },
    Avatar(Vec<u8>),
    Downloaded([u8; min_lxmf::FILE_REF_ID_LEN]),
    DiagPair([u8; min_lxmf::DIAG_PAIR_CODE_LEN]),
}

impl Service {
    pub(super) fn kind(&self) -> Kind {
        match self {
            Self::Read { .. } => Kind::Read,
            Self::Heard { .. } => Kind::Heard,
            Self::Reaction { .. } => Kind::Reaction,
            Self::Screenshot => Kind::Screenshot,
            Self::ScreenPolicy { .. } => Kind::ScreenPolicy,
            Self::Avatar(_) => Kind::Avatar,
            Self::Downloaded(_) => Kind::Downloaded,
            Self::DiagPair(_) => Kind::DiagPair,
        }
    }

    /// The replacement key inside the kind.
    fn slot(&self, stamp: f64) -> Vec<u8> {
        match self {
            Self::Read { .. } | Self::ScreenPolicy { .. } | Self::Avatar(_) | Self::DiagPair(_) => {
                Vec::new()
            }
            Self::Heard { voice_ts } => voice_ts.to_be_bytes().to_vec(),
            Self::Reaction { target_ts, .. } => target_ts.to_be_bytes().to_vec(),
            Self::Screenshot => stamp.to_be_bytes().to_vec(),
            Self::Downloaded(file_id) => file_id.to_vec(),
        }
    }

    /// `BODY_VER | kind | stamp (f64 BE) | parameters`.
    fn encode(&self, stamp: f64) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![BODY_VER, self.kind() as u8]);
        out.extend_from_slice(&stamp.to_be_bytes());
        match self {
            Self::Read { read_to } => out.extend_from_slice(&read_to.to_be_bytes()),
            Self::Heard { voice_ts } => out.extend_from_slice(&voice_ts.to_be_bytes()),
            Self::Reaction { target_ts, emoji } => {
                out.extend_from_slice(&target_ts.to_be_bytes());
                out.extend_from_slice(emoji.as_bytes());
            }
            Self::Screenshot => {}
            Self::ScreenPolicy {
                no_screenshot,
                no_forward,
            } => {
                out.push(u8::from(*no_screenshot));
                out.push(u8::from(*no_forward));
            }
            Self::Avatar(bytes) => out.extend_from_slice(bytes),
            Self::Downloaded(file_id) => out.extend_from_slice(file_id),
            Self::DiagPair(code) => out.extend_from_slice(code),
        }
        out
    }

    /// The stamp and service of a body [`Self::encode`] wrote.
    fn decode(plain: &[u8]) -> Option<(f64, Self)> {
        let (&ver, rest) = plain.split_first()?;
        if ver != BODY_VER {
            return None;
        }
        let (&kind, rest) = rest.split_first()?;
        let (stamp, rest) = rest.split_at_checked(8)?;
        let stamp = f64::from_be_bytes(stamp.try_into().ok()?);
        let f64_of = |b: &[u8]| -> Option<f64> { Some(f64::from_be_bytes(b.try_into().ok()?)) };
        let service = match Kind::from_u8(kind)? {
            Kind::Read => Self::Read {
                read_to: f64_of(rest)?,
            },
            Kind::Heard => Self::Heard {
                voice_ts: f64_of(rest)?,
            },
            Kind::Reaction => {
                let (target, emoji) = rest.split_at_checked(8)?;
                Self::Reaction {
                    target_ts: f64_of(target)?,
                    emoji: String::from_utf8(emoji.to_vec()).ok()?,
                }
            }
            Kind::Screenshot => Self::Screenshot,
            Kind::ScreenPolicy => match rest {
                [s, f] => Self::ScreenPolicy {
                    no_screenshot: *s != 0,
                    no_forward: *f != 0,
                },
                _ => return None,
            },
            Kind::Avatar => Self::Avatar(rest.to_vec()),
            Kind::Downloaded => Self::Downloaded(rest.try_into().ok()?),
            Kind::DiagPair => Self::DiagPair(rest.try_into().ok()?),
        };
        Some((stamp, service))
    }
}

/// The wait after a row's `tries`-th attempt: [`LADDER_BASE`] doubled each
/// attempt, up to [`LADDER_TOP`].
pub(super) fn delay_after(tries: u32) -> Duration {
    let doublings = tries.saturating_sub(1).min(16);
    (LADDER_BASE * 2u32.pow(doublings)).min(LADDER_TOP)
}

/// Whether a row at `tries` is past the timer: it goes only on news.
fn at_top(tries: u32) -> bool {
    tries > 0 && delay_after(tries) >= LADDER_TOP
}

/// The key of the keyed hashes of this node's rows; derived from its
/// identity, so nobody without it can tell a kind or a slot from its tag.
fn tag_key(me: &PrivateIdentity) -> Zeroizing<[u8; 32]> {
    min_crypto::hkdf_kdf::derive_array::<32>(&me.private_bytes()[..], None, TAG_KEY_INFO)
}

fn tag(key: &[u8; 32], label: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut info = label.to_vec();
    for part in parts {
        info.extend_from_slice(&(part.len() as u32).to_be_bytes());
        info.extend_from_slice(part);
    }
    *min_crypto::hkdf_kdf::derive_array::<16>(&key[..], None, &info)
}

/// What brought an attempt about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Trigger {
    /// The row was just owed.
    Live,
    /// The outbox tick.
    Tick,
    /// News of the peer: its announce, or its rendezvous answer.
    News,
    /// The peer's bundle was bound: rows that never went, go.
    Bound,
    /// TASK-841: the peer's contact request was accepted: rows held from it
    /// ([`withheld`]) never went, and go.
    Accepted,
}

/// The service packets waiting for their proof.
#[derive(Default)]
pub(crate) struct OwedState {
    in_flight: HashMap<PacketHash, (Address, Vec<i64>)>,
    order: VecDeque<PacketHash>,
    /// TASK-839: owed envelopes carried over a held Link, by the token their
    /// Resource is watched under: the peer, the Link, when (unix ms). One
    /// leaves on its proof or after [`CARRY_PROOF_WAIT`].
    carried: HashMap<PacketHash, (Address, LinkId, i64)>,
    /// TASK-924: rows the locked store held ([`withheld`]), with the peer and
    /// the ladder they had when first held; they go at the unlock.
    held_by_lock: HashMap<i64, (Address, OwedLadder)>,
}

impl OwedState {
    fn note(&mut self, packet: PacketHash, peer: Address, rows: Vec<i64>) {
        if self.in_flight.insert(packet, (peer, rows)).is_none() {
            self.order.push_back(packet);
        }
        while self.order.len() > IN_FLIGHT_MAX {
            if let Some(old) = self.order.pop_front() {
                self.in_flight.remove(&old);
            }
        }
    }

    /// The packets waiting for a proof; for tests.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.in_flight.len()
    }
}

/// The packets a service send put on the air, and to how many peers.
#[derive(Default)]
pub(crate) struct ServiceSent {
    pub(crate) packets: Vec<PacketHash>,
    pub(crate) reached: usize,
    /// TASK-839: the envelope rode a held Link as a Resource watched under
    /// this token: the token and the Link.
    pub(crate) carried: Option<(PacketHash, LinkId)>,
}

/// TASK-836: owe `peer` a service message and, with a path, send it now.
/// `false` when no path to the peer is known: the message waits.
pub(super) async fn owe<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer: Address,
    service: Service,
) -> bool {
    let stamp = state.delivery.wire_clock.next(clock);
    let kind = service.kind();
    let key = tag_key(me);
    let slot_tag = tag(&key, b"slot", &[&peer, &[kind as u8], &service.slot(stamp)]);
    let group_tag = tag(&key, b"group", &[&peer, &[kind as u8]]);
    let body = match seal_owed_service_to_self(me, &peer, &service.encode(stamp)) {
        Ok(body) => body,
        Err(e) => {
            warn!(error = %e, ?kind, "TASK-836: service message not sealed — not owed");
            return false;
        }
    };
    let now_ms = clock.unix_ms_i64();
    let ttl = if kind.per_peer().is_some() {
        COUNTED_TTL
    } else {
        STATE_TTL
    };
    let hour_ms = 3_600_000;
    let expires_at_ms = (now_ms + ttl.as_millis() as i64).div_euclid(hour_ms) * hour_ms + hour_ms;
    let put = state.store.owed_service_put(OwedPutArgs {
        peer: &peer,
        slot_tag: &slot_tag,
        group_tag: &group_tag,
        body: &body,
        expires_at_ms,
        owed_at_ms: now_ms,
        counted: kind.per_peer().map(|per_group| Counted {
            per_group,
            total: COUNTED_TOTAL,
        }),
    });
    match put {
        Ok(OwedPut::Stored(_)) => {}
        Ok(OwedPut::EvictedOldest(_)) => warn!(
            peer = %hex::encode(peer),
            ?kind,
            "TASK-836: the oldest owed message of its kind gave way"
        ),
        Ok(OwedPut::RefusedFull) => warn!(
            peer = %hex::encode(peer),
            ?kind,
            "TASK-836: owed service messages full — this one is not kept"
        ),
        Err(e) => warn!(error = %e, ?kind, "TASK-836: owed service message not stored"),
    }
    let has_path = has_path(state, &peer);
    info!(
        peer = %hex::encode(peer),
        ?kind,
        has_path,
        "TASK-836: service message owed"
    );
    if has_path {
        let mut budget = usize::MAX;
        attempt(
            clock,
            me,
            transport,
            events_tx,
            state,
            peer,
            Trigger::Live,
            &mut budget,
        )
        .await;
    }
    has_path
}

/// TASK-834: whether a packet to `peer` has a path: to its own address, or
/// to the address it listens on for the pair now (TASK-602). A contact
/// known by its card has only the second, as nobody announces the own one:
/// its path answer is the news of it, and the packet goes on that address
/// (`send_opportunistic`).
pub(super) fn has_path(state: &NodeLoopState, peer: &Address) -> bool {
    state.paths.path_table.get(peer).is_some()
        || state
            .rendezvous
            .wire_address(peer)
            .is_some_and(|addr| state.paths.path_table.get(&addr).is_some())
}

/// TASK-619: whether `service` waits while `peer` is an open contact
/// request: the avatar is for contacts, as the profile is
/// (`profile_push::is_told`); it goes once the request is accepted. A
/// store that cannot say (locked) holds it too.
///
/// TASK-841: so do the read mark, the "heard" mark and a reaction (our
/// decision 2026-12-19): reading a request is not answering it. Their
/// request mark is read in the clear, so a locked phone does not hold them
/// from an accepted contact; a card adopted under the lock is not in it,
/// but nothing is owed to it before the unlock: its messages wait sealed in
/// the spool (TASK-620), so none of them was read, played or reacted to.
///
/// TASK-846: so do a screenshot notice, a "downloaded" mark and a
/// bug-report request (decision 2026-12-19): to an open request
/// they are traffic for nothing, and they go first once it is accepted.
/// The same in-clear read holds: a file from a card adopted under the lock
/// waits for a tap (TASK-770, `file_pull::may_be_request`), so no
/// "downloaded" is owed to it before the unlock. The screen policy is not
/// held: the owner may answer an open request, and the policy protects that
/// answer. Every kind is named, so a new one has to choose.
fn withheld(state: &NodeLoopState, peer: &Address, service: &Service) -> bool {
    if !state.rendezvous.has(peer) {
        return false;
    }
    let request = match service {
        Service::Avatar(_) => state.store.is_contact_request(peer),
        Service::Read { .. }
        | Service::Heard { .. }
        | Service::Reaction { .. }
        | Service::Screenshot
        | Service::Downloaded(_)
        | Service::DiagPair(_) => state.store.is_contact_request_in_clear(peer),
        Service::ScreenPolicy { .. } => return false,
    };
    request.unwrap_or(true)
}

/// One row ready to go.
struct Ready {
    id: i64,
    ladder: OwedLadder,
    stamp: f64,
    service: Service,
}

/// Send what is due to `peer` under `trigger`, at most `budget` packets.
/// Nothing without a path.
#[allow(clippy::too_many_arguments)]
pub(super) async fn attempt<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer: Address,
    trigger: Trigger,
    budget: &mut usize,
) {
    if *budget == 0 {
        return;
    }
    if !has_path(state, &peer) {
        return;
    }
    let now_ms = clock.unix_ms_i64();
    let ladders = match state.store.owed_service_ladders(&peer) {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %e, "TASK-836: owed service rows unreadable");
            return;
        }
    };
    // A row that never went goes on news at once, and otherwise when its
    // step (of asks or holds) is over; one that went waits for its step,
    // and past the top for news as well.
    let due = |l: &OwedLadder| {
        if !l.sent {
            matches!(trigger, Trigger::News | Trigger::Bound | Trigger::Accepted)
                || l.next_at_ms <= now_ms
        } else {
            l.next_at_ms <= now_ms && (!at_top(l.tries) || trigger == Trigger::News)
        }
    };
    if !ladders.iter().any(|(_, l)| due(l)) {
        return;
    }
    // The path's identity is the core an announce carries; the bound one
    // (bundle verified) may live on disk only, as after a restart. A peer
    // with no bundle yet gets a pull, and the due rows step their ladder so
    // a pull that fails is not retried every tick; the rows go on the bind.
    let recipient_pub = match pq_readiness(&peer, &state.paths.path_table, &state.store) {
        PqReadiness::Bound(id) => id,
        PqReadiness::NeedsBundle(core) => {
            pull_bundle(transport, events_tx, state, peer, core).await;
            for (id, l) in ladders.iter().filter(|(_, l)| due(l)) {
                step(&state.store, *id, *l, now_ms);
            }
            info!(
                peer = %hex::encode(peer),
                ?trigger,
                "TASK-836: owed service messages wait for the peer's bundle"
            );
            return;
        }
        PqReadiness::Unknown => return,
    };
    let rows = match state.store.owed_service_for(&peer) {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "TASK-836: owed service rows unreadable");
            return;
        }
    };
    let mut ready = Vec::new();
    for row in rows.into_iter().filter(|r| due(&r.ladder)) {
        let decoded = unseal_owed_service(me, &peer, &row.body)
            .ok()
            .and_then(|plain| Service::decode(&Zeroizing::new(plain)));
        let Some((stamp, service)) = decoded else {
            warn!(
                id = row.id,
                "TASK-836: an owed service row does not open — dropped"
            );
            let _ = state.store.owed_service_delete(row.id);
            continue;
        };
        let waits = matches!(&service, Service::Reaction { target_ts, .. }
            if reaction_waits(&state.store, peer, *target_ts, stamp, now_ms));
        if waits || withheld(state, &peer, &service) {
            // TASK-924: a store that cannot say is asked again at the unlock.
            if !waits && state.store.is_locked() && matches!(service, Service::Avatar(_)) {
                let held = &mut state.delivery.owed.held_by_lock;
                held.entry(row.id).or_insert((peer, row.ladder));
            }
            // TASK-920: the avatar of a contact under the lock, for one. A row
            // that never went steps on the asks for a path ([`note_sought`]);
            // one that went would stay due, and the peer be sought every tick.
            if row.ladder.sent {
                step(&state.store, row.id, row.ladder, now_ms);
            }
            continue;
        }
        ready.push(Ready {
            id: row.id,
            ladder: row.ladder,
            stamp,
            service,
        });
    }
    let (heard, single): (Vec<Ready>, Vec<Ready>) = ready
        .into_iter()
        .partition(|r| matches!(r.service, Service::Heard { .. }));
    let mut packets: Vec<(Vec<u8>, Vec<Ready>)> = Vec::new();
    for r in single {
        let lxmf = build(me, peer, r.stamp, &r.service);
        packets.push((lxmf, vec![r]));
    }
    let mut heard = heard;
    while !heard.is_empty() {
        let take = heard.len().min(min_lxmf::MAX_HEARD_PER_RECEIPT);
        let group: Vec<Ready> = heard.drain(..take).collect();
        let stamps: Vec<f64> = group
            .iter()
            .filter_map(|r| match r.service {
                Service::Heard { voice_ts } => Some(voice_ts),
                _ => None,
            })
            .collect();
        let lxmf = min_lxmf::build_heard_receipt(me, peer, clock.unix_secs_f64(), &stamps);
        packets.push((lxmf, group));
    }
    for (lxmf, group) in packets {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let mut sent = ServiceSent::default();
        let outcome = send_opportunistic(
            transport,
            me,
            peer,
            &recipient_pub,
            &lxmf,
            &mut state.holds.blocked_sends,
            events_tx,
            &mut state.store,
            now_ms,
            &mut MetaResourcePush::new(
                &state.ratchet_registry,
                &state.link_registry,
                &mut state.resources.resource_links,
                &mut state.pairs,
                &mut state.rendezvous,
            )
            .for_service(&mut sent),
        )
        .await;
        let went = matches!(outcome, OpportunisticSend::Sent) && sent.reached > 0;
        // A packet that reached no interface, or was held (no bundle yet),
        // is not sent (`sent` stays as it was) but steps the ladder like
        // one that went: otherwise every tick sealed it again and asked a
        // path for it (CC, 2026-12-19: 30 rows to peers gone from an
        // isolated node, 11 472 seals and ~1 100 path requests an hour,
        // without end).
        if went {
            let ids: Vec<i64> = group.iter().map(|r| r.id).collect();
            // TASK-866: only what went as a packet, under the pair; a
            // carrying envelope brings its own.
            if !sent.packets.is_empty() {
                let now = tokio::time::Instant::now();
                state.pairs.proofs.record_service(peer, now);
            }
            for packet in sent.packets {
                state.delivery.owed.note(packet, peer, ids.clone());
            }
            if let Some((token, link_id)) = sent.carried {
                state
                    .delivery
                    .owed
                    .carried
                    .insert(token, (peer, link_id, now_ms));
            }
        }
        for r in &group {
            let tries = r.ladder.tries.saturating_add(1);
            let ladder = OwedLadder {
                tries,
                sent: r.ladder.sent || went,
                next_at_ms: now_ms + delay_after(tries).as_millis() as i64,
            };
            if let Err(e) = state.store.owed_service_set_ladder(r.id, ladder) {
                warn!(error = %e, "TASK-836: owed service ladder not kept");
            }
            if went && matches!(r.service, Service::Avatar(_)) {
                state.profile_push.avatar_carried(&peer);
            }
            if went && !r.ladder.sent && trigger != Trigger::Live {
                if let Service::DiagPair(_) = r.service {
                    emit(events_tx, NodeEvent::DiagPairSent { peer_hash: peer });
                }
            }
        }
        info!(
            peer = %hex::encode(peer),
            kinds = ?group.iter().map(|r| r.service.kind()).collect::<Vec<_>>(),
            ?trigger,
            ?outcome,
            reached = sent.reached,
            "TASK-836: owed service message sent"
        );
    }
}

/// Whether a reaction stamped `stamp` to this node's own message `target_ts`
/// waits for that message: the peer drops a reaction to a message it does
/// not have. A message still on its way holds it; one handed to a storage
/// node holds it for [`REACTION_TARGET_WAIT`] from the reaction, the time
/// the peer has to fetch it.
fn reaction_waits(
    store: &min_store::Store,
    peer: Address,
    target_ts: f64,
    stamp: f64,
    now_ms: i64,
) -> bool {
    match store.outbox_target_status(peer, target_ts) {
        Ok(Some(min_store::outbox::TargetStatus::OnItsWay)) => true,
        Ok(Some(min_store::outbox::TargetStatus::OnStorageNode)) => {
            now_ms < (stamp * 1_000.0) as i64 + REACTION_TARGET_WAIT.as_millis() as i64
        }
        Ok(_) => false,
        Err(e) => {
            warn!(error = %e, "TASK-836: reaction target unreadable — the reaction goes");
            false
        }
    }
}

fn build(me: &PrivateIdentity, peer: Address, stamp: f64, service: &Service) -> Vec<u8> {
    match service {
        Service::Read { read_to } => min_lxmf::build_read_receipt(me, peer, stamp, *read_to),
        Service::Heard { voice_ts } => min_lxmf::build_heard_receipt(me, peer, stamp, &[*voice_ts]),
        Service::Reaction { target_ts, emoji } => {
            min_lxmf::build_reaction(me, peer, stamp, *target_ts, emoji)
        }
        Service::Screenshot => min_lxmf::build_screenshot_taken(me, peer, stamp),
        Service::ScreenPolicy {
            no_screenshot,
            no_forward,
        } => min_lxmf::build_screen_policy(me, peer, stamp, *no_screenshot, *no_forward),
        Service::Avatar(bytes) => min_lxmf::build_avatar(me, peer, stamp, bytes),
        Service::Downloaded(file_id) => min_lxmf::build_file_got(me, peer, stamp, file_id),
        Service::DiagPair(code) => min_lxmf::build_diag_pair(me, peer, stamp, code),
    }
}

/// The outbox tick: expire, then send what is due to every peer owed
/// anything, within [`SENDS_PER_TICK`].
pub(super) async fn on_tick<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64();
    judge_carries(state, events_tx, now_ms);
    match state.store.owed_service_expire(now_ms) {
        Ok(0) => {}
        Ok(n) => info!(n, "TASK-836: owed service messages expired"),
        Err(e) => warn!(error = %e, "TASK-836: owed service expiry failed"),
    }
    let peers = match state.store.owed_service_peers() {
        Ok(peers) => peers,
        Err(e) => {
            warn!(error = %e, "TASK-836: owed service peers unreadable");
            return;
        }
    };
    let mut budget = SENDS_PER_TICK;
    for peer in peers {
        if budget == 0 {
            break;
        }
        attempt(
            clock,
            me,
            transport,
            events_tx,
            state,
            peer,
            Trigger::Tick,
            &mut budget,
        )
        .await;
    }
}

/// News of `peer` (its announce, or its rendezvous answer): what is due
/// goes, rows past the ladder's top included.
pub(super) async fn on_news<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer: Address,
) {
    let mut budget = usize::MAX;
    attempt(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer,
        Trigger::News,
        &mut budget,
    )
    .await;
}

/// TASK-924: the store is unlocked: the rows its lock held go now, to the
/// peers a path is known to, as on news of them. The steps the holds cost are
/// given back, so without a path a row waits as if it had just come due. At
/// most [`SENDS_PER_TICK`] packets an unlock; the ticks take the rest.
pub(super) async fn on_unlock<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let held = std::mem::take(&mut state.delivery.owed.held_by_lock);
    let mut peers = BTreeSet::new();
    for (id, (peer, ladder)) in held {
        // A row proved or replaced since is gone, and this writes nothing.
        if let Err(e) = state.store.owed_service_set_ladder(id, ladder) {
            warn!(error = %e, "TASK-924: owed service ladder not restored");
        }
        peers.insert(peer);
    }
    let mut budget = SENDS_PER_TICK;
    for peer in peers {
        attempt(
            clock,
            me,
            transport,
            events_tx,
            state,
            peer,
            Trigger::News,
            &mut budget,
        )
        .await;
    }
}

/// Start the pull of `peer`'s bundle for the rows owed to it; a pull
/// already running, or an owner that said busy, is left alone.
async fn pull_bundle<T: Transport>(
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer: Address,
    core: PublicIdentity,
) {
    let noted = note_prekey_intent(&state.store, peer, PullIntent::ToSend);
    initiate_bundle_pull(
        peer,
        core,
        PqBundleWant::Verify,
        noted,
        transport,
        &state.bundles.bundle_relay,
        &mut state.bundles.bundle_pulls,
        &mut state.rendezvous,
        events_tx,
    )
    .await;
}

/// The peer's bundle was just bound: the rows that never went, go.
pub(super) async fn on_bound<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer: Address,
) {
    let mut budget = usize::MAX;
    attempt(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer,
        Trigger::Bound,
        &mut budget,
    )
    .await;
}

/// TASK-841: `peer`'s contact request was just accepted: what was held from
/// it goes now, not when its ladder, stepped by the asks for a path while
/// it waited, next comes due.
pub(super) async fn on_accepted<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    peer: Address,
) {
    let mut budget = usize::MAX;
    attempt(
        clock,
        me,
        transport,
        events_tx,
        state,
        peer,
        Trigger::Accepted,
        &mut budget,
    )
    .await;
}

/// The peers a path is asked for: those with a row still on the timer.
/// A row that never went counts each ask as a step of its ladder, so a
/// contact that never comes back is asked for about an hour, not forever.
pub(super) fn peers_to_seek(store: &min_store::Store, now_ms: i64) -> Vec<Address> {
    let Ok(peers) = store.owed_service_peers() else {
        return Vec::new();
    };
    peers
        .into_iter()
        .filter(|peer| {
            store.owed_service_ladders(peer).is_ok_and(|ladders| {
                ladders
                    .iter()
                    .any(|(_, l)| !at_top(l.tries) && l.next_at_ms <= now_ms)
            })
        })
        .collect()
}

/// Row `id` takes the next step of its ladder without going.
fn step(store: &min_store::Store, id: i64, ladder: OwedLadder, now_ms: i64) {
    let tries = ladder.tries.saturating_add(1);
    let next = OwedLadder {
        tries,
        sent: ladder.sent,
        next_at_ms: now_ms + delay_after(tries).as_millis() as i64,
    };
    if let Err(e) = store.owed_service_set_ladder(id, next) {
        warn!(error = %e, "TASK-836: owed service ladder not kept");
    }
}

/// A path was asked for `peer`: its rows that never went step their ladder.
pub(super) fn note_sought(store: &min_store::Store, peer: &Address, now_ms: i64) {
    let Ok(ladders) = store.owed_service_ladders(peer) else {
        return;
    };
    for (id, l) in ladders {
        if l.sent || at_top(l.tries) || l.next_at_ms > now_ms {
            continue;
        }
        let tries = l.tries.saturating_add(1);
        let _ = store.owed_service_set_ladder(
            id,
            OwedLadder {
                tries,
                sent: false,
                next_at_ms: now_ms + delay_after(tries).as_millis() as i64,
            },
        );
    }
}

/// The number owed row `row` goes under on the storage-node leg, which
/// carries an outbox row id: the row's id negated. Outbox ids count up
/// from 1, so the two never meet, and an outbox call with this number
/// changes no row.
pub(super) fn upload_id(row: i64) -> i64 {
    -row
}

/// The owed row an upload number of the storage-node leg stands for;
/// `None` for an outbox row's.
pub(super) fn row_of_upload(upload: i64) -> Option<i64> {
    (upload < 0).then_some(-upload)
}

/// CB-9: put each row owed [`NODE_AFTER`] and not yet proved on the storage
/// node, sealed to the peer as a message is (the PQ offline envelope to its
/// prekey, in the pair's mailbox), so a peer met only through the node gets
/// it in its mailbox sync. A row goes there once (`on_node`); only the
/// peer's proof of a direct copy takes it, since the node holding it is not
/// the peer having it, and a peer on a mesh with no internet still needs
/// the direct copy.
#[allow(clippy::too_many_arguments)]
pub(super) async fn hand_off_to_node<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    propagation_cfg: &crate::config::PropagationConfig,
    state: &mut NodeLoopState,
) {
    // The leg reads the peer's prekey and writes the outbox's bookkeeping:
    // a locked store, as for a message, waits.
    if propagation_cfg.node_dest().is_none() || state.store.is_locked() {
        return;
    }
    let now_ms = clock.unix_ms_i64();
    let Ok(peers) = state.store.owed_service_peers() else {
        return;
    };
    let owed_by_ms = now_ms - NODE_AFTER.as_millis() as i64;
    // Per peer: whether the leg can take its rows at all, before any body
    // is read; a peer with no prekey or mailbox costs one lookup a tick.
    let mut due = Vec::new();
    for peer in peers {
        let target = match offline_target_inner(
            peer,
            &state.paths.path_table,
            &state.store,
            propagation_cfg,
            clock.unix_secs(),
            state.rendezvous.mailbox_to(&peer).is_some(),
        ) {
            Ok(target) => target,
            Err(why) => {
                debug!(
                    peer = %hex::encode(peer),
                    reason = why.as_str(),
                    "TASK-836: no storage node leg for the rows owed — they wait for a path"
                );
                continue;
            }
        };
        match state.store.owed_service_for_node(&peer, owed_by_ms) {
            Ok(rows) if !rows.is_empty() => due.push((peer, target, rows)),
            Ok(_) => {}
            Err(e) => warn!(error = %e, "TASK-836: owed service rows unreadable"),
        }
    }
    let mut in_flight = due
        .iter()
        .flat_map(|(_, _, rows)| rows)
        .filter(|r| offline_upload_in_flight(state, upload_id(r.id)))
        .count();
    for (peer, target, rows) in due {
        if in_flight >= NODE_UPLOADS_IN_FLIGHT {
            break;
        }
        for row in rows {
            if in_flight >= NODE_UPLOADS_IN_FLIGHT {
                break;
            }
            if offline_upload_in_flight(state, upload_id(row.id)) {
                continue;
            }
            let Some((stamp, service)) = unseal_owed_service(me, &peer, &row.body)
                .ok()
                .and_then(|plain| Service::decode(&Zeroizing::new(plain)))
            else {
                continue;
            };
            if let Service::Reaction { target_ts, .. } = &service {
                if reaction_waits(&state.store, peer, *target_ts, stamp, now_ms) {
                    continue;
                }
            }
            if withheld(state, &peer, &service) {
                continue;
            }
            let lxmf = build(me, peer, stamp, &service);
            let send_id = format!("owed-{}", row.id);
            let mut store = std::mem::take(&mut state.store);
            let pushed = upload_offline_wire(
                OfflineWire {
                    send_id: &send_id,
                    outbox_id: upload_id(row.id),
                    lxmf_wire: &lxmf,
                    keep_payload: true,
                },
                peer,
                target.node_hash,
                &target.recipient_prekey,
                clock,
                my_lxmf_dest,
                &mut store,
                transport,
                events_tx,
                state,
                propagation_cfg,
                target.node_stamp_cost,
            )
            .await;
            state.store = store;
            if pushed {
                in_flight += 1;
                info!(
                    peer = %hex::encode(peer),
                    kind = ?service.kind(),
                    "TASK-836: owed service message to the storage node"
                );
            }
        }
    }
}

/// CB-9: the storage node's verdict on owed row `row`'s envelope ends the
/// node leg for the row either way: accepted, it is there; refused, a
/// repeat to the same node is refused the same way (`apply_upload_verdict`)
/// and would cost a Link and a stamp each tick. The row stays owed for its
/// direct copy.
pub(super) fn on_node_verdict(
    store: &min_store::Store,
    row: i64,
    verdict: &crate::propagation::UploadVerdict,
) {
    match verdict {
        crate::propagation::UploadVerdict::Accepted => {
            info!(
                row,
                "TASK-836: the storage node holds an owed service message"
            )
        }
        crate::propagation::UploadVerdict::Rejected(reason) => warn!(
            row,
            ?reason,
            "TASK-836: the storage node refused an owed service message — not uploaded again"
        ),
    }
    if let Err(e) = store.owed_service_set_on_node(row) {
        warn!(error = %e, row, "TASK-836: owed row's node leg not marked as done");
    }
}

/// Forget the rows of `kind` owed to `peer`: another route carried it.
pub(super) fn forget_kind(
    store: &min_store::Store,
    me: &PrivateIdentity,
    peer: Address,
    kind: Kind,
) {
    let Ok(rows) = store.owed_service_for(&peer) else {
        return;
    };
    for row in rows {
        let of_kind = unseal_owed_service(me, &peer, &row.body)
            .ok()
            .and_then(|plain| Service::decode(&Zeroizing::new(plain)))
            .is_some_and(|(_, service)| service.kind() == kind);
        if of_kind {
            let _ = store.owed_service_delete(row.id);
        }
    }
}

/// TASK-839: the owed envelopes carried over a held Link with no proof past
/// [`CARRY_PROOF_WAIT`]. The peer forgot that Link, so it carries no more,
/// and the peer's rows that went are due now: they go on a Link raised for
/// them instead of waiting a ladder step to ride the dead one again. Once a
/// Link: the next carry is on a Link raised here, and a silent Link is not
/// judged twice.
fn judge_carries(state: &mut NodeLoopState, events_tx: &Option<EventSink>, now_ms: i64) {
    let wait_ms = CARRY_PROOF_WAIT.as_millis() as i64;
    let silent: Vec<(PacketHash, Address, LinkId)> = state
        .delivery
        .owed
        .carried
        .iter()
        .filter(|(_, (_, _, at_ms))| now_ms.saturating_sub(*at_ms) >= wait_ms)
        .map(|(token, (peer, link_id, _))| (*token, *peer, *link_id))
        .collect();
    let mut peers: Vec<Address> = Vec::new();
    for (token, peer, link_id) in silent {
        state.delivery.owed.carried.remove(&token);
        if !state.pairs.carry.trusts_held_link(&link_id) {
            continue;
        }
        state.pairs.carry.distrust_held_link(link_id);
        if let Some(sink) = events_tx {
            sink.note_pair(crate::pair::intake::PairCounter::CarryHeldSilent);
        }
        info!(
            peer = %hex::encode(peer),
            link_id = %hex::encode(link_id),
            "TASK-839: an owed envelope over a held Link got no proof — the Link carries no more"
        );
        if !peers.contains(&peer) {
            peers.push(peer);
        }
    }
    for peer in peers {
        due_now(state, peer, now_ms);
    }
}

/// The rows owed to `peer` that went and are not proved are due at `now_ms`:
/// what carried them is found dead — a Link (TASK-839) or the pair
/// (TASK-866). Their tries stay, so the ladder keeps its top.
pub(super) fn due_now(state: &NodeLoopState, peer: Address, now_ms: i64) {
    let Ok(ladders) = state.store.owed_service_ladders(&peer) else {
        return;
    };
    for (id, l) in ladders
        .into_iter()
        .filter(|(_, l)| l.sent && l.next_at_ms > now_ms)
    {
        let ladder = OwedLadder {
            next_at_ms: now_ms,
            ..l
        };
        if let Err(e) = state.store.owed_service_set_ladder(id, ladder) {
            warn!(error = %e, "TASK-836: owed service ladder not kept");
        }
    }
}

/// TASK-839: the receiver proved the Resource watched under `token` on
/// `link_id`: an owed envelope carried there arrived. `true` when it was one.
pub(super) fn on_carry_proved(
    token: &PacketHash,
    link_id: &LinkId,
    state: &mut NodeLoopState,
) -> bool {
    let carried = &mut state.delivery.owed.carried;
    if !carried
        .get(token)
        .is_some_and(|(_, link, _)| link == link_id)
    {
        return false;
    }
    if let Some((peer, _, _)) = carried.remove(token) {
        debug!(peer = %hex::encode(peer), "TASK-839: an owed envelope carried over a held Link proved");
    }
    true
}

/// `IncomingPacket::Proof`: a proof of a service packet takes its rows.
/// `true` when it was one.
pub(super) fn on_proof(proof: &min_packet::ProofPacket, state: &mut NodeLoopState) -> bool {
    let Some((peer, _)) = state.delivery.owed.in_flight.get(&proof.packet_hash) else {
        return false;
    };
    let peer = *peer;
    let identity = crate::pq_bundle_session::bound_identity(
        &peer,
        &state.paths.path_table,
        Some(&state.store),
    );
    if !identity.is_some_and(|identity| proof.verify(&identity))
        && !state.rendezvous.proves(&peer, proof)
    {
        debug!(peer = %hex::encode(peer), "TASK-836: a proof not by its peer — ignored");
        return false;
    }
    let Some((_, rows)) = state.delivery.owed.in_flight.remove(&proof.packet_hash) else {
        return false;
    };
    state.pairs.proofs.on_service_proof(&peer);
    state
        .delivery
        .owed
        .order
        .retain(|p| p != &proof.packet_hash);
    let mut taken = 0usize;
    for id in rows {
        match state.store.owed_service_delete(id) {
            Ok(true) => taken += 1,
            Ok(false) => {}
            Err(e) => warn!(error = %e, "TASK-836: proved service row not removed"),
        }
    }
    debug!(peer = %hex::encode(peer), taken, "TASK-836: service packet proved");
    true
}

/// TASK-836, the receiver: whether a service message of `kind` from `peer`
/// stamped `stamp` is new, for the kinds a repeat would apply twice. It is
/// recorded as seen. A store that cannot tell lets it through: a double
/// notice is better than a lost one.
pub(super) fn first_seen(
    store: &min_store::Store,
    me: &PrivateIdentity,
    peer: Address,
    kind: Kind,
    stamp: f64,
) -> bool {
    let key = tag_key(me);
    let bucket = tag(&key, b"seen-bucket", &[&peer, &[kind as u8]]);
    let seen = tag(&key, b"seen", &[&peer, &[kind as u8], &stamp.to_be_bytes()]);
    store
        .service_seen_insert(&bucket, &seen, SEEN_KEEP)
        .unwrap_or_else(|e| {
            warn!(error = %e, "TASK-836: seen service stamps unreadable");
            true
        })
}

#[cfg(test)]
#[path = "owed_tests.rs"]
mod tests;
