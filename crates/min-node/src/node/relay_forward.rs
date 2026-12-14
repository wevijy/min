// SPDX-License-Identifier: Apache-2.0
//! Relay forwarding: hop classification and forwarding packets that are addressed to someone else.
//!
//! Moved out of `node.rs` verbatim (TASK-167 row C); only visibility changed.

use super::*;
use min_transport::{InterfaceKind, InterfaceSet};

/// The node's single event loop: announce tick, watchdog, GC, relay, dispatch.
///
/// Generic over any [`Transport`] — TCP, AutoInterface, BLE (Step 6).
/// Relay an incoming packet: the single place that decides what to forward, and where
/// to forward it next.
///
/// Previously these 295 lines lived inside an arm of a `select!` 3150 lines long, among
/// the 63 locals of `node_loop`. Here the relay has exactly what it needs:
/// [`RelayState`], the addressee and the packet — the rest of the loop's environment is
/// unavailable to it by signature, not by agreement.
///
/// Called ONLY when `transport.mode != Off` — the gate stays with the
/// caller so that the function name does not lie about the condition.
/// `RELAY-HOP-GATES-OBSERVED-THREE-WAYS`: which frame type hit the hop
/// ceiling. It exists so that the six observation sites are ONE
/// call with a different argument, not six different constructs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayHopKind {
    Announce,
    Data,
    PathRequest,
    LinkRequest,
    LinkProof,
    Proof,
}

impl RelayHopKind {
    /// The type name for the log line. A string, not `Debug`: the log format is a contract
    /// for the operator, and it must not ride on the variant name.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            RelayHopKind::Announce => "announce",
            RelayHopKind::Data => "data",
            RelayHopKind::PathRequest => "path_request",
            RelayHopKind::LinkRequest => "link_request",
            RelayHopKind::LinkProof => "link_proof",
            RelayHopKind::Proof => "proof",
        }
    }
}

/// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: which frame type turned out to be a repeat.
/// There are four types, not six: `Proof` and `LinkProof` have no dedup — they go
/// unicast back along the path, and there is nothing to repeat there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayDupKind {
    Announce,
    Data,
    PathRequest,
    LinkRequest,
}

impl RelayDupKind {
    /// The type name for the log line — a string, not `Debug` (see [`RelayHopKind`]).
    pub(super) fn as_str(self) -> &'static str {
        match self {
            RelayDupKind::Announce => "announce",
            RelayDupKind::Data => "data",
            RelayDupKind::PathRequest => "path_request",
            RelayDupKind::LinkRequest => "link_request",
        }
    }
}

/// The dedup key, if the type has one and the operator should see it: today this is
/// only `PathRequest` — `(target_hash, tag)`. These bytes cannot be retrieved from the
/// absorbed frame anywhere else, and `PathRequest` repeats are exactly the storm case, where
/// "one address many times" and "many addresses" are different
/// diagnoses.
///
/// Uniformity is not lost: the observation method is the same for all four
/// (a common counter, a common call, a common line); only the payload of the
/// `trace!` differs. A fifth type will call the same thing with `None` and simply
/// will not bring extra fields — it will not remain invisible.
pub(super) type DupKey<'a> = Option<(&'a [u8], &'a [u8])>;

/// The single observation point of a repeat within the dedup window. A mirror of
/// [`note_relay_hop_limit`]: four identical calls differing by their argument.
///
/// `hex::encode` stands inside `trace!` — exactly where it stood in the former
/// `PathRequest` line — therefore the cost compared with the pre-edit code
/// has not changed.
pub(super) fn note_relay_duplicate(
    events_tx: &Option<EventSink>,
    from: TransportAddr,
    kind: RelayDupKind,
    key: DupKey<'_>,
) {
    match key {
        Some((target, tag)) => tracing::trace!(
            ?from,
            kind = kind.as_str(),
            target = %hex::encode(target),
            tag = %hex::encode(tag),
            "relay: duplicate within the dedup window, drop"
        ),
        None => tracing::trace!(
            ?from,
            kind = kind.as_str(),
            "relay: duplicate within the dedup window, drop"
        ),
    }
    if let Some(sink) = events_tx {
        sink.note_relay_duplicate(kind);
    }
}

/// The single observation point for the hop ceiling. All six gates
/// (`relay.rs:505/604/618/721/783/918`) call exactly this and differ by one
/// argument.
///
/// Why here and not inside the gates: they are pure functions without an
/// environment, and threading [`EventSink`] into them would mean changing six
/// `pub` signatures together with all their call sites in `crates/*/tests`. The
/// caller is the same for all six, [`relay_packet`], so the observation is
/// centralised here for free.
pub(super) fn note_relay_hop_limit(
    events_tx: &Option<EventSink>,
    from: TransportAddr,
    kind: RelayHopKind,
) {
    tracing::trace!(
        ?from,
        kind = kind.as_str(),
        "relay: hop counter exhausted, drop"
    );
    if let Some(sink) = events_tx {
        sink.note_relay_hop_limit(kind);
    }
}

/// TASK-435: the relay fan-out over the egress interfaces the power gate
/// admits. Every interface admitted is the plain `broadcast_except`, the path
/// every node without a battery takes, unchanged.
///
/// TASK-666: over a metered network the TCP share goes out on its own, so
/// its bytes, one copy per TCP neighbour, count against the day's budget.
///
/// TASK-743: `also` — the other addresses of the neighbour `from`
/// ([`crate::relay::NeighbourAliases`]); none of them gets the frame back.
async fn fan_out<T: Transport>(
    transport: &T,
    from: TransportAddr,
    also: &[TransportAddr],
    wire: Vec<u8>,
    egress: InterfaceSet,
    power: &mut crate::power::PowerState,
) -> usize {
    if power.counts_metered() && egress.admits(InterfaceKind::Tcp) {
        let tcp = InterfaceSet::NONE.with(InterfaceKind::Tcp);
        let rest = InterfaceKind::ALL
            .iter()
            .filter(|kind| **kind != InterfaceKind::Tcp && egress.admits(**kind))
            .fold(InterfaceSet::NONE, |set, kind| set.with(*kind));
        let len = wire.len();
        let over_tcp = except_neighbour(transport, from, also, wire.clone(), tcp).await;
        power.note_relayed(InterfaceKind::Tcp, len * over_tcp);
        let elsewhere = if rest.is_empty() {
            0
        } else {
            except_neighbour(transport, from, also, wire, rest).await
        };
        return over_tcp + elsewhere;
    }
    if egress == InterfaceSet::ALL && also.is_empty() {
        transport.broadcast_except(from, wire).await
    } else {
        except_neighbour(transport, from, also, wire, egress).await
    }
}

/// TASK-743: the fan-out leaving out `from`, and `also` when the neighbour
/// is known on other interfaces.
async fn except_neighbour<T: Transport>(
    transport: &T,
    from: TransportAddr,
    also: &[TransportAddr],
    wire: Vec<u8>,
    egress: InterfaceSet,
) -> usize {
    if also.is_empty() {
        transport.broadcast_except_over(from, wire, egress).await
    } else {
        transport
            .broadcast_except_neighbour_over(from, also, wire, egress)
            .await
    }
}

/// TASK-610: send the next retold path request, if one waits. The relay
/// gate is asked at the moment of sending, as for any relayed packet: a
/// node that does not relay now (mode, power) drops it.
pub(super) async fn send_next_retell<T: Transport>(
    env: &LoopEnv<'_>,
    transport: &T,
    state: &mut NodeLoopState,
) {
    let Some((to, wire)) = state.relay.next_retell() else {
        return;
    };
    let egress = crate::power::relay_egress_noted(
        env.config.transport.mode,
        &mut state.device.power_state,
        Duration::from_secs(env.config.power.stale_after_mins * 60),
        env.clock.now(),
    );
    if egress_refused(egress, &to, RelayHopKind::PathRequest) {
        return;
    }
    let len = wire.len();
    match transport.try_send_to(to, wire).await {
        Ok(()) => {
            state
                .device
                .power_state
                .note_relayed(InterfaceKind::of(&to), len);
            tracing::debug!(?to, "TASK-610: retold a waiting path request")
        }
        Err(e) => tracing::debug!(?to, error = %e, "TASK-610: retelling failed"),
    }
}

/// TASK-666: a relayed frame to `via` alone; sent, its bytes count against
/// the metered budget when `via` is a TCP peer and the network is metered.
async fn send_counted<T: Transport>(
    transport: &T,
    via: TransportAddr,
    wire: Vec<u8>,
    power: &mut crate::power::PowerState,
) -> std::io::Result<()> {
    let len = wire.len();
    transport.try_send_to(via, wire).await?;
    power.note_relayed(InterfaceKind::of(&via), len);
    Ok(())
}

/// TASK-435: a unicast relay leaves by `via`'s interface, so the gate is asked
/// about that one interface. `true` = refused, already logged.
fn egress_refused(egress: InterfaceSet, via: &TransportAddr, kind: RelayHopKind) -> bool {
    if egress.admits_addr(via) {
        return false;
    }
    tracing::trace!(
        ?via,
        kind = kind.as_str(),
        "relay: the power policy refuses this egress interface, drop"
    );
    true
}

/// `egress` — the interfaces the power gate lets a relayed frame leave by
/// (`power::relay_egress`); the caller has already checked it is not empty.
///
/// TASK-650: a unicast relay uses `try_send_to`. A frame for a neighbour
/// whose queue is full is dropped, as a broadcast drops it; with `send_to`
/// a stalled BLE neighbour held the whole node loop for
/// `SEND_ENQUEUE_TIMEOUT` per relayed frame. Recovery is the ends' job.
pub(super) async fn relay_packet<T: Transport>(
    transport: &T,
    events_tx: &Option<EventSink>,
    from: TransportAddr,
    packet: &IncomingPacket,
    egress: InterfaceSet,
    now: std::time::Instant,
    state: &mut NodeLoopState,
) {
    let relay = &mut state.relay;
    let path_table = &state.paths.path_table;
    match packet {
        IncomingPacket::Announce(a) => {
            // ANNOUNCE-A6 (SEC-ANNOUNCE-RELAY-PREVERIFY):
            // we relay only what we have checked. Before A5 the order was deliberately
            // the reverse: the business card carried an ML-DSA signature, and verifying
            // before relaying made it a CPU amplifier in itself. After the slim-down
            // only Ed25519 remained in the card, so the reason for the order
            // went away together with the PQ material.
            //
            // The key is taken ONLY from RAM (`store = None`): on the relay path a
            // synchronous SQLite read would cost more than the check itself, and known
            // peers are already loaded into the PathTable by the warm-up. Knowing the
            // peer ⇒ a forgery to its address does not travel further than us
            // (`DestinationMismatch`); not knowing it ⇒ the signature is checked, and
            // garbage without a key does not multiply.
            let known =
                crate::pq_bundle_session::bound_identity(&a.destination_hash, path_table, None);
            match relay_announce(
                a,
                known.as_ref().and_then(|id| id.mldsa_public()),
                &mut relay.announce_dedup,
                now,
            ) {
                AnnounceRelay::Send { wire, hops } => {
                    // TASK-743: not back to any address the announce's own
                    // identity came by — the neighbour on its other
                    // interfaces ([`crate::relay::NeighbourAliases`]).
                    let also: Vec<TransportAddr> = relay
                        .aliases
                        .addresses_of(&a.public_key)
                        .into_iter()
                        .filter(|addr| *addr != from)
                        .collect();
                    let n = fan_out(
                        transport,
                        from,
                        &also,
                        wire,
                        egress,
                        &mut state.device.power_state,
                    )
                    .await;
                    tracing::debug!(?from, hops, recipients = n, "relayed Announce");
                    // P0: the cost of a flood is 1 relay × n recipients.
                    if let Some(sink) = &events_tx {
                        sink.note_announce_relayed(n as u64);
                    }
                }
                AnnounceRelay::Unverified(e) => tracing::debug!(?from, error = %e,
                    "A6: announce failed verify — not relayed"),
                AnnounceRelay::Duplicate => {
                    note_relay_duplicate(events_tx, from, RelayDupKind::Announce, None)
                }
                // `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: this variant was MEASURED unreachable
                // on the live path (corpus in `tests/relay_dedup_causes_are_separable.rs`), so it
                // deliberately has no counter: a counter that never moves is indistinguishable
                // from a missing one. `warn!` stays here as a signal that the measurement is stale.
                AnnounceRelay::Unhashable => tracing::warn!(
                    ?from,
                    "relay: card hash was not computed — path counted as unreachable"
                ),
                AnnounceRelay::HopLimit => {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::Announce)
                }
                AnnounceRelay::PathResponse => tracing::trace!(
                    ?from,
                    "PATH-RESPONSE: response to a foreign path-request is not relayed"
                ),
                AnnounceRelay::Oversize { len } => tracing::debug!(
                    ?from,
                    len,
                    max = min_packet::mtu::RELAYED_WIRE_MAX,
                    "RELAY-OVERSIZE: relayed announce past the wire, dropped"
                ),
            }
        }
        IncomingPacket::Data(d) => {
            // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: `None` from `prepare_relayed_data` has
            // EXACTLY ONE cause, `hops >= MAX_HOPS` (`relay.rs:702`). We count it here, not
            // inside the function: it is pure, and its only live caller is this one (the
            // second is a `#[test]` in `relay.rs`). If a second live caller appears, the
            // counter must move inside, otherwise it will start undercounting.
            // TASK-354: a Link packet is held to the largest MTU a Link can
            // negotiate, not to the hop: the MTU is settled on the path the
            // LinkRequest took, and a Link whose route moves later (a keepalive
            // probe binds whichever path answers) keeps it. Dropping it on a
            // narrower hop would stall the Link; carrying it costs that hop
            // more, and only until the Link is raised again.
            let ceiling = match d.target.as_link() {
                Some(_) => min_packet::mtu::relayed_wire_max_for(
                    crate::link::initiator::OFFERED_MTU as usize,
                ),
                None => min_packet::mtu::RELAYED_WIRE_MAX,
            };
            if let Some(r) = prepare_relayed_data_within(d, ceiling) {
                let wire = r.to_bytes();
                // SIM-FIND-10: the identity of a packet is relay-invariant (hops and
                // transport_id lie outside the hash), so a copy that came back around the loop
                // yields the same key. The decision is taken by the `hops` of the ACCEPTED
                // packet (`d.hops`, not `r.hops`): the loop always went through more hops,
                // so the retransmit covers as many hops as the original did.
                //
                // `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: before this fix `None` here was merged
                // with a real duplicate into one branch and one `trace!`. There was nothing to
                // merge: the corpus (`tests/relay_dedup_causes_are_separable.rs`) found not one
                // live frame on which the hash is not computed; the threshold inside
                // `compute_packet_hash` below lies beneath the mandatory AEAD tail. The branch is
                // split structurally and has no counter (nothing to move); a `warn!` remains
                // in case the measurement goes stale.
                let Some(id) = min_packet::compute_packet_hash(&wire) else {
                    tracing::warn!(
                        ?from,
                        len = wire.len(),
                        "relay: Data hash was not computed — path counted as unreachable"
                    );
                    return;
                };
                if relay.data_dedup.try_record(id, d.hops, now) {
                    // The return path for a future PROOF: it is addressed by packet_hash and
                    // otherwise is routed only by flood. A Proof is issued only for a single-packet
                    // Data (`handlers::push_delivery_proof`), so a Link packet needs no record.
                    if let Some(dest_hash) = d.target.as_single() {
                        relay.reverse_table.record(
                            id,
                            ProofTransit {
                                via: from,
                                dest_hash: *dest_hash,
                            },
                            now,
                        );
                    }
                    // SIM-FIND-13 S2: a Link packet travels along the path laid by the handshake.
                    // This was 96% of the air in a dense scene, amplified ≈ by the node count: the
                    // flood worked as designed; the road itself was the construction.
                    //
                    // NO PATH ⇒ DROP, not flood. We are not on this Link's chain: it was laid
                    // by the nodes the LR passed through and the LP returned by; only they know
                    // both sides. The fallback to broadcast looks safer, but was MEASURED and
                    // rejected: with it every non-chain node kept flooding, the amplification
                    // stayed ≈ N, and the mechanism gave nothing (406..480 frames per message
                    // against 412..491 without it).
                    match r.target.as_link() {
                        Some(link_id) => match relay.link_paths.next_hop(link_id, &from, now) {
                            Some(via) if egress_refused(egress, &via, RelayHopKind::Data) => {}
                            Some(via) => match send_counted(
                                transport,
                                via,
                                wire,
                                &mut state.device.power_state,
                            )
                            .await
                            {
                                Ok(()) => tracing::debug!(
                                    ?from,
                                    ?via,
                                    hops = r.hops,
                                    "relayed Data (link path)"
                                ),
                                Err(e) => tracing::debug!(?via, error = %e,
                                        "Data link-path send failed"),
                            },
                            None => tracing::trace!(?from,
                                    link_id = %hex::encode(link_id),
                                    "S2: Link packet not on our chain, drop"),
                        },
                        // Data addressed to the destination still has no route (no neighbour
                        // in the path table): a flood, as before S2.
                        None => {
                            let n = fan_out(
                                transport,
                                from,
                                &[],
                                wire,
                                egress,
                                &mut state.device.power_state,
                            )
                            .await;
                            tracing::debug!(
                                ?from,
                                hops = r.hops,
                                recipients = n,
                                "relayed Data (flood, single)"
                            );
                        }
                    }
                } else {
                    note_relay_duplicate(events_tx, from, RelayDupKind::Data, None);
                }
            } else {
                note_relay_hop_limit(events_tx, from, RelayHopKind::Data)
            }
        }
        IncomingPacket::PathRequest(pr) => {
            if relay.tag_cache.try_record(pr.target_hash, pr.tag, now) {
                // `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: before this gate a unique
                // `(target_hash, tag)` bought an unconditional `broadcast_except` from us, and
                // the `tag` is 16 bytes chosen by the sender, while `PathRequest` carries no
                // signature. A `min-sim` measurement (a line of 8 nodes, 5 seeds): 8.00 relays
                // per request, linear in the attacker's rate. The analysis of the thresholds,
                // and why this is a burst detector rather than a quota, is in
                // `relay::PathRequestRelayLimiter`.
                //
                // The gate stands AFTER dedup deliberately: a copy that came back around the
                // loop is not new load from a neighbour, and charging it would mean counting a
                // node's degree as the attacker's rate.
                if !relay.path_request_rl.should_relay(from, now) {
                    tracing::trace!(
                        ?from, target = %hex::encode(pr.target_hash),
                        "relay: path-request burst from a neighbour, drop"
                    );
                } else if matches!(
                    crate::relay::path_answer_from_table(
                        path_table.get(&pr.target_hash),
                        relay.next_hop_is(&pr.target_hash, &from),
                    ),
                    crate::relay::PathAnswer::Send(_)
                ) {
                    // TASK-381: we answer it from our table (PKT-F15, `recv.rs`),
                    // so the request stops here, as in RNS
                    // (`Transport.py:2933`, the "path is known" branch).
                    tracing::trace!(
                        ?from, target = %hex::encode(pr.target_hash),
                        "relay: path known, the request is answered, not passed on"
                    );
                } else if let Some(r) = prepare_relayed_path_request(pr) {
                    // TASK-376: with no card of the target to answer from, we
                    // remember who asked; the card that comes back goes to it
                    // (`recv_announce::answer_waiting_path_request`).
                    let wire = r.to_bytes();
                    relay
                        .discovery
                        .record(pr.target_hash, from, wire.clone(), now);
                    let n = fan_out(
                        transport,
                        from,
                        &[],
                        wire,
                        egress,
                        &mut state.device.power_state,
                    )
                    .await;
                    tracing::debug!(
                        ?from, target = %hex::encode(pr.target_hash),
                        hops = r.hops, recipients = n,
                        "relayed PathRequest"
                    );
                } else {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::PathRequest)
                }
            } else {
                note_relay_duplicate(
                    events_tx,
                    from,
                    RelayDupKind::PathRequest,
                    Some((&pr.target_hash, &pr.tag)),
                );
            }
        }
        // SIM-FIND-1: relay LR/LP/Proof by flood (hops-guard, symmetric with Data).
        // Without this a multi-hop secure 1-1 does not establish: the LinkRequest does
        // not reach an off-mesh peer, the LinkProof does not come back. compute_link_id
        // does not depend on hops ⇒ both sides converge; non-target nodes silently drop
        // foreign LR/LP/Proof (addressed by dest/link_id/pkt_hash).
        IncomingPacket::LinkRequest(lr) => match relay.admit_link_request(lr, from, now) {
            LinkRequestRelay::Send { lr: mut r, .. } => {
                // TASK-354: the hop we heard it on narrows the Link's MTU; the
                // next node clamps for the hop it leaves by.
                r.clamp_mtu(transport.link_mtu_to(&from));
                let n = fan_out(
                    transport,
                    from,
                    &[],
                    r.to_bytes(),
                    egress,
                    &mut state.device.power_state,
                )
                .await;
                tracing::debug!(?from, hops = r.hops, recipients = n, "relayed LinkRequest");
            }
            LinkRequestRelay::Duplicate => {
                note_relay_duplicate(events_tx, from, RelayDupKind::LinkRequest, None)
            }
            LinkRequestRelay::HopLimit => {
                note_relay_hop_limit(events_tx, from, RelayHopKind::LinkRequest)
            }
        },
        // SIM-FIND-10: LinkProof and Proof are NO LONGER flooded. Both are replies, and
        // the return path is known for free: the matching LR (Data) passed through us,
        // and we remembered the neighbour. One unicast instead of a broadcast removes
        // the amplification structurally, without a dedup window. No record ⇒ drop: a
        // blind flood as the fallback would bring back the storm.
        IncomingPacket::LinkProof(lp) => {
            // PKT-F14: VERIFY first, then everything else. Previously the `Responder`-side
            // entry was unconditionally first here, and the one-shot `relay.link_table`
            // record was consumed right after it, both by an UNVERIFIED packet. `link_id`
            // can be computed by anyone who heard the broadcast LR, so one forged LP burned
            // the return path (the genuine one went "no path, drop") and steered the Link's
            // traffic onto the attacker. The responder's key is taken ONLY from RAM (as A6
            // for cards): a synchronous SQLite read on the relay path would cost more than
            // the check itself.
            let transit = relay.link_table.peek(&lp.link_id, now).cloned();
            let responder = transit.as_ref().and_then(|t| {
                path_table
                    .get(&t.dest_hash)
                    .map(|e| e.public_identity.clone())
            });
            match relay_link_proof(lp, transit.as_ref(), responder.as_ref()) {
                LinkProofRelay::Send { lp: r, via } => {
                    // Single use of the record is duplicate-reply suppression; we consume it right
                    // now, once the LP is proven genuine.
                    relay.link_table.take(&lp.link_id, now);
                    // S2: the second half of the Link's path is the neighbour FROM which the
                    // verified LP came.
                    relay
                        .link_paths
                        .record(lp.link_id, LinkSide::Responder, from, now);
                    if egress_refused(egress, &via, RelayHopKind::LinkProof) {
                        return;
                    }
                    match send_counted(transport, via, r.to_bytes(), &mut state.device.power_state)
                        .await
                    {
                        Ok(()) => tracing::debug!(
                            ?from,
                            ?via,
                            hops = r.hops,
                            "relayed LinkProof (reverse path)"
                        ),
                        Err(e) => tracing::debug!(?via, error = %e,
                            "LinkProof reverse-path send failed"),
                    }
                }
                LinkProofRelay::NoReversePath => tracing::trace!(?from,
                    link_id = %hex::encode(lp.link_id),
                    "LinkProof without a return path, drop"),
                LinkProofRelay::UnknownResponder => tracing::debug!(?from,
                    link_id = %hex::encode(lp.link_id),
                    "F14: no responder keys — LP not forwarded"),
                LinkProofRelay::Unverified => tracing::warn!(?from,
                    link_id = %hex::encode(lp.link_id),
                    "F14: LinkProof signature mismatch — forgery, drop"),
                LinkProofRelay::HopLimit => {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::LinkProof)
                }
            }
        }
        IncomingPacket::Proof(proof) => {
            let prover_of =
                |dest: &[u8; ADDRESS_LEN]| path_table.get(dest).map(|e| e.public_identity.clone());
            match relay_proof(&mut relay.reverse_table, proof, prover_of, now) {
                ProofRelay::Send { proof: r, via } => {
                    if egress_refused(egress, &via, RelayHopKind::Proof) {
                        return;
                    }
                    match send_counted(transport, via, r.to_bytes(), &mut state.device.power_state)
                        .await
                    {
                        Ok(()) => tracing::debug!(
                            ?from,
                            ?via,
                            hops = r.hops,
                            "relayed Proof (reverse path)"
                        ),
                        Err(e) => tracing::debug!(?via, error = %e,
                                "Proof reverse-path send failed"),
                    }
                }
                ProofRelay::NoReversePath => tracing::trace!(?from,
                        packet_hash = %hex::encode(proof.packet_hash),
                        "Proof without a return path, drop"),
                ProofRelay::UnknownProver => tracing::debug!(?from,
                        packet_hash = %hex::encode(proof.packet_hash),
                        "no Data recipient key — Proof not forwarded"),
                ProofRelay::Unverified => tracing::warn!(?from,
                        packet_hash = %hex::encode(proof.packet_hash),
                        "Proof signature mismatch — forgery, drop"),
                ProofRelay::HopLimit => note_relay_hop_limit(events_tx, from, RelayHopKind::Proof),
            }
        }
        // S6-A4c: pre-Link PQ fragments are NOT relayed
        // (point-to-point pre-auth handshake).
        IncomingPacket::PreauthFragment(_) => {}
    }
}
