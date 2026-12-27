// SPDX-License-Identifier: Apache-2.0
use super::{emit, event_band, Band, EventSink};
use crate::events::NodeEvent;
use crate::node::Metrics;
use min_identity::ADDRESS_LEN;
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::mpsc;

/// TASK-271: the counters added since the ratchet was cut, each fed
/// through its own `note_*` a distinct number of times, so a field wired
/// to its neighbour's event reads the neighbour's number. The mechanisms
/// behind the events are tested in their modules; this arm holds the last
/// step, from the event to the field the snapshot shows.
#[test]
fn newer_counters_are_wired_to_their_own_fields() {
    use crate::bundle_relay::RelayCounter;
    use crate::catchup_hold::HoldEvictions;
    use crate::held_inbound::HoldOutcome;
    use crate::pair::intake::{PairCounter as C, PairRefusal as R};
    use crate::pair::proof::{Recorded, ResendCounter};
    use crate::pair::wait::WaitCounter;
    use min_ratchet::pair_registry::SenderTrust as T;

    let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
    let metrics = Arc::new(Metrics::default());
    let sink = EventSink::test(events_tx).with_metrics(Arc::clone(&metrics));

    let pair = [
        C::Refused(R::TooOld),
        C::Refused(R::InFuture),
        C::Refused(R::Blocked),
        C::Refused(R::Collision),
        C::Refused(R::Older),
        C::Refused(R::Full),
        C::Evicted(T::Stranger),
        C::Evicted(T::CoMember),
        C::Evicted(T::Contact),
    ];
    for (i, counter) in pair.into_iter().enumerate() {
        for _ in 0..=i {
            sink.note_pair(counter);
        }
    }
    sink.note_bundle_relay(RelayCounter::CacheRefusedFull);
    sink.note_group_catchup_held_evicted(HoldEvictions {
        stranger: 1,
        share: 2,
        age: 3,
    });
    sink.note_group_catchup_held_expired_ttl(4);
    sink.note_group_catchup_held_expired_left(5);
    sink.note_bundle_wait(WaitCounter::CatchupTooLarge, 6);
    sink.note_group_frag_refused_full(7);
    sink.note_group_parked(true, 8);
    sink.note_group_parked(false, 9);
    sink.note_held_inbound_refused(HoldOutcome::RefusedForged);
    sink.note_resend(ResendCounter::DroppedMember, 10);
    sink.note_unproven(
        &Recorded {
            evicted: 11,
            evicted_bytes: 12,
            overflow: true,
        },
        0,
    );
    sink.note_ratchet_stale_sender();

    let s = metrics.snapshot();
    assert_eq!(
        [
            s.pair_refused_too_old,
            s.pair_refused_in_future,
            s.pair_refused_blocked,
            s.pair_id_collision,
            s.pair_refused_older,
            s.inbound_pair_refused_full,
            s.inbound_pair_evicted_stranger,
            s.inbound_pair_evicted_co_member,
            s.inbound_pair_evicted_contact,
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9],
        "pair counters, in the order fed"
    );
    assert_eq!(s.bundle_cache_refused_full, 1);
    assert_eq!(
        (
            s.group_catchup_held_evicted_share,
            s.group_catchup_held_evicted_age,
            s.group_catchup_held_expired_ttl,
            s.group_catchup_held_expired_left,
            s.group_catchup_too_large,
            s.group_frag_refused_full,
            s.group_parked_on_node,
            s.group_park_lost,
        ),
        (2, 3, 4, 5, 6, 7, 8, 9)
    );
    assert_eq!(s.held_inbound_refused_forged, 1);
    assert_eq!(s.pair_resend_dropped_member, 10);
    assert_eq!(
        (
            s.pair_unproven_evicted,
            s.pair_unproven_evicted_bytes,
            s.pair_unproven_overflow,
        ),
        (11, 12, 1)
    );
    assert_eq!(s.ratchet_stale_sender, 1);
}

/// Protective variants, whose drop changes the BEHAVIOUR, not the kind of UI.
/// Listed by name: "there are six of them" cannot be checked without names.
fn protective_events() -> Vec<NodeEvent> {
    vec![
        NodeEvent::ScreenPolicyReceived {
            peer_hash: [0x11; ADDRESS_LEN],
            no_screenshot: true,
            no_forward: true,
        },
        NodeEvent::SessionDesyncDetected {
            peer_hash: [0x22; ADDRESS_LEN],
            peer_credential_pk: vec![0x22],
            own_epoch: 1,
            peer_epoch: 2,
        },
        NodeEvent::GroupKicked {
            group_id: b"g".to_vec(),
        },
        NodeEvent::GroupMemberRemoved {
            group_id: b"g".to_vec(),
            member_dest_hash: [0x33; ADDRESS_LEN],
            new_epoch: 2,
        },
        NodeEvent::RosterRemovedSelf {
            roster_id_hex: "ab".into(),
        },
        NodeEvent::GroupMemberBlockedReject {
            group_id: b"g".to_vec(),
            member_dest_hash: [0x44; ADDRESS_LEN],
        },
    ]
}

/// `EVENT-BAND-OVERFLOW-DROPS-SECURITY-EVENTS`: the bounded lane is stuffed to the
/// brim (anyone can fill it — announces go there too), and a protective
/// event must still get through rather than increment `metrics.dropped`.
#[test]
fn protective_events_survive_a_full_droppable_band() {
    for ev in protective_events() {
        let (_, kind) = event_band(&ev);
        // the events lane has capacity=1 and is already taken ⇒ any droppable is dropped.
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = Arc::new(Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

        // We fill the lane with foreign traffic and make sure it is
        // ACTUALLY full: the next droppable is already dropped.
        emit(
            &sink,
            NodeEvent::TypingReceived {
                peer_hash: [0x55; ADDRESS_LEN],
            },
        );
        emit(
            &sink,
            NodeEvent::TypingReceived {
                peer_hash: [0x55; ADDRESS_LEN],
            },
        );
        assert_eq!(
            metrics.snapshot().dropped,
            1,
            "execution proof: the band overflowed BEFORE the guard event"
        );

        emit(&sink, ev);
        let got = receipts_rx
            .try_recv()
            .unwrap_or_else(|e| panic!("{kind} did not arrive on the reliable band: {e:?}"));
        assert_eq!(event_band(&got).1, kind);
        assert_eq!(
            metrics.snapshot().dropped,
            1,
            "{kind} must not have incremented the drop counter"
        );
    }
}

/// A positive control: an ordinary event in the same scene IS ACTUALLY
/// dropped. Without it the "green" above cannot be told from "the lane is not full".
#[test]
fn ordinary_event_is_still_dropped_when_band_is_full() {
    let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
    let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
    let metrics = Arc::new(Metrics::default());
    let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

    for _ in 0..3 {
        emit(
            &sink,
            NodeEvent::TypingReceived {
                peer_hash: [0x55; ADDRESS_LEN],
            },
        );
    }
    assert_eq!(metrics.snapshot().dropped, 2);
    assert!(
        receipts_rx.try_recv().is_err(),
        "a droppable event does not land in the reliable band"
    );
}

/// A barrier against the defect returning by another route: the lane of each variant
/// is named explicitly, and the number of variants in the table matches the number of variants
/// of the enumeration. The compiler holds the first (match without `_`); this arm holds
/// the second: a name without a lane would not compile, but a lane without a name would.
#[test]
fn every_protective_event_is_reliable() {
    for ev in protective_events() {
        let (band, kind) = event_band(&ev);
        assert_eq!(band, Band::Reliable, "{kind} must be reliable");
    }
}

/// The capacity of the droppable lane in production — a mirror of `min-ffi::EVENTS_BUFFER`
/// (`crates/min-ffi/src/lib.rs:86`). A literal, not an import: the dependency goes
/// the other way (`min-ffi` → `min-node`). A divergence from that
/// constant shows in the execution proof below — the lane will not fill
/// at exactly this number, and the arm will go red on the proof, not on the subject.
const PROD_EVENTS_BUFFER: usize = 256;

/// Deltas that change the MIRROR of the group roster at the consumer, and for which
/// there is nowhere to ask again. Listed by name — "there are eight of them" without names
/// cannot be checked.
///
/// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: the group roster in the UI is assembled
/// ONLY from this stream. `refreshGroups`
/// (`android/.../NodeViewModel.kt:601-616`) re-reads the local Kotlin
/// `GroupStore`, not the node, and no FFI method "give me the group roster"
/// exists at all. Roster objects do have one (`min-ffi/src/lib.rs:2782`
/// `roster_members`), so `RosterMemberLeft`/`RosterMemberRemoved`
/// are NOT included here: they are merely a tick "re-read", and the authority is in
/// the re-reading. The blocklist has a snapshot, but it only adds, and a skipped
/// unblock is not fixed by it — the reason sits next to the lane in `event_band`.
///     `GroupMemberLeft` and
///     `GroupCommitApplied` are not included either —
///     on the consumer side they are only a log line
///     (`NodeViewModel.kt:1671`, `:1611`), they do not touch the mirrors.
fn group_mirror_deltas() -> Vec<NodeEvent> {
    let gid = b"g".to_vec();
    vec![
        NodeEvent::GroupCreated {
            group_id: gid.clone(),
            members: vec![[0x01; ADDRESS_LEN]],
            previous_membership: false,
        },
        NodeEvent::GroupMemberAdded {
            group_id: gid.clone(),
            member_dest_hash: [0x02; ADDRESS_LEN],
            new_epoch: 1,
        },
        NodeEvent::GroupMemberRemoved {
            group_id: gid.clone(),
            member_dest_hash: [0x02; ADDRESS_LEN],
            new_epoch: 2,
        },
        NodeEvent::GroupLeft {
            group_id: gid.clone(),
        },
        NodeEvent::GroupKicked {
            group_id: gid.clone(),
        },
        NodeEvent::GroupRoleChanged {
            group_id: gid.clone(),
            target_dest_hash: [0x03; ADDRESS_LEN],
            new_role: 1,
        },
        NodeEvent::GroupMemberBlocked {
            group_id: gid.clone(),
            member_dest_hash: [0x04; ADDRESS_LEN],
            inserted: true,
        },
        NodeEvent::GroupMemberUnblocked {
            group_id: gid,
            member_dest_hash: [0x04; ADDRESS_LEN],
            removed: true,
        },
    ]
}

/// The roster mirror, assembled exactly as the consumer assembles it
/// (`android/.../GroupReducer.kt`): from deltas and from nowhere else.
#[derive(Default, PartialEq, Eq, Debug)]
struct GroupMirror {
    groups: BTreeSet<Vec<u8>>,
    members: BTreeSet<[u8; ADDRESS_LEN]>,
}

impl GroupMirror {
    fn apply(&mut self, ev: &NodeEvent) {
        match ev {
            NodeEvent::GroupCreated {
                group_id, members, ..
            } => {
                self.groups.insert(group_id.clone());
                self.members.extend(members.iter().copied());
            }
            NodeEvent::GroupMemberAdded {
                member_dest_hash, ..
            } => {
                self.members.insert(*member_dest_hash);
            }
            NodeEvent::GroupMemberRemoved {
                member_dest_hash, ..
            } => {
                self.members.remove(member_dest_hash);
            }
            NodeEvent::GroupLeft { group_id } | NodeEvent::GroupKicked { group_id } => {
                self.groups.remove(group_id);
            }
            _ => {}
        }
    }
}

fn is_mirror_delta(ev: &NodeEvent) -> bool {
    matches!(
        ev,
        NodeEvent::GroupCreated { .. }
            | NodeEvent::GroupMemberAdded { .. }
            | NodeEvent::GroupMemberRemoved { .. }
            | NodeEvent::GroupLeft { .. }
            | NodeEvent::GroupKicked { .. }
    )
}

fn announce(tag: u8) -> NodeEvent {
    NodeEvent::AnnounceReceived {
        destination_hash: [tag; ADDRESS_LEN],
        identity_hash: None,
        app_data: Vec::new(),
        hops: 0,
        from: min_transport::TransportAddr::Ble([tag; ADDRESS_LEN]),
    }
}

/// A background episode: the owner created a group and invited two, then removed one.
/// The truth after the episode — the group is known, with one member in it.
fn background_episode() -> Vec<NodeEvent> {
    let gid = b"gid".to_vec();
    vec![
        NodeEvent::GroupCreated {
            group_id: gid.clone(),
            members: Vec::new(),
            previous_membership: false,
        },
        NodeEvent::GroupMemberAdded {
            group_id: gid.clone(),
            member_dest_hash: [0xa1; ADDRESS_LEN],
            new_epoch: 1,
        },
        NodeEvent::GroupMemberAdded {
            group_id: gid.clone(),
            member_dest_hash: [0xb2; ADDRESS_LEN],
            new_epoch: 2,
        },
        NodeEvent::GroupMemberRemoved {
            group_id: gid,
            member_dest_hash: [0xa1; ADDRESS_LEN],
            new_epoch: 3,
        },
    ]
}

/// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: the lane is filled with foreign
/// traffic (announces go there too, and the network sets the pace), after which
/// a background episode of roster changes passes. The consumer's mirror must
/// converge with the truth.
///
/// What is measured is the DIVERGENCE of the mirror, not "is there a check in the code": before
/// the cure, 1 delta of 4 arrived (the only reliable one — the removal), and
/// the mirror showed emptiness where the truth was "group + one member", that
/// is, the consumer saw a correct removal of a member about whom
/// it never learned.
#[test]
#[allow(clippy::print_stdout)] // measuring-hands convention: config.rs:1425, stamp.rs:189
fn group_mirror_deltas_survive_a_full_droppable_band() {
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(PROD_EVENTS_BUFFER);
    let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
    let metrics = Arc::new(Metrics::default());
    let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

    for i in 0..PROD_EVENTS_BUFFER {
        emit(&sink, announce(i as u8));
    }
    assert_eq!(
        metrics.snapshot().dropped,
        0,
        "execution proof: the band overflowed BEFORE {PROD_EVENTS_BUFFER} — the capacity in \
                min-ffi diverged from this arm's constant"
    );
    emit(&sink, announce(0xff));
    assert_eq!(
        metrics.snapshot().dropped,
        1,
        "execution proof: the band was not full BEFORE the episode; zeros below must not be \
                read"
    );
    let dropped_before = metrics.snapshot().dropped;

    let episode = background_episode();
    let episode_len = episode.len();
    let mut truth = GroupMirror::default();
    for ev in &episode {
        truth.apply(ev);
    }
    for ev in episode {
        emit(&sink, ev);
    }

    // We drain BOTH lanes, as the FFI does (`min-ffi/src/lib.rs:3857`,
    // biased in favour of reliable): the mirror is assembled from what arrived.
    let mut mirror = GroupMirror::default();
    let mut delivered = 0usize;
    while let Ok(ev) = receipts_rx.try_recv() {
        if is_mirror_delta(&ev) {
            delivered += 1;
        }
        mirror.apply(&ev);
    }
    while let Ok(ev) = events_rx.try_recv() {
        if is_mirror_delta(&ev) {
            delivered += 1;
        }
        mirror.apply(&ev);
    }

    let dropped_after = metrics.snapshot().dropped;
    println!(
        "deltas in episode={episode_len} delivered={delivered}; dropped \
                before={dropped_before} after={dropped_after}; mirror={mirror:?}; \
                truth={truth:?}"
    );

    assert_eq!(
        delivered, episode_len,
        "roster deltas lost on a clogged band"
    );
    assert_eq!(
        dropped_after, dropped_before,
        "the episode incremented the drop counter — some deltas went to the droppable band"
    );
    assert_eq!(mirror, truth, "roster mirror diverged from the truth");
}

/// The second way to diverge — the **order**, not the loss, and the lane at
/// that point is not even full.
///
/// Before the cure, `GroupMemberAdded` lived in the droppable lane, and
/// `GroupMemberRemoved` in the reliable one, and the FFI drains the lanes with bias
/// in favour of reliable (`min-ffi/src/lib.rs:3872`). The pair "added, then
/// removed" arrived at the consumer REVERSED: the removal was applied to the
/// mirror, which did not yet know the member (no-op), and right after came
/// the addition — and the member stayed in the mirror forever. A measurement: the mirror
/// `{a1}` against the truth `{}`. The cure puts both deltas into one lane, which
/// restores the order between them.
#[test]
#[allow(clippy::print_stdout)] // measuring-hands convention: config.rs:1425, stamp.rs:189
fn add_and_remove_of_one_member_keep_their_order() {
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(PROD_EVENTS_BUFFER);
    let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
    let metrics = Arc::new(Metrics::default());
    let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

    let gid = b"gid".to_vec();
    let member = [0xa1; ADDRESS_LEN];
    emit(
        &sink,
        NodeEvent::GroupMemberAdded {
            group_id: gid.clone(),
            member_dest_hash: member,
            new_epoch: 1,
        },
    );
    emit(
        &sink,
        NodeEvent::GroupMemberRemoved {
            group_id: gid,
            member_dest_hash: member,
            new_epoch: 2,
        },
    );

    let mut mirror = GroupMirror::default();
    let mut seen = 0usize;
    while let Ok(ev) = receipts_rx.try_recv() {
        seen += 1;
        mirror.apply(&ev);
    }
    while let Ok(ev) = events_rx.try_recv() {
        seen += 1;
        mirror.apply(&ev);
    }
    println!("order: seen={seen} mirror={mirror:?}");

    assert_eq!(
        metrics.snapshot().dropped,
        0,
        "execution proof: the band is NOT full — the arm's subject is order, not loss"
    );
    assert_eq!(
        seen, 2,
        "execution proof: both deltas arrived, not just one"
    );
    assert!(
        mirror.members.is_empty(),
        "removal applied before addition: mirror={mirror:?}"
    );
}

/// A barrier against the defect returning by another route — the mirror
/// `every_protective_event_is_reliable`: the lane of each mirror delta is
/// named explicitly. The compiler holds "the variant must be in the table"
/// (`match` without `_`); this arm holds "the delta must be reliable".
/// `LINK-PQ-UPGRADE` §9: I's own failure is reliable, R's failure and the
/// success are droppable. Counterfactual 16 swaps the two failure lanes.
#[test]
fn link_pq_events_ride_their_lanes() {
    use crate::link::pq::LinkPqFailure;
    let lanes = [
        (
            NodeEvent::LinkPqUpgradeFailed {
                dest_hash: [0x66; ADDRESS_LEN],
                link_id: Some([0x67; 16]),
                reason: LinkPqFailure::BadResponderSig,
            },
            Band::Reliable,
        ),
        (
            NodeEvent::LinkPqInboundUpgradeFailed {
                link_id: [0x68; 16],
                reason: LinkPqFailure::BudgetAnon,
            },
            Band::Droppable,
        ),
        (
            NodeEvent::LinkPqUpgraded {
                link_id: [0x69; 16],
                peer: [0x6A; ADDRESS_LEN],
            },
            Band::Droppable,
        ),
    ];
    for (ev, want) in lanes {
        let (band, kind) = event_band(&ev);
        assert_eq!(band, want, "{kind}");
    }
}

#[test]
fn every_group_mirror_delta_is_reliable() {
    for ev in group_mirror_deltas() {
        let (band, kind) = event_band(&ev);
        assert_eq!(
            band,
            Band::Reliable,
            "{kind} changes the roster mirror, and the consumer has nowhere to re-ask the \
                    roster"
        );
    }
}

/// TASK-419: the timestamp of a fresh own message is the only carrier of the
/// key the UI matches reactions and deletion on; nothing asks for it again
/// until the history is reloaded. One per own send, so no third party can fill
/// the reliable lane with it.
#[test]
fn own_message_timestamp_rides_the_reliable_lane() {
    let ev = NodeEvent::OutboxLxmfTimestampSet {
        send_id: "s".into(),
        ts_f64: 1.5,
    };
    let (band, kind) = event_band(&ev);
    assert_eq!(band, Band::Reliable, "{kind}");
}

/// TASK-420 (item 7): the words that answer a tap or stand until the next
/// try — `Connecting`, `Queued`, `Waiting` — ride the reliable lane and get
/// through a full droppable one; a lost `Connecting` is the dead "continue"
/// of the phone round. `Progress` stays droppable, the positive control that
/// the lane is full: the next one, a second later, redraws it.
#[test]
fn pull_words_survive_a_full_droppable_band() {
    use crate::events::FileTransferStatus;
    let file = |status| NodeEvent::FileTransfer {
        file_id: [0x42; 32],
        status,
    };
    let words = [
        FileTransferStatus::Connecting {
            received: 0,
            size: 10,
        },
        FileTransferStatus::Queued {
            received: 0,
            size: 10,
        },
        FileTransferStatus::Waiting { retry_in_secs: 30 },
    ];
    let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
    let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
    let metrics = Arc::new(Metrics::default());
    let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));
    let progress = || {
        file(FileTransferStatus::Progress {
            received: 1,
            size: 10,
            eta_secs: Some(1),
        })
    };
    emit(&sink, progress());
    emit(&sink, progress());
    assert_eq!(
        metrics.snapshot().dropped,
        1,
        "execution proof: the band is full and progress is dropped"
    );
    for word in words {
        emit(&sink, file(word.clone()));
        match receipts_rx.try_recv() {
            Ok(NodeEvent::FileTransfer { status, .. }) => assert_eq!(status, word),
            other => panic!("{word:?} did not arrive on the reliable band: {other:?}"),
        }
    }
    assert_eq!(metrics.snapshot().dropped, 1, "no word was dropped");
}

/// The events that change what a chat shows. The UI applies each to its
/// live list and does not read the history again, so a lost one leaves a
/// deleted, edited or read message as it was until the app restarts.
fn content_events() -> Vec<NodeEvent> {
    let peer = [0x61; ADDRESS_LEN];
    vec![
        NodeEvent::LxmfReceived {
            source_hash: peer,
            timestamp: 1.0,
            title: Vec::new(),
            content: b"hi".to_vec(),
            verified: true,
            reply_quote: None,
            reply_to: None,
            image: None,
            files: Vec::new(),
            file_id: None,
            file_name: None,
            voice: false,
            resource_rhash_hex: None,
            via_relay: false,
            received_at_ms: 1_000,
            attachments_dropped: 0,
            arrival: None,
            disappears: false,
        },
        NodeEvent::EditApplied {
            peer_hash: peer,
            target_ts_f64: 1.0,
            new_content: b"edited".to_vec(),
            edit_at_ms: 2_000,
            count: 1,
        },
        NodeEvent::ReactionApplied {
            peer_hash: peer,
            target_ts_f64: 1.0,
            emoji: "+".into(),
            side: min_store::ReactionSide::Theirs,
            count: 1,
        },
        NodeEvent::ReadReceiptApplied {
            peer_hash: peer,
            read_to_f64: 1.0,
            count: 1,
        },
        NodeEvent::DeleteApplied {
            peer_hash: peer,
            target_ts_f64: 1.0,
            deleted_at_ms: 3_000,
            count: 1,
            mine: false,
        },
    ]
}

/// TASK-508 (2), the Rust half: announces fill the droppable lane (the
/// network sets their pace), then a message arrives with its edit, reaction,
/// read receipt and deletion. All of them reach the consumer, and in the
/// order they were told: an edit applied before its message finds nothing.
#[test]
fn content_events_survive_a_full_droppable_band() {
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(PROD_EVENTS_BUFFER);
    let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
    let metrics = Arc::new(Metrics::default());
    let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));
    for i in 0..=PROD_EVENTS_BUFFER {
        emit(&sink, announce(i as u8));
    }
    assert_eq!(
        metrics.snapshot().dropped,
        1,
        "execution proof: the band is full before the episode"
    );

    let told: Vec<&'static str> = content_events().iter().map(|ev| event_band(ev).1).collect();
    for ev in content_events() {
        emit(&sink, ev);
    }
    // Drained as the FFI drains: the reliable lane first.
    let arrived: Vec<&'static str> = std::iter::from_fn(|| receipts_rx.try_recv().ok())
        .chain(std::iter::from_fn(|| events_rx.try_recv().ok()))
        .map(|ev| event_band(&ev).1)
        .filter(|kind| told.contains(kind))
        .collect();
    assert_eq!(arrived, told, "content events lost or reordered");
    assert_eq!(
        metrics.snapshot().dropped,
        1,
        "no content event was dropped"
    );
}
