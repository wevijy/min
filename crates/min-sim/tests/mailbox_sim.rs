// SPDX-License-Identifier: Apache-2.0
//! TASK-594: mail of a contact pair lies on the storage node in the pair's
//! mailbox, and the recipient collects it without naming itself.
//!
//! Scene: A(0) sender, C(1) storage node, B(2) recipient, on a line 0—1—2
//! where C is not a relay, so nothing reaches B but through C. Nobody but C
//! announces itself or answers on its permanent address, as in the app. B
//! leaves after its start-of-session sync, A sends, the message waits out
//! the establish window and goes to C; B comes back and collects.
//!
//! Instruments, all on C's side — what the node itself holds and learns:
//! the rows of its queue while B is away (address field and bytes), read
//! from its store, and the peers its Link upgrades proved
//! (`LinkPqUpgraded`). The control arm is the same scene with the contact
//! made by a bare address and B answering by name: there the row names B and
//! B proves itself to C, so both instruments are shown to see it.

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::Config;
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario, spawn_scenario_by_bare_address, KnownPeer, LinkModel, LossModel, MtuPolicy,
    NodeId, PropagationRoles, Scenario, ScheduledAction, ScheduledEvent, SpawnArgs, Topology,
    Workload,
};

const A: NodeId = NodeId(0);
const C: NodeId = NodeId(1);
const B: NodeId = NodeId(2);

/// B leaves after its start-of-session sync, so the path to C is known
/// when it returns.
const LEAVE_AT_MS: u64 = 4_000;
const SEND_AT_MS: u64 = 10_000;
/// The message is on C by then: the establish window is 30 s.
const LOOK_AT: Duration = Duration::from_secs(120);
const BACK_AT_MS: u64 = 300_000;
/// Virtual time watched after B is back: collected, with room to spare.
const AFTER_BACK: Duration = Duration::from_secs(300);
/// One mailbox period (`min_crypto::rendezvous::MAILBOX_PERIOD_SECS`).
const DAY_MS: u64 = 86_400_000;

/// The storage node's announce interval in the scenes of minutes.
const ANNOUNCE_SECS: u64 = 2;
/// And in the scene of days, where a 2 s announce is most of the run.
const ANNOUNCE_SECS_LONG: u64 = 120;

fn named(id: NodeId, announce_secs: u64) -> Config {
    let mut c = Config::default();
    min_sim::met_by_announce(&mut c);
    c.announce.self_interval_secs = announce_secs;
    if id == C {
        c.propagation.file_disk_reserve_bytes = 0;
    }
    c
}

/// The app's node: no name on the air, no answer on the permanent address.
fn hidden(id: NodeId, announce_secs: u64) -> Config {
    let mut c = named(id, announce_secs);
    if id != C {
        c.announce.personal = false;
        c.announce.answers_permanent = false;
    }
    c
}

fn wired_link() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 10_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

/// What C held and learned, and whether B got its mail.
#[derive(Debug, Default)]
struct Outcome {
    b_addr: [u8; ADDRESS_LEN],
    a_addr: [u8; ADDRESS_LEN],
    /// B's permanent public keys, in 32-byte pieces.
    b_keys: Vec<Vec<u8>>,
    /// Address field of each mailbox row on C while B was away.
    mailbox_rows: Vec<Vec<u8>>,
    /// Rows on C under B's own address while B was away.
    rows_naming_b: usize,
    /// Bytes of every row C held while B was away.
    held: Vec<Vec<u8>>,
    /// The peers C's Link upgrades proved.
    proved_to_c: Vec<[u8; ADDRESS_LEN]>,
    /// Rows in B's inbox at the end.
    at_b: usize,
    /// Rows left on C at the end.
    left_on_c: usize,
    /// Uploads C refused as not admitted.
    c_refused_admission: u64,
    /// The status of A's queue row to B at the end.
    a_row: Option<min_store::outbox::Status>,
    /// Times A's offline leg was refused for want of a mailbox.
    a_no_mailbox: u64,
}

impl Outcome {
    fn held_bytes_contain(&self, needle: &[u8]) -> bool {
        self.held
            .iter()
            .any(|row| row.windows(needle.len()).any(|w| w == needle))
    }
}

/// Watch the run for `span`, noting the peers C's Link upgrades prove.
async fn watch(run: &mut min_sim::SimRun, span: Duration, proved: &mut Vec<[u8; ADDRESS_LEN]>) {
    let events = async {
        while let Some((at_node, _, ev)) = run.next_event().await {
            if let (true, NodeEvent::LinkPqUpgraded { peer, .. }) = (at_node == C, ev) {
                proved.push(peer);
            }
        }
    };
    let _ = tokio::time::timeout(span, events).await;
}

async fn run_scene(pair_hides: bool, back_at_ms: u64, announce_secs: u64) -> Outcome {
    if pair_hides {
        run_scene_with(true, back_at_ms, &|id| hidden(id, announce_secs)).await
    } else {
        run_scene_with(false, back_at_ms, &|id| named(id, announce_secs)).await
    }
}

/// `by_card`: the contact is made through a card, so the pair holds a
/// meeting secret; otherwise by a bare address.
async fn run_scene_with(
    by_card: bool,
    back_at_ms: u64,
    config_fn: &dyn Fn(NodeId) -> Config,
) -> Outcome {
    let at = |at_ms, action| ScheduledEvent { at_ms, action };
    let never_ms = back_at_ms + AFTER_BACK.as_millis() as u64 + DAY_MS;
    let scenario = Scenario {
        seed: 594,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![
            at(LEAVE_AT_MS, ScheduledAction::NodeOffline { id: B }),
            at(
                SEND_AT_MS,
                ScheduledAction::Send {
                    who: A,
                    to: B,
                    payload_bytes: 128,
                },
            ),
            at(back_at_ms, ScheduledAction::NodeOnline { id: B }),
            // Never reached: naming a node in a lock gives it a store on
            // disk, which the instruments read.
            at(never_ms, ScheduledAction::NodeLock { id: C }),
            at(never_ms, ScheduledAction::NodeLock { id: B }),
            at(never_ms, ScheduledAction::NodeLock { id: A }),
        ],
        medium: None,
        propagation: Some(PropagationRoles::single(C, vec![A, B])),
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let args = SpawnArgs {
        scenario: &scenario,
        config_fn,
    };
    let mut run = if by_card {
        spawn_scenario(args)
    } else {
        spawn_scenario_by_bare_address(args, 0)
    }
    .expect("spawn");
    let node = |id: NodeId| &run.nodes[id.0 as usize];
    let mut outcome = Outcome {
        b_addr: node(B).dest_hash,
        a_addr: node(A).dest_hash,
        b_keys: node(B)
            .identity_pub
            .chunks_exact(32)
            .map(<[u8]>::to_vec)
            .collect(),
        ..Outcome::default()
    };
    assert!(
        outcome.b_keys.len() >= 2,
        "B has a signing and an agreement key"
    );

    let mut proved = Vec::new();
    watch(&mut run, LOOK_AT, &mut proved).await;
    {
        let store = run.open_store(C).expect("durable").expect("open");
        let page = store
            .propagation_mailbox_page(0, ADDRESS_LEN, 100)
            .expect("mailbox rows");
        for mailbox in &page.prefixes {
            let addr: [u8; ADDRESS_LEN] = mailbox.as_slice().try_into().expect("whole address");
            for (tid, _) in store
                .propagation_index_for_mailbox(&addr, 16, 0)
                .expect("mailbox index")
            {
                let row = store.propagation_get_for_mailbox(&tid, &addr).expect("row");
                outcome.held.push(row.expect("listed row is there"));
            }
        }
        outcome.mailbox_rows = page.prefixes;
        let named = store
            .propagation_index_for_dest(&outcome.b_addr, 16, 0)
            .expect("addressed index");
        outcome.rows_naming_b = named.entries.len();
        for (tid, _) in named.entries {
            let row = store
                .propagation_get_for_dest(&tid, &outcome.b_addr)
                .expect("row");
            outcome.held.push(row.expect("listed row is there"));
        }
    }
    let rest = Duration::from_millis(back_at_ms) + AFTER_BACK - LOOK_AT;
    watch(&mut run, rest, &mut proved).await;
    outcome.proved_to_c = proved;

    let store = run.open_store(B).expect("durable").expect("open");
    outcome.at_b = store.inbox_list(100).expect("inbox").len();
    drop(store);
    let store = run.open_store(C).expect("durable").expect("open");
    outcome.left_on_c = store.propagation_stats().expect("stats").rows as usize;
    drop(store);
    outcome.c_refused_admission = run.nodes[C.0 as usize]
        .metrics
        .snapshot()
        .prop_ingest_refused_admission;
    outcome.a_no_mailbox = run.nodes[A.0 as usize]
        .metrics
        .snapshot()
        .offline_seal_no_mailbox;
    let store = run.open_store(A).expect("durable").expect("open");
    outcome.a_row = store
        .outbox_list(100)
        .expect("outbox")
        .into_iter()
        .find(|row| row.dest_hash == outcome.b_addr)
        .map(|row| row.status);
    drop(store);
    run.shutdown().await;
    outcome
}

/// AC#1: the node holds the pair's mail under an address that is not the
/// recipient's, with neither the recipient's address nor its keys in the
/// bytes, and the recipient collects it without proving who it is.
#[tokio::test(start_paused = true)]
async fn storage_node_sees_no_recipient_identity() {
    let o = run_scene(true, BACK_AT_MS, ANNOUNCE_SECS).await;
    assert_eq!(o.mailbox_rows.len(), 1, "the one message lies in a mailbox");
    assert_eq!(o.rows_naming_b, 0, "no row is filed under B's address");
    assert_ne!(
        o.mailbox_rows[0], o.b_addr,
        "the mailbox is not B's address"
    );
    assert!(
        !o.held_bytes_contain(&o.b_addr),
        "the row carries B's address"
    );
    for key in &o.b_keys {
        assert!(!o.held_bytes_contain(key), "the row carries a key of B");
    }
    assert_eq!(o.at_b, 1, "B collected its mail");
    assert_eq!(o.left_on_c, 0, "the collected row is gone from C");
    assert!(
        !o.proved_to_c.contains(&o.b_addr),
        "B proved itself to C: {:?}",
        o.proved_to_c
    );
}

/// TASK-617 point 1: a sender that pays for its upload with a stamp (the
/// default) raises the upload's Link under an identity made for it alone, so
/// the storage node learns neither who wrote nor that the writer is the one
/// it knew from before. The control arm pays with a name (`Identify`): the
/// same instrument sees A prove itself to C, so it is shown to see it.
#[tokio::test(start_paused = true)]
async fn a_stamped_upload_proves_no_identity_to_the_storage_node() {
    let o = run_scene(true, BACK_AT_MS, ANNOUNCE_SECS).await;
    assert_eq!(o.mailbox_rows.len(), 1, "the one message lies in a mailbox");
    assert_eq!(o.at_b, 1, "B collected its mail");
    assert!(
        !o.proved_to_c.contains(&o.a_addr),
        "A proved itself to C: {:?}",
        o.proved_to_c
    );

    let identify = |id| {
        let mut c = hidden(id, ANNOUNCE_SECS);
        if id == A {
            c.propagation.upload_auth = min_node::config::UploadAuth::Identify;
        }
        c
    };
    let o = run_scene_with(true, BACK_AT_MS, &identify).await;
    assert!(
        o.proved_to_c.contains(&o.a_addr),
        "an uploader paying with its name proves itself: {:?}",
        o.proved_to_c
    );
}

/// TASK-617 point 1, the review of `477b73b19`: a storage node that admits
/// uploaders by a list refuses the unnamed upload. Its answer must not make
/// the sender name itself — otherwise any node could strip the anonymity a
/// stamp pays for with one refusal. The refusal is the upload's failure,
/// and A proves itself to C at no point. The live control: C did refuse.
#[tokio::test(start_paused = true)]
async fn a_refusal_of_an_unnamed_upload_does_not_make_the_sender_name_itself() {
    let private_node = |id| {
        let mut c = hidden(id, ANNOUNCE_SECS);
        if id == C {
            c.propagation.admission = min_node::config::PropagationAdmission::AllowList;
        }
        c
    };
    let o = run_scene_with(true, BACK_AT_MS, &private_node).await;
    assert!(o.c_refused_admission >= 1, "C refused no upload: {o:?}");
    assert!(o.mailbox_rows.is_empty(), "{o:?}");
    assert!(
        !o.proved_to_c.contains(&o.a_addr),
        "A proved itself to C after the refusal: {:?}",
        o.proved_to_c
    );
}

/// The control of AC#1: B answering by name proves itself to C when it
/// collects, and the same instrument sees it.
#[tokio::test(start_paused = true)]
async fn a_bare_address_contact_is_named_to_the_storage_node() {
    let o = run_scene(false, BACK_AT_MS, ANNOUNCE_SECS).await;
    assert!(o.proved_to_c.contains(&o.b_addr), "{:?}", o.proved_to_c);
}

/// TASK-617 point 6: a pair with no meeting secret has no mailbox, and an
/// envelope under the recipient's permanent address would tell the storage
/// node whose mail it holds — and a recipient that hides would never collect
/// it. So none is filed: the message waits in A's queue for a direct path.
/// The arms: B hidden (the app's default) and B answering by name.
#[tokio::test(start_paused = true)]
async fn a_contact_without_a_meeting_secret_gets_no_permanent_address_envelope() {
    use min_store::outbox::Status;
    let hiding = |id| hidden(id, ANNOUNCE_SECS);
    let naming = |id| named(id, ANNOUNCE_SECS);
    for (arm, config_fn) in [
        ("hidden", &hiding as &dyn Fn(NodeId) -> Config),
        ("named", &naming),
    ] {
        let o = run_scene_with(false, BACK_AT_MS, config_fn).await;
        assert_eq!(
            o.rows_naming_b, 0,
            "{arm}: a row is filed under B's address"
        );
        assert!(o.mailbox_rows.is_empty(), "{arm}: {o:?}");
        assert!(
            !o.held_bytes_contain(&o.b_addr),
            "{arm}: C holds B's address"
        );
        assert!(o.a_no_mailbox >= 1, "{arm}: A's leg was not refused: {o:?}");
        assert!(
            matches!(o.a_row, Some(Status::Pending | Status::InFlight)),
            "{arm}: the message waits for a direct path: {:?}",
            o.a_row
        );
    }
}

/// AC#2: the mailbox address changes every day; mail filed before the change
/// is still found by a recipient that was away across it. A day and more
/// away crosses a change wherever in the day the run starts.
#[tokio::test(start_paused = true)]
async fn mailbox_tag_survives_period_change() {
    let o = run_scene(true, DAY_MS + BACK_AT_MS, ANNOUNCE_SECS_LONG).await;
    assert_eq!(o.mailbox_rows.len(), 1, "the one message lies in a mailbox");
    assert_eq!(o.at_b, 1, "B collected mail filed a period ago");
    assert_eq!(o.left_on_c, 0, "the collected row is gone from C");
}

/// TASK-618: a fourth node, D, holds the card the pair was made by, so it can
/// compute B's mailbox. It names that mailbox to the storage node.
const D: NodeId = NodeId(3);
/// D comes to C after the message is there and before B is back.
const D_BACK_AT_MS: u64 = 150_000;
/// D's visit is over by then.
const D_DONE_AT: Duration = Duration::from_secs(240);

/// What the storage node held after D's visit, and after B's.
#[derive(Debug, Default)]
struct PeekOutcome {
    /// Mailbox rows on C before D came.
    before_d: usize,
    /// Envelopes D asked C to send it.
    d_wanted: u32,
    /// Mailbox rows on C after D's visit.
    after_d: usize,
    /// Rows in B's inbox at the end.
    at_b: usize,
    /// Rows left on C at the end.
    left_on_c: usize,
}

fn mailbox_rows(run: &min_sim::SimRun) -> (usize, Vec<[u8; ADDRESS_LEN]>) {
    let store = run.open_store(C).expect("durable").expect("open");
    let page = store
        .propagation_mailbox_page(0, ADDRESS_LEN, 100)
        .expect("mailbox rows");
    let addrs: Vec<[u8; ADDRESS_LEN]> = page
        .prefixes
        .iter()
        .map(|p| p.as_slice().try_into().expect("whole address"))
        .collect();
    (addrs.len(), addrs)
}

/// Watch the run for `span`, adding up the envelopes D asked for.
async fn watch_d(run: &mut min_sim::SimRun, span: Duration, wanted: &mut u32) {
    let events = async {
        while let Some((at_node, _, ev)) = run.next_event().await {
            if let (
                true,
                NodeEvent::PropagationSyncState {
                    status: min_node::events::PropagationSyncStatus::Offered { wanted: w, .. },
                },
            ) = (at_node == D, ev)
            {
                *wanted += w;
            }
        }
    };
    let _ = tokio::time::timeout(span, events).await;
}

/// TASK-618 AC#1: the mailbox of a pair still on its card's secret is
/// computed by every holder of the card. D, such a holder, names B's mailbox,
/// takes B's envelope and proves it got the bytes; it cannot open it. The
/// node keeps the envelope for B: only the recipient can have it erased. B
/// then collects it, and it goes.
#[tokio::test(start_paused = true)]
async fn mailbox_delete_needs_the_recipient() {
    let at = |at_ms, action| ScheduledEvent { at_ms, action };
    let never_ms = BACK_AT_MS + AFTER_BACK.as_millis() as u64 + DAY_MS;
    let scenario = Scenario {
        seed: 618,
        nodes: 4,
        topology: Topology::Star { hub: C },
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![
            at(LEAVE_AT_MS, ScheduledAction::NodeOffline { id: B }),
            at(LEAVE_AT_MS, ScheduledAction::NodeOffline { id: D }),
            at(
                SEND_AT_MS,
                ScheduledAction::Send {
                    who: A,
                    to: B,
                    payload_bytes: 128,
                },
            ),
            at(D_BACK_AT_MS, ScheduledAction::NodeOnline { id: D }),
            at(BACK_AT_MS, ScheduledAction::NodeOnline { id: B }),
            at(never_ms, ScheduledAction::NodeLock { id: C }),
            at(never_ms, ScheduledAction::NodeLock { id: B }),
        ],
        medium: None,
        propagation: Some(PropagationRoles::single(C, vec![A, B, D])),
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |id| hidden(id, ANNOUNCE_SECS);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let d_addr = run.nodes[D.0 as usize].dest_hash;
    let mut o = PeekOutcome::default();

    let mut wanted = 0;
    watch_d(&mut run, LOOK_AT, &mut wanted).await;
    let (before, mailboxes) = mailbox_rows(&run);
    o.before_d = before;
    // The address a holder of the card computes is the one the row is filed
    // under: B's mailbox for this period.
    for mailbox in &mailboxes {
        min_node::rendezvous::peek_mailbox_measurement(d_addr, *mailbox);
    }
    watch_d(&mut run, D_DONE_AT - LOOK_AT, &mut wanted).await;
    o.d_wanted = wanted;
    o.after_d = mailbox_rows(&run).0;

    let rest = Duration::from_millis(BACK_AT_MS) + AFTER_BACK - D_DONE_AT;
    watch_d(&mut run, rest, &mut wanted).await;
    let store = run.open_store(B).expect("durable").expect("open");
    o.at_b = store.inbox_list(100).expect("inbox").len();
    drop(store);
    let store = run.open_store(C).expect("durable").expect("open");
    o.left_on_c = store.propagation_stats().expect("stats").rows as usize;
    drop(store);
    run.shutdown().await;

    assert_eq!(o.before_d, 1, "the message lies in B's mailbox: {o:?}");
    assert!(o.d_wanted >= 1, "D asked for B's envelope: {o:?}");
    assert_eq!(
        o.after_d, 1,
        "D took B's envelope and the node erased it: {o:?}"
    );
    assert_eq!(o.at_b, 1, "B collected its mail: {o:?}");
    assert_eq!(o.left_on_c, 0, "the collected row is gone from C: {o:?}");
}
