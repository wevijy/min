// SPDX-License-Identifier: Apache-2.0
//! TASK-834: the read tick, step by step, as the phones run it.
//!
//! The writer sends a text with `SendLxmf` (the app's send, not the
//! scene's plain one). The reader does what `mark_chat_read` does when the
//! chat comes on screen: marks the chat read in its store, takes the
//! cursor from its inbox, and sends `SendReadReceipt`. Each step of the
//! chain is checked where it lives: the text arrived, the cursor exists,
//! the receipt reached the writer, the writer's store marked its text read.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SimRun, SpawnArgs, Topology, Workload,
};

const WRITER: NodeId = NodeId(0);
const READER: NodeId = NodeId(1);
/// The writer sends its text.
const TEXT_AT_MS: u64 = 5_123;
/// How long each step may take.
const STEP_MS: u64 = 60_000;
/// Far past the scene: a lock that never fires, scheduled only so the
/// harness keeps both stores on disk for the test to read.
const NEVER_MS: u64 = 1_000_000_000;
/// The restart arm: the writer's process restarts after its text arrived,
/// as an Android process the system killed and started again.
const WRITER_RESTART_AT_MS: u64 = 20_000;
/// The card arm: the reader forgets its path to the writer's personal
/// address here, and restarts at [`READER_RESTART_AT_MS`] without it.
const FORGET_PATH_AT_MS: u64 = 1_000;
/// The card arm: the reader's restart, before the text.
const READER_RESTART_AT_MS: u64 = 3_000;
/// The restart arm: the reader opens the chat once the writer is back.
const READ_AFTER_RESTART_AT_MS: u64 = 40_000;
/// The restart arm: how long the test keeps watching for a late receipt,
/// so a receipt that came only after the Link went stale is told from one
/// that never came.
const LATE_WATCH_MS: u64 = 30 * 60_000;
/// TASK-839: how long the scene runs on after the receipt was applied, so
/// a carry judged unproved in its time (30 s) is counted.
const SETTLE_MS: u64 = 60_000;

fn wire() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn scenario(scene: Scene) -> Scenario {
    let mut schedule: Vec<ScheduledEvent> = [WRITER, READER]
        .into_iter()
        .map(|id| ScheduledEvent {
            at_ms: NEVER_MS,
            action: ScheduledAction::NodeLock { id },
        })
        .collect();
    // The third field: the restart forgets the node's pairs, as two apps
    // whose pair never proved hold none to carry a packet under.
    let restarts: &[(NodeId, u64, bool)] = match scene {
        Scene::Plain => &[],
        Scene::WriterRestarts => &[(WRITER, WRITER_RESTART_AT_MS, false)],
        Scene::ByCardOnly => &[(READER, READER_RESTART_AT_MS, false)],
        Scene::BothByCardOnly => &[
            (READER, READER_RESTART_AT_MS, false),
            (WRITER, READER_RESTART_AT_MS, false),
        ],
        Scene::WriterRestartsByCard => &[
            (READER, READER_RESTART_AT_MS, true),
            (WRITER, READER_RESTART_AT_MS, true),
            (WRITER, WRITER_RESTART_AT_MS, false),
        ],
        Scene::UnpairedByCard | Scene::SecondMarkByCard => &[
            (READER, READER_RESTART_AT_MS, true),
            (WRITER, READER_RESTART_AT_MS, true),
        ],
    };
    for &(id, at_ms, forget_pairs) in restarts {
        schedule.push(ScheduledEvent {
            at_ms,
            action: ScheduledAction::NodeRestart {
                id,
                forget_pairs,
                forget_prekeys: false,
                backup_prekeys: false,
                restore_prekeys: false,
            },
        });
    }
    Scenario {
        seed: 834,
        nodes: 2,
        topology: Topology::Line,
        default_link: wire(),
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: WRITER,
                peer: READER,
            },
            KnownPeer {
                who: READER,
                peer: WRITER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

fn send_text(recipient_hash: [u8; ADDRESS_LEN], send_id: &str) -> NodeCommand {
    NodeCommand::SendLxmf {
        send_id: send_id.to_string(),
        recipient_hash,
        title: Vec::new(),
        content: b"read me".to_vec(),
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        image: None,
        files: Vec::new(),
        channel_id_hex: None,
        rel_from_hex: None,
    }
}

/// Events until `pick` names one, or `until_ms` of the scene passes.
async fn wait_for<R>(
    run: &mut SimRun,
    until_ms: u64,
    mut pick: impl FnMut(NodeId, &NodeEvent) -> Option<R>,
) -> Option<(u64, R)> {
    loop {
        let left = until_ms.saturating_sub(run.net.now_ms());
        let next = tokio::time::timeout(Duration::from_millis(left), run.next_event()).await;
        let Ok(Some((node, at_ms, ev))) = next else {
            return None;
        };
        if let Some(r) = pick(node, &ev) {
            return Some((at_ms, r));
        }
    }
}

async fn sleep_until(run: &SimRun, at_ms: u64) {
    let left = at_ms.saturating_sub(run.net.now_ms());
    tokio::time::sleep(Duration::from_millis(left)).await;
}

/// `who`'s row of `peer` with no path, as a contact card leaves it.
fn forget_path(run: &SimRun, who: NodeId, peer: [u8; ADDRESS_LEN]) {
    let store = run.open_store(who).expect("durable").expect("open");
    let mut row = store
        .known_dest_get(peer)
        .expect("read")
        .expect("the node knows its peer");
    row.hops = min_node::pq_bundle_session::NO_PATH_HOPS;
    row.next_hop = None;
    store.known_dest_upsert(&row).expect("write");
}

/// How the two find each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    /// Each announces its personal address.
    Announced,
    /// TASK-592, as the phones run: nobody announces; the pair holds a
    /// rendezvous secret and asks for a path to its address.
    Rendezvous,
    /// As [`Self::Rendezvous`], with the secure session the app raises for a
    /// chat up before the text, as the phones' texts all went over it.
    Secure,
}

/// What happens to the pair around the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scene {
    /// Nothing: both stay up.
    Plain,
    /// The writer's process restarts after its text arrived.
    WriterRestarts,
    /// As the phones hold each other: by an exchange of contact cards, with
    /// no path to the personal address, which nobody announces. The reader
    /// forgets the path the harness seeds and restarts without it before
    /// the text.
    ByCardOnly,
    /// As [`Self::ByCardOnly`] at both ends: the writer holds no path to
    /// the reader's personal address either, so it checks the receipt's
    /// sender by the identity its card left on disk.
    BothByCardOnly,
    /// TASK-839: as [`Self::BothByCardOnly`], and the writer's process
    /// restarts after its text arrived, while the reader still holds the
    /// Link of the chat, as an app force-stopped on the phone.
    WriterRestartsByCard,
    /// TASK-839, the control: as [`Self::WriterRestartsByCard`] with no
    /// restart of the writer, so the Link of the chat lives and carries.
    UnpairedByCard,
    /// TASK-840: as [`Self::UnpairedByCard`], and once the first mark was
    /// applied the writer sends a second text, which the reader reads.
    SecondMarkByCard,
}

/// The pair's rendezvous secret, the same bytes at both ends.
const SECRET: [u8; 32] = [0x5A; 32];

fn config(wire: Wire) -> Config {
    let mut c = Config::default();
    c.announce.personal = wire == Wire::Announced;
    c.announce.answers_permanent = wire == Wire::Announced;
    c
}

/// Each step of the chain as the test saw it.
#[derive(Debug)]
struct Chain {
    arrived: bool,
    cursor: Option<f64>,
    applied: Option<u64>,
    /// Scene time from the receipt's send to the writer applying it.
    applied_after_ms: Option<u64>,
    read_rows: usize,
    /// Held Links the reader barred from carrying (TASK-839), [`SETTLE_MS`]
    /// after the receipt was applied.
    held_silent: u64,
    /// TASK-840: the pair the reader carries to the writer, [`SETTLE_MS`]
    /// after the receipt was applied.
    pair: PairCounts,
    /// TASK-840: the second mark of [`Scene::SecondMarkByCard`].
    second: Option<SecondMark>,
}

/// TASK-840: the second mark, sent once the pair is up.
#[derive(Debug)]
struct SecondMark {
    /// Rows the second receipt marked at the writer.
    applied: Option<u64>,
    /// Copies of the second mark the writer opened: envelopes under the
    /// pair, and envelopes that carried a pair.
    writer_copies: u64,
    /// The counters [`SETTLE_MS`] after the second receipt was applied.
    pair: PairCounts,
}

/// Envelopes from the reader the writer opened so far: under a pair it
/// holds, or carrying a pair.
fn writer_copies(run: &SimRun) -> u64 {
    let w = run.nodes[WRITER.0 as usize].metrics.snapshot();
    w.pair_envelope_opened
        + w.pair_ack_sent_link
        + w.pair_ack_sent_single
        + w.pair_ack_throttled
        + w.pair_refused_unverified
}

/// TASK-840: the writer's second text, read by the reader once the first
/// mark was applied.
async fn second_mark(
    run: &mut SimRun,
    writer: [u8; ADDRESS_LEN],
    reader: [u8; ADDRESS_LEN],
) -> SecondMark {
    let copies_before = writer_copies(run);
    let sent_ms = run.net.now_ms();
    run.nodes[WRITER.0 as usize]
        .cmd_tx
        .send(send_text(reader, "840"))
        .await
        .expect("writer alive");
    let arrived = wait_for(run, sent_ms + STEP_MS, |node, ev| match ev {
        NodeEvent::LxmfReceived { .. } if node == READER => Some(()),
        _ => None,
    })
    .await;
    println!("second text arrived: {arrived:?}");
    let read_to_f64 = {
        let store = run.open_store(READER).expect("durable").expect("open");
        store.inbox_mark_peer_read(writer).expect("mark");
        store
            .inbox_max_lxmf_timestamp(writer)
            .expect("cursor")
            .expect("the reader's inbox holds the writer's texts")
    };
    run.nodes[READER.0 as usize]
        .cmd_tx
        .send(NodeCommand::SendReadReceipt {
            peer_hash: writer,
            read_to_f64,
        })
        .await
        .expect("reader alive");
    let receipt_ms = run.net.now_ms();
    let applied = wait_for(run, receipt_ms + STEP_MS, |node, ev| match ev {
        NodeEvent::ReadReceiptApplied { count, .. } if node == WRITER => Some(*count),
        _ => None,
    })
    .await;
    println!("second mark applied: {applied:?}");
    sleep_until(run, receipt_ms + STEP_MS + SETTLE_MS).await;
    SecondMark {
        applied: applied.map(|(_, count)| count),
        writer_copies: writer_copies(run) - copies_before,
        pair: pair_counts(run, writer),
    }
}

/// TASK-840: how the pair the reader carries to the writer fared, and how
/// often the reader's read mark went.
#[derive(Debug, Default, Clone, Copy)]
struct PairCounts {
    /// The writer refused a carried pair: it found no identity of the sender.
    writer_refused_unverified: u64,
    /// The writer sent an ack for a carried pair, over a Link or alone.
    writer_ack_sent: u64,
    /// The reader took an ack of its pair.
    reader_ack_confirmed: u64,
    /// The reader judged its pair dead.
    reader_pair_dead: u64,
    /// The reader's owed rows for the writer still waiting for their proof.
    reader_owed_rows: usize,
    /// The most attempts of those rows.
    reader_owed_max_tries: u32,
}

fn pair_counts(run: &SimRun, writer: [u8; ADDRESS_LEN]) -> PairCounts {
    let w = run.nodes[WRITER.0 as usize].metrics.snapshot();
    let r = run.nodes[READER.0 as usize].metrics.snapshot();
    let ladders = run
        .open_store(READER)
        .expect("durable")
        .expect("open")
        .owed_service_ladders(&writer)
        .expect("owed rows");
    PairCounts {
        writer_refused_unverified: w.pair_refused_unverified,
        writer_ack_sent: w.pair_ack_sent_link + w.pair_ack_sent_single,
        reader_ack_confirmed: r.pair_ack_confirmed,
        reader_pair_dead: r.pair_dead,
        reader_owed_rows: ladders.len(),
        reader_owed_max_tries: ladders.iter().map(|(_, l)| l.tries).max().unwrap_or(0),
    }
}

async fn chain(wire_arm: Wire, scene: Scene) -> Chain {
    let writer_restarts = matches!(scene, Scene::WriterRestarts | Scene::WriterRestartsByCard);
    let scenario = scenario(scene);
    let config_fn = move |_: NodeId| config(wire_arm);
    let args = SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    };
    // The card arm: the harness seeds the meeting secret, as an exchange of
    // cards leaves it, so it is in the store across the reader's restart.
    let by_card = matches!(
        scene,
        Scene::ByCardOnly
            | Scene::BothByCardOnly
            | Scene::WriterRestartsByCard
            | Scene::UnpairedByCard
            | Scene::SecondMarkByCard
    );
    let mut run = if by_card {
        min_sim::spawn_scenario(args)
    } else {
        min_sim::spawn_scenario_by_bare_address(args, 0)
    }
    .expect("spawn");
    let writer = run.nodes[WRITER.0 as usize].dest_hash;
    let reader = run.nodes[READER.0 as usize].dest_hash;
    if by_card {
        let mut forget = vec![(READER, writer)];
        if matches!(
            scene,
            Scene::BothByCardOnly
                | Scene::WriterRestartsByCard
                | Scene::UnpairedByCard
                | Scene::SecondMarkByCard
        ) {
            forget.push((WRITER, reader));
        }
        sleep_until(&run, FORGET_PATH_AT_MS).await;
        for &(who, peer) in &forget {
            forget_path(&run, who, peer);
        }
        sleep_until(&run, READER_RESTART_AT_MS + 1_000).await;
        // Execution note: each restarted node holds its peer's row with no
        // path, so its warm-up raised none (`warm_up_path_table`).
        for &(who, peer) in &forget {
            let store = run.open_store(who).expect("durable").expect("open");
            let row = store.known_dest_get(peer).expect("read").expect("row");
            assert_eq!(row.hops, min_node::pq_bundle_session::NO_PATH_HOPS);
        }
    }
    if wire_arm != Wire::Announced && !by_card {
        for (who, peer) in [(WRITER, READER), (READER, WRITER)] {
            let peer_hash = run.nodes[peer.0 as usize].dest_hash;
            run.nodes[who.0 as usize]
                .cmd_tx
                .send(NodeCommand::SetRendezvousSecret {
                    peer_hash,
                    secret: min_node::events::SecretBytes::from(SECRET),
                })
                .await
                .expect("SetRendezvousSecret accepted");
        }
    }

    if wire_arm == Wire::Secure {
        run.nodes[WRITER.0 as usize]
            .cmd_tx
            .send(NodeCommand::EstablishSecureSession { dest_hash: reader })
            .await
            .expect("writer alive");
        let up = wait_for(&mut run, TEXT_AT_MS, |node, ev| match ev {
            NodeEvent::SecureSessionEstablished { .. } if node == WRITER => Some(()),
            _ => None,
        })
        .await;
        println!("{wire_arm:?} step 0: the secure session is up: {up:?}");
    }
    sleep_until(&run, TEXT_AT_MS).await;
    run.nodes[WRITER.0 as usize]
        .cmd_tx
        .send(send_text(reader, "834"))
        .await
        .expect("writer alive");

    // Step 1: the text arrived.
    let arrived = wait_for(&mut run, TEXT_AT_MS + STEP_MS, |node, ev| match ev {
        NodeEvent::LxmfReceived {
            source_hash,
            timestamp,
            ..
        } if node == READER => Some((*source_hash, *timestamp)),
        _ => None,
    })
    .await;
    println!("{wire_arm:?} step 1: arrived {arrived:?}");
    if arrived.is_none() {
        run.shutdown().await;
        return Chain {
            arrived: false,
            cursor: None,
            applied: None,
            applied_after_ms: None,
            read_rows: 0,
            held_silent: 0,
            pair: PairCounts::default(),
            second: None,
        };
    }

    if writer_restarts {
        sleep_until(&run, READ_AFTER_RESTART_AT_MS).await;
        println!("{wire_arm:?}: the writer restarted at {WRITER_RESTART_AT_MS} ms");
    }

    // Step 2: the chat comes on screen: `mark_chat_read`'s store half.
    let cursor = {
        let store = run.open_store(READER).expect("durable").expect("open");
        store.inbox_mark_peer_read(writer).expect("mark");
        store.inbox_max_lxmf_timestamp(writer).expect("cursor")
    };
    println!("{wire_arm:?} step 2: the reader's cursor for the writer's chat: {cursor:?}");
    let Some(read_to_f64) = cursor else {
        run.shutdown().await;
        return Chain {
            arrived: true,
            cursor: None,
            applied: None,
            applied_after_ms: None,
            read_rows: 0,
            held_silent: 0,
            pair: PairCounts::default(),
            second: None,
        };
    };

    // Step 3: the receipt goes and is applied by the writer.
    run.nodes[READER.0 as usize]
        .cmd_tx
        .send(NodeCommand::SendReadReceipt {
            peer_hash: writer,
            read_to_f64,
        })
        .await
        .expect("reader alive");
    let sent_ms = run.net.now_ms();
    let watch_ms = if scene != Scene::Plain {
        LATE_WATCH_MS
    } else {
        STEP_MS
    };
    let applied = wait_for(&mut run, sent_ms + watch_ms, |node, ev| match ev {
        NodeEvent::ReadReceiptApplied { count, .. } if node == WRITER => Some(*count),
        _ => None,
    })
    .await;
    println!("{wire_arm:?} step 3: the writer applied {applied:?}");
    if let Some((at_ms, _)) = applied {
        sleep_until(&run, at_ms + SETTLE_MS).await;
    }
    let held_silent = run.nodes[READER.0 as usize]
        .metrics
        .snapshot()
        .pair_carry_held_silent;
    let pair = pair_counts(&run, writer);

    // Step 4: the writer's store holds the mark the UI reads on restart.
    let read_rows = {
        let store = run.open_store(WRITER).expect("durable").expect("open");
        let row = store
            .outbox_get_by_send_id("834")
            .expect("outbox")
            .expect("step 4: the writer's outbox holds its text");
        println!(
            "{wire_arm:?} step 4: the writer's row: stamp {:?}, read at {:?}",
            row.lxmf_timestamp_f64, row.read_at_ms
        );
        usize::from(row.read_at_ms.is_some())
    };
    let second = if scene == Scene::SecondMarkByCard && applied.is_some() {
        Some(second_mark(&mut run, writer, reader).await)
    } else {
        None
    };
    run.shutdown().await;
    Chain {
        arrived: true,
        cursor: Some(read_to_f64),
        applied: applied.map(|(_, count)| count),
        applied_after_ms: applied.map(|(at_ms, _)| at_ms - sent_ms),
        read_rows,
        held_silent,
        pair,
        second,
    }
}

#[tokio::test(start_paused = true)]
async fn a_read_chat_ticks_the_writers_text() {
    for wire_arm in [Wire::Announced, Wire::Rendezvous, Wire::Secure] {
        let c = chain(wire_arm, Scene::Plain).await;
        println!("{wire_arm:?}: {c:?}");
        assert!(
            c.arrived,
            "{wire_arm:?} step 1: the text reaches the reader"
        );
        assert!(
            c.cursor.is_some(),
            "{wire_arm:?} step 2: the reader's inbox holds the writer's text"
        );
        assert_eq!(
            c.applied,
            Some(1),
            "{wire_arm:?} step 3: the receipt reaches the writer and marks its text"
        );
        assert_eq!(
            c.read_rows, 1,
            "{wire_arm:?} step 4: the writer's store marks its text read"
        );
    }
}

/// Scene 2 of the emulator run (TASK-834): the writer's process restarts
/// while the reader still holds the Link the writer raised for the chat;
/// the reader then opens the chat. The receipt must reach the writer as
/// fast as with no restart, not ride a Link the writer no longer has.
#[tokio::test(start_paused = true)]
async fn a_read_tick_reaches_a_writer_that_restarted() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for wire_arm in [Wire::Announced, Wire::Rendezvous, Wire::Secure] {
        let c = chain(wire_arm, Scene::WriterRestarts).await;
        println!("{wire_arm:?} (writer restarted): {c:?}");
        assert!(c.arrived && c.cursor.is_some(), "{wire_arm:?}: {c:?}");
        if c.applied != Some(1) || c.applied_after_ms.is_none_or(|ms| ms > STEP_MS) {
            wrong.push((wire_arm, c));
        }
    }
    assert!(
        wrong.is_empty(),
        "the receipt is late or lost after the writer restarted: {wrong:?}"
    );
}

/// The emulator pair (TASK-834): two apps that know each other by their
/// cards and never announce the personal address, so the reader has a
/// path only to the pair's rendezvous address. The reader opens the chat
/// with both up; the receipt must reach the writer.
#[tokio::test(start_paused = true)]
async fn a_read_tick_reaches_a_writer_known_by_card_only() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for wire_arm in [Wire::Rendezvous, Wire::Secure] {
        let c = chain(wire_arm, Scene::ByCardOnly).await;
        println!("{wire_arm:?} (by card only): {c:?}");
        assert!(c.arrived && c.cursor.is_some(), "{wire_arm:?}: {c:?}");
        if c.applied != Some(1) || c.applied_after_ms.is_none_or(|ms| ms > STEP_MS) {
            wrong.push((wire_arm, c));
        }
    }
    assert!(
        wrong.is_empty(),
        "the receipt is late or lost to a writer known by card only: {wrong:?}"
    );
}

/// The emulator pair after the writer was away (TASK-834): neither end
/// holds a path to the other's personal address, so the writer checks the
/// receipt's sender by the identity the reader's card left on its disk.
#[tokio::test(start_paused = true)]
async fn a_read_tick_reaches_a_writer_when_neither_knows_a_path() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for wire_arm in [Wire::Rendezvous, Wire::Secure] {
        let c = chain(wire_arm, Scene::BothByCardOnly).await;
        println!("{wire_arm:?} (both by card only): {c:?}");
        assert!(c.arrived && c.cursor.is_some(), "{wire_arm:?}: {c:?}");
        if c.applied != Some(1) || c.applied_after_ms.is_none_or(|ms| ms > STEP_MS) {
            wrong.push((wire_arm, c));
        }
    }
    assert!(
        wrong.is_empty(),
        "the receipt is late or lost when neither end knows a path: {wrong:?}"
    );
}

/// TASK-839, the emulator pair's gap 3: two apps known to each other by
/// card only; the writer's process restarts while the reader holds the
/// Link of the chat, and the reader opens the chat once the writer is back.
/// The mark must reach the writer within one step of the owed ladder, not
/// ride the Link the writer forgot until that Link goes stale.
#[tokio::test(start_paused = true)]
async fn a_read_tick_reaches_a_writer_restarted_mid_link_known_by_card() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for wire_arm in [Wire::Rendezvous, Wire::Secure] {
        let c = chain(wire_arm, Scene::WriterRestartsByCard).await;
        println!("{wire_arm:?} (writer restarted, by card): {c:?}");
        assert!(c.arrived && c.cursor.is_some(), "{wire_arm:?}: {c:?}");
        if c.applied != Some(1) || c.applied_after_ms.is_none_or(|ms| ms > STEP_MS) {
            wrong.push((wire_arm, c));
        }
    }
    assert!(
        wrong.is_empty(),
        "the receipt is late or lost after a writer known by card restarted: {wrong:?}"
    );
}

/// TASK-839, the control: the same unproved pair with the writer up, so the
/// Link of the chat lives. Its carry proves, and the reader bars no Link: a
/// live Link is not taken for a forgotten one.
#[tokio::test(start_paused = true)]
async fn an_owed_carry_on_a_live_link_keeps_the_link() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for wire_arm in [Wire::Rendezvous, Wire::Secure] {
        let c = chain(wire_arm, Scene::UnpairedByCard).await;
        println!("{wire_arm:?} (unpaired, by card): {c:?}");
        assert!(c.arrived && c.cursor.is_some(), "{wire_arm:?}: {c:?}");
        if c.applied != Some(1)
            || c.applied_after_ms.is_none_or(|ms| ms > STEP_MS)
            || c.held_silent != 0
        {
            wrong.push((wire_arm, c));
        }
    }
    assert!(
        wrong.is_empty(),
        "a carry on a live Link was late, lost, or judged dead: {wrong:?}"
    );
}

/// TASK-840: two apps known to each other by card only, with no pair. The
/// reader's mark carries a pair to the writer, which checks the reader by
/// the identity the card left on its disk: the writer takes the pair and
/// acks it, and the pair proves.
#[tokio::test(start_paused = true)]
async fn a_pair_carried_between_card_contacts_proves() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for wire_arm in [Wire::Rendezvous, Wire::Secure] {
        let c = chain(wire_arm, Scene::UnpairedByCard).await;
        println!("{wire_arm:?} (pair by card): {c:?}");
        assert!(c.arrived && c.cursor.is_some(), "{wire_arm:?}: {c:?}");
        let p = c.pair;
        // The carried mark is proved by no packet, so its row still steps
        // its ladder until a packet under the pair proves it (TASK-836).
        println!(
            "{wire_arm:?}: the reader's owed rows {}, most tries {}",
            p.reader_owed_rows, p.reader_owed_max_tries
        );
        if c.applied != Some(1)
            || p.writer_refused_unverified != 0
            || p.writer_ack_sent == 0
            || p.reader_ack_confirmed == 0
            || p.reader_pair_dead != 0
        {
            wrong.push((wire_arm, c));
        }
    }
    assert!(
        wrong.is_empty(),
        "the pair between card contacts did not prove: {wrong:?}"
    );
}

/// TASK-840: once the pair between two card contacts is up, the next mark
/// goes once, as a packet under the pair: the writer opens one copy, and
/// the reader's row is proved and owed no more.
#[tokio::test(start_paused = true)]
async fn a_mark_under_a_proved_card_pair_goes_once() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for wire_arm in [Wire::Rendezvous, Wire::Secure] {
        let c = chain(wire_arm, Scene::SecondMarkByCard).await;
        println!("{wire_arm:?} (second mark by card): {c:?}");
        assert!(c.arrived && c.cursor.is_some(), "{wire_arm:?}: {c:?}");
        let ok = c.second.as_ref().is_some_and(|s| {
            s.applied == Some(1)
                && s.writer_copies == 1
                && s.pair.reader_owed_rows == 0
                && s.pair.reader_pair_dead == 0
        });
        if !ok {
            wrong.push((wire_arm, c));
        }
    }
    assert!(
        wrong.is_empty(),
        "a mark under a proved card pair went more than once or stayed owed: {wrong:?}"
    );
}

/// TASK-842: what the writer saw of the reader's "typing".
#[derive(Debug)]
struct TypingRound {
    /// The writer's text reached the reader.
    arrived: bool,
    /// The reader's "typing" sent at its start, before the text, with no
    /// path to the writer at all: the scene time the writer was told.
    early: Option<u64>,
    /// The reader's read mark of the text was applied by the writer.
    read: bool,
    /// The reader's "typing" sent once its read mark was applied: how long
    /// after it the writer was told.
    after_ms: Option<u64>,
    /// The reader's rows owed to the writer at the end.
    owed_rows: usize,
}

/// TASK-842: the reader of [`Scene::ByCardOnly`] holds a path only to the
/// pair's rendezvous address of the writer, and only once something asked
/// for it. It sends "typing" twice: at its start, before anything was asked
/// about the writer, and once it read the writer's text and the read mark,
/// which asks for that path (`seek_owed_receipts`), was applied: the chat
/// is on screen and the reader writes back.
async fn typing_to_card(wire_arm: Wire) -> TypingRound {
    let scenario = scenario(Scene::ByCardOnly);
    let config_fn = move |_: NodeId| config(wire_arm);
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let writer = run.nodes[WRITER.0 as usize].dest_hash;
    let reader = run.nodes[READER.0 as usize].dest_hash;
    sleep_until(&run, FORGET_PATH_AT_MS).await;
    forget_path(&run, READER, writer);
    sleep_until(&run, READER_RESTART_AT_MS + 1_000).await;
    let typing = NodeCommand::SendTyping { peer_hash: writer };
    let reader_cmd = run.nodes[READER.0 as usize].cmd_tx.clone();
    reader_cmd.send(typing.clone()).await.expect("reader alive");
    if wire_arm == Wire::Secure {
        run.nodes[WRITER.0 as usize]
            .cmd_tx
            .send(NodeCommand::EstablishSecureSession { dest_hash: reader })
            .await
            .expect("writer alive");
    }
    let early = wait_for(&mut run, TEXT_AT_MS, |node, ev| match ev {
        NodeEvent::TypingReceived { .. } if node == WRITER => Some(()),
        _ => None,
    })
    .await
    .map(|(at_ms, ())| at_ms);
    sleep_until(&run, TEXT_AT_MS).await;
    run.nodes[WRITER.0 as usize]
        .cmd_tx
        .send(send_text(reader, "842"))
        .await
        .expect("writer alive");
    let arrived = wait_for(&mut run, TEXT_AT_MS + STEP_MS, |node, ev| match ev {
        NodeEvent::LxmfReceived { .. } if node == READER => Some(()),
        _ => None,
    })
    .await
    .is_some();
    let read_to_f64 = {
        let store = run.open_store(READER).expect("durable").expect("open");
        store.inbox_mark_peer_read(writer).expect("mark");
        store
            .inbox_max_lxmf_timestamp(writer)
            .expect("cursor")
            .unwrap_or(0.0)
    };
    reader_cmd
        .send(NodeCommand::SendReadReceipt {
            peer_hash: writer,
            read_to_f64,
        })
        .await
        .expect("reader alive");
    let read_ms = run.net.now_ms();
    let read = wait_for(&mut run, read_ms + STEP_MS, |node, ev| match ev {
        NodeEvent::ReadReceiptApplied { .. } if node == WRITER => Some(()),
        _ => None,
    })
    .await
    .is_some();
    let sent_ms = run.net.now_ms();
    reader_cmd.send(typing).await.expect("reader alive");
    let after_ms = wait_for(&mut run, sent_ms + STEP_MS, |node, ev| match ev {
        NodeEvent::TypingReceived { .. } if node == WRITER => Some(()),
        _ => None,
    })
    .await
    .map(|(at_ms, ())| at_ms - sent_ms);
    let owed_rows = run
        .open_store(READER)
        .expect("durable")
        .expect("open")
        .owed_service_ladders(&writer)
        .expect("owed rows")
        .len();
    run.shutdown().await;
    TypingRound {
        arrived,
        read,
        early,
        after_ms,
        owed_rows,
    }
}

/// TASK-842: "typing" reaches a contact known by card only, as the read
/// mark does (TASK-834): the path to the pair's rendezvous address is a
/// path. It stays volatile: no owed row, and with no path at all it is
/// dropped.
#[tokio::test(start_paused = true)]
async fn typing_reaches_a_contact_known_by_card_only() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for wire_arm in [Wire::Rendezvous, Wire::Secure] {
        let t = typing_to_card(wire_arm).await;
        println!("{wire_arm:?} (typing by card only): {t:?}");
        assert!(
            t.arrived && t.read,
            "execution: the writer's text and the reader's mark: {t:?}"
        );
        if t.after_ms.is_none_or(|ms| ms > STEP_MS) || t.early.is_some() || t.owed_rows != 0 {
            wrong.push((wire_arm, t));
        }
    }
    assert!(
        wrong.is_empty(),
        "typing to a contact known by card only: lost, owed, or sent with no path: {wrong:?}"
    );
}
