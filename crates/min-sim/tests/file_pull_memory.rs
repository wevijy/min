// SPDX-License-Identifier: Apache-2.0
//! TASK-333 acceptance #3: the heap a pull needs is bounded by the segments in
//! flight, not by the file.
//!
//! One process, one counting allocator, two runs of the same two-node scene
//! that differ only in the file size. Each run's peak is taken over the heap
//! it started with, so the scene's own cost (nodes, stores, crypto) is in both
//! and cancels out; what is left is what grows with the file. Both nodes are
//! in the process, so the sender's reads are counted too.

// `unsafe` here is the mandatory form of `GlobalAlloc`; without it the
// allocator cannot be hooked up. Waived for the whole file: every site is the
// same implementation of one trait.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction,
    ScheduledEvent, SpawnArgs, Topology, Workload,
};

/// TASK-420: plaintext bytes of a whole segment, at the chunk the harness
/// seals with (`min_crypto::file_seal::FILE_CHUNK_LEN`, 64 KiB; min-sim does
/// not depend on min-crypto). Progress of a written segment ends on a
/// multiple of it; progress told while a segment crosses never does.
const SEGMENT_PLAIN: u64 = min_node::file_pull::SEGMENT_CHUNKS * 64 * 1024;

/// Counting allocator that keeps the high-water mark of the bytes held.
struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let held = HELD.fetch_add(l.size(), Ordering::Relaxed) + l.size();
        PEAK.fetch_max(held, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        HELD.fetch_sub(l.size(), Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Counting = Counting;

const MIB: u64 = 1 << 20;

/// The heap a run of a `bytes` file adds at its peak over where it started.
fn peak_growth_of_a_pull(bytes: u64) -> usize {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    let start = HELD.load(Ordering::Relaxed);
    PEAK.store(start, Ordering::Relaxed);
    runtime.block_on(pull(bytes));
    drop(runtime);
    PEAK.load(Ordering::Relaxed) - start
}

async fn pull(bytes: u64) {
    let (from, to) = (NodeId(0), NodeId(1));
    let scenario = Scenario {
        seed: 333,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel {
            latency_ms: 10,
            bandwidth_bps: 10_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        },
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: 15_000,
            action: ScheduledAction::SendFile {
                who: from,
                to,
                bytes,
            },
        }],
        medium: None,
        propagation: None,
        // TASK-592: contacts made through a card, as in the app.
        known_peers: vec![
            KnownPeer {
                who: from,
                peer: to,
            },
            KnownPeer {
                who: to,
                peer: from,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |_: NodeId| {
        let mut c = Config::default();
        c.announce.self_interval_secs = 1;
        c.outbox.tick_interval_secs = 1;
        c
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let mut segments = 0;
    let drive = async {
        loop {
            let (_, _, ev) = run.next_event().await.expect("events");
            let NodeEvent::FileTransfer { file_id, status } = ev else {
                continue;
            };
            match status {
                FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                    run.nodes[to.0 as usize]
                        .cmd_tx
                        .send(NodeCommand::FileDownload {
                            file_id,
                            accept_slow: true,
                        })
                        .await
                        .expect("recipient alive");
                }
                // TASK-420: a try starting, waiting for a slot or retried by
                // the pull itself, and a segment still crossing, are not a
                // segment written.
                FileTransferStatus::Connecting { .. }
                | FileTransferStatus::Queued { .. }
                | FileTransferStatus::Waiting { .. } => {}
                FileTransferStatus::Progress { received, .. } if received % SEGMENT_PLAIN == 0 => {
                    segments += 1
                }
                FileTransferStatus::Progress { .. } => {}
                FileTransferStatus::Done => break,
                FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(3_600), drive)
        .await
        .expect("the file is done before the deadline");
    assert!(segments > 1, "the file went in segments: {segments}");
    run.shutdown().await;
}

#[test]
fn the_heap_of_a_pull_does_not_grow_with_the_file() {
    let small = 8 * MIB;
    let large = 40 * MIB;
    let at_small = peak_growth_of_a_pull(small);
    let at_large = peak_growth_of_a_pull(large);
    let file_growth = (large - small) as usize;
    let heap_growth = at_large.saturating_sub(at_small);
    // The bound is a quarter of what the file grew by: a pull that held the
    // file, or a fraction of it per segment written, would not pass it.
    assert!(
        heap_growth < file_growth / 4,
        "the peak grew by {heap_growth} B while the file grew by {file_growth} B \
         ({at_small} B over start at {small} B, {at_large} B at {large} B)"
    );
}
