// SPDX-License-Identifier: Apache-2.0
//! TASK-696: where the bytes of a Resource part of a file go, at the BLE
//! Link MTU (500) and at the TCP one (4096).
//!
//! The scene of `file_resume_mtu_sim` without the restart: two nodes, one
//! edge, a file of two whole segments and a short one pulled to the end.
//! Every Resource part is taken off the wire as it was sent
//! ([`min_sim::SimNet::tap_wire`]) and read layer by layer:
//!
//! - **packet header**: what [`DataPacket::from_bytes`] parses before the
//!   token — flags, hops, `link_id`, context;
//! - **IFAC**: none on the wire. A frame parses whole as header + token; the
//!   budget only reserves [`IFAC_MIN_SIZE`] byte of the MTU for it, so a
//!   full part is one byte short of the MTU;
//! - **Link AEAD** (`min_crypto::link::seal_link`): flags byte, suite tag
//!   (`0x02`), 24 B nonce, 16 B Poly1305 tag;
//! - **Resource stream**: the rest, a slice of `prefix_random(4) ||
//!   segment header || sealed chunks` XORed with a keystream that adds no
//!   byte (`min_crypto::xor_resource_stream`).
//!
//! The stream cannot be opened here, so its layout is checked from the
//! outside: the last part of each segment on the wire is exactly as long as
//! `prefix + segment header + the sealed bytes of the segment` leaves over
//! whole parts. Any byte more per segment or per part (compression framing,
//! padding, a per-part field) would move that length.
//!
//! What the observation of TASK-693 called "≈341 B of the file in a part of
//! 499 B" is not a layer: a part carries ≈438 B of the file, and the rest of
//! the gap is parts sent twice. The receiver counts each second copy of a
//! part it asked again (`resource_rx_premature_after_*`), and the parts of
//! the file on the wire are exactly the parts the segments need plus those.
//! Why they were asked twice is told in the task file: in this simulator a
//! packet's delay depended only on its own length, so the sender's hashmap
//! update (shorter than a part) overtook the parts sent before it, and the
//! receiver asked again for the parts still in flight. TASK-705 made an
//! edge deliver in the order sent; on this lossless edge there are none.

#![allow(clippy::print_stdout)]

use std::collections::BTreeMap;
use std::time::Duration;

use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::file_pull::{segment_bytes, segment_count, SEGMENT_HEADER_LEN};
use min_node::{NodeCommand, NodeEvent};
use min_packet::mtu::{link_mdu_for, IFAC_MIN_SIZE};
use min_packet::resource::RANDOM_HASH_SIZE;
use min_packet::DataPacket;
use min_packet::LINK_ID_LEN;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PktCtx, Scenario,
    ScheduledAction, ScheduledEvent, SpawnArgs, Topology, Workload,
};
use min_store::files::sealed_file_path;
use min_transport::interface_kind::{BLE_LINK_MTU, TCP_LINK_MTU};

const MIB: u64 = 1 << 20;

/// The moment the file goes: announces have converged by then.
const SEND_AT_MS: u64 = 15_000;

/// Two whole segments and a short third one.
const FILE_BYTES: u64 = 2 * MIB + 777;

/// The Link AEAD on a part, as `min_crypto::link::seal_link` writes it.
const LINK_FLAGS_LEN: usize = 1;
const SUITE_TAG_LEN: usize = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// `min_crypto::suite`: XChaCha20-Poly1305 under the PQ-hybrid Link key.
/// A literal on purpose: the test reads the wire, not the constant.
const SUITE_XCHACHA_PQ: u8 = 0x02;

/// The nodes run as the app does (TASK-592), as in `file_pull_sim`.
fn config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c.outbox.tick_interval_secs = 1;
    c
}

/// A wire: the Link settles at the TCP MTU.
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

/// A narrow radio without loss: the Link settles at the Reticulum floor,
/// as on BLE (`LinkModel::link_mtu_ceiling`).
fn narrow_link() -> LinkModel {
    LinkModel {
        bandwidth_bps: 900_000,
        ..wired_link()
    }
}

fn scenario(link: LinkModel) -> Scenario {
    let (from, to) = (NodeId(0), NodeId(1));
    Scenario {
        seed: 696,
        nodes: 2,
        topology: Topology::Line,
        default_link: link,
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
            action: ScheduledAction::SendFile {
                who: from,
                to,
                bytes: FILE_BYTES,
            },
        }],
        medium: None,
        propagation: None,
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
    }
}

/// One Resource part read off the wire, layer by layer.
#[derive(Debug, Clone, Copy)]
struct Part {
    link_id: [u8; LINK_ID_LEN],
    wire: usize,
    header: usize,
    ifac: usize,
    aead: usize,
    stream: usize,
}

/// Split one tapped Resource part into its layers; the layers sum to its length.
fn decompose(frame: &[u8]) -> Part {
    let pkt = DataPacket::from_bytes(frame).expect("a Resource part parses as a data packet");
    let link_id = *pkt.target.as_link().expect("a Resource part rides a Link");
    let token = &pkt.encrypted_token;
    let header = frame.len() - token.len();
    // Header and token cover the frame: nothing on the wire is an IFAC.
    let ifac = frame.len() - header - token.len();
    assert_eq!(
        token[LINK_FLAGS_LEN], SUITE_XCHACHA_PQ,
        "the suite tag follows the Link flags byte"
    );
    let aead = LINK_FLAGS_LEN + SUITE_TAG_LEN + NONCE_LEN + TAG_LEN;
    let stream = token.len() - aead;
    let part = Part {
        link_id,
        wire: frame.len(),
        header,
        ifac,
        aead,
        stream,
    };
    assert_eq!(
        part.header + part.ifac + part.aead + part.stream,
        part.wire,
        "layers of {part:?}"
    );
    part
}

/// What one pull put on the wire, and what it was made of.
#[derive(Debug)]
struct Pull {
    mtu: u32,
    /// Every Resource part transmission on the pull's Link.
    parts: Vec<Part>,
    /// Stream bytes of each segment's Resource: prefix + header + sealed.
    segment_streams: Vec<u64>,
    /// Parts the segments need, each sent once.
    needed: u64,
    /// Second copies of a part the receiver asked again.
    second_copies: u64,
    /// Parts on the pull's Link that belong to no segment: the Link's own
    /// Resources (its PQ upgrade).
    other: u64,
    /// Parts on every other Link (the message's), which carries no file:
    /// what a Link's own Resources cost, for scale against `other`.
    message_link: u64,
}

async fn pull_over(link: LinkModel, mtu: u32) -> Pull {
    let (from, to) = (NodeId(0), NodeId(1));
    let scenario = scenario(link);
    let config_fn = |_: NodeId| config();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    run.net.tap_wire();
    let mut file_id = None;
    let drive = async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("the run's events closed");
            let NodeEvent::FileTransfer {
                file_id: id,
                status,
            } = ev
            else {
                continue;
            };
            assert_eq!(node, to, "only the recipient pulls: {status:?}");
            file_id = Some(id);
            match status {
                FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                    run.nodes[to.0 as usize]
                        .cmd_tx
                        .send(NodeCommand::FileDownload {
                            file_id: id,
                            accept_slow: true,
                        })
                        .await
                        .expect("recipient alive");
                }
                FileTransferStatus::Done => break,
                FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(3_600), drive)
        .await
        .expect("the file is done before the deadline");
    let file_id = file_id.expect("the recipient was told of the file");

    // The file layer from the sender's own disk: the bytes each segment
    // serves are the range `serve` reads (`node::file_pull::read_segment`).
    let store = run.open_store(from).expect("durable").expect("open");
    let info = store.file_info(&file_id).unwrap().expect("own file");
    assert_eq!(info.size, FILE_BYTES);
    let sealed_on_disk = std::fs::metadata(sealed_file_path(&store.files_dir().unwrap(), &file_id))
        .expect("sealed file")
        .len();
    let segments = segment_count(info.size, info.chunk_len);
    let segment_streams: Vec<u64> = (0..segments)
        .map(|s| {
            let r = segment_bytes(info.size, info.chunk_len, s).expect("segment");
            RANDOM_HASH_SIZE as u64 + SEGMENT_HEADER_LEN as u64 + (r.end - r.start)
        })
        .collect();
    let last = segment_bytes(info.size, info.chunk_len, segments - 1).expect("last");
    assert_eq!(
        last.end, sealed_on_disk,
        "the segments cover the sealed file"
    );

    let rx = run.nodes[to.0 as usize].metrics.snapshot();
    let wire = run.net.tapped_wire();
    run.shutdown().await;

    let all: Vec<Part> = wire
        .iter()
        .filter(|(ctx, _)| *ctx == PktCtx::ResourcePart)
        .map(|(_, frame)| decompose(frame))
        .collect();
    // The pull's Link carries the most parts by far.
    let mut by_link: BTreeMap<[u8; LINK_ID_LEN], u64> = BTreeMap::new();
    for p in &all {
        *by_link.entry(p.link_id).or_default() += 1;
    }
    let pull_link = by_link
        .iter()
        .max_by_key(|(_, n)| **n)
        .map(|(id, _)| *id)
        .expect("parts on the wire");
    let message_link = by_link
        .iter()
        .filter(|(id, _)| **id != pull_link)
        .map(|(_, n)| *n)
        .sum();
    let parts: Vec<Part> = all.into_iter().filter(|p| p.link_id == pull_link).collect();

    let sdu = link_mdu_for(mtu as usize) as u64;
    let needed = segment_streams.iter().map(|s| s.div_ceil(sdu)).sum::<u64>();
    let second_copies =
        rx.resource_rx_premature_after_timeout + rx.resource_rx_premature_after_progress;
    let total = parts.len() as u64;
    assert!(
        total >= needed + second_copies,
        "{total} parts on the pull's Link, {needed} needed and {second_copies} second copies"
    );
    let other = total - needed - second_copies;

    // The last part of each segment is as long as the segment's stream
    // leaves over whole parts: the stream is prefix + header + sealed,
    // nothing more per segment or per part.
    let mut short: BTreeMap<u64, u64> = BTreeMap::new();
    for p in &parts {
        *short.entry(p.stream as u64).or_default() += 1;
    }
    for (s, stream) in segment_streams.iter().enumerate() {
        let tail = stream - (stream.div_ceil(sdu) - 1) * sdu;
        assert!(
            short.contains_key(&tail),
            "segment {s}: its last part carries {tail} B of stream, none on the wire: {short:?}"
        );
    }
    Pull {
        mtu,
        parts,
        segment_streams,
        needed,
        second_copies,
        other,
        message_link,
    }
}

/// Print one MTU's row and check its layers; returns file bytes per part
/// on the wire.
fn report(p: &Pull) -> f64 {
    let full = p.parts.iter().max_by_key(|x| x.wire).expect("a part");
    let mtu = p.mtu as usize;
    assert_eq!(
        full.stream,
        link_mdu_for(mtu),
        "a full part carries the Link MDU"
    );
    assert_eq!(
        full.wire + IFAC_MIN_SIZE,
        mtu,
        "a full part leaves only the IFAC reserve of the MTU"
    );
    assert_eq!(full.ifac, 0, "no IFAC on the wire");
    let stream: u64 = p.segment_streams.iter().sum();
    let framing = stream - FILE_BYTES;
    let per_needed = FILE_BYTES as f64 / p.needed as f64;
    let on_wire = p.needed + p.second_copies + p.other;
    let per_sent = FILE_BYTES as f64 / on_wire as f64;
    let wire_bytes: u64 = p.parts.iter().map(|x| x.wire as u64).sum();
    println!(
        "MTU {mtu}: full part {} B = header {} + IFAC {} + Link AEAD {} \
         (flags {LINK_FLAGS_LEN}, suite {SUITE_TAG_LEN}, nonce {NONCE_LEN}, tag {TAG_LEN}) \
         + stream {}; unused IFAC reserve {IFAC_MIN_SIZE}",
        full.wire, full.header, full.ifac, full.aead, full.stream
    );
    println!(
        "MTU {mtu}: {} segments, stream {stream} B for {FILE_BYTES} B of file \
         (prefix + segment header + chunk tags = {framing} B, {:.3} %); \
         {} parts needed, {per_needed:.1} B of file each",
        p.segment_streams.len(),
        framing as f64 * 100.0 / FILE_BYTES as f64,
        p.needed
    );
    println!(
        "MTU {mtu}: on the wire {on_wire} parts = {} needed + {} second copies + {} other \
         (the message Link: {}), {wire_bytes} B; {per_sent:.1} B of file per part sent; \
         {:.3} B of wire per B of file",
        p.needed,
        p.second_copies,
        p.other,
        p.message_link,
        wire_bytes as f64 / FILE_BYTES as f64
    );
    // The gap between the parts needed and the parts sent is the second
    // copies, not something the count does not name: what is left is the
    // Link's own Resources, as many as a Link without a file carries.
    assert!(
        p.other <= p.message_link,
        "{} parts on the pull's Link are neither the file nor its second copies; \
         a Link without a file carries {}",
        p.other,
        p.message_link
    );
    // The file layer costs a fraction of a percent: a part needed carries
    // all but that fraction of its stream as file.
    assert!(
        framing * 1_000 < FILE_BYTES,
        "file layer {framing} B on {FILE_BYTES} B"
    );
    assert!(
        per_needed > 0.99 * full.stream as f64,
        "{per_needed:.1} B of file per part needed, stream {} B",
        full.stream
    );
    per_sent
}

/// AC#1: a part at MTU 500 and at 4096, split by layer, sums to its length,
/// and the file's parts on the wire are the parts its segments need plus
/// the second copies the receiver counted.
#[tokio::test(start_paused = true)]
async fn a_ble_part_spends_its_bytes_on_the_file() {
    let ble = pull_over(narrow_link(), BLE_LINK_MTU).await;
    let tcp = pull_over(wired_link(), TCP_LINK_MTU).await;
    let ble_sent = report(&ble);
    let tcp_sent = report(&tcp);
    // TASK-705: an edge without loss delivers in the order sent, so the
    // hashmap update comes after the parts of its round and nothing is
    // asked twice.
    for p in [&ble, &tcp] {
        assert_eq!(
            p.second_copies, 0,
            "MTU {}: second copies on a lossless edge",
            p.mtu
        );
    }
    println!(
        "file per part sent: {ble_sent:.1} B at {BLE_LINK_MTU}, {tcp_sent:.1} B at {TCP_LINK_MTU}"
    );
}
