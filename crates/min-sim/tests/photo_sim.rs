// SPDX-License-Identifier: Apache-2.0
//! TASK-402: the full profile photo, pulled by a contact of a pair.
//!
//! - `photo_pulled_once_per_version` (AC#3): A and B are contacts of a pair
//!   over a lossless Bluetooth edge. A sets photo P1; B gets it once its
//!   pair session is up. A's status changes, so A tells B its profile and
//!   the same photo version again: B pulls nothing. A sets P2: B pulls it.
//!   B is told P1, then P2, and nothing more.
//! - `photo_only_to_paired_contacts` (AC#5): a raw neighbour C, no
//!   contact of A, raises a Link to A's permanent address and asks for A's
//!   photo by its exact version: A answers nothing on that Link, while the
//!   Link itself is alive (control: the keepalive is echoed).
//! - `explore_photo_bytes` (`--run-ignored only`): the bytes one pull costs
//!   on the air, and what the version beside the profile costs.
//! - `large_photo_pulled_only_on_request_once_per_version` (TASK-830): the
//!   large photo (opened full screen) leaves A only when B asks for it,
//!   once per version, and a new version's large photo again only on a tap.
//! - `large_photo_only_to_paired_contacts` (TASK-830): a stranger asking for
//!   the large photo gets nothing; the contact gets it (control).
//! - `explore_large_photo_bytes` (`--run-ignored only`): what one tap costs
//!   on the air.
//!
//! AC#4 (not over a LoRa-only path) has no test: the node cannot tell such
//! a path (`node::photo` module docs).

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PktCtx, Scenario,
    ScheduledAction, ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};
use min_transport::{IncomingPacket, InterfaceKind, Transport, TransportEvent};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// When A's text to B goes out, raising the pair's session.
const TEXT_AT_MS: u64 = 5_000;
/// Virtual time given to one step of the scene.
const STEP: Duration = Duration::from_secs(60);

/// A Bluetooth edge without loss.
fn radio() -> LinkModel {
    LinkModel {
        latency_ms: 30,
        bandwidth_bps: 700_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn config(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.personal = false;
    c
}

/// A photo of `len` bytes. A JPEG or WebP does not compress, so neither
/// do these: xorshift bytes from `seed`, so the Resource carries them whole.
fn photo(seed: u8, len: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15_u64 ^ u64::from(seed);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A and B, contacts of a pair, and A's text to B at [`TEXT_AT_MS`].
fn pair_scene() -> Scenario {
    Scenario {
        seed: 402,
        nodes: 2,
        topology: Topology::Line,
        default_link: radio(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: TEXT_AT_MS,
            action: ScheduledAction::Send {
                who: A,
                to: B,
                payload_bytes: 64,
            },
        }],
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// Pump the run's events for `span`.
async fn pump(run: &mut SimRun, span: Duration, seen: &mut Vec<(NodeId, NodeEvent)>) {
    let _ = tokio::time::timeout(span, async {
        while let Some((node, _, ev)) = run.next_event().await {
            seen.push((node, ev));
        }
    })
    .await;
}

/// The photos B was told of A, in order.
fn photos_at_b(seen: &[(NodeId, NodeEvent)], a: [u8; ADDRESS_LEN]) -> Vec<Vec<u8>> {
    seen.iter()
        .filter_map(|(node, ev)| match ev {
            NodeEvent::ContactPhoto { peer_hash, photo } if *node == B && *peer_hash == a => {
                Some(photo.clone())
            }
            _ => None,
        })
        .collect()
}

async fn command(run: &SimRun, who: NodeId, cmd: NodeCommand) {
    run.nodes[who.0 as usize]
        .cmd_tx
        .send(cmd)
        .await
        .expect("command accepted");
}

/// TASK-402 AC#3: a contact pulls each version of the photo once.
#[tokio::test(start_paused = true)]
async fn photo_pulled_once_per_version() {
    let scenario = pair_scene();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    let a = run.nodes[A.0 as usize].dest_hash;
    let (p1, p2) = (photo(1, 12_000), photo(2, 9_000));
    command(
        &run,
        A,
        NodeCommand::SetProfilePhoto {
            photo: Some(p1.clone()),
            large: None,
        },
    )
    .await;
    let mut seen = Vec::new();
    pump(&mut run, STEP, &mut seen).await;
    let first = photos_at_b(&seen, a);
    // The profile and the same version again.
    command(
        &run,
        A,
        NodeCommand::SetProfileStatus {
            status: "в дороге".to_owned(),
        },
    )
    .await;
    pump(&mut run, STEP, &mut seen).await;
    let profiles_at_b = seen
        .iter()
        .filter(|(n, e)| *n == B && matches!(e, NodeEvent::ProfileReceived { .. }))
        .count();
    let after_same = photos_at_b(&seen, a);
    command(
        &run,
        A,
        NodeCommand::SetProfilePhoto {
            photo: Some(p2.clone()),
            large: None,
        },
    )
    .await;
    pump(&mut run, STEP, &mut seen).await;
    let all = photos_at_b(&seen, a);
    run.shutdown().await;
    assert_eq!(
        first,
        vec![p1.clone()],
        "B did not get the first photo once"
    );
    assert!(
        profiles_at_b >= 2,
        "the profile must reach B again, or the scene tests nothing: {profiles_at_b}"
    );
    assert_eq!(after_same.len(), 1, "the same version was pulled again");
    assert_eq!(all, vec![p1, p2], "the second version did not arrive once");
}

/// The raw neighbour's Link to `dest` under `key`: the request, the proof,
/// the round trip. The Link's id and key.
async fn raw_link(
    probe: &mut min_sim::SimInterface,
    to: min_transport::TransportAddr,
    dest: [u8; ADDRESS_LEN],
    key: [u8; 64],
) -> ([u8; 16], [u8; 64]) {
    let built = min_node::link::initiator::build_direct_link_request(dest, key);
    probe
        .send_to(to, built.lr.to_bytes())
        .await
        .expect("link request sent");
    let lp = tokio::time::timeout(STEP, async {
        loop {
            let Some(TransportEvent::Packet { packet, .. }) = probe.recv().await else {
                continue;
            };
            if let IncomingPacket::LinkProof(lp) = *packet {
                if lp.link_id == built.pending.expected_link_id {
                    return lp;
                }
            }
        }
    })
    .await
    .expect("A proves the Link");
    let link_key = min_node::link::initiator::complete_initiated_link(&built.pending, &lp)
        .expect("the proof is A's");
    let rtt = min_node::link::state::build_lrrtt_packet(lp.link_id, &link_key, 0.06);
    probe.send_to(to, rtt.to_bytes()).await.expect("rtt sent");
    (lp.link_id, link_key)
}

/// TASK-402 AC#5: the photo goes to contacts of a pair only. A stranger
/// with a live Link to A, asking for the exact version, gets nothing.
#[tokio::test(start_paused = true)]
async fn photo_only_to_paired_contacts() {
    let scenario = pair_scene();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &|id| {
            let mut c = config(id);
            // A stranger reaches A on its permanent address.
            c.announce.answers_permanent = true;
            c
        },
    })
    .expect("spawn");
    let a = run.nodes[A.0 as usize].dest_hash;
    let a_key = run.nodes[A.0 as usize].identity().public_bytes();
    let p1 = photo(1, 12_000);
    command(
        &run,
        A,
        NodeCommand::SetProfilePhoto {
            photo: Some(p1.clone()),
            large: None,
        },
    )
    .await;
    let mut seen = Vec::new();
    pump(&mut run, STEP, &mut seen).await;
    let (echoes, resources) = stranger_asks(&mut run, a, a_key, version_hash(&p1).to_vec()).await;
    pump(&mut run, Duration::from_secs(1), &mut seen).await;
    let b_got = photos_at_b(&seen, a);
    run.shutdown().await;
    assert_eq!(
        echoes, 1,
        "the stranger's Link must be alive, or the scene tests nothing"
    );
    assert_eq!(b_got, vec![p1], "the contact must get the photo (control)");
    assert_eq!(resources, 0, "A served its photo to a stranger");
}

/// The version hash of `photo`, as `min:photo` names it.
fn version_hash(photo: &[u8]) -> [u8; 16] {
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&min_identity::full_hash(photo)[..16]);
    hash
}

/// A raw neighbour, no contact of A, raises a Link to A's permanent
/// address and asks `min:photo` with `data`. The keepalives A echoes on
/// that Link and the Resources it offers there.
async fn stranger_asks(
    run: &mut SimRun,
    a: [u8; ADDRESS_LEN],
    a_key: [u8; 64],
    data: Vec<u8>,
) -> (usize, usize) {
    let (probe_id, mut probe) = run.net.add_node();
    run.net
        .connect_via(A, probe_id, radio(), InterfaceKind::Ble);
    let a_addr = loop {
        match probe.recv().await.expect("the probe hears A") {
            TransportEvent::Packet { from, .. } => break from,
            _ => continue,
        }
    };
    let (link_id, link_key) = raw_link(&mut probe, a_addr, a, a_key).await;
    let ping = min_node::link::state::build_keepalive_packet(link_id, &link_key);
    probe.send_to(a_addr, ping.to_bytes()).await.expect("ping");
    let (ask, _) = min_node::link::state::build_request_packet(
        link_id,
        &link_key,
        min_node::link::state::LinkRole::Initiator.tx_dir(),
        1.0,
        min_packet::request::truncated_hash(b"min:photo"),
        Some(data),
    );
    probe.send_to(a_addr, ask.to_bytes()).await.expect("ask");
    let (mut echoes, mut resources) = (0, 0);
    let _ = tokio::time::timeout(STEP, async {
        while let Some(ev) = probe.recv().await {
            let TransportEvent::Packet { packet, .. } = ev else {
                continue;
            };
            let IncomingPacket::Data(d) = *packet else {
                continue;
            };
            if d.target.as_link() != Some(&link_id) {
                continue;
            }
            match d.context {
                min_packet::CONTEXT_KEEPALIVE => echoes += 1,
                c if c == min_packet::resource::RESOURCE_ADV_CONTEXT => resources += 1,
                _ => {}
            }
        }
    })
    .await;
    (echoes, resources)
}

/// The large photos B was told of A, with the version each belongs to.
fn large_at_b(seen: &[(NodeId, NodeEvent)], a: [u8; ADDRESS_LEN]) -> Vec<([u8; 16], Vec<u8>)> {
    seen.iter()
        .filter_map(|(node, ev)| match ev {
            NodeEvent::ContactPhotoLarge {
                peer_hash,
                version,
                photo,
            } if *node == B && *peer_hash == a => Some((*version, photo.clone())),
            _ => None,
        })
        .collect()
}

/// Bytes `who` put on the air from the tap's `from`-th transmission on.
fn sent_by(run: &SimRun, who: NodeId, from: usize) -> usize {
    run.net
        .tapped_wire_from()
        .iter()
        .skip(from)
        .filter(|(n, _, _)| *n == who)
        .map(|(_, _, w)| w.len())
        .sum()
}

/// The large photo of the scenes: incompressible, as a JPEG or WebP is.
const LARGE_LEN: usize = 60_000;

/// TASK-830: the large photo is pulled only when B asks for it (a tap), and
/// once per version: a second tap while the first is out and a third after
/// it arrived pull nothing. A new photo brings its full photo by itself and
/// its large one again only on a tap.
#[tokio::test(start_paused = true)]
async fn large_photo_pulled_only_on_request_once_per_version() {
    let scenario = pair_scene();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    run.net.tap_wire();
    let a = run.nodes[A.0 as usize].dest_hash;
    let (p1, l1) = (photo(1, 12_000), photo(11, LARGE_LEN));
    let (p2, l2) = (photo(2, 9_000), photo(12, LARGE_LEN));
    let want = NodeCommand::WantContactPhotoLarge { peer_hash: a };
    command(
        &run,
        A,
        NodeCommand::SetProfilePhoto {
            photo: Some(p1.clone()),
            large: Some(l1.clone()),
        },
    )
    .await;
    let mut seen = Vec::new();
    pump(&mut run, STEP, &mut seen).await;
    let a_sent_untapped = sent_by(&run, A, 0);
    let full_first = photos_at_b(&seen, a);
    let large_untapped = large_at_b(&seen, a).len();
    // Two taps, the second while the first is out.
    command(&run, B, want.clone()).await;
    command(&run, B, want.clone()).await;
    pump(&mut run, STEP, &mut seen).await;
    let after_taps = large_at_b(&seen, a);
    let mark = run.net.tapped_wire_from().len();
    command(&run, B, want.clone()).await;
    pump(&mut run, STEP, &mut seen).await;
    let a_sent_third = sent_by(&run, A, mark);
    let after_third = large_at_b(&seen, a).len();
    command(
        &run,
        A,
        NodeCommand::SetProfilePhoto {
            photo: Some(p2.clone()),
            large: Some(l2.clone()),
        },
    )
    .await;
    pump(&mut run, STEP, &mut seen).await;
    let full_second = photos_at_b(&seen, a);
    let large_untapped_second = large_at_b(&seen, a).len();
    command(&run, B, want).await;
    pump(&mut run, STEP, &mut seen).await;
    let all = large_at_b(&seen, a);
    run.shutdown().await;
    assert_eq!(
        full_first,
        vec![p1.clone()],
        "the full photo must come by itself (control)"
    );
    assert_eq!(large_untapped, 0, "B got the large photo with no tap");
    assert!(
        a_sent_untapped < LARGE_LEN,
        "A put {a_sent_untapped} B on the air with no tap: the large photo went out unasked"
    );
    assert_eq!(
        after_taps,
        vec![(version_hash(&p1), l1.clone())],
        "two taps must bring the large photo once"
    );
    assert_eq!(after_third, 1, "a tap after it arrived pulled it again");
    assert!(
        a_sent_third < LARGE_LEN,
        "A put {a_sent_third} B on the air for a tap on a large photo B holds"
    );
    assert_eq!(
        full_second,
        vec![p1.clone(), p2.clone()],
        "the new full photo must come by itself (control)"
    );
    assert_eq!(
        large_untapped_second, 1,
        "the new large photo came with no tap"
    );
    assert_eq!(
        all,
        vec![(version_hash(&p1), l1), (version_hash(&p2), l2)],
        "the new large photo must come on a tap, once"
    );
}

/// TASK-830: the large photo goes to contacts of a pair only, as the full
/// one: a stranger asking for it by the exact version gets nothing, while
/// the contact B gets it on a tap (control).
#[tokio::test(start_paused = true)]
async fn large_photo_only_to_paired_contacts() {
    let scenario = pair_scene();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &|id| {
            let mut c = config(id);
            c.announce.answers_permanent = true;
            c
        },
    })
    .expect("spawn");
    let a = run.nodes[A.0 as usize].dest_hash;
    let a_key = run.nodes[A.0 as usize].identity().public_bytes();
    let (p1, l1) = (photo(1, 12_000), photo(11, LARGE_LEN));
    command(
        &run,
        A,
        NodeCommand::SetProfilePhoto {
            photo: Some(p1.clone()),
            large: Some(l1.clone()),
        },
    )
    .await;
    let mut seen = Vec::new();
    pump(&mut run, STEP, &mut seen).await;
    command(&run, B, NodeCommand::WantContactPhotoLarge { peer_hash: a }).await;
    let mut ask = version_hash(&p1).to_vec();
    ask.push(0x01);
    let (echoes, resources) = stranger_asks(&mut run, a, a_key, ask).await;
    pump(&mut run, Duration::from_secs(1), &mut seen).await;
    let b_large = large_at_b(&seen, a);
    run.shutdown().await;
    assert_eq!(
        echoes, 1,
        "the stranger's Link must be alive, or the scene tests nothing"
    );
    assert_eq!(
        b_large,
        vec![(version_hash(&p1), l1)],
        "the contact must get the large photo (control)"
    );
    assert_eq!(resources, 0, "A served its large photo to a stranger");
}

/// TASK-402: what the photo costs on the air — the pull of one version,
/// and the version beside the profile — arm with a photo and without.
#[tokio::test(start_paused = true)]
#[ignore = "measurement, run by hand"]
#[allow(clippy::print_stdout)]
async fn explore_photo_bytes() {
    for with_photo in [false, true] {
        let scenario = pair_scene();
        let mut run = spawn_scenario(SpawnArgs {
            scenario: &scenario,
            config_fn: &config,
        })
        .expect("spawn");
        run.net.tap_wire();
        if with_photo {
            command(
                &run,
                A,
                NodeCommand::SetProfilePhoto {
                    photo: Some(photo(1, 13_698)),
                    large: None,
                },
            )
            .await;
        }
        let mut seen = Vec::new();
        pump(&mut run, STEP, &mut seen).await;
        let wire = run.net.tapped_wire();
        let mut by_ctx = std::collections::BTreeMap::<String, (usize, usize)>::new();
        for (ctx, w) in &wire {
            let e = by_ctx.entry(format!("{ctx:?}")).or_default();
            e.0 += 1;
            e.1 += w.len();
        }
        let total: usize = wire.iter().map(|(_, w)| w.len()).sum();
        let a = run.nodes[A.0 as usize].dest_hash;
        let got = photos_at_b(&seen, a).len();
        run.shutdown().await;
        println!(
            "PHOTO {with_photo}: total {total} B in {} packets, photos at B {got}",
            wire.len()
        );
        for (ctx, (n, b)) in by_ctx {
            println!("  {ctx}: {n} packets, {b} B");
        }
        let _ = PktCtx::Nearby;
    }
}

/// TASK-830: what one tap on the avatar costs on the air — the pull of the
/// large photo — after the full photo is in place.
#[tokio::test(start_paused = true)]
#[ignore = "measurement, run by hand"]
#[allow(clippy::print_stdout)]
async fn explore_large_photo_bytes() {
    let large_len: usize = std::env::var("LARGE_LEN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(LARGE_LEN);
    let scenario = pair_scene();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    run.net.tap_wire();
    let a = run.nodes[A.0 as usize].dest_hash;
    command(
        &run,
        A,
        NodeCommand::SetProfilePhoto {
            photo: Some(photo(1, 13_698)),
            large: Some(photo(11, large_len)),
        },
    )
    .await;
    let mut seen = Vec::new();
    pump(&mut run, STEP, &mut seen).await;
    let mark = run.net.tapped_wire_from().len();
    command(&run, B, NodeCommand::WantContactPhotoLarge { peer_hash: a }).await;
    pump(&mut run, STEP, &mut seen).await;
    let wire = run.net.tapped_wire_from();
    let got = large_at_b(&seen, a).len();
    run.shutdown().await;
    let mut by_ctx = std::collections::BTreeMap::<String, (usize, usize)>::new();
    for (who, ctx, w) in wire.iter().skip(mark) {
        let e = by_ctx.entry(format!("{who:?} {ctx:?}")).or_default();
        e.0 += 1;
        e.1 += w.len();
    }
    let total: usize = wire.iter().skip(mark).map(|(_, _, w)| w.len()).sum();
    println!(
        "LARGE {large_len} B: tap costs {total} B in {} packets, large photos at B {got}",
        wire.len() - mark
    );
    for (ctx, (n, b)) in by_ctx {
        println!("  {ctx}: {n} packets, {b} B");
    }
}
