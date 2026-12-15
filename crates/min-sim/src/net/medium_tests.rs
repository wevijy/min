// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::interface::SimInterface;

/// A frame of arbitrary bytes. The medium layer (air, queue, collisions) counts
/// them BEFORE the packet is parsed, so a valid wire format is not needed here: on
/// delivery such a frame becomes `ParseDrop`, which is immaterial for capacity checks.
/// This way the test does not pull a dependency on `min-packet` and does not
/// pay for generating PQ keys.
fn frame(len: usize) -> Vec<u8> {
    vec![0xA5; len]
}

/// Edges are `LinkModel::ideal()` deliberately: these tests check the MEDIUM, and
/// a loss roll on a radio link (BLE gives ~21% at 2 KB) would mask
/// collisions with random drops. Air time is still taken from
/// [`MediumModel`], not from `LinkModel::bandwidth_bps`.
fn clean_link() -> LinkModel {
    LinkModel::ideal()
}

/// Star network with the medium enabled. The interfaces are returned so that
/// `drop` does not discard them — otherwise the addressees' inboxes would close.
fn star_net(medium: MediumModel, leaves: u32) -> (SimNet, NodeId, Vec<NodeId>, Vec<SimInterface>) {
    let net = SimNet::new(1);
    net.set_medium(medium);
    let mut ifaces = Vec::new();
    let (hub, hub_iface) = net.add_node();
    ifaces.push(hub_iface);
    let mut leaf_ids = Vec::new();
    for _ in 0..leaves {
        let (leaf, iface) = net.add_node();
        ifaces.push(iface);
        net.connect(hub, leaf, clean_link());
        leaf_ids.push(leaf);
    }
    (net, hub, leaf_ids, ifaces)
}

/// The model MUST be able to DEGRADE. Before P1 an offered load of any
/// magnitude went through silently, which is exactly why the capacity figures were
/// falsely optimistic. Here an overload must hit the queue and push out part of the
/// frames as a visible loss.
#[tokio::test(start_paused = true)]
async fn offered_load_above_capacity_drops_tail_and_carries_less() {
    let mut model = MediumModel::preset_ble();
    model.queue_depth = 4;
    let (net, hub, _leaves, _ifaces) = star_net(model, 1);

    // 40 frames in a row without a single await: the transmitter does not manage
    // to push out even one, and the queue overflows on the fifth.
    for _ in 0..40 {
        net.broadcast(hub, None, frame(512)).await;
    }
    tokio::time::sleep(Duration::from_secs(30)).await;

    let report = net.medium_report().expect("medium enabled");
    assert_eq!(report.offered_frames, 40);
    assert_eq!(report.tx_frames, 4, "exactly the queue depth goes to air");
    assert_eq!(report.queue_drops, 36);
    assert!(
        report.tx_frames < report.offered_frames,
        "carried load must be BELOW offered under overload"
    );
    let depth = report.queue_depth.expect("depth samples were taken");
    // `QUEUE-DEPTH-SAMPLE-SATURATES`, before/after measurement on THIS scene:
    // was `count = 40`, `max = 4` (the ceiling), became
    // `count = 4`, `p50 = 1`, `max = 3`. The difference is 36 samples,
    // which were written for rejected frames, and all of them equal the
    // ceiling.
    assert_eq!(
        depth.count, 4,
        "the depth sample is taken only from frames that ENTERED the queue \
             (4 of 40 offered): {depth:?}"
    );
    assert_eq!(
        depth.max_ms,
        model.queue_depth as u64 - 1,
        "the depth ceiling is unreachable by construction — a frame that found \
             the queue full is dropped and records no sample: {depth:?}"
    );
}

/// The discriminator for which the sample was moved past the cut
/// (`QUEUE-DEPTH-SAMPLE-SATURATES`): "queue is full" and "queue overflowed tenfold"
/// must read as DIFFERENT numbers.
///
/// Both arms are the same scene; only the offered load differs
/// (40 frames against 400). Before the fix their depth distributions matched fully
/// (both samples were 90+% ceiling samples), so a tenfold overload was invisible by
/// this metric. Afterwards the depth is the same for both IN MEANING (one and the same
/// queue), and the arms are told apart by the refusal counter, which has its own cell
/// for exactly that.
///
/// Execution proof: the arm asserts that both scenes actually overflowed
/// (`queue_drops > 0` in each), otherwise it would compare two under-loaded queues
/// and would turn green on anything.
#[tokio::test(start_paused = true)]
async fn queue_depth_no_longer_hides_a_tenfold_overload() {
    async fn offer(frames: usize) -> MediumReport {
        let mut model = MediumModel::preset_ble();
        model.queue_depth = 4;
        let (net, hub, _leaves, _ifaces) = star_net(model, 1);
        for _ in 0..frames {
            net.broadcast(hub, None, frame(512)).await;
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
        net.medium_report().expect("medium enabled")
    }

    let full = offer(40).await;
    let tenfold = offer(400).await;

    assert!(
        full.queue_drops > 0 && tenfold.queue_drops > 0,
        "no arm reached overflow — nothing to compare: \
             {} vs {}",
        full.queue_drops,
        tenfold.queue_drops
    );
    assert_eq!(
        (full.offered_frames, tenfold.offered_frames),
        (40, 400),
        "the offered load is not distinguished by hand"
    );
    // The only number that must tell the arms apart is the refusals.
    assert_eq!((full.queue_drops, tenfold.queue_drops), (36, 396));

    // The depth must stop depending on the refusal count: the same
    // queue at the same ceiling.
    let (d_full, d_ten) = (
        full.queue_depth.expect("depth samples"),
        tenfold.queue_depth.expect("depth samples"),
    );
    assert_eq!(
        (d_full.count, d_ten.count),
        (4, 4),
        "rejected frames leaked into the depth sample: {d_full:?} / {d_ten:?}"
    );
    assert_eq!(
        d_full, d_ten,
        "the depth distribution shifted with tenfold overload, \
             although the queue is the same: {d_full:?} vs {d_ten:?}"
    );
}

/// The other side: under a load BELOW capacity nothing is lost.
/// Without this the previous test could not tell the model from a broken one.
#[tokio::test(start_paused = true)]
async fn load_below_capacity_is_carried_in_full() {
    let (net, hub, _leaves, _ifaces) = star_net(MediumModel::preset_ble(), 1);
    for _ in 0..5 {
        net.broadcast(hub, None, frame(512)).await;
        // 512 B at 700 kbit/s ≈ 6.9 ms of air — 50 ms is enough with margin.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let report = net.medium_report().expect("medium enabled");
    assert_eq!(report.tx_frames, 5);
    assert_eq!(report.queue_drops, 0);
    assert_eq!(report.collisions, 0);
}

/// `SIM-INTERFACE-NO-DROPPED-FRAMES`: a node learns that its transmitter
/// queue cut a frame only through [`Transport::dropped_frames`]. With the
/// trait default of `0` the group-meta fragment retry in `min-node` (gated
/// on that counter growing) never ran in any sim scene, while the BLE
/// queue cut most fragments of `group_air_cost` and no one retried them.
///
/// The count belongs to the node's own radio: a leaf whose queue never
/// overflowed reports zero even though the hub next to it dropped.
#[tokio::test(start_paused = true)]
async fn sim_interface_reports_its_own_queue_drops_as_dropped_frames() {
    use min_transport::Transport;

    let mut model = MediumModel::preset_ble();
    model.queue_depth = 4;
    let (net, _hub, _leaves, ifaces) = star_net(model, 1);
    let (hub_iface, leaf_iface) = (&ifaces[0], &ifaces[1]);

    for _ in 0..40 {
        hub_iface.broadcast(frame(512)).await;
    }

    let report = net.medium_report().expect("medium is enabled");
    assert_eq!(
        report.queue_drops, 36,
        "precondition: the hub queue has to cut the tail of the burst"
    );
    assert_eq!(
        hub_iface.dropped_frames(),
        report.queue_drops,
        "the hub transport must report every frame its queue cut"
    );
    assert_eq!(
        leaf_iface.dropped_frames(),
        0,
        "the leaf never offered a frame, so its queue cut nothing"
    );
}

/// `BANDWIDTH-BPS-HALF-DEAD-UNDER-MEDIUM`: with the medium enabled
/// `LinkModel::bandwidth_bps` takes no part in air time, and stays
/// alive for the announce budget.
///
/// This must be known precisely because a sweep over `--set
/// link.bandwidth_bps=…` on a scene with `[medium]` looks executed:
/// the runs go through, the capacity numbers stay put, and this reads as
/// "bandwidth affects nothing". In fact the source
/// of serialization time there is [`MediumModel::bitrate_bps`]
/// (doc block of [`SimNet::set_medium`]), and `bandwidth_bps` feeds
/// [`SimNet::narrowest_bandwidth_bps`], i.e. the ceiling of the announce budget
/// of the node.
///
/// Both halves are needed together: the single half "air did not change" would turn
/// green even on a field that nobody reads, and then this would be
/// a different finding and a different fix.
#[tokio::test(start_paused = true)]
async fn bandwidth_bps_is_inert_for_airtime_and_live_for_the_announce_budget() {
    let mut airtimes = Vec::new();
    let mut narrowest = Vec::new();
    for bandwidth_bps in [700_000u64, 7_000_000] {
        let net = SimNet::new(1);
        net.set_medium(MediumModel::preset_ble());
        let mut ifaces = Vec::new();
        let (hub, hub_iface) = net.add_node();
        ifaces.push(hub_iface);
        let (leaf, leaf_iface) = net.add_node();
        ifaces.push(leaf_iface);
        let mut link = clean_link();
        link.bandwidth_bps = bandwidth_bps;
        net.connect(hub, leaf, link);

        net.broadcast(hub, None, frame(1_024)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let report = net.medium_report().expect("medium enabled");
        assert_eq!(
            report.tx_frames, 1,
            "the frame did not go — nothing to measure"
        );
        assert!(report.airtime_ms > 0, "airtime is zero: {report:?}");
        airtimes.push(report.airtime_ms);
        narrowest.push(net.narrowest_bandwidth_bps(hub));
    }
    assert_eq!(
        airtimes[0], airtimes[1],
        "airtime shifted with link.bandwidth_bps — so the source \
             of serialization time under [medium] is no longer MediumModel::bitrate_bps"
    );
    assert_eq!(
        narrowest,
        vec![Some(700_000), Some(7_000_000)],
        "the second half of the lever is dead: the announce budget no longer sees \
             the edge bandwidth"
    );
}

/// `NOTE-TX-SKIPPED-FOR-ISOLATED-BROADCASTER`: a node without neighbours
/// EXECUTES the mechanism, and the coverage table must see that.
///
/// Before the fix the count sat under `!targets.is_empty()`, i.e. it answered
/// the question "did anyone hear it", although the doc block of [`SimNet::note_tx`]
/// promises exactly the opposite: "does the scene exercise the mechanism". The cost
/// of the error is not theoretical: in a direct pair, the addressee leaving leaves the
/// sender without edges (`docs/sim-coverage-matrix.md`), and all its subsequent
/// broadcasts gave zero in `tx_by_ctx`: that very zero
/// that reads as "there is no mechanism".
///
/// An asymmetry the fix also removes: with the medium enabled such a
/// frame still went into [`SimNet::enqueue_frame`] and occupied the air, so
/// it did land in `airtime_by_ctx`, but not in `tx_by_ctx`.
///
/// Both halves of the arm are needed: without the second (a node WITH a neighbour)
/// a green result would be compatible with a counter that counts everything in a row.
#[tokio::test(start_paused = true)]
async fn isolated_broadcaster_is_counted_as_an_executed_mechanism() {
    let net = SimNet::new(1);
    let (lonely, _lonely_iface) = net.add_node();
    let started = net.broadcast(lonely, None, frame(512)).await;
    assert_eq!(started, 0, "the node has no edges — nobody to send to");
    assert_eq!(
        net.report().tx_by_ctx.get(&PktCtx::Unparsed).copied(),
        Some(1),
        "a node's transmission without neighbours did not enter the breakdown by mechanism"
    );

    // Second half: with a neighbour the count is the same and is not doubled.
    let (peer, _peer_iface) = net.add_node();
    net.connect(lonely, peer, clean_link());
    let started = net.broadcast(lonely, None, frame(512)).await;
    assert_eq!(started, 1, "one neighbour — delivery scheduled to one");
    assert_eq!(
        net.report().tx_by_ctx.get(&PktCtx::Unparsed).copied(),
        Some(2),
        "broadcast is counted once per transmission, not per addressee"
    );
}

/// The main P1 fix: a broadcast is ONE transmission, not one per
/// neighbour. Before this, 30 neighbours cost as 30 transmissions, and a dense crowd
/// in the model came for free.
#[tokio::test(start_paused = true)]
async fn broadcast_airtime_is_independent_of_degree() {
    let model = MediumModel::preset_ble();
    let mut airtimes = Vec::new();
    for leaves in [2u32, 8] {
        let (net, hub, _leaves, _ifaces) = star_net(model, leaves);
        net.broadcast(hub, None, frame(1_024)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let report = net.medium_report().expect("medium enabled");
        assert_eq!(
            report.tx_frames, 1,
            "one transmission with {leaves} neighbours"
        );
        airtimes.push(report.airtime_ms);
    }
    assert_eq!(
        airtimes[0], airtimes[1],
        "airtime must not depend on the number of listeners"
    );
}

/// CSMA works: two nodes that HEAR each other spread apart in
/// time, and both frames get through, at the price of a deferral.
#[tokio::test(start_paused = true)]
async fn carrier_sense_defers_the_second_transmitter() {
    let net = SimNet::new(7);
    net.set_medium(MediumModel::preset_ble());
    let (a, _ia) = net.add_node();
    let (b, _ib) = net.add_node();
    net.connect(a, b, clean_link());

    net.broadcast(a, None, frame(2_048)).await;
    net.broadcast(b, None, frame(2_048)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    let report = net.medium_report().expect("medium enabled");
    assert_eq!(report.tx_frames, 2, "both frames went to air");
    assert_eq!(
        report.collisions, 0,
        "listen-before-talk removed the collision"
    );
    // 2048 B at 700 kbit/s ≈ 24 ms of air. A wait longer than 20 ms means
    // the second node sat out SOMEONE ELSE's transmission, not just the initial
    // spread over slots (that does not exceed cw_min × slot = 2.5 ms).
    assert!(
        report.deferral_ms >= 20,
        "the second transmitter had to wait out the foreign frame, waited {} ms",
        report.deferral_ms
    );
}

/// Hidden terminal: `a` and `b` do not hear each other, but both are heard by `c`.
/// Carrier sense does not save them: both frames die at the shared neighbour.
/// This effect is the reason mesh capacity falls faster than
/// bandwidth arithmetic suggests.
#[tokio::test(start_paused = true)]
async fn hidden_terminals_collide_at_the_shared_neighbour() {
    let net = SimNet::new(3);
    net.set_medium(MediumModel::preset_ble());
    let (a, _ia) = net.add_node();
    let (b, _ib) = net.add_node();
    let (c, _ic) = net.add_node();
    // There is NO a—b edge: they do not hear each other.
    net.connect(a, c, clean_link());
    net.connect(b, c, clean_link());

    net.broadcast(a, None, frame(2_048)).await;
    net.broadcast(b, None, frame(2_048)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    let report = net.medium_report().expect("medium enabled");
    assert_eq!(
        report.collisions, 2,
        "both frames must die at the common neighbour"
    );
    // The initial spread over slots (≤ 2.5 ms) is always there, but a foreign frame
    // (~24 ms) nobody sat out, and that is exactly how a hidden terminal
    // differs from fair contention in the neighbouring test.
    assert!(
        report.deferral_ms < 20,
        "they do not hear each other, nothing to wait out: {} ms",
        report.deferral_ms
    );
}

/// `SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`: two overlapping transmissions
/// occupy the shared neighbour's air ONCE, as a union.
///
/// The scene is a hidden terminal: `a` and `b` do not hear each other, carrier
/// sense does not separate them, and both frames reach `c` overlapping. While
/// busy-time was summed, `c` "heard" twice as much air as had elapsed
/// time; the value was not bounded by one, and **113% busy** got into
/// the publication: a metric artefact, not air overload.
#[tokio::test(start_paused = true)]
async fn busy_fraction_unions_overlapping_transmissions() {
    const LEN: usize = 2_048;
    let model = MediumModel::preset_ble();
    let net = SimNet::new(3);
    net.set_medium(model);
    let (a, _ia) = net.add_node();
    let (b, _ib) = net.add_node();
    let (c, _ic) = net.add_node();
    // There is NO a—b edge: they do not hear each other.
    net.connect(a, c, clean_link());
    net.connect(b, c, clean_link());

    net.broadcast(a, None, frame(LEN)).await;
    net.broadcast(b, None, frame(LEN)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    let report = net.medium_report().expect("medium enabled");
    // Execution proof: the overlap really happened. Without it
    // the comparison below would also pass on a scene where the transmissions drifted
    // apart, i.e. it would guard an empty result.
    assert_eq!(
        report.collisions, 2,
        "the transmissions had to overlap at the common neighbour"
    );

    let airtime_us = model.airtime_us(LEN);
    let heard = {
        let inner = net.inner.lock().expect("SimNet mutex poisoned");
        inner.radios[&c].heard_union_us
    };
    assert!(
        heard < 2 * airtime_us,
        "the common neighbour counted {heard} us of busy time with two overlapping \
             transmissions of {airtime_us} us each — the air is summed, not merged"
    );
    assert!(
        heard >= airtime_us,
        "the common neighbour counted {heard} us for a transmission of {airtime_us} us — \
             the merge lost the interval"
    );
    assert!(
        report.busy_fraction_max <= 1.0,
        "busy {} > 1: the merge cannot exceed the elapsed time",
        report.busy_fraction_max
    );
}

/// Analytic bound: a node cannot transmit for longer than time elapses.
/// Catches air-accounting errors (double counting, negative windows).
#[tokio::test(start_paused = true)]
async fn own_airtime_never_exceeds_elapsed_time() {
    let (net, hub, leaves, _ifaces) = star_net(MediumModel::preset_ble(), 3);
    for i in 0..30 {
        let from = if i % 2 == 0 { hub } else { leaves[0] };
        net.broadcast(from, None, frame(1_024)).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_secs(10)).await;

    let inner = net.inner.lock().expect("SimNet mutex poisoned");
    let elapsed_us = inner.clock.now_us();
    for (id, radio) in &inner.radios {
        assert!(
            radio.tx_airtime_us <= elapsed_us,
            "node {id:?} transmitted {} us over {elapsed_us} us of time",
            radio.tx_airtime_us
        );
    }
}

/// `SIM-SHARES-ONE-RNG-STREAM-ACROSS-MECHANISMS`: the randomness stream
/// of the CHANNEL (loss/reorder/duplicates) must not be re-phased by the
/// number of CSMA-backoff draws.
///
/// Why this guards the method itself and not a cosmetic detail: the project's
/// counterfactual method ("before/after on one seed") assumes a paired sample. While
/// both mechanisms ate one stream, the number of draws per transmission depended on
/// the number of neighbours, on `[medium]` being present and on the number of frames,
/// and a change altering the transmission count shifted the loss phase. "Before/after"
/// then compared different draws, not different mechanisms.
#[test]
fn medium_backoff_draws_do_not_rephase_the_loss_stream() {
    /// How many backoff draws simulate "a change that altered the transmission
    /// count". The number is deliberately not round: a multiple of the period would
    /// align and mask the phase shift.
    const BACKOFF_DRAWS: usize = 37;

    fn streams_after(backoff_draws: usize) -> (Vec<bool>, Vec<u64>) {
        let net = SimNet::new(11);
        let model = MediumModel::preset_wifi_adhoc();
        let mut inner = net.inner.lock().expect("SimNet mutex poisoned");
        for _ in 0..backoff_draws {
            let _ = model.backoff_us(0, &mut inner.backoff_rng);
        }
        let loss: Vec<bool> = (0..24).map(|_| inner.rng.random_bool(0.5)).collect();
        let backoff: Vec<u64> = (0..8)
            .map(|_| model.backoff_us(0, &mut inner.backoff_rng))
            .collect();
        (loss, backoff)
    }

    let (loss_idle, backoff_idle) = streams_after(0);
    let (loss_busy, backoff_busy) = streams_after(BACKOFF_DRAWS);

    // Execution proof: the backoff draws really happened and really shifted THEIR
    // OWN stream. Without this check the test would turn green even on a dead
    // `backoff_us`, guarding nothing.
    assert_ne!(
        backoff_idle, backoff_busy,
        "{BACKOFF_DRAWS} samples did not shift the medium stream — the sample is dead, \
             and the channel stream comparison below proves nothing"
    );
    // Positive control on the channel stream itself: a degenerate one (all
    // true or all false) would coincide with itself under any phase shift.
    assert!(
        loss_idle.iter().any(|b| *b) && loss_idle.iter().any(|b| !*b),
        "the channel stream is degenerate: {loss_idle:?}"
    );

    assert_eq!(
        loss_idle, loss_busy,
        "the channel stream is re-phased by CSMA-backoff draws: the streams are not \
             separated by a salt, and the before/after sample pairing is lost"
    );
}

/// Without `[medium]` the behaviour must stay the same, otherwise all
/// earlier runs on wired presets would become incomparable.
#[tokio::test(start_paused = true)]
async fn without_medium_there_is_no_report_and_no_queue() {
    let net = SimNet::new(1);
    let (a, _ia) = net.add_node();
    let (b, _ib) = net.add_node();
    net.connect(a, b, LinkModel::preset_tcp_lan());
    // All 100 frames were accepted for sending: there is no transmitter queue, so
    // there is no drop-tail either: as many offered as scheduled.
    for _ in 0..100 {
        assert_eq!(net.broadcast(a, None, frame(512)).await, 1);
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(net.medium_report().is_none());
}

/// TASK-652 p.5: with `broadcast_per_peer` one broadcast to three
/// neighbours takes the air three times, as BLE and AutoInterface send it;
/// without it once. Red without the per-peer split: `tx_frames` 1 in both.
#[tokio::test(start_paused = true)]
async fn a_broadcast_per_peer_takes_the_air_once_per_neighbour() {
    let mut frames = Vec::new();
    for per_peer in [false, true] {
        let model = MediumModel {
            broadcast_per_peer: per_peer,
            ..MediumModel::preset_ble()
        };
        let (net, hub, _leaves, _ifaces) = star_net(model, 3);
        let started = net.broadcast(hub, None, frame(200)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let report = net.medium_report().expect("medium enabled");
        assert_eq!(started, 3, "every neighbour is addressed");
        frames.push((report.tx_frames, report.airtime_ms));
    }
    let (one, per_peer) = (frames[0], frames[1]);
    assert_eq!((one.0, per_peer.0), (1, 3), "frames on the air: {frames:?}");
}

/// TASK-783: a burst's time on the air follows the medium's bitrate, not
/// the virtual clock's tick.
///
/// Before the cure the transmitter slept each frame's air and its back-off
/// on tokio's paused clock, which wakes in whole milliseconds
/// ([`crate::clock::VIRTUAL_CLOCK_TICK_US`]): a 1200-byte Wi-Fi frame's
/// 0.68 ms of air cost a tick, and 15 back-off draws in 16 one more, so
/// 200 Mbit/s and 20 Mbit/s gave the same burst time. The same burst is
/// sent at both rates; its time is the sender's last frame's end. Both
/// halves are needed: "faster at 200" alone would pass on a clock that
/// rounds less, "close to the sum of airtimes" alone on a dead bitrate.
#[tokio::test(start_paused = true)]
async fn burst_air_time_follows_the_bitrate_not_the_clock_tick() {
    /// Under the Wi-Fi queue (64), so nothing is cut.
    const FRAMES: usize = 50;
    /// A Wi-Fi Resource part's size (Auto Link MTU ≈ 1200).
    const LEN: usize = 1_200;

    async fn burst_us(bitrate_bps: u64) -> (u64, u64) {
        let model = MediumModel {
            bitrate_bps,
            ..MediumModel::preset_wifi_adhoc()
        };
        let (net, hub, _leaves, _ifaces) = star_net(model, 1);
        let started = net
            .inner
            .lock()
            .expect("SimNet mutex poisoned")
            .clock
            .now_us();
        for _ in 0..FRAMES {
            net.broadcast(hub, None, frame(LEN)).await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let report = net.medium_report().expect("medium enabled");
        assert_eq!(
            (report.tx_frames, report.queue_drops),
            (FRAMES as u64, 0),
            "every frame of the burst went to air"
        );
        let inner = net.inner.lock().expect("SimNet mutex poisoned");
        let radio = &inner.radios[&hub];
        (radio.tx_busy_until_us - started, radio.deferral_us)
    }

    let (slow_us, slow_backoff_us) = burst_us(20_000_000).await;
    let (fast_us, _) = burst_us(200_000_000).await;
    let wifi = MediumModel::preset_wifi_adhoc();
    let air_us = FRAMES as u64 * wifi.airtime_us(LEN);
    let fast_air_us = FRAMES as u64
        * MediumModel {
            bitrate_bps: 200_000_000,
            ..wifi
        }
        .airtime_us(LEN);
    // Measured before the cure: 96 680 us at 20 Mbit/s, the last frame's
    // own air apart the same at 200 — 1.93 ms a frame against 0.68 of air.
    // Half the burst's air saving is the bar: the last frame alone moves
    // the end by one frame's saving, which passes "faster" on a dead rate.
    assert!(
        slow_us.saturating_sub(fast_us) >= (air_us - fast_air_us) / 2,
        "200 Mbit/s took {fast_us} us, 20 Mbit/s {slow_us} us, while the air \
         alone differs by {} us: the burst is bound by the clock tick, not the bitrate",
        air_us - fast_air_us
    );
    assert_eq!(
        slow_us,
        air_us + slow_backoff_us,
        "the 20 Mbit/s burst is its frames' air ({air_us} us) plus the back-off \
         drawn ({slow_backoff_us} us), with nothing rounded up to the tick"
    );
}
