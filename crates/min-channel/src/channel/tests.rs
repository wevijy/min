// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::message::ChannelMessage;
use crate::outlet::{MessageState, PacketId};
use core::any::Any;

/// A minimal outlet — receive does not call it; it is needed for `new`.
struct MockOutlet;
impl ChannelOutlet for MockOutlet {
    fn send(&mut self, _raw: &[u8]) -> PacketId {
        PacketId(0)
    }
    fn resend(&mut self, _p: PacketId) {}
    fn mdu(&self) -> usize {
        465
    }
    fn rtt(&self) -> f64 {
        0.1
    }
    fn is_usable(&self) -> bool {
        true
    }
    fn packet_state(&self, _p: PacketId) -> MessageState {
        MessageState::New
    }
    fn timed_out(&mut self) {}
}

#[derive(Debug)]
struct TestMsg {
    payload: Vec<u8>,
}
impl ChannelMessage for TestMsg {
    fn msgtype(&self) -> u16 {
        0x0042
    }
    fn pack(&self) -> Vec<u8> {
        self.payload.clone()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
impl RegisterableMessage for TestMsg {
    const MSGTYPE: u16 = 0x0042;
    fn decode(raw: &[u8]) -> Result<Self, ChannelError> {
        Ok(TestMsg {
            payload: raw.to_vec(),
        })
    }
}

/// A system type (MSGTYPE >= 0xF000) — for the gate test.
#[derive(Debug)]
struct SysMsg;
impl ChannelMessage for SysMsg {
    fn msgtype(&self) -> u16 {
        0xFF00
    }
    fn pack(&self) -> Vec<u8> {
        vec![]
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
impl RegisterableMessage for SysMsg {
    const MSGTYPE: u16 = 0xFF00;
    fn decode(_raw: &[u8]) -> Result<Self, ChannelError> {
        Ok(SysMsg)
    }
}

fn frame(sequence: u16, payload: &[u8]) -> Vec<u8> {
    min_packet::channel::Envelope {
        msgtype: 0x0042,
        sequence,
        data: payload.to_vec(),
    }
    .to_bytes()
}

fn ch() -> Channel<MockOutlet> {
    let mut c = Channel::new(MockOutlet);
    c.register_message_type::<TestMsg>().unwrap();
    c
}

fn payloads(v: Vec<Box<dyn ChannelMessage>>) -> Vec<Vec<u8>> {
    v.into_iter()
        .map(|m| {
            m.as_any()
                .downcast_ref::<TestMsg>()
                .unwrap()
                .payload
                .clone()
        })
        .collect()
}

/// A type whose decoder always fails: the only way to see from outside
/// that `receive` ran the decoder at all.
#[derive(Debug)]
struct UndecodableMsg;
impl ChannelMessage for UndecodableMsg {
    fn msgtype(&self) -> u16 {
        0x0043
    }
    fn pack(&self) -> Vec<u8> {
        vec![]
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
impl RegisterableMessage for UndecodableMsg {
    const MSGTYPE: u16 = 0x0043;
    fn decode(_raw: &[u8]) -> Result<Self, ChannelError> {
        Err(ChannelError::NotRegistered(0x0043))
    }
}

/// AUDIT-4: a frame outside the receive window is dropped before its
/// payload is decoded — a peer flooding stale or far-ahead sequences
/// costs a header parse, not a message decode.
#[test]
fn a_frame_outside_the_window_is_not_decoded() {
    let mut c = ch();
    c.register_message_type::<UndecodableMsg>().unwrap();
    let far_ahead = min_packet::channel::Envelope {
        msgtype: 0x0043,
        sequence: WINDOW_MAX,
        data: b"x".to_vec(),
    }
    .to_bytes();
    assert!(c.receive(&far_ahead).unwrap().is_empty());
}

#[test]
fn in_order_delivers_immediately() {
    let mut c = ch();
    assert_eq!(
        payloads(c.receive(&frame(0, b"a")).unwrap()),
        vec![b"a".to_vec()]
    );
    assert_eq!(
        payloads(c.receive(&frame(1, b"b")).unwrap()),
        vec![b"b".to_vec()]
    );
    assert_eq!(
        payloads(c.receive(&frame(2, b"c")).unwrap()),
        vec![b"c".to_vec()]
    );
}

#[test]
fn out_of_order_buffers_then_flushes_contiguous() {
    let mut c = ch();
    // seq 1 before seq 0 — buffered, nothing delivered.
    assert!(payloads(c.receive(&frame(1, b"b")).unwrap()).is_empty());
    // seq 0 arrives — [0,1] is delivered in one contiguous merge.
    assert_eq!(
        payloads(c.receive(&frame(0, b"a")).unwrap()),
        vec![b"a".to_vec(), b"b".to_vec()]
    );
}

#[test]
fn gap_stalls_until_filled() {
    let mut c = ch();
    assert_eq!(
        payloads(c.receive(&frame(0, b"0")).unwrap()),
        vec![b"0".to_vec()]
    );
    assert!(payloads(c.receive(&frame(2, b"2")).unwrap()).is_empty());
    assert!(payloads(c.receive(&frame(3, b"3")).unwrap()).is_empty());
    // the seq=1 hole is closed → merge [1,2,3].
    assert_eq!(
        payloads(c.receive(&frame(1, b"1")).unwrap()),
        vec![b"1".to_vec(), b"2".to_vec(), b"3".to_vec()]
    );
}

#[test]
fn duplicate_sequence_dropped() {
    let mut c = ch();
    assert_eq!(
        payloads(c.receive(&frame(0, b"x")).unwrap()),
        vec![b"x".to_vec()]
    );
    // a repeat of seq=0 → is_new False → drop (empty, not an error).
    assert!(c.receive(&frame(0, b"x-dup")).unwrap().is_empty());
    // a buffered duplicate too: 2 arrived, the repeat of 2 → drop.
    assert!(c.receive(&frame(2, b"2")).unwrap().is_empty());
    assert!(c.receive(&frame(2, b"2-dup")).unwrap().is_empty());
}

#[test]
fn stale_sequence_no_wrap_dropped() {
    let mut c = ch();
    // Advance next_rx_sequence to 5.
    for s in 0..5 {
        c.receive(&frame(s, b"x")).unwrap();
    }
    // seq=2 < 5; window_overflow=(5+48)%65536=53 >= 5 → else → drop.
    assert!(c.receive(&frame(2, b"stale")).unwrap().is_empty());
    // the next expected one (5) is still delivered normally.
    assert_eq!(
        payloads(c.receive(&frame(5, b"ok")).unwrap()),
        vec![b"ok".to_vec()]
    );
}

#[test]
fn emplace_orders_arbitrary_arrival() {
    let mut c = ch();
    // arrivals 3,1,2,0 — the final delivery is strictly [0,1,2,3].
    assert!(c.receive(&frame(3, b"3")).unwrap().is_empty());
    assert!(c.receive(&frame(1, b"1")).unwrap().is_empty());
    assert!(c.receive(&frame(2, b"2")).unwrap().is_empty());
    assert_eq!(
        payloads(c.receive(&frame(0, b"0")).unwrap()),
        vec![b"0".to_vec(), b"1".to_vec(), b"2".to_vec(), b"3".to_vec()]
    );
}

#[test]
fn unregistered_msgtype_is_error_and_dropped() {
    let mut c = Channel::new(MockOutlet); // without register
    let err = c.receive(&frame(0, b"x")).unwrap_err();
    assert!(matches!(err, ChannelError::NotRegistered(0x0042)));
}

#[test]
fn system_reserved_msgtype_gate() {
    let mut c = Channel::new(MockOutlet);
    // non-system registration >= 0xF000 → SystemReserved.
    assert!(matches!(
        c.register_message_type::<SysMsg>().unwrap_err(),
        ChannelError::SystemReserved(0xFF00)
    ));
    // a system registration of the same type — ok.
    assert!(c.register_system_message_type::<SysMsg>().is_ok());
}

#[test]
fn wrap_around_contiguous_across_zero() {
    let mut c = ch();
    // Bring next_rx_sequence up to 0xFFFF; delivering 0..=0xFFFE would take
    // 65535 iterations — expensive, but deterministic, and it checks
    // exactly the wrap (SEQ_MODULUS). Done compactly via a loop.
    for s in 0..=0xFFFEu16 {
        c.receive(&frame(s, b"x")).unwrap();
    }
    // next_rx_sequence is now 0xFFFF. Accepting 0xFFFF → delivery,
    // next wraps to 0.
    assert_eq!(
        payloads(c.receive(&frame(0xFFFF, b"max")).unwrap()),
        vec![b"max".to_vec()]
    );
    // seq=0 is now the "next" one (wrap), not stale → delivered.
    assert_eq!(
        payloads(c.receive(&frame(0, b"wrap0")).unwrap()),
        vec![b"wrap0".to_vec()]
    );
    assert_eq!(
        payloads(c.receive(&frame(1, b"wrap1")).unwrap()),
        vec![b"wrap1".to_vec()]
    );
}

// ───────────────────────── S2b: send / window / retry ─────────────

use std::time::{Duration, Instant};

/// An outlet with unique PacketIds, recording resend/timed_out/raw, and
/// a forceable packet_state (for the :578-guard test).
struct SeqOutlet {
    next: u64,
    rtt: f64,
    mdu: usize,
    usable: bool,
    resent: Vec<PacketId>,
    timed_out: bool,
    sent_raw: Vec<Vec<u8>>,
    forced: Option<(PacketId, MessageState)>,
}
impl SeqOutlet {
    fn new() -> Self {
        Self {
            next: 1,
            rtt: 0.1,
            mdu: 465,
            usable: true,
            resent: Vec::new(),
            timed_out: false,
            sent_raw: Vec::new(),
            forced: None,
        }
    }
}
impl ChannelOutlet for SeqOutlet {
    fn send(&mut self, raw: &[u8]) -> PacketId {
        let id = PacketId(self.next);
        self.next += 1;
        self.sent_raw.push(raw.to_vec());
        id
    }
    fn resend(&mut self, p: PacketId) {
        self.resent.push(p);
    }
    fn mdu(&self) -> usize {
        self.mdu
    }
    fn rtt(&self) -> f64 {
        self.rtt
    }
    fn is_usable(&self) -> bool {
        self.usable
    }
    fn packet_state(&self, p: PacketId) -> MessageState {
        match self.forced {
            Some((fp, st)) if fp == p => st,
            _ => MessageState::New,
        }
    }
    fn timed_out(&mut self) {
        self.timed_out = true;
    }
}

fn msg(payload: &[u8]) -> TestMsg {
    TestMsg {
        payload: payload.to_vec(),
    }
}

/// Deliberately "expire" everything: now is far in the future.
fn far(t0: Instant, n: u64) -> Instant {
    t0 + Duration::from_secs(1_000_000 * (n + 1))
}

#[test]
fn s2b_send_returns_unique_ids_and_advances_sequence() {
    let mut c = Channel::new(SeqOutlet::new());
    let t0 = Instant::now();
    let a = c.send(&msg(b"a"), t0).unwrap();
    let b = c.send(&msg(b"b"), t0).unwrap();
    assert_ne!(a, b);
    // the sequence is encoded in the Envelope: raw[2..4] BE.
    let s0 = u16::from_be_bytes([c.outlet().sent_raw[0][2], c.outlet().sent_raw[0][3]]);
    let s1 = u16::from_be_bytes([c.outlet().sent_raw[1][2], c.outlet().sent_raw[1][3]]);
    assert_eq!((s0, s1), (0, 1));
}

#[test]
fn s2b_window_blocks_when_full() {
    let mut c = Channel::new(SeqOutlet::new()); // non-slow → window=2.
    let t0 = Instant::now();
    c.send(&msg(b"1"), t0).unwrap();
    c.send(&msg(b"2"), t0).unwrap();
    assert!(matches!(
        c.send(&msg(b"3"), t0).unwrap_err(),
        ChannelError::NotReady
    ));
}

#[test]
fn s2b_delivered_grows_window_and_frees_slot() {
    let mut c = Channel::new(SeqOutlet::new());
    let t0 = Instant::now();
    let a = c.send(&msg(b"1"), t0).unwrap();
    c.send(&msg(b"2"), t0).unwrap(); // ring full (window=2).
    assert!(c.send(&msg(b"3"), t0).is_err());
    c.on_delivered(a); // −1 from the ring, window 2→3.
    assert_eq!(c.window(), 3);
    assert_eq!(c.tx_len(), 1);
    c.send(&msg(b"3"), t0).unwrap(); // there is room again.
}

#[test]
fn s2b_too_big_rejected_without_sequence_burn() {
    let mut o = SeqOutlet::new();
    o.mdu = 20;
    let mut c = Channel::new(o);
    let t0 = Instant::now();
    let err = c.send(&msg(&[0u8; 100]), t0).unwrap_err();
    assert!(matches!(err, ChannelError::TooBig { size: 106, mdu: 20 }));
    // A deliberate deviation: the sequence is NOT burned and there is no orphan —
    // the next valid send has sequence 0.
    c.send(&msg(b"ok"), t0).unwrap();
    let s = u16::from_be_bytes([c.outlet().sent_raw[0][2], c.outlet().sent_raw[0][3]]);
    assert_eq!(s, 0);
    assert_eq!(c.tx_len(), 1);
}

#[test]
fn s2b_slow_link_window_is_one() {
    let mut o = SeqOutlet::new();
    o.rtt = 2.0; // > RTT_SLOW (1.45) → the window collapses to 1.
    let mut c = Channel::new(o);
    let t0 = Instant::now();
    c.send(&msg(b"1"), t0).unwrap();
    assert_eq!(c.window(), 1);
    assert!(matches!(
        c.send(&msg(b"2"), t0).unwrap_err(),
        ChannelError::NotReady
    ));
}

#[test]
fn s2b_tick_before_deadline_is_noop() {
    let mut c = Channel::new(SeqOutlet::new());
    let t0 = Instant::now();
    c.send(&msg(b"x"), t0).unwrap();
    assert!(c.tick(t0).is_empty()); // the deadline is in the future.
    assert!(c.outlet().resent.is_empty());
}

#[test]
fn s2b_tick_retries_resends_and_shrinks_window() {
    let mut c = Channel::new(SeqOutlet::new());
    let t0 = Instant::now();
    let a = c.send(&msg(b"a"), t0).unwrap();
    let b = c.send(&msg(b"b"), t0).unwrap();
    c.on_delivered(a); // window 2→3, ring=[b].
    assert_eq!(c.window(), 3);
    let ev = c.tick(far(t0, 0)); // b has expired → retry.
    assert_eq!(ev, vec![ChannelEvent::Retried(b)]);
    assert_eq!(c.outlet().resent, vec![b]);
    assert_eq!(c.window(), 2); // 3>window_min(2) → ↓.
    assert_eq!(c.window_max(), 5); // 5 > 2+4 does not hold → no ↓.
    assert_eq!(c.tx_len(), 1); // b remained (retried, not removed).
}

#[test]
fn s2b_tick_treats_outlet_delivered_as_delivery() {
    // :578 guard — the outlet reports Delivered by the deadline tick.
    let mut c = Channel::new(SeqOutlet::new());
    let t0 = Instant::now();
    let a = c.send(&msg(b"a"), t0).unwrap();
    c.outlet_mut().forced = Some((a, MessageState::Delivered));
    let ev = c.tick(far(t0, 0));
    assert!(ev.is_empty()); // like a delivery — no event (python silent).
    assert_eq!(c.tx_len(), 0);
    assert_eq!(c.window(), 3); // grew like on_delivered.
    assert!(c.outlet().resent.is_empty()); // NOT re-sent.
}

/// Run an envelope until the retry budget is exhausted (tries → MAX_TRIES).
fn drive_to_exhaustion(c: &mut Channel<SeqOutlet>, t0: Instant) -> Vec<ChannelEvent> {
    // send: tries=1. We need MAX_TRIES-1 retries, then the exhaustion tick.
    for i in 0..(MAX_TRIES - 1) {
        let ev = c.tick(far(t0, i as u64));
        assert!(matches!(ev.as_slice(), [ChannelEvent::Retried(_)]));
    }
    c.tick(far(t0, MAX_TRIES as u64)) // tries >= MAX_TRIES → the policy.
}

#[test]
fn s2b_teardown_policy_on_exhaustion() {
    let mut c =
        Channel::new(SeqOutlet::new()).with_retry_policy(RetryExhaustedAction::TeardownLink);
    let t0 = Instant::now();
    c.send(&msg(b"a"), t0).unwrap();
    let ev = drive_to_exhaustion(&mut c, t0);
    assert_eq!(ev, vec![ChannelEvent::LinkTimedOut]);
    assert_eq!(c.tx_len(), 0); // _shutdown cleared the ring.
    assert!(c.outlet().timed_out); // → link.teardown.
}

#[test]
fn s2b_fail_message_keep_link_policy_on_exhaustion() {
    let mut c =
        Channel::new(SeqOutlet::new()).with_retry_policy(RetryExhaustedAction::FailMessageKeepLink);
    let t0 = Instant::now();
    let a = c.send(&msg(b"a"), t0).unwrap();
    let ev = drive_to_exhaustion(&mut c, t0);
    assert_eq!(ev, vec![ChannelEvent::DeliveryFailed(a)]);
    assert_eq!(c.tx_len(), 0); // only this envelope removed.
    assert!(!c.outlet().timed_out); // the Link is ALIVE.
    assert!(c.is_ready_to_send()); // can keep sending.
}

// ───────────────────── S2c: adaptive RTT tiers of the window ────────────────

/// Run `n` deliveries in a row and return `(window, window_max,
/// window_min)`. One delivery = one send + one `on_delivered`, which
/// is exactly one `_packet_tx_op(op=true)` in RNS.
fn drive_deliveries(rtt: f64, n: u32) -> (u16, u16, u16) {
    let mut o = SeqOutlet::new();
    o.rtt = rtt;
    let mut c = Channel::new(o);
    let t0 = Instant::now();
    for _ in 0..n {
        let id = c.send(&msg(b"x"), t0).expect("window must admit");
        c.on_delivered(id);
    }
    (c.window(), c.window_max(), c.window_min)
}

/// `PKT-F3`: on a fast link the ceiling must rise to
/// [`WINDOW_MAX_FAST`] — until then it was stuck forever at
/// [`WINDOW_MAX_SLOW`] (5 in-flight against RNS's 48).
///
/// Pin at the MOMENT of the raise, not only the fact: RNS compares
/// `== FAST_RATE_THRESHOLD`, so the tier turns on exactly at the 10th
/// delivery. `>=` would give the same end and hide the discrepancy.
#[test]
fn s2c_fast_rtt_raises_the_ceiling_at_the_threshold() {
    let before = FAST_RATE_THRESHOLD - 1;
    let (_, max_before, min_before) = drive_deliveries(0.05, before);
    assert_eq!(
        (max_before, min_before),
        (WINDOW_MAX_SLOW, WINDOW_MIN),
        "before the threshold the ceiling must stay at the start value"
    );

    let (_, max_at, min_at) = drive_deliveries(0.05, FAST_RATE_THRESHOLD);
    assert_eq!(max_at, WINDOW_MAX_FAST, "at the threshold ceiling → fast");
    assert_eq!(min_at, WINDOW_MIN_LIMIT_FAST, "window floor rises with it");
}

/// `PKT-F3`: a medium RTT gives the medium tier, not the fast one.
#[test]
fn s2c_medium_rtt_raises_only_to_medium() {
    let rtt = (RTT_FAST + RTT_MEDIUM) / 2.0;
    let (_, max, min) = drive_deliveries(rtt, FAST_RATE_THRESHOLD);
    assert_eq!(max, WINDOW_MAX_MEDIUM);
    assert_eq!(min, WINDOW_MIN_LIMIT_MEDIUM);
}

/// `PKT-F3`, the second half: the safety catch is not released. A slow (but not
/// slow-Link) RTT NEVER raises the ceiling, however many deliveries you
/// run — otherwise "raising the window" would become an unconditional raise.
#[test]
fn s2c_slow_rtt_never_raises_the_ceiling() {
    let rtt = (RTT_MEDIUM + RTT_SLOW) / 2.0; // > RTT_MEDIUM, but < RTT_SLOW
    let (_, max, min) = drive_deliveries(rtt, FAST_RATE_THRESHOLD * 5);
    assert_eq!(max, WINDOW_MAX_SLOW, "slow link stays at slow ceiling");
    assert_eq!(min, WINDOW_MIN);
}

/// `PKT-F3`: the tier holds only while the link is fast. One delivery at a
/// slow RTT zeroes `fast_rate_rounds`, and the threshold has to be
/// built up again.
#[test]
fn s2c_a_slow_delivery_resets_the_fast_streak() {
    let mut o = SeqOutlet::new();
    o.rtt = 0.05;
    let mut c = Channel::new(o);
    let t0 = Instant::now();
    // Almost reached the threshold...
    for _ in 0..(FAST_RATE_THRESHOLD - 1) {
        let id = c.send(&msg(b"x"), t0).unwrap();
        c.on_delivered(id);
    }
    // ...one slow delivery resets the series.
    c.outlet_mut().rtt = 1.0;
    let id = c.send(&msg(b"x"), t0).unwrap();
    c.on_delivered(id);
    assert_eq!(c.window_max(), WINDOW_MAX_SLOW, "streak must reset");

    // Back to fast: the threshold builds from zero, not "topped up".
    c.outlet_mut().rtt = 0.05;
    for _ in 0..(FAST_RATE_THRESHOLD - 1) {
        let id = c.send(&msg(b"x"), t0).unwrap();
        c.on_delivered(id);
    }
    assert_eq!(c.window_max(), WINDOW_MAX_SLOW, "threshold not yet reached");
    let id = c.send(&msg(b"x"), t0).unwrap();
    c.on_delivered(id);
    assert_eq!(c.window_max(), WINDOW_MAX_FAST);
}

/// `PKT-F3` MEASUREMENT (not "tests are green"): how many messages stay
/// in flight at once and in how many rounds the queue drains.
///
/// One scene for both arms: 64 messages, a fast link (RTT 0.05),
/// a round = "fill the window to refusal, then acknowledge everything filled".
/// The arms differ ONLY in the window ceiling, so the round count measures
/// exactly that.
#[test]
fn s2c_measure_rounds_and_peak_inflight_on_a_fast_link() {
    /// Drain `total` messages in rounds; return `(rounds, peak in-flight)`.
    fn drain(total: usize, ceiling_frozen: bool) -> (usize, usize) {
        let mut o = SeqOutlet::new();
        o.rtt = 0.05; // < RTT_FAST ⇒ the fast branch of the tiering
        let mut c = Channel::new(o);
        let t0 = Instant::now();
        let (mut left, mut rounds, mut peak) = (total, 0usize, 0usize);
        while left > 0 {
            let mut inflight = Vec::new();
            while left > 0 {
                match c.send(&msg(b"payload"), t0) {
                    Ok(id) => {
                        inflight.push(id);
                        left -= 1;
                    }
                    Err(ChannelError::NotReady) => break,
                    Err(e) => panic!("unexpected send error: {e:?}"),
                }
            }
            peak = peak.max(inflight.len());
            rounds += 1;
            for id in inflight {
                c.on_delivered(id);
                if ceiling_frozen {
                    // Counterfactual arm: the ceiling is frozen at the starting value,
                    // as it was BEFORE the fix (no tiering applied).
                    c.window_max = c.window_max.min(WINDOW_MAX_SLOW);
                    c.window = c.window.min(WINDOW_MAX_SLOW);
                }
            }
        }
        (rounds, peak)
    }

    let (rounds_before, peak_before) = drain(64, true);
    let (rounds_after, peak_after) = drain(64, false);

    // We fix the numbers explicitly — the report quotes them, not "got better".
    assert_eq!(
        (rounds_before, peak_before),
        (14, 5),
        "BEFORE: ceiling 5 ⇒ 14 rounds, peak in-flight 5"
    );
    assert_eq!(
        (rounds_after, peak_after),
        (7, 24),
        "AFTER: tier raises ceiling ⇒ 7 rounds, peak in-flight 24"
    );
    assert!(
        rounds_after < rounds_before && peak_after > peak_before,
        "raising the ceiling must cut rounds and raise parallelism"
    );
}

/// TASK-722: the core default is python parity (`Channel.py:551-555`).
/// An ordered Channel has no "skip sequence N", so failing one envelope and
/// keeping the Link stalls the peer's receiver at the hole
/// (`s2b_failed_message_stalls_the_peer_receiver`); tearing the Link down is
/// the only repair the protocol has.
#[test]
fn channel_core_default_tears_the_link_down() {
    let mut c = Channel::new(SeqOutlet::new()); // WITHOUT with_retry_policy.
    let t0 = Instant::now();
    c.send(&msg(b"a"), t0).unwrap();
    let ev = drive_to_exhaustion(&mut c, t0);
    assert_eq!(
        ev,
        vec![ChannelEvent::LinkTimedOut],
        "default = TeardownLink"
    );
    assert_eq!(c.tx_len(), 0, "_shutdown cleared the ring");
    assert!(c.outlet().timed_out, "default must call outlet.timed_out");
}

// ────────────── CHAN-RX-RING-UNBOUNDED-FORWARD ──────────────────

/// The guard that stood in `receive` BEFORE the fix — verbatim upstream
/// (`Channel.py:427-435`). `true` = the packet is admitted into `rx_ring`.
/// It lives in the test so that the counterfactual is a run, not a reasoning.
fn upstream_admits(next_rx: u16, sequence: u16) -> bool {
    if sequence < next_rx {
        let window_overflow = ((next_rx as u32 + WINDOW_MAX as u32) % SEQ_MODULUS) as u16;
        if window_overflow < next_rx {
            if sequence > window_overflow {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

/// The new guard — the same predicate as in `receive`.
fn window_admits(next_rx: u16, sequence: u16) -> bool {
    Channel::<MockOutlet>::forward_distance(next_rx, sequence) < WINDOW_MAX
}

/// Replacing the transcription must not let through anything upstream dropped:
/// otherwise "clamped the window" would turn into "weakened the dedup". The enumeration
/// is complete — all 65,536 sequences at each of the checked positions of
/// `next_rx_sequence`, including both sides of the wrap.
#[test]
fn upstream_guard_is_a_subset_of_the_window_guard() {
    let anchors: [u16; 7] = [0, 1, 47, 48, 1000, 0xFFFF - 47, 0xFFFF];
    let (mut checked, mut upstream_admitted, mut window_admitted) = (0u32, 0u32, 0u32);
    for next_rx in anchors {
        for sequence in 0..=u16::MAX {
            checked += 1;
            let upstream = upstream_admits(next_rx, sequence);
            let window = window_admits(next_rx, sequence);
            assert!(
                !window || upstream,
                "new guard admitted seq={sequence} at next_rx={next_rx}, which upstream did not admit"
            );
            upstream_admitted += u32::from(upstream);
            window_admitted += u32::from(window);
        }
    }
    // Evidence of execution: the enumeration really ran, rather than "did not fail".
    assert_eq!(
        checked,
        anchors.len() as u32 * 65_536,
        "pairs checked: {checked}"
    );
    // The new guard lets through EXACTLY the window at each position — not derived from
    // the run, but computed from the constant (otherwise the pin would be circular).
    assert_eq!(
        window_admitted,
        anchors.len() as u32 * WINDOW_MAX as u32,
        "admitted by new guard: {window_admitted}"
    );
    // MEASUREMENT of upstream on the same scene. The number is not round, because
    // positions right at the `u16` ceiling fall into the wrap branch `:429-433` and
    // lose some of the "lagging" ones: 65536+65535+65489+65488+64536+49+49.
    assert_eq!(
        upstream_admitted, 326_682,
        "admitted by upstream guard: {upstream_admitted}"
    );
    assert!(
        upstream_admitted / window_admitted > 900,
        "amplification {upstream_admitted}/{window_admitted} must be hundreds of times"
    );
}

/// `CHAN-RX-RING-UNBOUNDED-FORWARD` MEASUREMENT: how many entries land in
/// `rx_ring` if a peer (or an attacker) sends sequences forward, without
/// ever closing the hole. Both arms on one scene; the difference is only the
/// guard.
#[test]
fn s2a_forward_flood_is_bounded_by_the_window() {
    /// Frames in the stream. Two orders of magnitude more than [`WINDOW_MAX`], but
    /// well below 65,536 — the test must not take a minute.
    const FLOOD: u32 = 4096;
    /// Payload of one frame — "arbitrary size" from the entry.
    const PAYLOAD: usize = 1024;

    let mut c = ch();
    let body = vec![0xA5u8; PAYLOAD];
    // The hole: sequence 0 NEVER arrives; the stream runs from 1.
    let mut fed = 0u32;
    for sequence in 1..=FLOOD {
        assert!(
            c.receive(&frame(sequence as u16, &body))
                .unwrap()
                .is_empty(),
            "hole open — delivery is impossible"
        );
        fed += 1;
    }
    assert_eq!(fed, FLOOD, "execution note: frames fed {fed}");

    // Counterfactual — the same stream through the upstream guard.
    let upstream_admitted = (1..=FLOOD)
        .filter(|s| upstream_admits(0, *s as u16))
        .count();

    let ring = c.rx_len();
    assert_eq!(
        upstream_admitted, FLOOD as usize,
        "BEFORE: upstream put ALL {FLOOD} frames into the ring"
    );
    assert_eq!(
        ring,
        WINDOW_MAX as usize - 1,
        "AFTER: ring bounded by the window"
    );
    assert!(
        upstream_admitted / ring > 80,
        "amplification {upstream_admitted}/{ring} must be two orders of magnitude"
    );
}

/// The window boundary is pinned from both sides: `WINDOW_MAX-1` is still inside,
/// `WINDOW_MAX` is already outside. A one-sided pin would not distinguish
/// "clamped" from "clamped too hard".
#[test]
fn s2a_window_edge_is_pinned_on_both_sides() {
    let mut c = ch();
    let last_in = WINDOW_MAX - 1;
    assert!(c.receive(&frame(last_in, b"edge")).unwrap().is_empty());
    assert_eq!(
        c.rx_len(),
        1,
        "the last one in the window must land in the ring"
    );
    assert!(c.receive(&frame(WINDOW_MAX, b"over")).unwrap().is_empty());
    assert_eq!(
        c.rx_len(),
        1,
        "the first one past the window must be dropped"
    );
}

/// The legitimate wrap inside the window was not broken by the guard replacement: `next_rx`
/// is at the very ceiling, the sequence is already past zero — this is an EXPECTED packet.
#[test]
fn s2a_wrap_inside_the_window_survives_the_guard() {
    assert!(window_admits(0xFFF0, 0x0002), "distance 18 < WINDOW_MAX");
    assert!(
        !window_admits(0xFFF0, 0x0030),
        "distance 64 is already outside the window"
    );
}

// ────────────── CHAN-TEARDOWN-KEEPS-RX-RING ─────────────────────

/// `_clear_rings` (:379-386) clears BOTH rings. Before the fix, teardown
/// carried away only tx, and the receive ring survived the Link's death:
/// the accumulated payloads stayed in memory, and `next_rx_sequence`
/// stood on the hole of the previous session.
#[test]
fn s2b_teardown_clears_the_rx_ring_too() {
    let mut c =
        Channel::new(SeqOutlet::new()).with_retry_policy(RetryExhaustedAction::TeardownLink);
    c.register_message_type::<TestMsg>().unwrap();
    let t0 = Instant::now();
    // The receive half accumulated a hole: 1..3 arrived, 0 did not.
    for sequence in 1..=3u16 {
        assert!(c
            .receive(&frame(sequence, &[0xEEu8; 512]))
            .unwrap()
            .is_empty());
    }
    assert_eq!(c.rx_len(), 3, "note: ring indeed filled");
    // The transmit half reaches teardown.
    c.send(&msg(b"a"), t0).unwrap();
    let ev = drive_to_exhaustion(&mut c, t0);
    assert_eq!(ev, vec![ChannelEvent::LinkTimedOut]);
    assert_eq!(c.tx_len(), 0);
    assert_eq!(c.rx_len(), 0, "teardown must also release the receive ring");
}

// ────────────── CHAN-RTT-UNBOUNDED-TIMEOUT ──────────────────────

/// The RTT comes from the peer. We run `send`+`tick` on every
/// hostile value: before the fix `1e300`/`1e19` brought down
/// `Duration::from_secs_f64` with a panic right in `send`.
#[test]
fn s2b_hostile_rtt_neither_panics_nor_unbounds_the_timeout() {
    let hostile: [f64; 7] = [
        1e300,
        1e19,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        -1.0,
        RTT_MAX * 10.0,
    ];
    let mut driven = 0usize;
    for rtt in hostile {
        let mut o = SeqOutlet::new();
        o.rtt = rtt;
        let mut c = Channel::new(o);
        let t0 = Instant::now();
        let id = c.send(&msg(b"x"), t0).expect("send must succeed");
        // Evidence of execution: the deadline path was EXECUTED, not "did not crash".
        assert!(
            c.tick(t0).is_empty(),
            "rtt={rtt}: deadline must be in the future"
        );
        let ev = c.tick(t0 + PACKET_TIMEOUT_MAX);
        assert_eq!(
            ev,
            vec![ChannelEvent::Retried(id)],
            "rtt={rtt}: window must expire no later than PACKET_TIMEOUT_MAX"
        );
        driven += 1;
    }
    assert_eq!(driven, hostile.len(), "values driven: {driven}");
}

/// The second half of the same defect, which "does not panic" does not catch:
/// `NaN > RTT_FAST` = `false`, so an unmeasured RTT fell into the
/// FAST tiering branch and raised the window ceiling to 48.
#[test]
fn s2c_nan_rtt_does_not_read_as_a_fast_link() {
    let (_, max_nan, _) = drive_deliveries(f64::NAN, FAST_RATE_THRESHOLD * 2);
    assert_eq!(
        max_nan, WINDOW_MAX_SLOW,
        "NaN means 'RTT not measured', not 'link is fast'"
    );
    // Scene control: on an honest fast RTT the same arm does raise the ceiling.
    let (_, max_fast, _) = drive_deliveries(0.05, FAST_RATE_THRESHOLD);
    assert_eq!(max_fast, WINDOW_MAX_FAST, "discriminator alive");
}

// ────────────── CHAN-FAILMESSAGE-STALLS-PEER-RX ─────────────────

/// MEASUREMENT of the RECEIVING half of the `FailMessageKeepLink` policy.
///
/// The sending half was measured
/// (`s2b_fail_message_keep_link_policy_on_exhaustion`: tx_ring empty, Link alive),
/// the receiving half was not: the sender that refused never once met a
/// live [`Channel::receive`]. The sequence number is already spent
/// ([`Channel::send`] increments `next_sequence` before sending), and on the
/// wire there is no "skip the number" signal ⇒ the peer's receiver stalls at the hole.
///
/// Four arms on one scene, each with its own discriminator:
/// 1. refusal ⇒ **0** deliveries upward with 60 frames arrived;
/// 2. the ring runs into the window ([`WINDOW_MAX`] − 1 = 47) — that is, this is not
///    "messages will wait", but the loss of everything beyond the window;
/// 3. close the hole — the ring merges at once: 48 of 61, thirteen
///    lost for good. This shows the price, not just the fact;
/// 4. scene control: the same stream with frame 0 arrived delivers all 61 ⇒
///    the cause is precisely the hole, not a broken bench.
#[test]
fn s2b_failed_message_stalls_the_peer_receiver() {
    /// Frames AFTER the refused one. More than [`WINDOW_MAX`], so that the same
    /// run also hits the ring's ceiling.
    const AFTER: u16 = 60;

    // The opt-in policy under measurement (the default is TeardownLink).
    let mut tx =
        Channel::new(SeqOutlet::new()).with_retry_policy(RetryExhaustedAction::FailMessageKeepLink);
    let t0 = Instant::now();

    // (1) The first message is refused: the Link is alive, sequence 0 is burned.
    let lost = tx.send(&msg(b"lost"), t0).unwrap();
    assert_eq!(
        drive_to_exhaustion(&mut tx, t0),
        vec![ChannelEvent::DeliveryFailed(lost)],
        "scene: policy must be FailMessageKeepLink"
    );
    assert_eq!(tx.tx_len(), 0, "sender is free — that is the policy itself");

    // (2) After that the sender carries on as if nothing happened, and everything arrives.
    //     The frame with sequence 0 is not handed to the peer: it was not delivered, and
    //     there is no one left to re-send it — the envelope was removed from tx_ring.
    let mut rx = ch();
    let mut fed = 0u16;
    let mut delivered = 0usize;
    for i in 0..AFTER {
        let id = tx.send(&msg(&[i as u8]), t0).unwrap();
        let raw = tx
            .outlet()
            .sent_raw
            .last()
            .expect("frame serialized")
            .clone();
        tx.on_delivered(id); // the peer confirmed — the window was freed
        delivered += rx.receive(&raw).unwrap().len();
        fed += 1;
    }
    assert_eq!(fed, AFTER, "execution note: frames fed {fed}");
    assert_eq!(delivered, 0, "receiver did not pass up a single message");
    assert_eq!(
        rx.rx_len(),
        WINDOW_MAX as usize - 1,
        "the ring hit the window: everything past it is lost"
    );

    // (3) The price of the hole in frames: nothing closes it, but if frame 0
    //     had arrived, 48 of the 61 fed in would have gone upward.
    let drained = rx.receive(&frame(0, b"lost")).unwrap().len();
    assert_eq!(
        drained, WINDOW_MAX as usize,
        "the closing frame plus the ring merge at once"
    );
    assert_eq!((AFTER + 1) as usize - drained, 13, "lost for good, frames");

    // (4) Scene control: the same stream without the hole goes through in full.
    let mut ok = ch();
    let mut ok_delivered = ok.receive(&frame(0, b"lost")).unwrap().len();
    for sequence in 1..=AFTER {
        ok_delivered += ok.receive(&frame(sequence, b"x")).unwrap().len();
    }
    assert_eq!(
        ok_delivered,
        (AFTER + 1) as usize,
        "discriminator alive: without a hole the receiver hands over everything"
    );
    assert_eq!(ok.rx_len(), 0, "ring empty — no hole");
}

/// TASK-22: what may be proved. A frame in the window and a frame already
/// delivered (its proof lost) are proved; a frame the window guard drops is
/// not — proving it would report a frame that is gone as delivered.
#[test]
fn proves_held_and_delivered_frames_but_not_dropped_ones() {
    let mut c = ch();
    for seq in 0..3 {
        c.receive(&frame(seq, b"x")).unwrap();
    }
    assert_eq!(c.next_rx_sequence, 3, "scene");
    assert!(c.proves(3), "the expected frame");
    assert!(
        c.proves(3 + WINDOW_MAX - 1),
        "the last frame inside the window"
    );
    assert!(!c.proves(3 + WINDOW_MAX), "the first frame the guard drops");
    assert!(
        c.proves(2),
        "delivered, proof lost: the resend is proved again"
    );
    assert!(c.proves(0), "behind, still within one window");
    c.receive(&frame(3 + WINDOW_MAX, b"x")).unwrap();
    assert_eq!(
        c.rx_len(),
        0,
        "control: the guard does drop the frame `proves` refuses"
    );
}

/// The "behind" half wraps with the sequence: from `next_rx = 2`, the frame
/// `0xFFFF` was delivered just before the wrap.
#[test]
fn proves_behind_across_the_wrap() {
    let mut c = ch();
    c.next_rx_sequence = 2;
    assert!(c.proves(0xFFFF));
    assert!(c.proves(2u16.wrapping_sub(WINDOW_MAX)));
    assert!(!c.proves(2u16.wrapping_sub(WINDOW_MAX + 1)));
}
