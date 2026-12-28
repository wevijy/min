// SPDX-License-Identifier: Apache-2.0
//! TASK-889: how soon a message frame that nothing answered goes again.
//!
//! A message that fits one packet has no ARQ under it: a lost frame is sent
//! again by the delivery tick, once the row's ACK window (30 s) is out. To a
//! neighbour whose ACK comes in a third of a second that is a hundred round
//! trips of silence. The first retry comes after [`AckWaits::sent`] instead,
//! counted from how long the peer's last ACK took.
//!
//! The measure is the ACK itself and not the Link's RTT: only the initiator
//! measures that one, and from the last `LinkRequest` it sent, so on a path
//! slower than the resend period it comes out several times too short (0.53 s
//! for 4 s in `lost_frame_retry_sim`) and every message would go twice on the
//! narrowest path. Here the count starts at the FIRST send of the message. The
//! ACK of a message sent more than once does not tell which copy it answers,
//! so it at most doubles the measure ([`AckWaits::acked`]): taken as it is, one
//! lost frame cost the next message its early retry, and the delays came in a
//! row on two phones.
//!
//! The early retry is one frame on top of the row's schedule, never instead
//! of a step of it ([`AckWaits::take_early`]): after it the row stands at the
//! deadline and the attempt count it had without it. A retry that took the
//! place of the first step put every later one off, and a peer that came back
//! in between waited for them.

use std::collections::HashMap;
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

/// The shortest wait: above the work of a slow phone and the window the peer
/// batches its ACKs in.
const MIN_WAIT: Duration = Duration::from_secs(3);

/// The wait in ACK times of the peer.
const WAIT_ACK_TIMES: u32 = 2;

/// TASK-917: the silence that gives a Link up, in short waits: one for the
/// message, one for its early retry.
const SILENT_WAITS: u32 = 2;

/// What an ACK is taken to need while none of the peer's was timed: the first
/// message after a start. Too short for the path, it costs one frame, once.
const ASSUMED_ACK: Duration = Duration::from_secs(5);

/// Past it an ACK tells that the peer was away, not how slow the path is.
const TIMED_WITHIN: Duration = Duration::from_secs(60);

/// How long a message without an ACK is remembered, so that its later retries
/// get no short wait again.
const REMEMBER: Duration = Duration::from_secs(24 * 3600);

/// The messages waiting for their ACK and what the ACKs before them took.
#[derive(Default)]
pub(super) struct AckWaits {
    first_sent: HashMap<i64, FirstSend>,
    /// Peer → from the first send of its last answered message to the ACK.
    took: HashMap<[u8; ADDRESS_LEN], Duration>,
    /// When the short waits handed out run out.
    due: Vec<Instant>,
    /// TASK-917: peer → when to look whether its Link has been silent since
    /// something was sent on it, and the silence that gives the Link up.
    silence: HashMap<[u8; ADDRESS_LEN], (Instant, Duration)>,
}

/// The first send of a queue row.
struct FirstSend {
    at: Instant,
    /// Whether the row went again after it.
    again: bool,
    /// While the early retry is ahead: when it is due, and the row's own ACK
    /// deadline, Unix ms.
    early: Option<(Instant, i64)>,
}

impl AckWaits {
    /// The frame of `row` goes to `peer`. Returns the wait before its first
    /// retry if it is shorter than `full`; `None` leaves the full window: the
    /// row was sent before, or the path is too slow to gain. `deadline_ms` is
    /// the end of that window, Unix ms, for [`Self::take_early`].
    pub(super) fn sent(
        &mut self,
        row: i64,
        peer: &[u8; ADDRESS_LEN],
        now: Instant,
        full: Duration,
        deadline_ms: i64,
    ) -> Option<Duration> {
        self.first_sent
            .retain(|_, first| now.saturating_duration_since(first.at) < REMEMBER);
        if let Some(first) = self.first_sent.get_mut(&row) {
            first.again = true;
            return None;
        }
        let wait = self.short_wait(peer);
        let early = (wait < full).then_some((now + wait, deadline_ms));
        self.first_sent.insert(
            row,
            FirstSend {
                at: now,
                again: false,
                early,
            },
        );
        let (due, _) = early?;
        self.due.push(due);
        Some(wait)
    }

    /// How long an answer of `peer` is waited for.
    fn short_wait(&self, peer: &[u8; ADDRESS_LEN]) -> Duration {
        self.took
            .get(peer)
            .copied()
            .unwrap_or(ASSUMED_ACK)
            .saturating_mul(WAIT_ACK_TIMES)
            .max(MIN_WAIT)
    }

    /// TASK-917: something `peer` answers went to it on its Link. The Link is
    /// looked at once the early retry has had as long as the first send.
    pub(super) fn watch_silence(&mut self, peer: [u8; ADDRESS_LEN], now: Instant) {
        let span = self.short_wait(&peer).saturating_mul(SILENT_WAITS);
        self.silence.entry(peer).or_insert((now + span, span));
    }

    /// TASK-917: the peers whose Link is to be looked at now, each with the
    /// silence that gives it up. Told once; [`Self::look_again`] puts back one
    /// that has not been silent for that long yet.
    pub(super) fn take_silence_due(&mut self, now: Instant) -> Vec<([u8; ADDRESS_LEN], Duration)> {
        let due: Vec<_> = self
            .silence
            .iter()
            .filter(|(_, (at, _))| *at <= now)
            .map(|(peer, (_, span))| (*peer, *span))
            .collect();
        for (peer, _) in &due {
            self.silence.remove(peer);
        }
        due
    }

    /// TASK-917: `peer` has come into reach anew while something sent to it is
    /// unanswered. A Min that was restarted does that, so the shortest wait is
    /// silence enough, counted like the longer one from the send.
    pub(super) fn seen_back(&mut self, peer: &[u8; ADDRESS_LEN]) {
        if let Some((at, span)) = self.silence.get_mut(peer) {
            if *span > MIN_WAIT {
                *at -= *span - MIN_WAIT;
                *span = MIN_WAIT;
            }
        }
    }

    /// See [`Self::take_silence_due`].
    pub(super) fn look_again(&mut self, peer: [u8; ADDRESS_LEN], at: Instant, span: Duration) {
        self.silence.insert(peer, (at, span));
    }

    /// The delivery tick is to run in `wait` rather than at its own period.
    pub(super) fn wake_in(&mut self, now: Instant, wait: Duration) {
        self.due.push(now + wait);
    }

    /// Whether this retry of `row` is its early one: the deadline to put the
    /// row back to, told once. `None` for a step of the ladder, and for a
    /// retry before the short wait ran out: a session raised again resends
    /// the row at once, and that send counts as an attempt.
    pub(super) fn take_early(&mut self, row: i64, now: Instant, now_ms: i64) -> Option<i64> {
        let (due, deadline_ms) = self.first_sent.get_mut(&row)?.early.take()?;
        (now >= due && now_ms < deadline_ms).then_some(deadline_ms)
    }

    /// `peer` confirmed `row`. The time of a row that went again is the path's
    /// own or that of a lost frame, unknown which: it raises the measure
    /// twofold at most, so a path that did grow slow is learned in a few rows.
    pub(super) fn acked(&mut self, row: i64, peer: [u8; ADDRESS_LEN], now: Instant) {
        if let Some(first) = self.first_sent.remove(&row) {
            let mut took = now.saturating_duration_since(first.at);
            if took < TIMED_WITHIN {
                if first.again {
                    let before = self.took.get(&peer).copied().unwrap_or(ASSUMED_ACK);
                    took = took.min(before.saturating_mul(2));
                }
                self.took.insert(peer, took);
            }
        }
    }

    /// Whether a short wait ran out since the last call.
    pub(super) fn take_due(&mut self, now: Instant) -> bool {
        let armed = self.due.len();
        self.due.retain(|at| *at > now);
        self.due.len() < armed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: Duration = Duration::from_secs(30);
    const PEER: [u8; ADDRESS_LEN] = [7; ADDRESS_LEN];
    const UNTIL: i64 = 30_000;

    fn after(now: Instant, ms: u64) -> Instant {
        now + Duration::from_millis(ms)
    }

    #[test]
    fn the_first_retry_waits_for_the_ack_the_peer_is_known_by() {
        let t = Instant::now();
        let mut w = AckWaits::default();
        let assumed = ASSUMED_ACK * WAIT_ACK_TIMES;
        assert_eq!(
            w.sent(1, &PEER, t, FULL, UNTIL),
            Some(assumed),
            "nothing timed"
        );
        w.acked(1, PEER, after(t, 300));
        assert_eq!(w.sent(2, &PEER, t, FULL, UNTIL), Some(MIN_WAIT));
        assert_eq!(
            w.sent(2, &PEER, t, FULL, UNTIL),
            None,
            "a retry keeps the ladder"
        );
        assert!(!w.take_due(after(t, 2_900)));
        assert!(w.take_due(after(t, 3_000)));
        assert!(!w.take_due(after(t, 3_100)), "told once");
        let other = [8; ADDRESS_LEN];
        assert_eq!(
            w.sent(3, &other, t, FULL, UNTIL),
            Some(assumed),
            "each its own"
        );
    }

    /// The ladder reaches past the time an ACK is timed for: a row the peer
    /// does not answer must not get a short wait, and a frame, at each step.
    #[test]
    fn an_unanswered_row_gets_one_short_wait() {
        let t = Instant::now();
        let mut w = AckWaits::default();
        assert!(w.sent(1, &PEER, t, FULL, UNTIL).is_some());
        for s in [40, 100, 700, 7_000] {
            assert_eq!(
                w.sent(1, &PEER, after(t, s * 1_000), FULL, UNTIL),
                None,
                "{s} s"
            );
        }
        w.acked(1, PEER, after(t, 7_001_000));
        let assumed = Some(ASSUMED_ACK * WAIT_ACK_TIMES);
        assert_eq!(
            w.sent(2, &PEER, t, FULL, UNTIL),
            assumed,
            "it was away, not slow"
        );
    }

    #[test]
    fn the_early_retry_is_told_once_and_not_past_the_deadline() {
        let t = Instant::now();
        let mut w = AckWaits::default();
        let due = t + ASSUMED_ACK * WAIT_ACK_TIMES;
        assert_eq!(w.take_early(1, due, 0), None, "never sent");
        w.sent(1, &PEER, t, FULL, UNTIL);
        assert_eq!(w.take_early(1, due, UNTIL - 1), Some(UNTIL));
        assert_eq!(w.take_early(1, due, UNTIL - 1), None, "told once");
        w.sent(2, &PEER, t, FULL, UNTIL);
        assert_eq!(w.take_early(2, due, UNTIL), None, "the ladder's own step");
        w.sent(3, &PEER, t, FULL, UNTIL);
        assert_eq!(w.take_early(3, after(t, 500), 500), None, "a redrive");
        assert_eq!(w.take_early(3, due, 10_000), None, "and none after it");
    }

    #[test]
    fn a_silent_link_is_looked_at_once_after_the_early_retry_had_its_time() {
        let t = Instant::now();
        let mut w = AckWaits::default();
        w.sent(1, &PEER, t, FULL, UNTIL);
        w.acked(1, PEER, after(t, 300));
        w.watch_silence(PEER, t);
        w.watch_silence(PEER, after(t, 5_000));
        assert!(w.take_silence_due(after(t, 5_900)).is_empty());
        let span = MIN_WAIT * SILENT_WAITS;
        assert_eq!(
            w.take_silence_due(after(t, 6_000)),
            vec![(PEER, span)],
            "from the first send"
        );
        assert!(w.take_silence_due(after(t, 60_000)).is_empty(), "once");
        w.look_again(PEER, after(t, 61_000), span);
        assert_eq!(w.take_silence_due(after(t, 61_000)), vec![(PEER, span)]);
    }

    #[test]
    fn a_contact_seen_back_needs_the_shortest_silence() {
        let t = Instant::now();
        let mut w = AckWaits::default();
        w.seen_back(&PEER);
        assert!(w.take_silence_due(after(t, 99_000)).is_empty(), "no send");
        w.watch_silence(PEER, t);
        w.seen_back(&PEER);
        w.seen_back(&PEER);
        assert!(w.take_silence_due(after(t, 2_900)).is_empty());
        assert_eq!(
            w.take_silence_due(after(t, 3_000)),
            vec![(PEER, MIN_WAIT)],
            "from the send, not from the meeting"
        );
    }

    #[test]
    fn a_slow_path_waits_longer_and_a_very_slow_one_the_full_window() {
        let t = Instant::now();
        let mut w = AckWaits::default();
        w.sent(1, &PEER, t, FULL, UNTIL);
        w.acked(1, PEER, after(t, 4_000));
        assert_eq!(
            w.sent(2, &PEER, t, FULL, UNTIL),
            Some(Duration::from_secs(8))
        );
        w.acked(2, PEER, after(t, 15_000));
        assert_eq!(w.sent(3, &PEER, t, FULL, UNTIL), None);
    }

    /// On two phones the messages after a lost one were late too: the time of
    /// the lost one was taken for the path's own.
    #[test]
    fn a_lost_frame_does_not_put_off_the_retry_of_the_next_message() {
        let t = Instant::now();
        let mut w = AckWaits::default();
        w.sent(1, &PEER, t, FULL, UNTIL);
        w.acked(1, PEER, after(t, 1_000));
        w.sent(2, &PEER, t, FULL, UNTIL);
        w.sent(2, &PEER, after(t, 30_000), FULL, UNTIL);
        w.acked(2, PEER, after(t, 31_000));
        assert_eq!(
            w.sent(3, &PEER, t, FULL, UNTIL),
            Some(Duration::from_secs(4)),
            "twice the wait before, not twice the 31 s"
        );
    }

    /// The other half: a path that grew slow is learned from its retried
    /// messages alone, or each of them would go twice for good.
    #[test]
    fn a_path_that_grew_slow_is_learned_from_retried_messages() {
        let t = Instant::now();
        let mut w = AckWaits::default();
        w.sent(0, &PEER, t, FULL, UNTIL);
        w.acked(0, PEER, after(t, 300));
        let ack_ms = 8_000;
        let mut twice = 0;
        for row in 1..=20 {
            let wait = w.sent(row, &PEER, t, FULL, UNTIL).unwrap_or(FULL);
            if wait < Duration::from_millis(ack_ms) {
                twice += 1;
                w.sent(row, &PEER, t + wait, FULL, UNTIL);
            }
            w.acked(row, PEER, after(t, ack_ms));
        }
        assert!((1..=4).contains(&twice), "sent twice: {twice} of 20");
    }
}
