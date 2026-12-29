// SPDX-License-Identifier: Apache-2.0
//! `BOOT-SYNC-FAILURE-NEVER-RETRIED` / `PROP-SYNC-PASS-CAP`: whether a mailbox
//! sync with the propagation node is still owed, and when to try it again.
//!
//! Policy `PKT-F10d-G1-AUTOSYNC` (decided 2026-09-03): a sync runs at start and
//! when a path to the node appears. TASK-761 (decided 2026-12-14) adds one
//! schedule: while the node is reachable and nothing is owed, the mailbox is
//! pulled again [`ONLINE_PULL_EVERY`] after the last sync started, so mail
//! that reached the node after it is not held until the next path or
//! neighbour. TASK-923 (decided 2026-12-29): a session with a contact is a cue to
//! pull sooner. A sync that did not
//! reach its end is not a schedule: the mail it was for is still on the node,
//! and no later event starts another one (the next announce does not "open"
//! a path that is already there). So a sync is owed from its start until the
//! node says there is nothing more; a failed one is retried after a doubling
//! pause, and one cut by [`crate::propagation::sync::MAX_SYNC_ROUNDS`]
//! continues after a short one. After success nothing is owed and nothing is
//! sent.
//!
//! Sans-io: the caller says when a sync starts and how it ended, and asks
//! [`SyncDebt::poll`] on its tick whether to start one now.

use std::time::Duration;
use tokio::time::Instant;

/// Pause before the second retry in a row of a sync that ended without
/// finishing; the first one goes at once ([`SYNC_RETRIES_AT_ONCE`]).
pub const SYNC_RETRY_BASE: Duration = Duration::from_secs(30);

/// TASK-817: how many failed syncs in a row are retried at once. One lost
/// `LinkProof` on BLE failed the first mailbox sync at the proof wait and
/// cost [`SYNC_RETRY_BASE`] on top (`holder_pull_sim`, seeds 4 and 6); as a
/// pull's first failed Link (TASK-795), the first failure is the path's
/// loss, and a second one in a row pauses.
pub const SYNC_RETRIES_AT_ONCE: u32 = 1;

/// Ceiling of the doubling pause. A retry raises a PQ Link to the node, so a
/// node that stays unreachable costs one handshake per this period at most.
pub const SYNC_RETRY_MAX: Duration = Duration::from_secs(15 * 60);

/// Pause before continuing a sync cut by the round cap: the remainder is
/// known to be there, and the pause only lets the bodies of the last pages
/// clear the Link.
pub const SYNC_CONTINUE_AFTER_CAP: Duration = Duration::from_secs(5);

/// TASK-594: how long after a neighbour connects the mailbox is pulled.
/// Neighbours that come together share one pull.
pub const NEIGHBOUR_PULL_DELAY: Duration = Duration::from_secs(2);

/// TASK-594: the least pause between two pulls owed to a new neighbour. A
/// pull is a PQ Link to the node, so a flapping connection must not buy one
/// each time; the pull is put off, not dropped. TASK-818: the same pace
/// holds for a neighbour that cuts the pause of a failed sync short.
pub const NEIGHBOUR_PULL_MIN_GAP: Duration = Duration::from_secs(60);

/// TASK-818 (decided 2026-12-17): an owed sync's next attempt is moved up by a
/// neighbour no more often than this. A neighbour is only a cue that the
/// node may be in reach again; a link that drops and returns every few
/// seconds would otherwise buy an attempt, a PQ Link to the node, each time.
pub const NEIGHBOUR_HASTEN_EVERY: Duration = SYNC_RETRY_MAX;

/// TASK-818: the window of the attempt cap below.
pub const ATTEMPT_CAP_WINDOW: Duration = Duration::from_secs(60 * 60);

/// TASK-818 (decided 2026-12-17): the worst case of sync attempts in an
/// [`ATTEMPT_CAP_WINDOW`] once the pause is at its ceiling, with a link that
/// keeps flapping and a node that refuses every sync. A failed attempt keeps
/// the pause, so the retries come one per [`SYNC_RETRY_MAX`]; the neighbours
/// move one up per [`NEIGHBOUR_HASTEN_EVERY`]. An hour holds four of each.
pub const SYNC_ATTEMPTS_PER_WINDOW_AT_MOST: u64 = ATTEMPT_CAP_WINDOW.as_secs()
    / SYNC_RETRY_MAX.as_secs()
    + ATTEMPT_CAP_WINDOW.as_secs() / NEIGHBOUR_HASTEN_EVERY.as_secs();

/// TASK-761: how long after the last sync started an online client pulls
/// its mailbox again.
///
/// Assumption, named: one period for every interface, priced on the dear
/// one, BLE: twelve pulls an hour, each a sync with the node (a Link and
/// its requests); its bytes on the air are not measured yet. A shorter
/// period on TCP alone would need the interface of the path to the node,
/// which the path table does not keep. Five minutes bounds the wait the
/// user sees for mail the node holds.
pub const ONLINE_PULL_EVERY: Duration = Duration::from_secs(5 * 60);

/// TASK-923 (decided 2026-12-29): the least pause between two pulls owed to a
/// session that came up. A session is a cue that a letter may have gone onto
/// the node a moment before it, while we did not answer. Sessions over BLE
/// come up many times an hour; a cue inside the pause is dropped, not put
/// off, because the pull of the period ([`ONLINE_PULL_EVERY`]) is due by the
/// same time. So sessions add at most twelve pulls an hour to the twelve of
/// the period, and none while a sync keeps failing.
pub const SESSION_PULL_MIN_GAP: Duration = ONLINE_PULL_EVERY;

/// TASK-824: what names a storage node's announce for a refusal that holds
/// until it changes: the node's keys and what its card says, without the
/// card's clock. The caller computes it; here it is only compared.
pub type NodeMark = [u8; 32];

/// TASK-824: a refusal that said when to come back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// The node does not serve this client: no attempt until its announce
    /// says something else (or the app restarts, which forgets this).
    ForGood(NodeMark),
    /// The node is busy: no attempt before this.
    Until(Instant),
}

/// The owed-sync state of one node.
#[derive(Debug)]
pub struct SyncDebt {
    owed: bool,
    /// When the next attempt is due. `None` while owed means the last attempt
    /// has not been seen ending yet: the first idle poll schedules the retry.
    next_at: Option<Instant>,
    backoff: Duration,
    /// TASK-817: failed syncs in a row, for [`SYNC_RETRIES_AT_ONCE`].
    failures: u32,
    /// When the last pull owed to a new neighbour was due.
    neighbour_pull_at: Option<Instant>,
    /// TASK-761: when the last sync started.
    last_started: Option<Instant>,
    /// TASK-818: a neighbour came while a sync was running; if that sync
    /// fails, its retry goes no later than this.
    neighbour_cue: Option<Instant>,
    /// TASK-818: when the last attempt a neighbour moved up was due, for
    /// [`NEIGHBOUR_HASTEN_EVERY`].
    hastened_at: Option<Instant>,
    /// TASK-824: the last refusal said when to come back.
    hold: Option<Hold>,
    /// TASK-923: when the last pull owed to a session was due, for
    /// [`SESSION_PULL_MIN_GAP`].
    session_pull_at: Option<Instant>,
    /// TASK-923: a session came up while a sync was running, which may have
    /// passed the letter by; if that sync finishes, one more pull is owed.
    session_cue: Option<Instant>,
}

impl Default for SyncDebt {
    fn default() -> Self {
        Self {
            owed: false,
            next_at: None,
            backoff: SYNC_RETRY_BASE,
            failures: 0,
            neighbour_pull_at: None,
            last_started: None,
            neighbour_cue: None,
            hastened_at: None,
            hold: None,
            session_pull_at: None,
            session_cue: None,
        }
    }
}

impl SyncDebt {
    /// A sync has started at `now`: it is owed until [`Self::finished`].
    pub fn started(&mut self, now: Instant) {
        self.owed = true;
        self.next_at = None;
        self.last_started = Some(now);
        self.neighbour_cue = None;
        self.session_cue = None;
    }

    /// The node said there is nothing more: nothing is owed, but for a
    /// session that came up meanwhile ([`Self::session_came_up`]).
    pub fn finished(&mut self) {
        let cue = self.session_cue;
        *self = Self {
            neighbour_pull_at: self.neighbour_pull_at,
            last_started: self.last_started,
            hastened_at: self.hastened_at,
            session_pull_at: self.session_pull_at,
            owed: cue.is_some(),
            next_at: cue,
            ..Self::default()
        };
    }

    /// TASK-923: a session with a contact came up. What the contact wrote
    /// while we did not answer may lie on the node since a moment ago, and
    /// its row is the node's: nobody sends it here directly. The mailbox is
    /// owed a pull [`NEIGHBOUR_PULL_DELAY`] from `now`, once per
    /// [`SESSION_PULL_MIN_GAP`].
    ///
    /// A sync already owed takes the letter with it, and its pause stays as
    /// it is: a session says nothing of the node, so a refusing or
    /// unreachable one costs no attempt more (TASK-818).
    pub fn session_came_up(&mut self, now: Instant) {
        let paced = self
            .session_pull_at
            .is_some_and(|last| now < last + SESSION_PULL_MIN_GAP);
        if paced || (self.owed && self.next_at.is_some()) {
            return;
        }
        let at = now + NEIGHBOUR_PULL_DELAY;
        self.session_pull_at = Some(at);
        if self.owed {
            self.session_cue = Some(at);
        } else {
            self.owed = true;
            self.next_at = Some(at);
        }
    }

    /// TASK-594: a neighbour connected while the path to the node is live,
    /// so no announce of the node will start a sync. The mailbox is owed a
    /// pull [`NEIGHBOUR_PULL_DELAY`] from `now`, and no sooner than
    /// [`NEIGHBOUR_PULL_MIN_GAP`] after the previous such pull.
    ///
    /// TASK-818: a sync already owed is a failed one waiting out its pause,
    /// which grows to [`SYNC_RETRY_MAX`] while the node is out of reach, so
    /// the node's return cost up to 15 minutes. A neighbour is the cue that
    /// the node may be in reach again: the retry is moved to the same paced
    /// pull, if that is sooner, no sooner than [`SYNC_RETRY_BASE`] after the
    /// last attempt started and [`NEIGHBOUR_HASTEN_EVERY`] after the last
    /// attempt a neighbour moved up (decided 2026-12-17). The pause is kept:
    /// if the attempt fails, the next waits as long as it would have, so a
    /// flapping link and a refusing node cost at most
    /// [`SYNC_ATTEMPTS_PER_WINDOW_AT_MOST`] attempts an hour. A sync still
    /// running keeps the pull for its retry.
    pub fn neighbour_came(&mut self, now: Instant) {
        let mut at = now + NEIGHBOUR_PULL_DELAY;
        if let Some(last) = self.neighbour_pull_at {
            at = at.max(last + NEIGHBOUR_PULL_MIN_GAP);
        }
        if self.owed {
            // A retry the neighbour moves up keeps the base pause after the
            // last attempt: the pace of the neighbours' pulls alone lets
            // one follow a backoff retry seconds later.
            if let Some(last) = self.last_started {
                at = at.max(last + SYNC_RETRY_BASE);
            }
            if let Some(last) = self.hastened_at {
                at = at.max(last + NEIGHBOUR_HASTEN_EVERY);
            }
            // TASK-824: nor before a busy node's time.
            if let Some(Hold::Until(until)) = self.hold {
                at = at.max(until);
            }
            match self.next_at {
                Some(due) if at < due => {
                    self.next_at = Some(at);
                    self.neighbour_pull_at = Some(at);
                    self.hastened_at = Some(at);
                }
                Some(_) => {}
                None => self.neighbour_cue = Some(self.neighbour_cue.map_or(at, |c| c.min(at))),
            }
            return;
        }
        self.owed = true;
        self.next_at = Some(at);
        self.neighbour_pull_at = Some(at);
    }

    /// TASK-929: another node keeps the mailbox from now on. What the last
    /// one earned goes with it: its refusals, its pause, its pace. The new
    /// one is owed a pull [`NEIGHBOUR_PULL_DELAY`] from `now`; a sync with
    /// the last one, `running` still, leaves it owed however it ends.
    pub fn node_chosen(&mut self, now: Instant, running: bool) {
        let at = now + NEIGHBOUR_PULL_DELAY;
        *self = Self {
            owed: true,
            next_at: (!running).then_some(at),
            session_cue: running.then_some(at),
            neighbour_cue: running.then_some(at),
            ..Self::default()
        };
    }

    /// TASK-824: the node refused this client for good ("you are not
    /// served here"). No attempt starts while [`Self::held`] is asked with
    /// the same `mark`; the sync stays owed for when it changes.
    pub fn refused_for_good(&mut self, mark: NodeMark) {
        self.hold = Some(Hold::ForGood(mark));
    }

    /// TASK-824: the node is busy and asked to come back `after` from
    /// `now`. The retry goes no sooner than that, and no sooner than the
    /// pause this failure earns by itself.
    pub fn refused_until(&mut self, now: Instant, after: Duration) {
        let until = now + after;
        let at = self.retry_at(now).unwrap_or(now).max(until);
        self.next_at = Some(at);
        self.hold = Some(Hold::Until(until));
    }

    /// TASK-824: whether the last refusal still bars a start at `now`.
    /// `mark` names the node's announce as known now (`None`: no path to
    /// it); a refusal for good is lifted by a different one, a busy node's
    /// by its time running out.
    pub fn held(&mut self, now: Instant, mark: Option<&NodeMark>) -> bool {
        let lifted = match self.hold {
            None => return false,
            Some(Hold::Until(until)) => now >= until,
            Some(Hold::ForGood(held)) => mark.is_some_and(|mark| *mark != held),
        };
        if lifted {
            self.hold = None;
        }
        !lifted
    }

    /// The sync stopped at the round cap with mail left on the node.
    pub fn cut_by_cap(&mut self, now: Instant) {
        self.owed = true;
        self.next_at = Some(now + SYNC_CONTINUE_AFTER_CAP);
        self.backoff = SYNC_RETRY_BASE;
        self.failures = 0;
    }

    /// Whether to start a sync now.
    ///
    /// `ready` = no sync is running and the node is reachable (its path is
    /// known). An owed sync seen idle for the first time is scheduled one
    /// backoff later, and the backoff doubles up to [`SYNC_RETRY_MAX`];
    /// the first [`SYNC_RETRIES_AT_ONCE`] in a row go at once.
    pub fn poll(&mut self, now: Instant, ready: bool) -> bool {
        if !ready {
            return false;
        }
        // TASK-761: online and nothing owed — pull again once the period
        // since the last sync is over. Only after a first sync: the start of
        // the session and a new path pull by themselves.
        if !self.owed {
            return self
                .last_started
                .is_some_and(|last| now >= last + ONLINE_PULL_EVERY);
        }
        match self.next_at {
            None => match self.retry_at(now) {
                None => true,
                Some(at) => {
                    self.next_at = Some(at);
                    false
                }
            },
            Some(at) if now >= at => {
                self.next_at = None;
                true
            }
            Some(_) => false,
        }
    }

    /// An attempt that did not finish has ended at `now`: count the failure
    /// and say when to retry, `None` for at once. The backoff doubles up to
    /// [`SYNC_RETRY_MAX`]; the first [`SYNC_RETRIES_AT_ONCE`] in a row go at
    /// once.
    fn retry_at(&mut self, now: Instant) -> Option<Instant> {
        self.failures = self.failures.saturating_add(1);
        if self.failures <= SYNC_RETRIES_AT_ONCE {
            return None;
        }
        let mut at = now + self.backoff;
        // TASK-818: a neighbour came while this attempt ran.
        if let Some(cue) = self.neighbour_cue.take() {
            if cue < at {
                at = cue.max(now);
                self.neighbour_pull_at = Some(at);
                self.hastened_at = Some(at);
            }
        }
        self.backoff = (self.backoff * 2).min(SYNC_RETRY_MAX);
        Some(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Times at which a sync that keeps failing is retried, from its first end.
    fn retry_offsets(debt: &mut SyncDebt, start: Instant, attempts: usize) -> Vec<Duration> {
        let mut out = Vec::new();
        let mut now = start;
        let step = Duration::from_secs(1);
        while out.len() < attempts {
            if debt.poll(now, true) {
                out.push(now - start);
                debt.started(now);
            }
            now += step;
        }
        out
    }

    #[test]
    fn nothing_is_owed_before_a_sync_or_after_a_finished_one() {
        let now = Instant::now();
        let mut debt = SyncDebt::default();
        assert!(!debt.poll(now, true));
        debt.started(now);
        debt.finished();
        for s in [0, 60, ONLINE_PULL_EVERY.as_secs() - 1] {
            assert!(!debt.poll(now + Duration::from_secs(s), true));
        }
    }

    /// TASK-929: a busy node's "come back in 18 hours" and a refusal for
    /// good are the last node's, not the chosen one's. A sync still running
    /// with the last one does not pay the new one's pull.
    #[test]
    fn a_chosen_node_owes_nothing_to_the_last_one() {
        let now = Instant::now();
        let soon = now + NEIGHBOUR_PULL_DELAY;
        let mut busy = SyncDebt::default();
        busy.started(now);
        busy.refused_until(now, Duration::from_secs(65_535));
        assert!(busy.held(soon, None), "scene: the last node holds us off");
        busy.node_chosen(now, false);
        assert!(!busy.held(now, None));
        assert!(!busy.poll(now, true));
        assert!(busy.poll(soon, true));

        let mut barred = SyncDebt::default();
        barred.refused_for_good([1; 32]);
        barred.node_chosen(now, false);
        assert!(!barred.held(now, None));

        let mut running = SyncDebt::default();
        running.started(now);
        running.node_chosen(now, true);
        running.finished();
        assert!(!running.poll(now, true));
        assert!(running.poll(soon, true));
    }

    /// TASK-761: online, a finished sync is followed by one pull a period
    /// after it started, then one per period — not a burst — and none while
    /// the node is out of reach.
    #[test]
    fn an_online_client_pulls_once_per_period() {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.started(start);
        debt.finished();
        let mut pulls = Vec::new();
        let mut now = start;
        while now < start + 3 * ONLINE_PULL_EVERY + Duration::from_secs(1) {
            if debt.poll(now, true) {
                pulls.push((now - start).as_secs());
                debt.started(now);
                debt.finished();
            }
            now += Duration::from_secs(1);
        }
        let p = ONLINE_PULL_EVERY.as_secs();
        assert_eq!(pulls, vec![p, 2 * p, 3 * p]);
        assert!(!debt.poll(start + 10 * ONLINE_PULL_EVERY, false));
    }

    #[test]
    fn a_failed_sync_is_retried_with_a_doubling_pause_up_to_the_ceiling() {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.started(start);
        let offsets = retry_offsets(&mut debt, start, 7);
        let gaps: Vec<u64> = std::iter::once(offsets[0])
            .chain(offsets.windows(2).map(|w| w[1] - w[0]))
            .map(|d| d.as_secs())
            .collect();
        // TASK-817: the first retry goes at once (it was 30 s); the pauses
        // after it are as before.
        assert_eq!(gaps, vec![0, 31, 61, 121, 241, 481, 901]);
    }

    #[test]
    fn a_new_neighbour_owes_one_paced_pull() {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.neighbour_came(start);
        // A second neighbour inside the delay shares the pull.
        debt.neighbour_came(start + Duration::from_secs(1));
        assert!(!debt.poll(start + Duration::from_secs(1), true));
        assert!(debt.poll(start + NEIGHBOUR_PULL_DELAY, true));
        debt.started(start + NEIGHBOUR_PULL_DELAY);
        debt.finished();
        // The next neighbour waits out the gap since the previous pull.
        let again = start + Duration::from_secs(10);
        debt.neighbour_came(again);
        let due = start + NEIGHBOUR_PULL_DELAY + NEIGHBOUR_PULL_MIN_GAP;
        assert!(!debt.poll(due - Duration::from_secs(1), true));
        assert!(debt.poll(due, true));
    }

    /// TASK-923: a session owes one pull soon, and the next only after the
    /// pause.
    #[test]
    fn a_session_owes_one_paced_pull() {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.session_came_up(start);
        debt.session_came_up(start + Duration::from_secs(1));
        assert!(!debt.poll(start + Duration::from_secs(1), true));
        let first = start + NEIGHBOUR_PULL_DELAY;
        assert!(debt.poll(first, true));
        debt.started(first);
        debt.finished();
        // Inside the pause: dropped, the pull of the period covers it.
        debt.session_came_up(first + Duration::from_secs(60));
        assert!(!debt.poll(first + SESSION_PULL_MIN_GAP - Duration::from_secs(1), true));
        assert!(debt.poll(first + ONLINE_PULL_EVERY, true));
        debt.started(first + ONLINE_PULL_EVERY);
        debt.finished();
        // The pause is over: the session is a cue again.
        let again = first + ONLINE_PULL_EVERY + Duration::from_secs(10);
        debt.session_came_up(again);
        assert!(debt.poll(again + NEIGHBOUR_PULL_DELAY, true));
    }

    /// TASK-923: the running sync may have listed the mailbox before the
    /// letter came to it.
    #[test]
    fn a_session_during_a_running_sync_owes_a_pull_after_it() {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.started(start);
        debt.session_came_up(start + Duration::from_secs(1));
        assert!(!debt.poll(start + Duration::from_secs(4), false));
        debt.finished();
        let now = start + Duration::from_secs(5);
        assert!(debt.poll(now, true));
        debt.started(now);
        debt.finished();
        assert!(!debt.poll(now + Duration::from_secs(60), true));
    }

    /// Starts of a sync over `secs` seconds, with a session coming up every
    /// `sessions` seconds and a neighbour every `flap` (0: never); each sync
    /// takes a second and ends as `succeeds` says.
    fn starts_with_sessions(secs: u64, sessions: u64, flap: u64, succeeds: bool) -> Vec<u64> {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.started(start);
        let mut starts = vec![0];
        let mut running_until = Some(start + Duration::from_secs(1));
        let every = |s: u64, period: u64| period != 0 && s.is_multiple_of(period);
        for s in 1..secs {
            let now = start + Duration::from_secs(s);
            if every(s, sessions) {
                debt.session_came_up(now);
            }
            if every(s, flap) {
                debt.neighbour_came(now);
            }
            if running_until.is_some_and(|end| now >= end) {
                running_until = None;
                if succeeds {
                    debt.finished();
                }
            }
            if debt.poll(now, running_until.is_none()) {
                starts.push(s);
                debt.started(now);
                running_until = Some(now + Duration::from_secs(1));
            }
        }
        starts
    }

    /// TASK-923, the worst case an hour: sessions add twelve pulls to the
    /// twelve of the period, and none to a node that keeps failing us.
    #[test]
    fn sessions_buy_twelve_pulls_an_hour_and_none_from_a_failing_node() {
        let hour = 3_600;
        let quiet = starts_with_sessions(hour, 0, 0, true).len();
        for every in [1, 7, 60, 299, 301] {
            let busy = starts_with_sessions(hour, every, 0, true).len();
            assert!(
                (quiet + 1..=quiet + 12).contains(&busy),
                "a session every {every} s: {busy} pulls an hour against {quiet}"
            );
            for flap in [0, 5, 20] {
                assert_eq!(
                    starts_with_sessions(4 * hour, every, flap, false),
                    starts_with_sessions(4 * hour, 0, flap, false),
                    "a session every {every} s, a neighbour every {flap} s, a failing node"
                );
            }
        }
    }

    #[test]
    fn a_running_or_unreachable_sync_is_not_retried() {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.started(start);
        for s in 0..3600 {
            assert!(!debt.poll(start + Duration::from_secs(s), false));
        }
    }

    /// A sync owed since long ago, its pause grown to the ceiling: the
    /// last attempt has just ended and the next one waits [`SYNC_RETRY_MAX`].
    fn at_the_ceiling(start: Instant) -> (SyncDebt, Instant) {
        let mut debt = SyncDebt::default();
        debt.started(start);
        let offsets = retry_offsets(&mut debt, start, 7);
        let now = start + *offsets.last().expect("seven retries") + Duration::from_secs(1);
        assert!(!debt.poll(now, true), "the last retry ended: a pause");
        (debt, now)
    }

    /// A neighbour comes back `secs` into the pause at the ceiling and its
    /// pull starts the owed sync; returns the debt and the pull's time.
    fn pulled_by_a_neighbour(start: Instant, secs: u64) -> (SyncDebt, Instant) {
        let (mut debt, ended) = at_the_ceiling(start);
        let back = ended + Duration::from_secs(secs);
        assert!(!debt.poll(back, true));
        debt.neighbour_came(back);
        assert!(!debt.poll(back + NEIGHBOUR_PULL_DELAY - Duration::from_secs(1), true));
        let pulled = back + NEIGHBOUR_PULL_DELAY;
        assert!(
            debt.poll(pulled, true),
            "the return of a neighbour did not start the owed sync"
        );
        debt.started(pulled);
        (debt, pulled)
    }

    /// TASK-818 AC#2: a neighbour connects while a sync owed since long ago
    /// waits out its pause at the ceiling. The node is likely in reach
    /// again: the sync goes after [`NEIGHBOUR_PULL_DELAY`], not up to
    /// [`SYNC_RETRY_MAX`] later.
    #[test]
    fn a_neighbour_back_in_reach_cuts_the_long_pause() {
        // Back a while into the pause, as in `group_store_forward_sim`
        // (the last attempt there started 207 s before the return).
        let _ = pulled_by_a_neighbour(Instant::now(), 200);
    }

    /// TASK-818 (decided 2026-12-17): the attempt a neighbour moved up fails,
    /// and its retry waits the pause the failures grew, the ceiling: a
    /// failure does not reset the pause, only a finished sync does.
    #[test]
    fn a_failure_does_not_reset_the_pause() {
        let (mut debt, pulled) = pulled_by_a_neighbour(Instant::now(), 200);
        let ended = pulled + Duration::from_secs(1);
        assert!(!debt.poll(ended, true), "the attempt ended: a pause");
        assert!(
            !debt.poll(ended + SYNC_RETRY_MAX - Duration::from_secs(1), true),
            "a failure after the neighbour's pull reset the pause"
        );
        assert!(debt.poll(ended + SYNC_RETRY_MAX, true));
        // A finished sync does reset it.
        debt.started(ended + SYNC_RETRY_MAX);
        debt.finished();
        let again = ended + SYNC_RETRY_MAX + Duration::from_secs(1);
        debt.started(again);
        let offsets = retry_offsets(&mut debt, again, 2);
        assert_eq!(
            offsets,
            vec![Duration::ZERO, SYNC_RETRY_BASE + Duration::from_secs(1)]
        );
    }

    /// TASK-818: a neighbour connects while an attempt that went out before
    /// the return is still running. If that attempt fails, its retry goes
    /// the base pause after it started, not after the pause at the ceiling.
    #[test]
    fn a_neighbour_during_a_running_sync_is_kept_for_its_retry() {
        let (mut debt, back) = at_the_ceiling(Instant::now());
        let retry = back + SYNC_RETRY_MAX;
        assert!(debt.poll(retry, true));
        debt.started(retry);
        let came = retry + Duration::from_secs(1);
        debt.neighbour_came(came);
        let ended = came + Duration::from_secs(5);
        assert!(
            !debt.poll(ended, true),
            "the attempt ended: one tick to schedule"
        );
        assert!(!debt.poll(retry + SYNC_RETRY_BASE - Duration::from_secs(1), true));
        assert!(
            debt.poll(retry + SYNC_RETRY_BASE, true),
            "the neighbour that came during the attempt was forgotten"
        );
    }

    /// Sync starts over `secs` seconds with a neighbour connecting every
    /// `flap` seconds; each sync takes a second and succeeds if `succeeds`
    /// says so for its number.
    fn starts_under_flapping(secs: u64, flap: u64, succeeds: impl Fn(usize) -> bool) -> Vec<u64> {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        let mut starts = Vec::new();
        let mut running_until: Option<Instant> = None;
        for s in 0..secs {
            let now = start + Duration::from_secs(s);
            if s % flap == 0 {
                debt.neighbour_came(now);
            }
            if running_until.is_some_and(|end| now >= end) {
                running_until = None;
                if succeeds(starts.len() - 1) {
                    debt.finished();
                }
            }
            if debt.poll(now, running_until.is_none()) {
                starts.push(s);
                debt.started(now);
                running_until = Some(now + Duration::from_secs(1));
            }
        }
        starts
    }

    /// TASK-818 AC#3: a connection that drops and returns every few seconds
    /// buys no sync sooner than [`SYNC_RETRY_BASE`] after the previous one,
    /// whether the syncs fail, succeed or take turns. The only exception
    /// is the one retry at once after the first failure in a row
    /// ([`SYNC_RETRIES_AT_ONCE`], TASK-817).
    #[test]
    fn a_flapping_neighbour_buys_no_sync_sooner_than_the_base_pause() {
        let hour = 3_600;
        let floor = SYNC_RETRY_BASE.as_secs();
        for flap in [1, 5, 20] {
            for (name, starts) in [
                ("all fail", starts_under_flapping(hour, flap, |_| false)),
                ("all succeed", starts_under_flapping(hour, flap, |_| true)),
                (
                    "take turns",
                    starts_under_flapping(hour, flap, |n| n % 2 == 0),
                ),
            ] {
                // A gap under the floor is allowed only right after a
                // failure that follows a sync which did not fail.
                let short: Vec<(u64, u64)> = starts
                    .windows(2)
                    .enumerate()
                    .filter(|(i, w)| {
                        let after_first_failure = match name {
                            "all fail" => *i == 0,
                            "take turns" => i % 2 == 1,
                            _ => false,
                        };
                        w[1] - w[0] < floor && !after_first_failure
                    })
                    .map(|(_, w)| (w[0], w[1]))
                    .collect();
                assert!(
                    short.is_empty(),
                    "flap every {flap} s, {name}: syncs closer than {floor} s: {short:?} \
                     (all starts {starts:?})"
                );
                assert!(
                    starts.len() as u64 <= hour / floor + 2,
                    "flap every {flap} s, {name}: {} syncs in an hour",
                    starts.len()
                );
            }
        }
    }

    /// Starts of a sync the node refuses every time, over `secs` seconds,
    /// with a neighbour connecting every `flap` seconds from `phase` on
    /// (`None`: never); each attempt takes `took` seconds. Per start: its
    /// second and whether the pause was already at its ceiling.
    fn refused_under_flapping(
        secs: u64,
        flap: Option<u64>,
        phase: u64,
        took: u64,
    ) -> Vec<(u64, bool)> {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        let mut starts = Vec::new();
        let mut running_until: Option<Instant> = None;
        for s in 0..secs {
            let now = start + Duration::from_secs(s);
            if flap.is_some_and(|f| s >= phase && (s - phase).is_multiple_of(f)) {
                debt.neighbour_came(now);
            }
            if running_until.is_some_and(|end| now >= end) {
                running_until = None;
            }
            let first = s == 0;
            if first || debt.poll(now, running_until.is_none()) {
                starts.push((s, debt.backoff == SYNC_RETRY_MAX));
                debt.started(now);
                running_until = Some(now + Duration::from_secs(took));
            }
        }
        starts
    }

    /// The most starts in any [`ATTEMPT_CAP_WINDOW`] that begins at a start
    /// `counted` admits.
    fn most_in_a_window(starts: &[(u64, bool)], counted: impl Fn(&(u64, bool)) -> bool) -> usize {
        let window = ATTEMPT_CAP_WINDOW.as_secs();
        starts
            .iter()
            .filter(|s| counted(s))
            .map(|&(from, _)| {
                starts
                    .iter()
                    .filter(|&&(t, _)| t >= from && t < from + window)
                    .count()
            })
            .max()
            .unwrap_or(0)
    }

    /// TASK-818 AC#3 (decided 2026-12-17): a link that drops and returns at
    /// any pace, and a node that refuses every sync. Once the pause is at
    /// its ceiling, no window of [`ATTEMPT_CAP_WINDOW`] holds more than
    /// [`SYNC_ATTEMPTS_PER_WINDOW_AT_MOST`] attempts. Before the ceiling
    /// the doubling pause has more by itself (TASK-817), and the
    /// neighbours add at most one per [`NEIGHBOUR_HASTEN_EVERY`] to it.
    #[test]
    fn a_flapping_link_and_a_refusing_node_stay_within_the_hourly_cap() {
        let run = 4 * ATTEMPT_CAP_WINDOW.as_secs();
        let hastens = (ATTEMPT_CAP_WINDOW.as_secs() / NEIGHBOUR_HASTEN_EVERY.as_secs()) as usize;
        let mut worst = (0, 0);
        for took in [1, 30] {
            let alone = refused_under_flapping(run, None, 0, took);
            let ladder = most_in_a_window(&alone, |_| true);
            // Every pace up to past the ceiling: the worst one comes back
            // just after each retry the pause allows (924 s for attempts of
            // a second, 954 s for attempts of 30 s).
            for flap in 1..=SYNC_RETRY_MAX.as_secs() + 2 * SYNC_RETRY_BASE.as_secs() {
                for phase in [0, 13] {
                    let starts = refused_under_flapping(run, Some(flap), phase, took);
                    let at_ceiling = most_in_a_window(&starts, |&(_, ceiling)| ceiling);
                    let anywhere = most_in_a_window(&starts, |_| true);
                    assert!(
                        at_ceiling as u64 <= SYNC_ATTEMPTS_PER_WINDOW_AT_MOST,
                        "flap every {flap} s from {phase} s, attempts of {took} s: \
                         {at_ceiling} in a window at the ceiling: {starts:?}"
                    );
                    assert!(
                        anywhere <= ladder + hastens,
                        "flap every {flap} s from {phase} s, attempts of {took} s: \
                         {anywhere} in a window, the pause alone has {ladder}: {starts:?}"
                    );
                    worst = (worst.0.max(at_ceiling), worst.1.max(anywhere));
                }
            }
        }
        assert_eq!(
            worst.0 as u64, SYNC_ATTEMPTS_PER_WINDOW_AT_MOST,
            "the storm must reach the cap, or the scene does not test it"
        );
    }

    /// Starts over `secs` seconds after a refusal that `refuse` records at
    /// `start`, with a neighbour connecting every `flap` seconds and the node's
    /// announce named `mark(s)` at second `s`; each start is refused again
    /// the same way a second later. Starts are gated as the node loop gates
    /// them: [`SyncDebt::held`] before [`SyncDebt::poll`].
    fn starts_after_a_refusal(
        debt: &mut SyncDebt,
        start: Instant,
        secs: u64,
        flap: Option<u64>,
        mark: impl Fn(u64) -> NodeMark,
        refuse: impl Fn(&mut SyncDebt, Instant),
    ) -> Vec<u64> {
        refuse(debt, start);
        let mut starts = Vec::new();
        let mut running_until: Option<Instant> = None;
        for s in 1..secs {
            let now = start + Duration::from_secs(s);
            if flap.is_some_and(|f| s % f == 0) {
                debt.neighbour_came(now);
            }
            if running_until.is_some_and(|end| now >= end) {
                running_until = None;
                refuse(debt, now);
            }
            let ready = running_until.is_none() && !debt.held(now, Some(&mark(s)));
            if debt.poll(now, ready) {
                starts.push(s);
                debt.started(now);
                running_until = Some(now + Duration::from_secs(1));
            }
        }
        starts
    }

    /// TASK-824 (AC#1): a node that refuses this client for good is not
    /// asked again, however often neighbours come, until its announce says
    /// something else; then the owed sync goes at once.
    #[test]
    fn a_refusal_for_good_holds_until_the_node_announces_a_change() {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.started(start);
        let hour = ATTEMPT_CAP_WINDOW.as_secs();
        let changed_at = 2 * hour;
        let starts = starts_after_a_refusal(
            &mut debt,
            start,
            changed_at + 10,
            Some(5),
            |s| if s < changed_at { [1; 32] } else { [2; 32] },
            |debt, _| debt.refused_for_good([1; 32]),
        );
        assert_eq!(
            starts.first().copied(),
            Some(changed_at),
            "starts {starts:?}: none before the announce changed at {changed_at} s, \
             one at once after it"
        );
    }

    /// TASK-824 (AC#2): a busy node names when to come back. The retry goes
    /// no sooner than that — neighbours do not move it up — and no sooner
    /// than the pause the failures earned, whichever is later.
    #[test]
    fn a_busy_node_names_when_to_come_back() {
        let busy = Duration::from_secs(600);
        // The first failure in a row would be retried at once: the node's
        // time is what holds it.
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.started(start);
        let starts = starts_after_a_refusal(
            &mut debt,
            start,
            busy.as_secs() + 10,
            Some(5),
            |_| [1; 32],
            |debt, now| debt.refused_until(now, busy),
        );
        assert_eq!(starts, vec![busy.as_secs()], "the busy node's time");
        // At the ceiling the pause is longer than the node's time: the
        // pause holds. (A neighbour may still move the retry up as
        // TASK-818 allows, but not before the node's time.)
        let (mut debt, ended) = at_the_ceiling(Instant::now());
        let retry = ended + SYNC_RETRY_MAX;
        assert!(debt.poll(retry, true));
        debt.started(retry);
        let short = Duration::from_secs(60);
        let starts = starts_after_a_refusal(
            &mut debt,
            retry,
            SYNC_RETRY_MAX.as_secs() + 10,
            None,
            |_| [1; 32],
            |debt, now| debt.refused_until(now, short),
        );
        assert_eq!(
            starts.first().copied(),
            Some(SYNC_RETRY_MAX.as_secs()),
            "the own pause (starts {starts:?})"
        );
    }

    /// TASK-824 (AC#3): a refusal that names no time to come back leaves the
    /// pauses as they were: nothing is held.
    #[test]
    fn a_refusal_without_a_reason_holds_nothing() {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.started(start);
        assert!(!debt.held(start, Some(&[1; 32])));
        assert_eq!(
            retry_offsets(&mut debt, start, 3),
            vec![
                Duration::ZERO,
                SYNC_RETRY_BASE + Duration::from_secs(1),
                3 * SYNC_RETRY_BASE + Duration::from_secs(2),
            ]
        );
    }

    #[test]
    fn a_sync_cut_by_the_cap_continues_soon_and_resets_the_backoff() {
        let start = Instant::now();
        let mut debt = SyncDebt::default();
        debt.started(start);
        let _ = retry_offsets(&mut debt, start, 3);
        debt.cut_by_cap(start);
        assert!(!debt.poll(start, true));
        assert!(debt.poll(start + SYNC_CONTINUE_AFTER_CAP, true));
        debt.started(start);
        // TASK-817: the count of failures starts over too, so the first
        // retry after the cap goes at once, and the next one waits the base.
        let offsets = retry_offsets(&mut debt, start, 2);
        assert_eq!(
            offsets,
            vec![Duration::ZERO, SYNC_RETRY_BASE + Duration::from_secs(1)]
        );
    }
}
