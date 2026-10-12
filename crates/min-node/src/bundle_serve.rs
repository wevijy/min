// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §3.0, step 4c-3: what a node answers about bundles per window.
//!
//! Asked after the right to answer is settled (silence otherwise), so a
//! "busy" never tells a stranger more than silence would. Answers about the
//! node's own address spend a budget of their own, per previous hop, so
//! questions about others never eat the owner's direct answer. Answers about
//! clients spend bytes: an identified asker its share of the node's ceiling,
//! the unidentified ones one pool, a quarter of the ceiling, shared by
//! previous hop. The identified askers of a window are counted with those
//! of the window before it and one more, so whoever asks first leaves the
//! late their share (TASK-170 (e)). Whoever got no answer in a window is
//! owed one in the next: a newcomer is answered only if the ceiling still
//! holds an answer for everyone refused longer than it (TASK-235). A
//! phone's answers about members of its
//! groups are counted per Link and in all. Past a share the answer is
//! "busy" with the seconds left in the window.
//!
//! The window is fixed, not sliding: it opens on the first take after the
//! previous one ended, so "seconds to the end of the window" is one number
//! for every asker. Sans-io: the node half is `crate::node::recv_data`.

use std::collections::HashMap;
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

use crate::anon_key::AnonKey;
use crate::config::BundleServeConfig;

/// `BUNDLE_SERVE_ANON_SHARE`: the unidentified askers' pool is this part of
/// the node's ceiling, as `anon_global` is of the upgrade budget.
const ANON_SHARE_DIVISOR: u64 = 4;

/// Who asks about a client, as far as the Link tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asker {
    /// The Link proved this address.
    Identified([u8; ADDRESS_LEN]),
    /// The Link proved nothing: counted by its previous hop.
    Anon(AnonKey),
}

/// What a take decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Serve {
    Answer,
    /// Past the share: answer `0xCA` with these seconds.
    Busy {
        retry_after: u16,
    },
}

/// The node's spending in the current window.
#[derive(Debug, Default)]
pub struct ServeBudget {
    window_end: Option<Instant>,
    own_by_hop: HashMap<AnonKey, u32>,
    anon_answers_by_link: HashMap<[u8; 16], u32>,
    identified: HashMap<[u8; ADDRESS_LEN], u64>,
    /// The identified askers of the window just before, when this one
    /// opened right after it.
    identified_before: u64,
    /// The identified askers the window just before left without an answer,
    /// with how many windows in a row each went without one.
    waiting: HashMap<[u8; ADDRESS_LEN], u32>,
    /// The identified askers this window has left without an answer so far.
    refused: HashMap<[u8; ADDRESS_LEN], u32>,
    anon: HashMap<AnonKey, u64>,
    anon_total: u64,
    node_total: u64,
    member_by_link: HashMap<[u8; 16], u32>,
    member_total: u32,
}

impl ServeBudget {
    /// One answer about this node's own address to a request from `hop`.
    pub fn take_own(&mut self, limits: &BundleServeConfig, hop: AnonKey, now: Instant) -> Serve {
        let end = self.roll(limits, now);
        let spent = self.own_by_hop.entry(hop).or_default();
        if *spent >= limits.self_per_hop {
            return busy(end, now);
        }
        *spent += 1;
        Serve::Answer
    }

    /// One answer of `bytes` about a client to `asker` on `link_id`.
    pub fn take_client(
        &mut self,
        limits: &BundleServeConfig,
        asker: Asker,
        link_id: [u8; 16],
        bytes: u64,
        now: Instant,
    ) -> Serve {
        let end = self.roll(limits, now);
        let fits = match asker {
            Asker::Identified(addr) => self.fits_identified(limits, addr, bytes),
            Asker::Anon(hop) => self.fits_anon(limits, hop, link_id, bytes),
        } && self.node_total + bytes <= limits.node_bytes;
        if !fits {
            if let Asker::Identified(addr) = asker {
                self.refuse(addr);
            }
            return busy(end, now);
        }
        match asker {
            Asker::Identified(addr) => {
                *self.identified.entry(addr).or_default() += bytes;
                self.refused.remove(&addr);
            }
            Asker::Anon(hop) => {
                *self.anon.entry(hop).or_default() += bytes;
                *self.anon_answers_by_link.entry(link_id).or_default() += 1;
                self.anon_total += bytes;
            }
        }
        self.node_total += bytes;
        Serve::Answer
    }

    /// One answer about a member of this node's groups on `link_id`.
    pub fn take_member(
        &mut self,
        limits: &BundleServeConfig,
        link_id: [u8; 16],
        now: Instant,
    ) -> Serve {
        let end = self.roll(limits, now);
        let on_link = self.member_by_link.entry(link_id).or_default();
        if *on_link >= limits.member_answers_per_link || self.member_total >= limits.member_answers
        {
            return busy(end, now);
        }
        *on_link += 1;
        self.member_total += 1;
        Serve::Answer
    }

    /// An identified asker's share: the ceiling less the anonymous spending,
    /// in equal parts among the identified askers of this window or of the
    /// one before, whichever are more, and one more, at most
    /// `client_bytes`. Asking makes one of them. Counted so, the first to
    /// ask cannot take the share of those who ask later in the window, and
    /// the part kept for one more is what a newcomer gets. The first answer
    /// in a window is given even past the share, within the ceiling: a share
    /// below one answer would serve nobody.
    fn fits_identified(
        &mut self,
        limits: &BundleServeConfig,
        addr: [u8; ADDRESS_LEN],
        bytes: u64,
    ) -> bool {
        let spent = *self.identified.entry(addr).or_default();
        let askers = (self.identified.len() as u64).max(self.identified_before) + 1;
        let share = limits
            .client_bytes
            .min(limits.node_bytes.saturating_sub(self.anon_total) / askers);
        spent + bytes <= limits.client_bytes
            && (spent == 0 || spent + bytes <= share)
            && self.node_total + bytes * (1 + self.owed_before(addr)) <= limits.node_bytes
    }

    /// How many askers refused longer than `addr` are still owed their
    /// answer in this window: each keeps one answer of the ceiling.
    fn owed_before(&self, addr: [u8; ADDRESS_LEN]) -> u64 {
        let own = self.waiting.get(&addr).copied().unwrap_or(0);
        self.waiting
            .iter()
            .filter(|&(who, &windows)| {
                windows > own && self.identified.get(who).is_none_or(|&spent| spent == 0)
            })
            .count() as u64
    }

    /// `addr` was told "busy" without an answer in this window.
    fn refuse(&mut self, addr: [u8; ADDRESS_LEN]) {
        if self.identified.get(&addr).is_some_and(|&spent| spent > 0) {
            return;
        }
        let windows = self.waiting.get(&addr).copied().unwrap_or(0) + 1;
        self.refused.insert(addr, windows);
    }

    /// The pool of the unidentified askers, in equal parts among their
    /// previous hops, and at most `answers_per_link` answers on one Link.
    /// A hop joins the division when it is answered: the asking hop counts
    /// for its own ask, but a refusal leaves no trace (TASK-287), or a
    /// stranger cycling hops would dilute the served ones to nothing.
    fn fits_anon(
        &self,
        limits: &BundleServeConfig,
        hop: AnonKey,
        link_id: [u8; 16],
        bytes: u64,
    ) -> bool {
        let pool = limits.node_bytes / ANON_SHARE_DIVISOR;
        let spent = self.anon.get(&hop).copied();
        let hops = self.anon.len() + usize::from(spent.is_none());
        let spent = spent.unwrap_or(0);
        let share = pool / hops as u64;
        let on_link = self
            .anon_answers_by_link
            .get(&link_id)
            .copied()
            .unwrap_or(0);
        on_link < limits.answers_per_link
            && spent + bytes <= share
            && self.anon_total + bytes <= pool
    }

    /// The end of the window `now` falls in, opening a new one past the end.
    fn roll(&mut self, limits: &BundleServeConfig, now: Instant) -> Instant {
        let window = Duration::from_secs(limits.window_secs);
        match self.window_end {
            Some(end) if now < end => end,
            ended => {
                let (before, waiting) = match ended {
                    Some(end) if now < end + window => (
                        self.identified.len() as u64,
                        std::mem::take(&mut self.refused),
                    ),
                    _ => (0, HashMap::new()),
                };
                *self = Self::default();
                self.identified_before = before;
                self.waiting = waiting;
                let end = now + window;
                self.window_end = Some(end);
                end
            }
        }
    }
}

/// "Busy" with the whole seconds left to `end`, at least one.
fn busy(end: Instant, now: Instant) -> Serve {
    let left = end.saturating_duration_since(now);
    let secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
    Serve::Busy {
        retry_after: u16::try_from(secs.max(1)).unwrap_or(u16::MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(600);
    const LINK: [u8; 16] = [1; 16];

    fn limits() -> BundleServeConfig {
        BundleServeConfig {
            window_secs: WINDOW.as_secs(),
            self_per_hop: 2,
            answers_per_link: 3,
            client_bytes: 8,
            node_bytes: 40,
            member_answers_per_link: 2,
            member_answers: 3,
        }
    }

    fn hop(n: u8) -> AnonKey {
        AnonKey::of(Some(min_transport::TransportAddr::Tcp(
            std::net::SocketAddr::from(([10, 0, 0, n], 4242)),
        )))
    }

    fn who(n: u8) -> Asker {
        Asker::Identified([n; ADDRESS_LEN])
    }

    #[test]
    fn own_answers_are_counted_per_previous_hop_and_reopen_with_the_window() {
        let (l, mut b, t0) = (limits(), ServeBudget::default(), Instant::now());
        assert_eq!(b.take_own(&l, hop(1), t0), Serve::Answer);
        assert_eq!(b.take_own(&l, hop(1), t0), Serve::Answer);
        let later = t0 + Duration::from_millis(100_500);
        assert_eq!(
            b.take_own(&l, hop(1), later),
            Serve::Busy { retry_after: 500 },
            "the seconds left, rounded up"
        );
        assert_eq!(b.take_own(&l, hop(2), later), Serve::Answer, "another hop");
        assert_eq!(b.take_own(&l, hop(1), t0 + WINDOW), Serve::Answer);
    }

    #[test]
    fn own_answers_spend_nothing_of_the_clients_budget() {
        let (l, mut b, t0) = (limits(), ServeBudget::default(), Instant::now());
        assert_eq!(b.take_client(&l, who(1), LINK, 8, t0), Serve::Answer);
        assert_eq!(b.take_own(&l, hop(1), t0), Serve::Answer);
    }

    #[test]
    fn an_identified_asker_gets_its_client_bytes_and_then_busy() {
        let (l, mut b, t0) = (limits(), ServeBudget::default(), Instant::now());
        for _ in 0..2 {
            assert_eq!(b.take_client(&l, who(1), LINK, 4, t0), Serve::Answer);
        }
        assert_eq!(
            b.take_client(&l, who(1), LINK, 4, t0),
            Serve::Busy { retry_after: 600 }
        );
        assert_eq!(
            b.take_client(&l, who(1), LINK, 4, t0 + WINDOW),
            Serve::Answer
        );
    }

    #[test]
    fn identified_askers_split_the_ceiling_in_equal_parts() {
        let l = BundleServeConfig {
            node_bytes: 24,
            ..limits()
        };
        let (mut b, t0) = (ServeBudget::default(), Instant::now());
        for n in 1..=3 {
            assert_eq!(b.take_client(&l, who(n), LINK, 3, t0), Serve::Answer);
        }
        // A fourth makes it 24 / (4 + 1) = 4.8 each, below `client_bytes` = 8.
        assert_eq!(b.take_client(&l, who(4), LINK, 1, t0), Serve::Answer);
        assert_eq!(b.take_client(&l, who(1), LINK, 1, t0), Serve::Answer);
        assert!(
            matches!(b.take_client(&l, who(1), LINK, 1, t0), Serve::Busy { .. }),
            "5 is past the share of 4.8, not past `client_bytes`"
        );
        assert_eq!(b.take_client(&l, who(2), LINK, 1, t0), Serve::Answer);
    }

    /// Takes 2 bytes for `asker` until busy, at most `client_bytes` worth.
    fn take_all(b: &mut ServeBudget, l: &BundleServeConfig, asker: Asker, now: Instant) -> u64 {
        let mut got = 0;
        while got < l.client_bytes && b.take_client(l, asker, LINK, 2, now) == Serve::Answer {
            got += 2;
        }
        got
    }

    #[test]
    fn an_asker_after_the_window_filled_still_gets_a_share() {
        let (l, mut b, t0) = (limits(), ServeBudget::default(), Instant::now());
        for n in 1..=5 {
            take_all(&mut b, &l, who(n), t0);
        }
        // The five asked in the last window: 40 / (5 + 1) each, a share
        // kept for one more.
        let next = t0 + WINDOW;
        for n in 1..=5 {
            assert_eq!(take_all(&mut b, &l, who(n), next), 6, "asker {n}");
        }
        assert_eq!(
            b.take_client(&l, who(6), LINK, 2, next),
            Serve::Answer,
            "the five who came first left a share"
        );
    }

    #[test]
    fn a_share_below_one_answer_still_serves_one_answer_each() {
        let (l, mut b, t0) = (limits(), ServeBudget::default(), Instant::now());
        for n in 1..=20 {
            assert_eq!(b.take_client(&l, who(n), LINK, 2, t0), Serve::Answer);
        }
        // 40 / (20 + 1) is below one answer of 2.
        let next = t0 + WINDOW;
        for n in 1..=20 {
            assert_eq!(
                b.take_client(&l, who(n), LINK, 2, next),
                Serve::Answer,
                "asker {n}"
            );
        }
        assert!(
            matches!(b.take_client(&l, who(1), LINK, 2, next), Serve::Busy { .. }),
            "the ceiling holds"
        );
    }

    /// TASK-235: the ceiling holds two answers a window and five ask, in
    /// the same order every window, as "busy" sends them all back at its
    /// opening. Whoever came first used to win every window; each now gets
    /// an answer at least once in every ⌈5 / 2⌉ windows.
    #[test]
    fn askers_past_the_ceiling_take_turns_over_windows() {
        let l = BundleServeConfig {
            node_bytes: 16,
            ..limits()
        };
        let (mut b, t0) = (ServeBudget::default(), Instant::now());
        let askers = 5u8;
        let turn = usize::from(askers).div_ceil(2);
        let mut served = vec![Vec::new(); usize::from(askers)];
        for window in 0..12u32 {
            let now = t0 + WINDOW * window;
            for n in 0..askers {
                if b.take_client(&l, who(n + 1), LINK, 8, now) == Serve::Answer {
                    served[usize::from(n)].push(window);
                }
            }
        }
        for (n, windows) in served.iter().enumerate() {
            let gaps = std::iter::once(-1)
                .chain(windows.iter().map(|&w| i64::from(w)))
                .chain(std::iter::once(12))
                .collect::<Vec<_>>();
            let longest = gaps.windows(2).map(|p| p[1] - p[0]).max().unwrap();
            assert!(
                longest <= turn as i64,
                "asker {n} served in windows {windows:?}"
            );
        }
    }

    #[test]
    fn a_window_after_a_quiet_one_forgets_the_askers() {
        let (l, mut b, t0) = (limits(), ServeBudget::default(), Instant::now());
        for n in 1..=5 {
            take_all(&mut b, &l, who(n), t0);
        }
        assert_eq!(take_all(&mut b, &l, who(1), t0 + 2 * WINDOW), 8);
    }

    #[test]
    fn unidentified_askers_share_a_quarter_of_the_ceiling_by_hop() {
        let (l, mut b, t0) = (limits(), ServeBudget::default(), Instant::now());
        // Pool 40 / 4 = 10; one hop alone may take all of it.
        assert_eq!(
            b.take_client(&l, Asker::Anon(hop(1)), [1; 16], 6, t0),
            Serve::Answer
        );
        // Two hops: 5 each, and the first is past its share.
        assert_eq!(
            b.take_client(&l, Asker::Anon(hop(2)), [2; 16], 4, t0),
            Serve::Answer
        );
        assert!(matches!(
            b.take_client(&l, Asker::Anon(hop(1)), [3; 16], 1, t0),
            Serve::Busy { .. }
        ));
        // Many hops do not reach the identified askers' part.
        for n in 3..20 {
            let _ = b.take_client(&l, Asker::Anon(hop(n)), [n; 16], 1, t0);
        }
        assert!(b.anon_total <= 10, "the pool holds");
        assert_eq!(b.take_client(&l, who(1), LINK, 8, t0), Serve::Answer);
    }

    /// TASK-287: a hop that was refused does not share the pool. Every
    /// asking hop used to stay in `anon`, so a stranger cycling previous
    /// hops with asks the pool could never answer cut the served hop's
    /// share to zero for the rest of the window.
    #[test]
    fn refused_hops_do_not_dilute_a_served_hop() {
        let (l, mut b, t0) = (limits(), ServeBudget::default(), Instant::now());
        assert_eq!(
            b.take_client(&l, Asker::Anon(hop(1)), [1; 16], 2, t0),
            Serve::Answer
        );
        // Pool 10: an ask of 11 is refused by any count of hops.
        for n in 2..=20 {
            assert!(matches!(
                b.take_client(&l, Asker::Anon(hop(n)), [n; 16], 11, t0),
                Serve::Busy { .. }
            ));
        }
        assert_eq!(
            b.take_client(&l, Asker::Anon(hop(1)), [21; 16], 2, t0),
            Serve::Answer,
            "the refused hops took the served hop's share"
        );
    }

    #[test]
    fn an_unidentified_link_gets_its_answers_and_then_busy() {
        let l = BundleServeConfig {
            node_bytes: 4000,
            ..limits()
        };
        let (mut b, t0) = (ServeBudget::default(), Instant::now());
        for _ in 0..3 {
            assert_eq!(
                b.take_client(&l, Asker::Anon(hop(1)), LINK, 1, t0),
                Serve::Answer
            );
        }
        assert!(matches!(
            b.take_client(&l, Asker::Anon(hop(1)), LINK, 1, t0),
            Serve::Busy { .. }
        ));
        assert_eq!(
            b.take_client(&l, Asker::Anon(hop(1)), [2; 16], 1, t0),
            Serve::Answer,
            "another Link of the same hop"
        );
    }

    #[test]
    fn member_answers_are_capped_per_link_and_in_all_and_reopen_with_the_window() {
        let (l, mut b, t0) = (limits(), ServeBudget::default(), Instant::now());
        assert_eq!(b.take_member(&l, [1; 16], t0), Serve::Answer);
        assert_eq!(b.take_member(&l, [1; 16], t0), Serve::Answer);
        assert!(
            matches!(b.take_member(&l, [1; 16], t0), Serve::Busy { .. }),
            "past the Link's answers"
        );
        assert_eq!(b.take_member(&l, [2; 16], t0), Serve::Answer);
        assert!(
            matches!(b.take_member(&l, [3; 16], t0), Serve::Busy { .. }),
            "past the answers in all"
        );
        assert_eq!(b.take_own(&l, hop(1), t0), Serve::Answer, "apart from own");
        assert_eq!(b.take_client(&l, who(1), LINK, 8, t0), Serve::Answer);
        assert_eq!(b.take_member(&l, [3; 16], t0 + WINDOW), Serve::Answer);
    }

    #[test]
    fn the_node_ceiling_holds_whoever_asks() {
        let l = BundleServeConfig {
            client_bytes: 100,
            node_bytes: 16,
            ..limits()
        };
        let (mut b, t0) = (ServeBudget::default(), Instant::now());
        assert_eq!(b.take_client(&l, who(1), LINK, 16, t0), Serve::Answer);
        assert!(matches!(
            b.take_client(&l, who(1), LINK, 1, t0),
            Serve::Busy { .. }
        ));
    }
}
