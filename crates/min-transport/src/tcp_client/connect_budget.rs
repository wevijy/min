// SPDX-License-Identifier: Apache-2.0
//! TASK-778: how many connections a client opens to one node in a window.
//!
//! The summer-2026 TSPU rule freezes TLS for ~120 s when more than three
//! TLS connections go to one node within 60 s
//! (`plans/net-rendezvous.md` §3.11.1). The reconnect pause alone does not
//! keep under it: a node that takes the connection and drops it at once is
//! retried at 0, 0.5, 1.5, 3.5, 7.5 s — five handshakes in eight seconds.
//!
//! Counted are the connections whose TCP came up: the ClientHello goes out
//! right after. A refused or unanswered SYN carries none and is not counted,
//! so a node that comes up after the client is still reached at once.
//!
//! The count is per node and lives for the process, not for one reconnect
//! loop: a transport switch that drops and re-adds the node keeps it. A node
//! is the address its connections are reported under
//! ([`crate::TcpClientHandle::peer_addr`]), the same for all its profiles.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

/// Most connections a client opens to one node within [`CONNECT_WINDOW`].
pub const MAX_CONNECTS_PER_WINDOW: usize = 3;
/// The sliding window [`MAX_CONNECTS_PER_WINDOW`] is counted over.
pub const CONNECT_WINDOW: Duration = Duration::from_secs(60);

/// The connections opened to one node within the last [`CONNECT_WINDOW`].
#[derive(Debug, Default)]
pub(crate) struct ConnectBudget {
    opened: VecDeque<Instant>,
}

impl ConnectBudget {
    fn forget_before(&mut self, now: Instant) {
        while let Some(first) = self.opened.front() {
            if now.saturating_duration_since(*first) < CONNECT_WINDOW {
                break;
            }
            self.opened.pop_front();
        }
    }

    /// How long until the next connection may open; zero when it may now.
    pub(crate) fn wait(&mut self, now: Instant) -> Duration {
        self.forget_before(now);
        if self.opened.len() < MAX_CONNECTS_PER_WINDOW {
            return Duration::ZERO;
        }
        let first = self.opened.front().copied().unwrap_or(now);
        CONNECT_WINDOW.saturating_sub(now.saturating_duration_since(first))
    }

    /// A connection to the node came up at `now`.
    pub(crate) fn note(&mut self, now: Instant) {
        self.forget_before(now);
        self.opened.push_back(now);
    }

    fn is_empty(&self) -> bool {
        self.opened.is_empty()
    }
}

static BUDGETS: Mutex<BTreeMap<SocketAddr, ConnectBudget>> = Mutex::new(BTreeMap::new());

fn with_budget<T>(node: SocketAddr, f: impl FnOnce(&mut ConnectBudget, Instant) -> T) -> T {
    let now = Instant::now();
    let mut all = BUDGETS.lock().unwrap_or_else(|p| p.into_inner());
    let out = f(all.entry(node).or_default(), now);
    // Nodes with nothing left in the window are dropped, so the map stays
    // as small as the set of nodes connected to in the last minute.
    all.retain(|_, budget| {
        budget.forget_before(now);
        !budget.is_empty()
    });
    out
}

/// How long the client waits before it may open the next connection to
/// `node`; zero when it may now.
pub(crate) fn wait_for(node: SocketAddr) -> Duration {
    with_budget(node, |budget, now| budget.wait(now))
}

/// A connection to `node` came up now.
pub(crate) fn note_connect(node: SocketAddr) {
    with_budget(node, |budget, now| budget.note(now));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn the_fourth_connect_waits_for_the_first_to_leave_the_window() {
        let mut budget = ConnectBudget::default();
        let start = Instant::now();
        for _ in 0..MAX_CONNECTS_PER_WINDOW {
            assert_eq!(budget.wait(Instant::now()), Duration::ZERO);
            budget.note(Instant::now());
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        let wait = budget.wait(Instant::now());
        assert_eq!(
            wait,
            CONNECT_WINDOW - Instant::now().duration_since(start),
            "the next connect waits for the first one to age out"
        );
        tokio::time::advance(wait).await;
        assert_eq!(budget.wait(Instant::now()), Duration::ZERO);
    }

    /// Counterfactual for the window: connects a window apart never wait.
    #[tokio::test(start_paused = true)]
    async fn connects_a_window_apart_never_wait() {
        let mut budget = ConnectBudget::default();
        for _ in 0..10 {
            assert_eq!(budget.wait(Instant::now()), Duration::ZERO);
            budget.note(Instant::now());
            tokio::time::advance(CONNECT_WINDOW / MAX_CONNECTS_PER_WINDOW as u32).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nodes_are_counted_apart() {
        let a: SocketAddr = "192.0.2.1:1".parse().unwrap();
        let b: SocketAddr = "192.0.2.1:2".parse().unwrap();
        for _ in 0..MAX_CONNECTS_PER_WINDOW {
            note_connect(a);
        }
        assert!(wait_for(a) > Duration::ZERO);
        assert_eq!(wait_for(b), Duration::ZERO);
    }
}
