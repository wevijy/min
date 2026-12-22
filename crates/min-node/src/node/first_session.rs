// SPDX-License-Identifier: Apache-2.0
//! TASK-860: the first session with a contact next to this node, before
//! either writes.
//!
//! A pair made by a contact card lives on the card's secret until its first
//! session, and that secret is not told in the nearby tags: whoever saw the
//! card knows it ([`crate::rendezvous::Rendezvous::nearby_speaking`]). Two
//! people who had just swapped cards, side by side, were told that none of
//! their contacts is nearby. So a node with a direct Wi-Fi or Bluetooth
//! neighbour asks it for its card contacts and raises the session on a
//! direct answer; the pair then moves to a secret of its own (TASK-595), and
//! the nearby exchange that follows (TASK-854) marks it.
//!
//! Only in the room. A session tells the owner of a card who took it, and
//! the holder of a public link has not written yet. The request goes to the
//! direct neighbours alone, and an answer a relay carried or a server gave
//! raises nothing; a message the person sends looks for the contact
//! everywhere, as before. A contact request not accepted yet is not sought.
//!
//! What it costs the air: one path request a neighbour for each contact due.
//! A contact that does not answer is asked again after [`LADDER`]'s steps,
//! which nothing resets — not a neighbour that comes and goes — and all
//! contacts together stay within [`ASKS_PER_WINDOW`].

use super::*;
use std::collections::VecDeque;
use tokio::time::Instant;

/// The wait after each request a contact left unanswered; the last repeats.
const LADDER: [Duration; 5] = [
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(2 * 60),
    Duration::from_secs(4 * 60),
    Duration::from_secs(10 * 60),
];
/// Requests in one [`WINDOW`], all contacts together. A working value, see
/// TASK-614.
const ASKS_PER_WINDOW: usize = 10;
/// The window the budget counts in.
const WINDOW: Duration = Duration::from_secs(10 * 60);

/// The card contacts asked for so far.
#[derive(Default)]
pub(super) struct FirstSessions {
    asked: HashMap<[u8; ADDRESS_LEN], Asked>,
    spent: VecDeque<Instant>,
}

/// One contact's place on the ladder.
#[derive(Clone, Copy)]
struct Asked {
    tries: usize,
    due: Instant,
}

impl FirstSessions {
    /// The contacts of `on_card` due at `now`, the least asked first: one
    /// just added does not wait behind those that never answer. A contact no
    /// longer on its card's secret is forgotten.
    fn due(&mut self, on_card: &[[u8; ADDRESS_LEN]], now: Instant) -> Vec<[u8; ADDRESS_LEN]> {
        self.asked.retain(|peer, _| on_card.contains(peer));
        let mut due: Vec<(usize, [u8; ADDRESS_LEN])> = on_card
            .iter()
            .filter_map(|peer| match self.asked.get(peer) {
                Some(asked) if asked.due > now => None,
                Some(asked) => Some((asked.tries, *peer)),
                None => Some((0, *peer)),
            })
            .collect();
        due.sort_unstable();
        due.into_iter().map(|(_, peer)| peer).collect()
    }

    /// Whether one more request fits the budget at `now`.
    fn fits(&mut self, now: Instant) -> bool {
        while self
            .spent
            .front()
            .is_some_and(|at| now.duration_since(*at) >= WINDOW)
        {
            self.spent.pop_front();
        }
        self.spent.len() < ASKS_PER_WINDOW
    }

    /// `peer` cannot be asked for now: looked at again after the first step.
    fn put_off(&mut self, peer: [u8; ADDRESS_LEN], now: Instant) {
        let tries = self.asked.get(&peer).map_or(0, |asked| asked.tries);
        let due = now + LADDER[0];
        self.asked.insert(peer, Asked { tries, due });
    }

    /// A request for `peer` went out.
    fn went(&mut self, peer: [u8; ADDRESS_LEN], now: Instant) {
        let tries = self.asked.get(&peer).map_or(0, |asked| asked.tries);
        let due = now + LADDER[tries.min(LADDER.len() - 1)];
        let tries = tries.saturating_add(1);
        self.asked.insert(peer, Asked { tries, due });
        self.spent.push_back(now);
    }
}

/// Whether a session with `peer` may be raised without the person asking:
/// none is up or coming up, its identity is proved, and it is no request
/// waiting for a yes. A locked store does not tell, and nothing is raised.
fn may_raise(peer: &[u8; ADDRESS_LEN], state: &NodeLoopState) -> bool {
    !state.ratchet_registry.is_established(peer)
        && !state
            .pending_ratchet_links
            .values()
            .any(|p| p.peer_dest_hash == *peer)
        && !state.client_legs.chat_in_flight(peer)
        && matches!(state.store.is_contact_request(peer), Ok(false))
        && matches!(state.store.rendezvous_is_taken(peer), Ok(false))
        && matches!(
            pq_readiness(peer, &state.paths.path_table, &state.store),
            PqReadiness::Bound(_)
        )
}

/// On a tick: ask the direct neighbours for the card contacts that are due.
pub(super) async fn tick<T: Transport>(transport: &T, state: &mut NodeLoopState) {
    let neighbours = state.nearby.neighbours();
    if neighbours.is_empty() {
        return;
    }
    let now = Instant::now();
    let on_card = state.rendezvous.on_card_secret();
    for peer in state.nearby.first_sessions.due(&on_card, now) {
        if !may_raise(&peer, state) {
            state.nearby.first_sessions.put_off(peer, now);
            continue;
        }
        if !state.nearby.first_sessions.fits(now) {
            return;
        }
        let Some(addr) = state
            .rendezvous
            .seek_near(&peer, RATCHET_ESTABLISH_PATH_TTL)
        else {
            state.nearby.first_sessions.put_off(peer, now);
            continue;
        };
        state.nearby.first_sessions.went(peer, now);
        state
            .announce
            .neighbour_announces
            .note_path_request(addr, now);
        let request = PathRequest::new(addr, random_tag()).to_bytes();
        for neighbour in &neighbours {
            if let Err(e) = transport.try_send_to(*neighbour, request.clone()).await {
                tracing::debug!(?neighbour, error = %e, "TASK-860: path request not sent");
            }
        }
        tracing::debug!(
            peer = %hex::encode(peer),
            neighbours = neighbours.len(),
            "TASK-860: neighbours asked for a contact still on its card's secret"
        );
    }
}

/// Whether the answer `found`, heard from `from`, raises the session: a
/// neighbour gave it for itself.
pub(super) fn raises(
    found: &crate::rendezvous::Found,
    from: &TransportAddr,
    relayed: bool,
    state: &NodeLoopState,
) -> bool {
    found.near && !relayed && nearby::takes(from) && may_raise(&found.peer, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEW: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
    const OLD: [u8; ADDRESS_LEN] = [0x01; ADDRESS_LEN];

    #[tokio::test(start_paused = true)]
    async fn a_new_card_contact_goes_before_one_that_never_answers() {
        let mut held = FirstSessions::default();
        held.went(OLD, Instant::now());
        tokio::time::advance(LADDER[0]).await;
        assert_eq!(held.due(&[OLD, NEW], Instant::now()), vec![NEW, OLD]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_budget_holds_for_all_contacts_together() {
        let mut held = FirstSessions::default();
        for i in 0..ASKS_PER_WINDOW {
            assert!(held.fits(Instant::now()), "request {i}");
            held.went([i as u8; ADDRESS_LEN], Instant::now());
        }
        assert!(!held.fits(Instant::now()));
        tokio::time::advance(WINDOW).await;
        assert!(held.fits(Instant::now()), "the next window");
    }

    #[tokio::test(start_paused = true)]
    async fn a_contact_off_its_card_secret_is_forgotten() {
        let mut held = FirstSessions::default();
        held.went(OLD, Instant::now());
        assert!(held.due(&[], Instant::now()).is_empty());
        assert!(held.asked.is_empty());
    }
}
