// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §3.0 order item 3: a waiting peer's bundle asked of a member of a
//! group this node shares with it, over a post-quantum Link to the member's
//! `lxmf.delivery` (the leg `ClientLeg::BundlePull`). The member answers only
//! a member of the same group identified on the Link, so the Link is raised
//! post-quantum from the start: a classical one is never upgraded after it
//! carried data.
//!
//! One question per peer at a time. A member asked about a peer in a window
//! is not asked about it again in that window: a member that stays silent
//! does not hold the bundle, and the next one is asked. A member that says
//! "busy" may hold it: the next member is asked at once, and this one again
//! when it said. Sans-io: the node half is `crate::node::bundle_relay`.

use std::collections::HashMap;

use min_identity::ADDRESS_LEN;
use min_ratchet::pq_bundle::FRESHNESS_LEN;
use tokio::time::Instant;

use crate::bundle_relay::CACHED_ASK_WINDOW;
use crate::pq_bundle_session::PQ_BUNDLE_PULL_TTL;

/// The question about one peer.
#[derive(Debug)]
struct MemberAsk {
    /// The members asked about it in this window; `Some(t)` for one that
    /// answered "busy", which may be asked again from `t`.
    tried: HashMap<[u8; ADDRESS_LEN], Option<Instant>>,
    window_end: Instant,
    /// When the last Link for it was raised.
    opened_at: Instant,
    /// No member is asked before: a Link in flight, or a question that may
    /// still be answered.
    retry_at: Instant,
    /// The question on the wire: Link, challenge, member.
    on_wire: Option<([u8; 16], [u8; FRESHNESS_LEN], [u8; ADDRESS_LEN])>,
}

impl MemberAsk {
    fn may_ask(&self, member: &[u8; ADDRESS_LEN], now: Instant) -> bool {
        match self.tried.get(member) {
            None => true,
            Some(busy_until) => busy_until.is_some_and(|until| now >= until),
        }
    }
}

/// Questions to members of shared groups, by the peer asked about.
#[derive(Debug, Default)]
pub struct MemberPulls {
    asks: HashMap<[u8; ADDRESS_LEN], MemberAsk>,
}

impl MemberPulls {
    /// The member to ask about `peer` at `now`, the first of `candidates`
    /// that may be asked; `None` while a question is open or no candidate
    /// may be asked.
    pub fn pick(
        &mut self,
        peer: &[u8; ADDRESS_LEN],
        candidates: &[[u8; ADDRESS_LEN]],
        now: Instant,
    ) -> Option<[u8; ADDRESS_LEN]> {
        if self.asks.get(peer).is_some_and(|ask| now >= ask.window_end) {
            self.asks.remove(peer);
        }
        let ask = self.asks.get(peer);
        if ask.is_some_and(|ask| now < ask.retry_at) {
            return None;
        }
        candidates
            .iter()
            .find(|member| ask.is_none_or(|ask| ask.may_ask(member, now)))
            .copied()
    }

    /// A Link to `member` was raised to ask about `peer`: no other member is
    /// asked until it is asked, fails or the window ends.
    pub fn note_opened(
        &mut self,
        peer: [u8; ADDRESS_LEN],
        member: [u8; ADDRESS_LEN],
        now: Instant,
    ) {
        let ask = self.asks.entry(peer).or_insert_with(|| MemberAsk {
            tried: HashMap::new(),
            window_end: now + CACHED_ASK_WINDOW,
            opened_at: now,
            retry_at: now,
            on_wire: None,
        });
        ask.tried.insert(member, None);
        ask.opened_at = now;
        ask.retry_at = ask.window_end;
        ask.on_wire = None;
    }

    /// `member` was asked about `peer` on `link_id` with `challenge`: a
    /// silence of [`PQ_BUNDLE_PULL_TTL`] sends the next question elsewhere.
    pub fn note_asked(
        &mut self,
        peer: &[u8; ADDRESS_LEN],
        member: [u8; ADDRESS_LEN],
        link_id: [u8; 16],
        challenge: [u8; FRESHNESS_LEN],
        now: Instant,
    ) {
        if let Some(ask) = self.asks.get_mut(peer) {
            ask.on_wire = Some((link_id, challenge, member));
            ask.retry_at = (now + PQ_BUNDLE_PULL_TTL).min(ask.window_end);
        }
    }

    /// The Link raised for `peer` ended before asking: the next member may
    /// be asked at once — from the time the Link was raised, so a tick
    /// whose clock was read before the failure is not held back.
    pub fn note_failed(&mut self, peer: &[u8; ADDRESS_LEN]) {
        if let Some(ask) = self.asks.get_mut(peer) {
            ask.retry_at = ask.opened_at;
            ask.on_wire = None;
        }
    }

    /// The member answered "busy" on `link_id`: each question on it passes
    /// to the next member at once, as after a failed Link, and the member
    /// may be asked again at `until`. The peers asked about.
    pub fn note_busy_on_link(
        &mut self,
        link_id: &[u8; 16],
        until: Instant,
    ) -> Vec<[u8; ADDRESS_LEN]> {
        let mut peers = Vec::new();
        for (peer, ask) in &mut self.asks {
            let Some((_, _, member)) = ask.on_wire.filter(|(link, _, _)| link == link_id) else {
                continue;
            };
            ask.tried.insert(member, Some(until));
            ask.on_wire = None;
            ask.retry_at = ask.opened_at;
            ask.window_end = ask.window_end.max(until);
            peers.push(*peer);
        }
        peers
    }

    /// Forget the questions whose window ended.
    pub fn prune(&mut self, now: Instant) {
        self.asks.retain(|_, ask| now < ask.window_end);
    }

    /// The challenge of the question about `peer` on `link_id`, once.
    pub fn take_answer(
        &mut self,
        link_id: &[u8; 16],
        peer: &[u8; ADDRESS_LEN],
    ) -> Option<[u8; FRESHNESS_LEN]> {
        let ask = self.asks.get_mut(peer)?;
        let (_, challenge, _) = ask.on_wire.filter(|(link, _, _)| link == link_id)?;
        ask.on_wire = None;
        ask.retry_at = ask.window_end;
        Some(challenge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const PEER: [u8; ADDRESS_LEN] = [0x0B; ADDRESS_LEN];
    const CAROL: [u8; ADDRESS_LEN] = [0x0C; ADDRESS_LEN];
    const DAVE: [u8; ADDRESS_LEN] = [0x0D; ADDRESS_LEN];
    const LINK: [u8; 16] = [0x21; 16];
    const CHALLENGE: [u8; FRESHNESS_LEN] = [0x5C; FRESHNESS_LEN];

    #[test]
    fn a_member_is_asked_once_per_window_and_a_silent_one_passes_to_the_next() {
        let mut pulls = MemberPulls::default();
        let t0 = Instant::now();
        assert_eq!(pulls.pick(&PEER, &[CAROL, DAVE], t0), Some(CAROL));
        pulls.note_opened(PEER, CAROL, t0);
        assert_eq!(
            pulls.pick(&PEER, &[CAROL, DAVE], t0),
            None,
            "a Link in flight"
        );
        pulls.note_asked(&PEER, CAROL, LINK, CHALLENGE, t0);
        let silent = t0 + PQ_BUNDLE_PULL_TTL;
        assert_eq!(
            pulls.pick(&PEER, &[CAROL, DAVE], silent - Duration::from_secs(1)),
            None,
            "the question may still be answered"
        );
        assert_eq!(pulls.pick(&PEER, &[CAROL, DAVE], silent), Some(DAVE));
        pulls.note_opened(PEER, DAVE, silent);
        pulls.note_failed(&PEER);
        assert_eq!(
            pulls.pick(&PEER, &[CAROL, DAVE], silent),
            None,
            "both asked"
        );
        let next = t0 + CACHED_ASK_WINDOW;
        assert_eq!(
            pulls.pick(&PEER, &[CAROL, DAVE], next),
            Some(CAROL),
            "a new window"
        );
    }

    #[test]
    fn a_failed_leg_hands_the_peer_to_the_next_member_at_once() {
        let mut pulls = MemberPulls::default();
        let t0 = Instant::now();
        pulls.note_opened(PEER, CAROL, t0);
        pulls.note_failed(&PEER);
        assert_eq!(pulls.pick(&PEER, &[CAROL, DAVE], t0), Some(DAVE));
    }

    #[test]
    fn an_answer_is_taken_once_and_only_on_its_link() {
        let mut pulls = MemberPulls::default();
        let t0 = Instant::now();
        pulls.note_opened(PEER, CAROL, t0);
        pulls.note_asked(&PEER, CAROL, LINK, CHALLENGE, t0);
        assert_eq!(pulls.take_answer(&[0x22; 16], &PEER), None, "another Link");
        assert_eq!(pulls.take_answer(&LINK, &PEER), Some(CHALLENGE));
        assert_eq!(pulls.take_answer(&LINK, &PEER), None, "once");
        assert_eq!(
            pulls.pick(&PEER, &[CAROL, DAVE], t0 + PQ_BUNDLE_PULL_TTL),
            None,
            "answered: nobody else is asked in the window"
        );
    }

    /// §3.0: "busy" is progress, not "no bundle" — the next source is asked
    /// at once, and the busy one keeps its place for when it said.
    #[test]
    fn a_busy_member_passes_the_peer_on_and_is_asked_again_when_it_said() {
        let mut pulls = MemberPulls::default();
        let t0 = Instant::now();
        pulls.note_opened(PEER, CAROL, t0);
        pulls.note_asked(&PEER, CAROL, LINK, CHALLENGE, t0);
        let until = t0 + CACHED_ASK_WINDOW + Duration::from_secs(60);
        assert!(pulls.note_busy_on_link(&[0x22; 16], until).is_empty());
        assert_eq!(pulls.note_busy_on_link(&LINK, until), vec![PEER]);
        assert_eq!(
            pulls.take_answer(&LINK, &PEER),
            None,
            "no question on the wire"
        );
        assert_eq!(pulls.pick(&PEER, &[CAROL, DAVE], t0), Some(DAVE));
        pulls.note_opened(PEER, DAVE, t0);
        pulls.note_failed(&PEER);
        assert_eq!(
            pulls.pick(&PEER, &[CAROL, DAVE], until - Duration::from_secs(1)),
            None,
            "the busy one waits for its time, past the first window"
        );
        assert_eq!(pulls.pick(&PEER, &[CAROL, DAVE], until), Some(CAROL));
    }

    #[test]
    fn questions_are_forgotten_with_their_window() {
        let mut pulls = MemberPulls::default();
        let t0 = Instant::now();
        pulls.note_opened(PEER, CAROL, t0);
        pulls.prune(t0 + CACHED_ASK_WINDOW - Duration::from_secs(1));
        assert_eq!(pulls.asks.len(), 1);
        pulls.prune(t0 + CACHED_ASK_WINDOW);
        assert!(pulls.asks.is_empty());
    }
}
