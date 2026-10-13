// SPDX-License-Identifier: Apache-2.0
//! Open roster-invite questions (TASK-209): how many `RosterInviteReceived`
//! prompts remote owners may raise.
//!
//! The prompt rides the reliable event lane, which is unbounded, and the app
//! parks what it cannot show yet in a queue that evicts the oldest event —
//! protective ones included. So the bound lives here, at the source: the
//! same invite pushed again raises nothing while its question is open, one
//! owner holds at most [`ROSTER_INVITE_PROMPTS_PER_OWNER`] questions, and all
//! owners together at most [`ROSTER_INVITE_PROMPTS_MAX`]. Past a bound the
//! new question is refused, not a waiting one evicted, as the group invite
//! queue does (`group::session::UNPINNED_INVITE_PROMPTS_PER_SENDER`). A
//! question closes when its roster is held — the app's accept writes the
//! store directly — or [`PENDING_INVITE_TTL_MS`] after it was raised. Kept in
//! memory only: a restart forgets the questions, and a pushed invite asks
//! again.

use std::collections::HashMap;

use min_identity::ADDRESS_LEN;

use crate::group::session::PENDING_INVITE_TTL_MS;

/// Questions one owner may hold open. A chosen value: an owner may invite to
/// a few channels at once, and four questions per hour is what a flood from
/// one identity can put in front of the user.
pub const ROSTER_INVITE_PROMPTS_PER_OWNER: usize = 4;

/// Questions all owners together may hold open. A chosen value, the order of
/// the group invite prompt queue.
pub const ROSTER_INVITE_PROMPTS_MAX: usize = 16;

/// What an incoming invite may raise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterPrompt {
    /// A new question: raise the prompt.
    Ask,
    /// The question about this roster is already open.
    Repeat,
    /// No room for the owner or in all: nothing is raised.
    Refused,
}

/// The open questions, by roster.
#[derive(Debug, Default)]
pub struct RosterPrompts {
    open: HashMap<[u8; 16], OpenQuestion>,
}

#[derive(Debug)]
struct OpenQuestion {
    owner: [u8; ADDRESS_LEN],
    expires_at_ms: i64,
}

impl RosterPrompts {
    /// Decide on `owner`'s invite to `roster_id` at `now_ms`. `held` says
    /// whether a roster is in the store already; such questions are closed
    /// first.
    pub fn admit(
        &mut self,
        owner: [u8; ADDRESS_LEN],
        roster_id: [u8; 16],
        now_ms: i64,
        held: impl Fn(&[u8; 16]) -> bool,
    ) -> RosterPrompt {
        self.open
            .retain(|id, q| q.expires_at_ms > now_ms && !held(id));
        if self.open.contains_key(&roster_id) {
            return RosterPrompt::Repeat;
        }
        let of_owner = self.open.values().filter(|q| q.owner == owner).count();
        if of_owner >= ROSTER_INVITE_PROMPTS_PER_OWNER
            || self.open.len() >= ROSTER_INVITE_PROMPTS_MAX
        {
            return RosterPrompt::Refused;
        }
        self.open.insert(
            roster_id,
            OpenQuestion {
                owner,
                expires_at_ms: now_ms.saturating_add(PENDING_INVITE_TTL_MS),
            },
        );
        RosterPrompt::Ask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000_000;

    fn never_held(_: &[u8; 16]) -> bool {
        false
    }

    #[test]
    fn a_repeat_asks_nothing_while_open_and_asks_again_after_the_term() {
        let mut prompts = RosterPrompts::default();
        let owner = [1; ADDRESS_LEN];
        assert_eq!(
            prompts.admit(owner, [7; 16], NOW, never_held),
            RosterPrompt::Ask
        );
        assert_eq!(
            prompts.admit(owner, [7; 16], NOW + 1, never_held),
            RosterPrompt::Repeat
        );
        assert_eq!(
            prompts.admit(owner, [7; 16], NOW + PENDING_INVITE_TTL_MS, never_held),
            RosterPrompt::Ask
        );
    }

    #[test]
    fn an_owner_past_its_share_is_refused_and_others_still_ask() {
        let mut prompts = RosterPrompts::default();
        let owner = [1; ADDRESS_LEN];
        for n in 0..ROSTER_INVITE_PROMPTS_PER_OWNER as u8 {
            assert_eq!(
                prompts.admit(owner, [n; 16], NOW, never_held),
                RosterPrompt::Ask
            );
        }
        assert_eq!(
            prompts.admit(owner, [0xEE; 16], NOW, never_held),
            RosterPrompt::Refused
        );
        assert_eq!(
            prompts.admit([2; ADDRESS_LEN], [0xEE; 16], NOW, never_held),
            RosterPrompt::Ask
        );
    }

    #[test]
    fn all_owners_together_stop_at_the_ceiling() {
        let mut prompts = RosterPrompts::default();
        for n in 0..ROSTER_INVITE_PROMPTS_MAX as u8 {
            assert_eq!(
                prompts.admit([n; ADDRESS_LEN], [n; 16], NOW, never_held),
                RosterPrompt::Ask
            );
        }
        assert_eq!(
            prompts.admit([0xEE; ADDRESS_LEN], [0xEE; 16], NOW, never_held),
            RosterPrompt::Refused
        );
    }

    #[test]
    fn a_held_roster_frees_its_owners_question() {
        let mut prompts = RosterPrompts::default();
        let owner = [1; ADDRESS_LEN];
        for n in 0..ROSTER_INVITE_PROMPTS_PER_OWNER as u8 {
            prompts.admit(owner, [n; 16], NOW, never_held);
        }
        assert_eq!(
            prompts.admit(owner, [0xEE; 16], NOW, |id| *id == [0; 16]),
            RosterPrompt::Ask
        );
    }
}
