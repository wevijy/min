// SPDX-License-Identifier: Apache-2.0
//! Which members forward a newcomer's Welcome (TASK-234).
//!
//! When every member forwarded it, one join cost the group's size squared on
//! the wire: each forward waits for the newcomer's bundle, and the newcomer
//! pulls each forwarder's bundle to check the copy. The owner now names
//! [`WELCOME_FORWARDERS`] of the burst's recipients, chosen at random for
//! each join so that no member can ask to be one or count on being skipped.

use min_identity::ADDRESS_LEN;
use min_lxmf::{WelcomeForwarders, WELCOME_FORWARDERS};
use rand::seq::IndexedRandom;

/// Name the forwarders among the burst's other recipients: first those
/// who acked their own Welcome (`joined`), then those still queued
/// (`queued`) — a member who has not joined drops the forward.
///
/// The list always holds [`WELCOME_FORWARDERS`] addresses: fewer candidates
/// are repeated, and none at all leaves only `newcomer`, who forwards
/// nothing to itself.
pub(crate) fn pick(
    joined: &[[u8; ADDRESS_LEN]],
    queued: &[[u8; ADDRESS_LEN]],
    newcomer: &[u8; ADDRESS_LEN],
) -> WelcomeForwarders {
    let mut rng = rand::rng();
    let mut chosen: Vec<[u8; ADDRESS_LEN]> = joined
        .sample(&mut rng, WELCOME_FORWARDERS)
        .copied()
        .collect();
    let room = WELCOME_FORWARDERS - chosen.len();
    chosen.extend(queued.sample(&mut rng, room).copied());
    let mut forwarders = [*newcomer; WELCOME_FORWARDERS];
    for (slot, addr) in forwarders.iter_mut().zip(chosen.iter().cycle()) {
        *slot = *addr;
    }
    forwarders
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const NEWCOMER: [u8; ADDRESS_LEN] = [0xEE; ADDRESS_LEN];

    fn members(n: u8) -> Vec<[u8; ADDRESS_LEN]> {
        (0..n).map(|i| [i; ADDRESS_LEN]).collect()
    }

    #[test]
    fn a_large_group_names_distinct_members_only() {
        let candidates = members(20);
        let forwarders = pick(&candidates, &[], &NEWCOMER);
        let distinct: HashSet<_> = forwarders.iter().collect();
        assert_eq!(distinct.len(), WELCOME_FORWARDERS);
        assert!(forwarders.iter().all(|f| candidates.contains(f)));
    }

    #[test]
    fn a_small_group_repeats_its_members() {
        let candidates = members(2);
        let forwarders = pick(&candidates, &[], &NEWCOMER);
        let distinct: HashSet<_> = forwarders.iter().collect();
        assert_eq!(distinct.len(), 2);
        assert!(forwarders.iter().all(|f| candidates.contains(f)));
    }

    #[test]
    fn no_other_recipient_names_only_the_newcomer() {
        assert_eq!(pick(&[], &[], &NEWCOMER), [NEWCOMER; WELCOME_FORWARDERS]);
    }

    #[test]
    fn joined_members_are_named_before_queued_ones() {
        let joined = members(2);
        let queued: Vec<_> = (10..20).map(|i| [i; ADDRESS_LEN]).collect();
        let forwarders = pick(&joined, &queued, &NEWCOMER);
        assert!(joined.iter().all(|j| forwarders.contains(j)));
        assert_eq!(forwarders.iter().filter(|f| queued.contains(f)).count(), 1);
    }

    #[test]
    fn the_choice_changes_between_joins() {
        let candidates = members(20);
        let picks: HashSet<_> = (0..16).map(|_| pick(&candidates, &[], &NEWCOMER)).collect();
        assert!(picks.len() > 1, "16 joins drew the same forwarders");
    }
}
