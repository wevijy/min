// SPDX-License-Identifier: Apache-2.0
//! TASK-464: what the bug-report journal hears of announces.
//!
//! Every announce is `debug`, hundreds a minute on a busy mesh. The journal
//! takes two things a connection test needs: the first verified announce
//! from each address in this node run (a transport switch starts a new run,
//! so a reader sees who is heard again after it), and the moment the
//! self-announce reaches its first peer or stops reaching any.

use std::collections::HashSet;

use min_identity::ADDRESS_LEN;

/// Addresses remembered as heard. A mesh larger than this stops adding
/// first-heard lines (one notes the cut); a few hundred lines of a week's
/// 2 MiB.
pub(super) const HEARD_MAX: usize = 256;

/// The announce side of the journal.
#[derive(Debug, Default)]
pub(super) struct AnnounceDiag {
    heard: HashSet<[u8; ADDRESS_LEN]>,
    /// Whether the last self-announce reached a peer; `None` before the first.
    reached: Option<bool>,
}

/// What a first-heard check tells the caller to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Heard {
    /// Heard before, or past the cap: nothing.
    Again,
    /// The first time in this run.
    First,
    /// The first address past [`HEARD_MAX`]: the last line of its kind.
    Full,
}

impl AnnounceDiag {
    /// A verified announce from `dest`.
    pub(super) fn heard(&mut self, dest: [u8; ADDRESS_LEN]) -> Heard {
        if self.heard.contains(&dest) {
            return Heard::Again;
        }
        match self.heard.len() {
            n if n < HEARD_MAX => {
                self.heard.insert(dest);
                Heard::First
            }
            HEARD_MAX => {
                // One slot past the cap marks that the cut was told.
                self.heard.insert(dest);
                Heard::Full
            }
            _ => Heard::Again,
        }
    }

    /// The self-announce went to `receivers` peers; `Some(n)` when it is
    /// the first broadcast or crossed between none and some.
    pub(super) fn broadcast(&mut self, receivers: usize) -> Option<usize> {
        let reached = receivers > 0;
        let changed = self.reached != Some(reached);
        self.reached = Some(reached);
        changed.then_some(receivers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(i: usize) -> [u8; ADDRESS_LEN] {
        let mut a = [0u8; ADDRESS_LEN];
        a[..8].copy_from_slice(&(i as u64).to_be_bytes());
        a
    }

    #[test]
    fn an_address_is_first_once() {
        let mut d = AnnounceDiag::default();
        assert_eq!(d.heard(addr(1)), Heard::First);
        assert_eq!(d.heard(addr(1)), Heard::Again);
        assert_eq!(d.heard(addr(2)), Heard::First);
    }

    #[test]
    fn the_cap_is_told_once_and_then_nothing() {
        let mut d = AnnounceDiag::default();
        let firsts = (0..HEARD_MAX)
            .filter(|&i| d.heard(addr(i)) == Heard::First)
            .count();
        assert_eq!(firsts, HEARD_MAX);
        assert_eq!(d.heard(addr(HEARD_MAX)), Heard::Full);
        assert_eq!(d.heard(addr(HEARD_MAX + 1)), Heard::Again);
        assert_eq!(d.heard(addr(0)), Heard::Again);
    }

    #[test]
    fn only_the_crossing_between_none_and_some_is_told() {
        let mut d = AnnounceDiag::default();
        let told: Vec<Option<usize>> = [0, 0, 2, 3, 1, 0, 0, 4]
            .into_iter()
            .map(|n| d.broadcast(n))
            .collect();
        assert_eq!(
            told,
            [Some(0), None, Some(2), None, None, Some(0), None, Some(4)]
        );
    }
}
