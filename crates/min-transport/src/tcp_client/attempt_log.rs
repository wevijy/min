// SPDX-License-Identifier: Apache-2.0
//! TASK-464: which attempts of a supervised TCP client are logged at `info`.
//!
//! A server that is down is retried every `RECONNECT_BACKOFF_MAX` (30 s) for
//! as long as the node runs: 2880 attempts a day, and the bug-report journal
//! keeps a week in 2×1 MiB. So an attempt is logged at `info` only when its
//! outcome differs from the previous attempt's (the server went down, or came
//! back), and inside a run of like outcomes on its 1st, 2nd, 4th, 8th …
//! attempt. A day of a dead server is then 12 lines, and each line carries
//! its number in the run, so the count of the silent ones is not lost. The
//! other attempts go to `debug`.

/// What one attempt came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Attempt {
    /// The TCP connect or the wrapper handshake failed.
    Failed,
    /// A connection came up.
    Connected,
}

/// The run of like outcomes the next attempt continues.
#[derive(Debug, Default)]
pub(crate) struct AttemptLog {
    last: Option<Attempt>,
    run: u32,
}

impl AttemptLog {
    /// Note an attempt; returns its number in its run and whether it is
    /// logged at `info`.
    pub(crate) fn note(&mut self, outcome: Attempt) -> (u32, bool) {
        if self.last == Some(outcome) {
            self.run = self.run.saturating_add(1);
        } else {
            self.last = Some(outcome);
            self.run = 1;
        }
        (self.run, self.run.is_power_of_two())
    }

    /// A connection outlived the stable mark: whatever comes next starts a
    /// run of its own.
    pub(crate) fn note_stable(&mut self) {
        self.last = None;
        self.run = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loud(log: &mut AttemptLog, outcome: Attempt, n: u32) -> u32 {
        (0..n).filter(|_| log.note(outcome).1).count() as u32
    }

    #[test]
    fn a_day_of_a_dead_server_is_twelve_lines() {
        let mut log = AttemptLog::default();
        // 24 h at the 30 s ceiling; counterfactual: without the gate all 2880.
        assert_eq!(loud(&mut log, Attempt::Failed, 2880), 12);
    }

    #[test]
    fn a_change_of_outcome_is_always_logged() {
        let mut log = AttemptLog::default();
        loud(&mut log, Attempt::Failed, 5);
        assert_eq!(log.note(Attempt::Connected), (1, true));
        assert_eq!(log.note(Attempt::Failed), (1, true));
        assert_eq!(log.note(Attempt::Failed), (2, true));
        assert_eq!(log.note(Attempt::Failed), (3, false));
    }

    #[test]
    fn a_flapping_server_is_a_run_of_connects() {
        // Accepts and drops at once: every attempt connects.
        let mut log = AttemptLog::default();
        assert_eq!(loud(&mut log, Attempt::Connected, 100), 7);
    }

    #[test]
    fn a_stable_connection_restarts_the_run() {
        let mut log = AttemptLog::default();
        loud(&mut log, Attempt::Connected, 3);
        log.note_stable();
        assert_eq!(log.note(Attempt::Connected), (1, true));
    }
}
