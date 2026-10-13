// SPDX-License-Identifier: Apache-2.0
//! Pairs between two nodes (`plans/pq-pair-envelope.md`, TASK-170): the
//! registry and its sidecar (`store`), the funnel every seal to a peer goes
//! through (`send`), the direct carrying leg (`carry`), waiting for a peer's
//! bundle (`wait`), taking a transfer at the receiver (`intake`), and what
//! went under a pair and waits for its proof (`proof`).

pub(crate) mod carry;
pub(crate) mod intake;
pub(crate) mod proof;
pub(crate) mod send;
pub(crate) mod store;
pub(crate) mod wait;
