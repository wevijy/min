// SPDX-License-Identifier: Apache-2.0
//! MLS groups (GROUP-FS): the per-node registry of groups and the
//! pending-invite state machine (`session`), the plaintext of a live group
//! message (`app`), the first layer of group message dedup (`dedup`), and
//! naming a message a member could not open back to its sender (`nack`).

pub mod app;
pub mod dedup;
pub mod nack;
pub mod session;
