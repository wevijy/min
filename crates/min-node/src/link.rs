// SPDX-License-Identifier: Apache-2.0
//! Links: the session state machine (`state`), the outbound direct-Link
//! initiator (`initiator`), the time budget for establishing a Link by the
//! distance to the destination (`budget`), the responder's decision on a
//! restore request (`restore`), and the node's side of the post-quantum
//! upgrade inside an established Link (`pq`), and the RNS Channel a Link
//! carries (`channel`, TASK-22).

pub(crate) mod budget;
pub mod channel;
pub mod initiator;
pub mod pq;
pub mod restore;
pub mod route;
pub mod state;
