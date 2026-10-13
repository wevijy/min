// SPDX-License-Identifier: Apache-2.0
//! Broadcast channels (design `CHANNEL-DISCOVERY`): the card and its announce
//! pointer (`card`), posts, the pull cursor and the post bundle (`post`),
//! private membership (`member`), the reader count without names
//! (`readers`), the archive on a propagation node (`archive`), and the
//! snapshot of a hosted channel's state for the store (`state`).

pub mod archive;
pub mod card;
pub mod member;
pub mod post;
pub mod readers;
pub mod state;
