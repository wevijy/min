// SPDX-License-Identifier: Apache-2.0
//! `min-node` — application-layer core of Min.
//!
//! Contains pure-logic modules (rate limiter, relay, link state machine, config)
//! and (in later stages) the `Transport` trait + the single `node_loop`.
//!
//! The crate boundary is designed as the future FFI surface for UniFFI:
//! the caller (CLI or Kotlin/JNI) passes in the built transport and identity,
//! `node_loop` owns the event loop and the shared state.

#![warn(missing_docs)]

/// MSGR-PROFILE (unit 16): the ceiling on a micro-avatar on the wire. A re-export,
/// not a copy of the number: `min-ffi` (and through it Kotlin) must compress the picture
/// to THE SAME boundary from which the packet budget in `min-lxmf` was computed.
pub use min_lxmf::MAX_AVATAR_BYTES;
/// TASK-234: how many members forward a newcomer's Welcome.
pub use min_lxmf::WELCOME_FORWARDERS;

pub mod announce_hold;
pub mod announce_rate;
pub(crate) mod anon_key;
pub(crate) mod blocking;
pub(crate) mod bundle_relay;
pub(crate) mod bundle_serve;
pub mod catchup_hold;
pub mod channel_archive;
pub mod channel_card;
pub mod channel_member;
pub mod channel_post;
pub mod channel_readers;
pub mod channel_state;
pub mod client_channel;
pub mod clock;
pub mod config;
pub mod events;
pub mod group_app;
pub mod group_dedup;
pub mod group_nack;
pub mod group_session;
pub mod handlers;
pub mod held_inbound;
pub(crate) mod link_budget;
pub mod link_initiator;
pub mod link_pq;
pub mod link_restore;
pub mod link_state;
pub(crate) mod member_pull;
pub mod node;
pub mod nonce_cache;
pub(crate) mod pair_carry;
pub(crate) mod pair_intake;
pub(crate) mod pair_proof;
pub(crate) mod pair_send;
pub(crate) mod pair_store;
pub(crate) mod pair_wait;
pub mod pathfinder;
pub(crate) mod peer_channel;
pub(crate) mod peer_sync;
pub mod pn_announce;
pub mod power;
pub mod pq_bundle_session;
pub mod pq_link;
pub mod profile;
pub(crate) mod prop_offer;
pub mod prop_peer;
pub mod propagation;
pub mod propagation_sync;
pub mod ratchet_session;
pub mod relay;
pub mod resource_budget;
pub mod resource_session;
pub mod roles;
pub(crate) mod roster_join;
pub(crate) mod roster_prompts;
pub mod sender;
pub(crate) mod spool;
pub mod stamp;
pub mod sync_debt;
pub(crate) mod welcome_forwarders;

pub use clock::Clock;
pub use events::{
    AnnounceOutcome, DataOutcome, GroupCopy, LinkOutcome, LinkRole, LxmfOutcome, NodeCommand,
    NodeEvent, ProofOutcome, PropagationSyncStatus, RefusedCommand, SendStatus,
};
pub use node::{
    handle_incoming_group_meta, node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext,
    GROUP_META_FRAG_CHUNK_BYTES, MAX_BLOCKED_SENDS_PER_PEER, MAX_BLOCKED_SEND_PEERS,
    MAX_GROUP_META_FRAG_PARTS,
};
pub use sender::SenderError;
/// The type of [`NodeContext::shutdown`], for callers without `tokio-util`.
pub use tokio_util::sync::CancellationToken;
