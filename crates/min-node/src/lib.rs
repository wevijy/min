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
/// TASK-402: the full profile photo's ceiling and the length of its version
/// hash; TASK-830: the large photo's ceiling.
pub use min_lxmf::{MAX_LARGE_PHOTO_BYTES, MAX_PHOTO_BYTES, PHOTO_HASH_LEN};
// TASK-361: the FFI draws the pair-report code at this length.
/// TASK-384: the cleartext flag of a delivery-ACK frame, so `min-sim` scenes
/// tell an ACK from other ratchet frames on the wire.
pub use min_crypto::wrapper::flags::F_DELIVERY_ACK;
/// TASK-619: the cleartext flag of a ratchet frame carrying an MLS
/// application message (a text, a profile), for the same scenes.
pub use min_crypto::wrapper::flags::F_MLS_APP_MESSAGE;
/// TASK-501: the signed edit of a message, so `min-ffi` can queue an edit
/// made with no node running in the same wire the node builds.
pub use min_lxmf::build_edit_message;
pub use min_lxmf::DIAG_PAIR_CODE_LEN;
/// TASK-497: the `tracing` target of the line that binds an upgraded Link
/// to the peer its upgrade proved (`link_id`, `peer`). A pair bug report
/// renames the asker's address and the Links bound to it, nothing else.
pub const DIAG_PAIR_LINK_TARGET: &str = "min_node::diag_pair_link";
/// TASK-234: how many members forward a newcomer's Welcome.
pub use min_lxmf::WELCOME_FORWARDERS;
/// TASK-335: a file bubble's preview as the wire takes it, so `min-ffi`
/// checks an import against the same caps the reference is decoded with.
pub use min_lxmf::{FilePreview, MAX_FILE_REF_PREVIEW_BYTES};

pub mod announce_hold;
pub mod announce_rate;
pub(crate) mod anon_key;
pub mod blocking;
pub(crate) mod bundle_relay;
pub(crate) mod bundle_serve;
pub mod catchup_hold;
pub mod channel;
pub mod client_channel;
pub mod clock;
pub mod config;
pub mod events;
pub mod file_policy;
pub mod file_pull;
pub mod file_put;
pub mod group;
pub mod handlers;
pub mod held_inbound;
pub mod intro_carrier;
pub mod link;
pub(crate) mod member_pull;
pub mod node;
pub mod nonce_cache;
pub mod own_addr;
pub(crate) mod pair;
pub mod pathfinder;
pub(crate) mod peer_channel;
pub(crate) mod peer_sync;
pub mod pn_announce;
pub mod pn_files;
pub mod power;
pub mod pq_bundle_session;
pub mod pq_link;
pub mod profile;
pub mod propagation;
pub mod ratchet_session;
pub mod relay;
pub mod rendezvous;
pub mod reply_ref;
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
pub mod wire_ctx;

pub use clock::Clock;
pub use events::{
    AnnounceOutcome, DataOutcome, GroupCopy, LinkOutcome, LinkRole, LxmfOutcome, NodeCommand,
    NodeEvent, ProofOutcome, PropagationSyncStatus, RefusedCommand, SendFailReason, SendStatus,
};
pub use node::{
    handle_incoming_group_meta, node_loop, CtxTx, EventSink, Metrics, MetricsSnapshot, NodeContext,
    TxByCtxSnapshot, GROUP_META_FRAG_CHUNK_BYTES, MAX_BLOCKED_SENDS_PER_PEER,
    MAX_BLOCKED_SEND_PEERS, MAX_GROUP_META_FRAG_PARTS,
};
pub use sender::SenderError;
/// The type of [`NodeContext::shutdown`], for callers without `tokio-util`.
pub use tokio_util::sync::CancellationToken;
