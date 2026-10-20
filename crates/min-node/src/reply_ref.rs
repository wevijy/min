// SPDX-License-Identifier: Apache-2.0
//! TASK-433: the two views of the message a 1:1 reply answers.
//!
//! The wire names the target from the reply's sender
//! ([`min_lxmf::ReplyTarget`]); the store keys it from this device
//! ([`min_store::reply::ReplyTo`]). A reply we send and a reply we receive
//! translate in opposite directions: the sender's "sent" is the receiver's
//! "received".

use min_identity::ADDRESS_LEN;
pub use min_lxmf::ReplyTarget;
use min_store::reply::ReplyTo;
use tracing::warn;

/// The store key of the target of a reply this device sends.
pub fn of_outgoing(target: ReplyTarget) -> ReplyTo {
    ReplyTo {
        lxmf_ts: target.lxmf_ts(),
        mine: matches!(target, ReplyTarget::Sent(_)),
    }
}

/// The wire form of the target of a reply this device sends; the inverse of
/// [`of_outgoing`].
pub fn to_outgoing(target: ReplyTo) -> ReplyTarget {
    if target.mine {
        ReplyTarget::Sent(target.lxmf_ts)
    } else {
        ReplyTarget::Received(target.lxmf_ts)
    }
}

/// The store key of the target of a reply this device received: what the
/// peer sent is the peer's message, what the peer received is ours.
pub fn of_incoming(target: ReplyTarget) -> ReplyTo {
    ReplyTo {
        lxmf_ts: target.lxmf_ts(),
        mine: matches!(target, ReplyTarget::Received(_)),
    }
}

/// The reference and the quote a received message shows. A reply that
/// names its target is quoted from this device's copy of it, and quotes
/// nothing when that copy is gone; the snippet the sender put in is used
/// only by a reply in the old format, which names no target.
pub fn incoming_quote(
    store: &min_store::Store,
    peer: [u8; ADDRESS_LEN],
    target: Option<ReplyTarget>,
    snippet: Option<String>,
) -> (Option<ReplyTo>, Option<String>) {
    let Some(target) = target else {
        return (None, snippet);
    };
    let local = of_incoming(target);
    let quote = store.reply_target_text(peer, local).unwrap_or_else(|e| {
        warn!(error = %e, "TASK-433: reply target unreadable");
        None
    });
    (Some(local), quote)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_flips_sides_between_sender_and_receiver() {
        let sent = ReplyTarget::Sent(5.0);
        assert!(of_outgoing(sent).mine);
        assert!(!of_incoming(sent).mine);
        assert!(of_incoming(ReplyTarget::Received(5.0)).mine);
        for t in [sent, ReplyTarget::Received(5.0)] {
            assert_eq!(to_outgoing(of_outgoing(t)), t);
        }
    }
}
