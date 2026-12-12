// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-PQ-CHANNEL` (design `PROP-PEER-SYNC`): the one
//! boundary the sync uses to reach another propagation node.
//!
//! **The boundary is an address in and a session out.** Behind it the node
//! raises a classical Link and upgrades it in place
//! (`LINK-PQ-UPGRADE`); in front of it neither the sync driver nor
//! side B names a Link, a leg or an upgrade. Changing the mechanism is a
//! change behind this line, and that is the point of drawing it.
//!
//! Two halves:
//!
//! - side A asks — [`PeerChannels`], with [`Acquire`] as the answer: a
//!   session, an attempt in flight, or a **named** refusal;
//! - side B answers — [`peer_of`], which turns a Link into the peer whose
//!   session it is. The keys there were proved by the transcript signature of
//!   the upgrade, not claimed: that is what `PeerTable::admit` alone cannot
//!   decide (`PROP-PEER-KEY-FROM-BUNDLE`).
//!
//! **Fail-closed** (the decision of 2026-09-19): a body handed over
//! before the session exists is held, and a failed attempt drops it. Nothing
//! this module holds leaves the node except over an upgraded Link.
//!
//! Sans-io: no transport, no clock, no store. The node half is
//! `crate::node::peer_channel`.

use std::collections::{HashMap, VecDeque};

use min_identity::ADDRESS_LEN;
use min_packet::LINK_ID_LEN;

use crate::link::pq::{LinkPqEngine, LinkPqFailure};
use crate::link::state::LinkRegistry;
use crate::propagation::peer::{PeerAdmission, PeerTable};

/// A secure session with a peer: the Link an upgrade proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSession {
    /// The peer's `lxmf.propagation` address, recomputed from the keys it
    /// proved.
    pub peer: [u8; ADDRESS_LEN],
    pub link_id: [u8; LINK_ID_LEN],
}

/// What the caller may do about a peer right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acquire {
    /// There is a session; use it.
    Ready(PeerSession),
    /// One is being established. Ask again later.
    Opening,
    /// There is none, and this is why. The reasons are the mechanism's own
    /// (§9 of the design); the boundary passes the name through rather than
    /// inventing one of its own.
    Refused(LinkPqFailure),
}

/// Where one peer's channel stands.
#[derive(Clone, Copy, Debug)]
enum ChannelState {
    /// A Link was asked for on `link_id` and is not a session yet.
    Opening { link_id: [u8; LINK_ID_LEN] },
    /// `link_id` is an upgraded session with this peer.
    Ready { link_id: [u8; LINK_ID_LEN] },
    /// The attempt ended; the reason is handed out once, and then the
    /// channel is free again.
    Refused(LinkPqFailure),
}

/// AUDIT-4: how many bodies one peer's channel holds while its upgrade runs.
/// The sync driver hands over one body at a time and waits for `Ready`; the
/// rest of the room is for `NodeCommand::SendToPeer`, which comes from outside
/// the loop and would otherwise grow the queue for as long as the attempt
/// lasts.
pub const HELD_BODIES_PER_PEER: usize = 16;

/// One peer's channel and what is held for it.
struct Channel {
    state: ChannelState,
    /// Bodies handed over before there was a session, in the order they
    /// came. They leave only over an upgraded Link, and a failed attempt
    /// drops them with the channel.
    held: VecDeque<Vec<u8>>,
}

impl Channel {
    fn new(state: ChannelState) -> Self {
        Self {
            state,
            held: VecDeque::new(),
        }
    }
}

/// The node's channels to its peers, keyed by the peer's `lxmf.propagation`
/// address.
///
/// It holds no key and no Link of its own: only which `link_id` it last
/// asked for. Whether that Link is still a session with that peer is the
/// registry's answer and is asked again on every [`Self::look_up`] — a
/// remembered id is a name, not a fact.
#[derive(Default)]
pub struct PeerChannels {
    channels: HashMap<[u8; ADDRESS_LEN], Channel>,
}

impl PeerChannels {
    /// Where `peer` stands, or `None` when nothing is being attempted and the
    /// caller is to raise one (reporting it back through [`Self::opening`]).
    ///
    /// Two liveness questions are asked of the state that owns the answer,
    /// never of what this map remembers:
    ///
    /// - a remembered session is one the registry still calls an upgraded
    ///   Link **to this peer**; anything else is forgotten and the caller
    ///   starts over;
    /// - a remembered attempt is one the upgrade engine still holds as a
    ///   pending `LinkRequest` or a flight. An attempt that vanished without
    ///   naming a reason — the Link died under it — is [`LinkPqFailure::LinkClosed`].
    pub fn look_up(
        &mut self,
        peer: &[u8; ADDRESS_LEN],
        links: &LinkRegistry,
        engine: &LinkPqEngine,
    ) -> Option<Acquire> {
        let state = self.channels.get(peer)?.state;
        match state {
            ChannelState::Ready { link_id } => {
                if links.verified_peer(&link_id).map(|p| p.address) == Some(*peer) {
                    return Some(Acquire::Ready(PeerSession {
                        peer: *peer,
                        link_id,
                    }));
                }
                self.channels.remove(peer);
                None
            }
            ChannelState::Opening { link_id } => {
                if engine.pending.contains_key(&link_id) || engine.flights.contains_key(&link_id) {
                    return Some(Acquire::Opening);
                }
                self.channels.remove(peer);
                Some(Acquire::Refused(LinkPqFailure::LinkClosed))
            }
            ChannelState::Refused(reason) => {
                self.channels.remove(peer);
                Some(Acquire::Refused(reason))
            }
        }
    }

    /// An attempt at `peer` was raised on `link_id`.
    pub fn opening(&mut self, peer: [u8; ADDRESS_LEN], link_id: [u8; LINK_ID_LEN]) {
        self.channels
            .entry(peer)
            .and_modify(|c| c.state = ChannelState::Opening { link_id })
            .or_insert_with(|| Channel::new(ChannelState::Opening { link_id }));
    }

    /// The upgrade of `link_id` proved `peer`. The bodies held for it may go
    /// now, in the order they were handed over.
    pub fn upgraded(
        &mut self,
        peer: [u8; ADDRESS_LEN],
        link_id: [u8; LINK_ID_LEN],
    ) -> Vec<Vec<u8>> {
        let Some(channel) = self.channels.get_mut(&peer) else {
            // An upgrade this boundary did not ask for (the mechanism's own
            // command, `OpenPqLink`): nothing is held for it.
            return Vec::new();
        };
        if !matches!(channel.state, ChannelState::Opening { link_id: id } if id == link_id) {
            return Vec::new();
        }
        channel.state = ChannelState::Ready { link_id };
        channel.held.drain(..).collect()
    }

    /// This node's own attempt at `peer` ended without a session. Fail-closed:
    /// what was held for it does not leave this node.
    pub fn failed(&mut self, peer: &[u8; ADDRESS_LEN], reason: LinkPqFailure) {
        let Some(channel) = self.channels.get_mut(peer) else {
            return;
        };
        if !matches!(channel.state, ChannelState::Opening { .. }) {
            // A failure on some other Link; a live session is not this
            // attempt's to close.
            return;
        }
        channel.held.clear();
        channel.state = ChannelState::Refused(reason);
    }

    /// Side A: the peer whose session `link_id` is, as far as this node's own
    /// channels go.
    ///
    /// The verdict of an upload names a Link and not an envelope
    /// (`PROP_VERDICT_LEN = 2`), so the driver has to turn a Link back into a
    /// peer to know whose body was answered. The registry is asked the same
    /// question [`Self::look_up`] asks it — a remembered `link_id` is a name,
    /// not a fact — so a verdict arriving on a Link that is no longer that
    /// peer's session answers `None`.
    pub fn peer_of_session(
        &self,
        link_id: &[u8; LINK_ID_LEN],
        links: &LinkRegistry,
    ) -> Option<[u8; ADDRESS_LEN]> {
        let proved = links.verified_peer(link_id)?.address;
        let channel = self.channels.get(&proved)?;
        matches!(channel.state, ChannelState::Ready { link_id: id } if id == *link_id)
            .then_some(proved)
    }

    /// Hold `body` until there is a session with `peer`. `false` when it was
    /// not held: no attempt for `peer`, or [`HELD_BODIES_PER_PEER`] already
    /// waiting.
    pub fn hold(&mut self, peer: [u8; ADDRESS_LEN], body: Vec<u8>) -> bool {
        let Some(channel) = self.channels.get_mut(&peer) else {
            return false;
        };
        if channel.held.len() >= HELD_BODIES_PER_PEER {
            return false;
        }
        channel.held.push_back(body);
        true
    }
}

/// Side B: the peer whose session this Link is, or `None`.
///
/// Both halves are needed and neither replaces the other: the upgrade's
/// transcript signature proves the keys are held (`verified_peer`, `Some`
/// only on an upgraded Link), and the peer table maps those keys to the
/// operator's list by recomputing the address from them. A classical
/// `LINKIDENTIFY`, however honest, never answers `Some` here.
pub fn peer_of(
    link_id: &[u8; LINK_ID_LEN],
    links: &LinkRegistry,
    peers: &PeerTable,
) -> Option<[u8; ADDRESS_LEN]> {
    match peers.admit(&links.verified_peer(link_id)?.identity) {
        PeerAdmission::Peer(address) => Some(address),
        PeerAdmission::NotListed(_) | PeerAdmission::Unproved => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::state::{LinkRole, LinkSession, LinkState, LinkTargetKind};
    use min_identity::{Destination, PrivateIdentity};
    use min_ratchet::link_upgrade::VerifiedPeer;
    use std::time::Instant;
    use zeroize::Zeroizing;

    const PEER: [u8; ADDRESS_LEN] = [0x50; ADDRESS_LEN];
    const LINK: [u8; LINK_ID_LEN] = [0x11; LINK_ID_LEN];

    fn session(link_id: [u8; LINK_ID_LEN]) -> LinkSession {
        let now = Instant::now();
        LinkSession {
            established_hops: None,
            link_id,
            derived_key: Zeroizing::new([7u8; 64]),
            role: LinkRole::Initiator,
            target_kind: LinkTargetKind::Delivery,
            state: LinkState::Active,
            activated_at: now,
            last_inbound: now,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
            mtu: min_packet::RNS_MTU,
        }
    }

    /// An identity and the `lxmf.propagation` address it proves.
    fn proved() -> (PrivateIdentity, [u8; ADDRESS_LEN]) {
        let me = PrivateIdentity::generate();
        let address = Destination::single_input(&me.public(), "lxmf", &["propagation"])
            .expect("a propagation destination")
            .hash;
        (me, address)
    }

    /// A registry holding one upgraded Link whose proved peer is `identity`.
    fn upgraded_registry(
        link_id: [u8; LINK_ID_LEN],
        identity: &PrivateIdentity,
        address: [u8; ADDRESS_LEN],
    ) -> LinkRegistry {
        let mut links = LinkRegistry::new();
        let _ = links.insert(session(link_id));
        links.set_upgrading(&link_id, crate::link::state::UpgradeStage::AwaitDone);
        assert!(links.upgrade(
            &link_id,
            &[9u8; 64],
            VerifiedPeer {
                address,
                identity: identity.public(),
            }
        ));
        links
    }

    /// U-b: the boundary reads liveness from the registry, never from what it
    /// remembers. Counterfactual 5 (trust the remembered `link_id`) keeps the
    /// second answer `Ready` and turns this red.
    #[test]
    fn a_session_is_ready_only_while_the_registry_says_so() {
        let (identity, address) = proved();
        let mut links = upgraded_registry(LINK, &identity, address);
        let engine = LinkPqEngine::default();
        let mut channels = PeerChannels::default();
        channels.opening(address, LINK);
        assert_eq!(
            channels.upgraded(address, LINK).len(),
            0,
            "nothing was held"
        );
        assert_eq!(
            channels.look_up(&address, &links, &engine),
            Some(Acquire::Ready(PeerSession {
                peer: address,
                link_id: LINK
            }))
        );
        links.close(&LINK);
        assert_eq!(
            channels.look_up(&address, &links, &engine),
            None,
            "the Link died: the caller starts over"
        );
    }

    /// The same Link upgraded to somebody else is not this peer's session.
    #[test]
    fn a_session_with_another_peer_is_not_ready() {
        let (identity, address) = proved();
        let links = upgraded_registry(LINK, &identity, address);
        let engine = LinkPqEngine::default();
        let mut channels = PeerChannels::default();
        channels.opening(PEER, LINK);
        channels.upgraded(PEER, LINK);
        assert_eq!(channels.look_up(&PEER, &links, &engine), None);
    }

    /// U-c: a failed attempt hands its reason out once and leaves the channel
    /// free. Counterfactual 6 (an unnamed refusal) turns the first assertion
    /// red.
    #[test]
    fn a_failure_names_itself_once() {
        let links = LinkRegistry::new();
        let engine = LinkPqEngine::default();
        let mut channels = PeerChannels::default();
        channels.opening(PEER, LINK);
        channels.failed(&PEER, LinkPqFailure::BadResponderSig);
        assert_eq!(
            channels.look_up(&PEER, &links, &engine),
            Some(Acquire::Refused(LinkPqFailure::BadResponderSig))
        );
        assert_eq!(
            channels.look_up(&PEER, &links, &engine),
            None,
            "the channel is free again"
        );
    }

    /// U-a: fail-closed. A body handed over for an attempt that failed does
    /// not ride the next one, **and the failure itself is what drops it** —
    /// the arm starts the next attempt without reading the refusal first, so
    /// the drop cannot be borrowed from `look_up`. Counterfactual 3 (keep the
    /// queue) turns it red.
    #[test]
    fn a_failed_attempt_drops_what_it_held() {
        let mut channels = PeerChannels::default();
        channels.opening(PEER, LINK);
        channels.hold(PEER, b"a body".to_vec());
        channels.failed(&PEER, LinkPqFailure::BadResponderSig);
        channels.opening(PEER, LINK);
        assert!(
            channels.upgraded(PEER, LINK).is_empty(),
            "fail-closed: the held body survived the failure"
        );
    }

    /// An attempt that vanished without a named reason — the Link died under
    /// it — is `LinkClosed`, and the channel does not wedge on `Opening`.
    #[test]
    fn a_vanished_attempt_is_a_closed_link() {
        let links = LinkRegistry::new();
        let engine = LinkPqEngine::default();
        let mut channels = PeerChannels::default();
        channels.opening(PEER, LINK);
        assert_eq!(
            channels.look_up(&PEER, &links, &engine),
            Some(Acquire::Refused(LinkPqFailure::LinkClosed))
        );
        assert_eq!(channels.look_up(&PEER, &links, &engine), None);
    }

    /// Held bodies come back in order, once, at the upgrade.
    #[test]
    fn held_bodies_come_back_in_order_at_the_upgrade() {
        let mut channels = PeerChannels::default();
        channels.opening(PEER, LINK);
        channels.hold(PEER, b"first".to_vec());
        channels.hold(PEER, b"second".to_vec());
        assert_eq!(
            channels.upgraded(PEER, LINK),
            vec![b"first".to_vec(), b"second".to_vec()]
        );
        assert!(channels.upgraded(PEER, LINK).is_empty());
    }

    /// AUDIT-4: what is held while the upgrade runs is bounded; past the cap
    /// a new body is refused (and named so), the held ones keep their order.
    #[test]
    fn held_bodies_stop_at_the_cap() {
        let mut channels = PeerChannels::default();
        channels.opening(PEER, LINK);
        for i in 0..HELD_BODIES_PER_PEER {
            assert!(channels.hold(PEER, vec![i as u8]), "body {i} under the cap");
        }
        assert!(!channels.hold(PEER, b"one too many".to_vec()));
        let back = channels.upgraded(PEER, LINK);
        assert_eq!(back.len(), HELD_BODIES_PER_PEER);
        assert_eq!(back[0], vec![0u8]);
    }

    /// An upgrade of another Link, or one the boundary never asked for, hands
    /// nothing over.
    #[test]
    fn an_unasked_upgrade_hands_nothing_over() {
        let mut channels = PeerChannels::default();
        assert!(channels.upgraded(PEER, LINK).is_empty());
        channels.opening(PEER, LINK);
        channels.hold(PEER, b"body".to_vec());
        assert!(
            channels.upgraded(PEER, [0x22; LINK_ID_LEN]).is_empty(),
            "another Link's upgrade is not this attempt's"
        );
    }

    /// U-d: side B. A Link is a peer's session only when the upgrade proved
    /// the keys **and** the recomputed address is on the operator's list.
    #[test]
    fn peer_of_needs_both_the_proof_and_the_list() {
        let (identity, address) = proved();
        let listed = PeerTable::from_config(&[address], None);
        let empty = PeerTable::default();
        let links = upgraded_registry(LINK, &identity, address);
        assert_eq!(peer_of(&LINK, &links, &listed), Some(address));
        assert_eq!(
            peer_of(&LINK, &links, &empty),
            None,
            "proved, but not on the list"
        );

        let mut classical = LinkRegistry::new();
        let _ = classical.insert(session(LINK));
        assert_eq!(
            peer_of(&LINK, &classical, &listed),
            None,
            "a Link with no upgrade names no peer"
        );
    }
}
