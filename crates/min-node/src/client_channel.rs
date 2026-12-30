// SPDX-License-Identifier: Apache-2.0
//! `LINK-PQ-ALL-LEGS` (design `LINK-PQ-UPGRADE`, decided 2026-09-19): what
//! a client leg does once its Link is
//! post-quantum, and the fact that it does nothing before that.
//!
//! The peer legs have [`crate::peer_channel`]: an address in, a session out,
//! bodies held meanwhile. The client legs want the same fail-closed shape and
//! a different unit of work. A body is not enough for them: taking this
//! node's mail off a storage node is a request plus the state that tracks the
//! answer, and an upload is a *tracked* transfer whose application verdict
//! arrives later and has to find the outbox row it belongs to. So what waits
//! here is the **leg's own deferred action**, keyed by the attempt
//! (`link_id`) that is to carry it.
//!
//! **Fail-closed.** The action runs only after the upgrade proved the
//! responder (§5.3 item 1: over the key the switch installed, never before
//! it), and a failed attempt drops the action with a named reason. These legs
//! have no classical path left — that is the whole of the decision,
//! and the reason the map holds the action instead of a flag.
//!
//! **What the address proves.** The responder of a client leg is a storage
//! node, and the upgrade refuses it unless its address recomputes from the
//! ML-DSA key it signs with (`ResponderAddrMismatch`, §3.5) or it is unknown
//! to us at all (`PeerUnknown`). That is `PROP-NODE-KEY-TOFU`: the client
//! does not hand anything to a node whose address is not bound to an ML-DSA
//! key, and it costs no extra pull — M2 carries part A on first contact
//! (§4.1).
//!
//! Sans-io: no transport, no clock, no store; time comes in as an argument.
//! The node half is `crate::node::client_channel`.

use std::collections::HashMap;
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_packet::LINK_ID_LEN;
use tokio::time::Instant;

use crate::link::pq::PqLeg;

/// A client leg's deferred action: everything the leg needs and nothing the
/// mechanism needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientLeg {
    /// `PKT-F10d` G1: «take my mail», the `/get` leg. `response_wait` is the
    /// budget the Link was raised with, carried to [`crate::node`]'s sync
    /// state so the wait for an answer is the same one either way.
    Sync {
        /// This node's `lxmf.delivery` address, whose mail is taken.
        my_dest: [u8; ADDRESS_LEN],
        /// The storage node: TASK-170 §3.0, it is pushed this node's own
        /// bundle on the same Link.
        node: [u8; ADDRESS_LEN],
        /// How long the sync waits for the node's answer.
        response_wait: Duration,
        /// TASK-594: the Link is raised under a throwaway identity, and the
        /// sync asks only what needs no name: the pairs' mailboxes.
        unnamed: bool,
    },
    /// `P3-C.2`: one version-3 envelope onto the storage node. The transfer
    /// is tracked, because the node answers it with a verdict of its own and
    /// the answer names a Link, not an envelope.
    Upload {
        /// The version-3 envelope to upload.
        envelope: Vec<u8>,
        /// Send id of the outbox row, for the log and the send's events.
        send_id: String,
        /// The outbox row the node's verdict settles.
        outbox_id: i64,
        /// TASK-617: the envelope pays with a stamp, so the Link is raised
        /// under a throwaway identity and the node is not told who wrote.
        unnamed: bool,
    },
    /// `P2-A.2` on the PN: one stored envelope to its recipient, over the
    /// recipient's `lxmf.delivery` (§16.4). The stored row goes only on the
    /// recipient's Resource proof; a failed attempt leaves it in the queue.
    Deliver {
        /// The stored envelope, as the queue holds it.
        envelope: Vec<u8>,
        /// Transient id of the queue row; the row goes on the recipient's proof.
        transient_id: Vec<u8>,
        /// The recipient's `lxmf.delivery` address.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// TASK-170 §3.1: carrying envelopes to `dest` whose direct Link got no
    /// proof, onto the storage node. Untracked: the end-to-end proof is the
    /// pair's ack from `dest`, not the node's verdict.
    Carry {
        /// The peer whose direct Link got no proof.
        dest: [u8; ADDRESS_LEN],
        /// The envelopes to `dest`, each carried onto the storage node.
        envelopes: Vec<Vec<u8>>,
        /// TASK-798: the envelopes pay with a stamp, so the Link is raised
        /// under a throwaway identity and the node is not told who wrote.
        unnamed: bool,
    },
    /// §16.5 D5 and §16.6 D6: a chat's secure session with `peer_dest`, over
    /// the peer's `lxmf.delivery`. `None` starts the PQXDH→MLS handshake
    /// (the BUNDLE goes out); `Some` resumes the persisted session, which
    /// the restore request's marker matched at the peer.
    Ratchet {
        /// The chat peer's `lxmf.delivery` address.
        peer_dest: [u8; ADDRESS_LEN],
        /// `Some` resumes this persisted session; `None` starts the handshake.
        restore: Option<RatchetResume>,
    },
    /// TASK-170 §3.0 source order item 3: `member`, a member of a group
    /// shared with each of `peers`, is asked for their bundles once the Link
    /// to its `lxmf.delivery` is post-quantum. The spec's `PqLeg::BundlePull`
    /// is this leg: the responder's aspect is the delivery one, and the leg
    /// only names what the Link carries.
    BundlePull {
        /// The group member asked, by its `lxmf.delivery` address.
        member: [u8; ADDRESS_LEN],
        /// The members whose bundles are asked for.
        peers: Vec<[u8; ADDRESS_LEN]>,
    },
    /// TASK-333: `file_id` is pulled from `peer`, whose message referred to
    /// it, once the Link to its `lxmf.delivery` is post-quantum. The sender
    /// serves the file only to an address it sent the file to, and the
    /// upgrade is what proves this node's address to it.
    ///
    /// TASK-336: or from the node the sender named to hold it, over that
    /// node's `lxmf.propagation` (`from_holder`); the node serves it to who
    /// shows the file's pull key, so this Link names no one (TASK-935).
    FilePull {
        /// The sender's `lxmf.delivery` address, or the holder's propagation
        /// address when `from_holder`.
        peer: [u8; ADDRESS_LEN],
        /// The file pulled.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
        /// `peer` is the holder node, not the sender.
        from_holder: bool,
        /// TASK-911: the pull moves to this connection of `peer`: its
        /// LinkRequest goes there alone. `None` asks every neighbour.
        via: Option<min_transport::TransportAddr>,
    },
    /// TASK-336: `file_id` is uploaded onto `node`, the propagation node
    /// named in its reference, once the client Link is post-quantum.
    FilePut {
        /// The node, by its propagation address.
        node: [u8; ADDRESS_LEN],
        /// The file uploaded.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
        /// TASK-935: the claim pays with a stamp, so the Link is raised
        /// under a throwaway identity and the node is not told who sends.
        unnamed: bool,
    },
}

/// A-S1 S3c: the persisted MLS session a restore request resumes, taken with
/// its row version when the request was built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetResume {
    /// Snapshot of the persisted MLS session, as the store keeps it.
    pub blob: Vec<u8>,
    /// The store row's version when the request was built.
    pub version: u64,
}

impl ClientLeg {
    /// For a log line: the leg, not its contents.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sync { .. } => "sync",
            Self::Upload { .. } => "upload",
            Self::Deliver { .. } => "deliver",
            Self::Carry { .. } => "carry",
            Self::Ratchet { .. } => "ratchet",
            Self::BundlePull { .. } => "bundle-pull",
            Self::FilePull { .. } => "file-pull",
            Self::FilePut { .. } => "file-put",
        }
    }

    /// TASK-594, TASK-617: the Link of this leg is raised under an identity
    /// made for it alone — a sync that shows no name, or an upload that pays
    /// with a stamp rather than with its name; TASK-798: a carry too;
    /// TASK-935: a file's upload, and its pull from the node that holds it.
    pub fn unnamed(&self) -> bool {
        matches!(
            self,
            Self::Sync { unnamed: true, .. }
                | Self::Upload { unnamed: true, .. }
                | Self::Carry { unnamed: true, .. }
                | Self::FilePut { unnamed: true, .. }
                | Self::FilePull {
                    from_holder: true,
                    ..
                }
        )
    }

    /// TASK-911: the one connection this leg's LinkRequest goes to.
    pub fn via(&self) -> Option<min_transport::TransportAddr> {
        match self {
            Self::FilePull { via, .. } => *via,
            _ => None,
        }
    }

    /// The upgrade this action rides on: the storage node's
    /// `lxmf.propagation` for sync and upload, the peer's `lxmf.delivery`
    /// for a PN's delivery and a chat.
    pub fn pq_leg(&self) -> PqLeg {
        match self {
            Self::Sync { .. }
            | Self::Upload { .. }
            | Self::Carry { .. }
            | Self::FilePut { .. }
            | Self::FilePull {
                from_holder: true, ..
            } => PqLeg::Client,
            Self::Deliver { .. }
            | Self::Ratchet { .. }
            | Self::BundlePull { .. }
            | Self::FilePull {
                from_holder: false, ..
            } => PqLeg::Delivery,
        }
    }
}

/// The client legs waiting for their Links to become post-quantum.
///
/// It holds no key and no session: only what is to be done on an attempt
/// this node raised. Whether that attempt is still alive is the upgrade
/// engine's answer, never this map's — an entry here is a promise, not a
/// fact, and every exit of the engine (`Upgraded`, a named failure, the
/// deadline) calls back into `crate::node::client_channel` to keep the two
/// from drifting.
#[derive(Default)]
pub struct ClientLegs {
    legs: HashMap<[u8; LINK_ID_LEN], ClientLeg>,
    /// TASK-349: the Link this node last raised to each destination — the
    /// one a later leg to it may ride instead of raising and upgrading its
    /// own. Whether it still lives is the registry's answer, not this map's.
    raised: HashMap<[u8; ADDRESS_LEN], [u8; LINK_ID_LEN]>,
    /// TASK-349: legs held on a Link already upgraded, to run at the start of
    /// the loop's next turn — after the caller that held them has noted its
    /// own state for the Link.
    ready: Vec<[u8; LINK_ID_LEN]>,
}

impl ClientLegs {
    /// `leg` waits for the upgrade of `link_id`.
    pub fn hold(&mut self, link_id: [u8; LINK_ID_LEN], leg: ClientLeg) {
        self.legs.insert(link_id, leg);
    }

    /// TASK-349: `leg` rides `link_id`, upgraded already; it runs on the
    /// loop's next turn ([`Self::take_ready`]).
    pub fn hold_ready(&mut self, link_id: [u8; LINK_ID_LEN], leg: ClientLeg) {
        self.legs.insert(link_id, leg);
        self.ready.push(link_id);
    }

    /// TASK-349: the Links whose legs are due to run, removed.
    pub fn take_ready(&mut self) -> Vec<[u8; LINK_ID_LEN]> {
        std::mem::take(&mut self.ready)
    }

    /// TASK-349: this node raised `link_id` to `dest`.
    pub fn note_raised(&mut self, dest: [u8; ADDRESS_LEN], link_id: [u8; LINK_ID_LEN]) {
        self.raised.insert(dest, link_id);
    }

    /// TASK-349: the Link this node last raised to `dest`, live or not.
    pub fn raised_to(&self, dest: &[u8; ADDRESS_LEN]) -> Option<[u8; LINK_ID_LEN]> {
        self.raised.get(dest).copied()
    }

    /// TASK-349: the Link raised to `dest` is gone; forget it.
    pub fn forget_raised(&mut self, dest: &[u8; ADDRESS_LEN]) {
        self.raised.remove(dest);
    }

    /// TASK-828: no later leg rides `link_id`, whoever it was raised to.
    pub fn forget_raised_link(&mut self, link_id: &[u8; LINK_ID_LEN]) {
        self.raised.retain(|_, raised| raised != link_id);
    }

    /// The action of `link_id`, removed: it runs once, whether it runs
    /// because the Link was upgraded or is dropped because it was not.
    pub fn take(&mut self, link_id: &[u8; LINK_ID_LEN]) -> Option<ClientLeg> {
        self.legs.remove(link_id)
    }

    /// `PKT-F10d` G1: a sync attempt is already in flight. The gate that
    /// reads it lives in `begin_propagation_sync`, and it asks the same
    /// question the classical one asked of `pending_sync_links` — two rounds
    /// at once cost two upgrades and a second mailbox listing.
    pub fn is_syncing(&self) -> bool {
        self.legs
            .values()
            .any(|l| matches!(l, ClientLeg::Sync { .. }))
    }

    /// `PKT-F20`: the outbox row already has an upload waiting for its Link.
    /// One of the three states the delivery tick's gate is made of; this one
    /// replaces what `pending_links` used to answer for the classical leg.
    pub fn is_uploading(&self, outbox_id: i64) -> bool {
        self.legs
            .values()
            .any(|l| matches!(l, ClientLeg::Upload { outbox_id: id, .. } if *id == outbox_id))
    }

    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: the envelopes whose delivery waits
    /// for its Link — the first phase of a delivery, which the cap and the
    /// dedup count together with the Resources already under way.
    pub fn delivering(&self) -> impl Iterator<Item = &[u8]> {
        self.legs.values().filter_map(|l| match l {
            ClientLeg::Deliver { transient_id, .. } => Some(transient_id.as_slice()),
            _ => None,
        })
    }

    /// §16.5 D5: a chat Link to `peer` has passed its LP and waits for its
    /// upgrade. From the LP on the attempt lives here and no longer in
    /// `pending_ratchet_links`, so the question «is a handshake to this peer
    /// already under way» has to ask both.
    pub fn chat_in_flight(&self, peer: &[u8; ADDRESS_LEN]) -> bool {
        self.legs
            .values()
            .any(|l| matches!(l, ClientLeg::Ratchet { peer_dest, .. } if peer_dest == peer))
    }

    /// TASK-894: whose chat the leg on `link_id` is for; `None` for any other.
    pub fn chat_peer(&self, link_id: &[u8; LINK_ID_LEN]) -> Option<[u8; ADDRESS_LEN]> {
        match self.legs.get(link_id) {
            Some(ClientLeg::Ratchet { peer_dest, .. }) => Some(*peer_dest),
            _ => None,
        }
    }

    /// TASK-753: the restore-Link to `peer` waiting for its upgrade, if any.
    pub fn restore_in_flight(&self, peer: &[u8; ADDRESS_LEN]) -> Option<[u8; LINK_ID_LEN]> {
        self.legs.iter().find_map(|(link_id, l)| match l {
            ClientLeg::Ratchet {
                peer_dest,
                restore: Some(_),
            } if peer_dest == peer => Some(*link_id),
            _ => None,
        })
    }

    /// TASK-170 §3.0: a bundle pull to `member` waits for its upgrade. One
    /// Link per member at a time; peers that would pick it wait for the
    /// next tick or pick another member.
    pub fn pulling_from(&self, member: &[u8; ADDRESS_LEN]) -> bool {
        self.legs
            .values()
            .any(|l| matches!(l, ClientLeg::BundlePull { member: m, .. } if m == member))
    }

    /// Whether `link_id` is an attempt whose leg still waits for its upgrade.
    pub fn is_waiting(&self, link_id: &[u8; LINK_ID_LEN]) -> bool {
        self.legs.contains_key(link_id)
    }

    /// The attempts that have a leg waiting. Read by the sweep that reaps
    /// legs whose Link died without naming a reason — the engine and the
    /// registry own that fact, this map only remembers a name.
    pub fn link_ids(&self) -> Vec<[u8; LINK_ID_LEN]> {
        self.legs.keys().copied().collect()
    }

    /// How many legs are waiting. For tests and for a log line.
    pub fn len(&self) -> usize {
        self.legs.len()
    }

    /// `true` when no leg is waiting.
    pub fn is_empty(&self) -> bool {
        self.legs.is_empty()
    }
}

/// §16.4 D4: the first pause after a failed delivery upgrade. It is the
/// window of the recipient's anonymous budget: a PN whose own burst spent
/// that budget gets through once the window has slid.
pub const DELIVERY_RETRY_FIRST: Duration = min_ratchet::link_upgrade::LINK_PQ_ANON_BUDGET_WINDOW;

/// §16.4 D4: the longest pause. The recipient's announce resets the pause,
/// and a node announces at least this often by default.
pub const DELIVERY_RETRY_MAX: Duration =
    Duration::from_secs(crate::config::DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS);

/// §16.4 D4: how long a PN leaves a recipient alone after a delivery
/// upgrade to it failed.
///
/// A refusal and a spent anonymous budget look the same from the PN. The
/// budget is the recipient's (`LINK_PQ_ANON_BUDGET_PER_WINDOW` upgrades a
/// window per neighbour), and a PN that opens one Link per envelope spends
/// it by itself on a long queue, so the pause has to let that burst through
/// once the window has slid. A flooder who
/// keeps the budget spent is the other reading, and the doubling answers it:
/// rounds of at most the delivery cap, about `log2` of the announce interval
/// of them per announce, instead of a new round on every tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRetry {
    /// The pause the current or next wait lasts.
    step: Duration,
    phase: RetryPhase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryPhase {
    /// A failure is recorded; the pause starts at the next question.
    Armed,
    /// No attempt starts before this moment.
    Waiting(Instant),
    /// The pause ran out; attempts started now are the next round.
    Open,
}

impl DeliveryRetry {
    /// The recipient's first failure since its announce or its last
    /// successful upgrade.
    pub fn after_first_failure() -> Self {
        Self {
            step: DELIVERY_RETRY_FIRST,
            phase: RetryPhase::Armed,
        }
    }

    /// Another failure. Only an attempt of a new round doubles the pause;
    /// the rest of the round that already failed changes nothing.
    pub fn fail(&mut self) {
        if self.phase == RetryPhase::Open {
            self.step = (self.step * 2).min(DELIVERY_RETRY_MAX);
            self.phase = RetryPhase::Armed;
        }
    }

    /// May a delivery attempt to the recipient start at `now`?
    pub fn may_attempt(&mut self, now: Instant) -> bool {
        match self.phase {
            RetryPhase::Armed => {
                self.phase = RetryPhase::Waiting(now + self.step);
                false
            }
            RetryPhase::Waiting(until) if now < until => false,
            RetryPhase::Waiting(_) | RetryPhase::Open => {
                self.phase = RetryPhase::Open;
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(n: u8) -> [u8; LINK_ID_LEN] {
        [n; LINK_ID_LEN]
    }

    fn upload(outbox_id: i64) -> ClientLeg {
        ClientLeg::Upload {
            envelope: vec![1, 2, 3],
            send_id: format!("s{outbox_id}"),
            outbox_id,
            unnamed: false,
        }
    }

    fn sync() -> ClientLeg {
        ClientLeg::Sync {
            my_dest: [0x11; ADDRESS_LEN],
            node: [0x22; ADDRESS_LEN],
            response_wait: Duration::from_secs(30),
            unnamed: false,
        }
    }

    /// The action runs once: whoever takes it, takes it away. Both exits of
    /// the engine call `take`, and a leg that stayed would either send twice
    /// or be dropped twice.
    #[test]
    fn an_action_is_handed_out_once() {
        let mut legs = ClientLegs::default();
        legs.hold(link(1), upload(7));
        assert_eq!(legs.take(&link(1)), Some(upload(7)));
        assert_eq!(legs.take(&link(1)), None);
        assert!(legs.is_empty());
    }

    /// The two gates read their own leg and not the other's: an upload in
    /// flight must not look like a sync round, or the mail would never be
    /// fetched while anything is being uploaded.
    #[test]
    fn the_gates_do_not_read_each_others_legs() {
        let mut legs = ClientLegs::default();
        legs.hold(link(1), upload(7));
        assert!(!legs.is_syncing(), "an upload is not a sync round");
        assert!(legs.is_uploading(7));
        assert!(!legs.is_uploading(8), "another row is another upload");
        legs.hold(link(2), sync());
        assert!(legs.is_syncing());
        assert_eq!(legs.len(), 2);
    }

    /// §16.4 D4: the pause starts when the tick first asks, not when the
    /// failure is recorded, and it holds every attempt until it runs out.
    #[test]
    fn a_failed_recipient_waits_the_first_pause() {
        let t0 = Instant::now();
        let mut retry = DeliveryRetry::after_first_failure();
        assert!(
            !retry.may_attempt(t0),
            "the first question starts the pause"
        );
        assert!(!retry.may_attempt(t0 + DELIVERY_RETRY_FIRST / 2));
        assert!(retry.may_attempt(t0 + DELIVERY_RETRY_FIRST));
    }

    /// A round's failures count once: the attempts of one round fail about
    /// together, and each one doubling the pause would turn one round into
    /// `2^cap`. Only an attempt started after the pause ran out doubles it.
    #[test]
    fn the_pause_doubles_per_round_not_per_failure() {
        let t0 = Instant::now();
        let mut retry = DeliveryRetry::after_first_failure();
        assert!(!retry.may_attempt(t0));
        retry.fail();
        retry.fail();
        let t1 = t0 + DELIVERY_RETRY_FIRST;
        assert!(
            retry.may_attempt(t1),
            "stragglers of round one did not stretch it"
        );
        retry.fail();
        assert!(!retry.may_attempt(t1));
        assert!(!retry.may_attempt(t1 + DELIVERY_RETRY_FIRST));
        assert!(retry.may_attempt(t1 + 2 * DELIVERY_RETRY_FIRST));
    }

    /// The pause stops growing at the recipient's own announce interval: its
    /// announce resets the pause anyway, so waiting longer buys nothing.
    #[test]
    fn the_pause_stops_at_the_announce_interval() {
        let mut now = Instant::now();
        let mut retry = DeliveryRetry::after_first_failure();
        for _ in 0..16 {
            assert!(!retry.may_attempt(now));
            now += DELIVERY_RETRY_MAX;
            assert!(retry.may_attempt(now), "no pause is longer than the cap");
            retry.fail();
        }
    }
}
